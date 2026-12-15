// Package renderbrowser renders a captured HTTP response in a throwaway
// headless Chrome and reports what the page did with it.
//
// Interseptor captures flows but cannot, on its own, prove that a response was
// exploitable: that a stored XSS payload actually ran, that an alert fired, that
// a console line was logged. This package answers that question. It launches a
// real browser, intercepts every HTTP request the page makes over the Chrome
// DevTools Protocol, serves the captured response for the one URL that matches
// and fails every other request, then records the execution evidence — dialogs,
// console output, uncaught exceptions, the rendered DOM and a screenshot.
//
// The browser is the same optional dependency pdfexport uses, discovered the
// same way (INTERSEPTOR_CHROME, then PATH, then the usual install locations). It
// is launched with the DevTools port on loopback and a fresh profile inside a
// temp dir, and killed as a process tree when the render finishes. Renders run
// one at a time: a browser is a heavy process and a security tool that opens
// several at once takes the operator's machine down.
//
// Nothing here imports internal/store. The control layer maps a stored flow to
// Options; this package stays testable without a database, and the API it
// exposes is deliberately plain data.
//
// # Containment
//
// The render is network-contained: the only bytes the browser can receive are
// the stored response; every HTTP request is served from the stored bytes or
// failed, and every other connection attempt — WebSocket, preconnect, DNS,
// WebRTC — is broken at the network layer by a dead loopback proxy. Only HTTP
// requests are failed by request interception and tallied in Evidence.Blocked;
// the other attempts never reach the network at all and surface as browser
// console errors instead. See chromeArgs and prepareProfile for the policy that
// enforces this.
package renderbrowser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Veyal/interseptor/internal/pdfexport"
)

// Options is one captured response to render in a browser.
//
// Headers and Body are the response as it was captured, wire form included. A
// compressed body is decoded in this package before it is served — Chrome does
// not apply Content-Encoding to a fulfilled interception — and the evidence
// carries a Warning saying so. Content-Type is passed through unchanged.
type Options struct {
	URL            string        // absolute original URL
	Method         string        // captured request method
	Status         int           // captured response status
	Headers        http.Header   // captured response headers (wire form)
	Body           []byte        // captured response body (wire bytes)
	ViewportWidth  int           // default 1280
	ViewportHeight int           // default 900
	FullPage       *bool         // nil: full page (default); explicit false: viewport only
	Timeout        time.Duration // page phase bound; default 20s
}

// Dialog is a JavaScript dialog the page opened. Type is one of alert, confirm,
// prompt or beforeunload; a dialog is always accepted so the page can continue.
type Dialog struct {
	Type    string
	Message string
	URL     string
}

// ConsoleEntry is one console message. Source is "console" for
// Runtime.consoleAPICalled and "browser" for Log.entryAdded (CSP violations and
// network errors arrive there).
type ConsoleEntry struct {
	Level  string
	Text   string
	Source string
}

// Exception is one uncaught JavaScript exception.
type Exception struct {
	Text       string
	URL        string
	LineNumber int64
}

// BlockedRequest tallies the HTTP requests the page issued to a host other than
// the captured URL. They are failed with BlockedByClient instead of being allowed
// out: a render must not turn a captured response into live traffic. Non-HTTP
// connection attempts (WebSocket, preconnect, DNS, WebRTC) are broken by the
// launch flags rather than by interception, so they do not appear here; they
// show up as browser console errors.
type BlockedRequest struct {
	Host  string
	Count int
}

// Evidence is what the browser did with the response.
type Evidence struct {
	Screenshot      []byte         // PNG; nil if capture failed (Warning explains)
	Dialogs         []Dialog       // dialogs the page opened, in order
	Console         []ConsoleEntry // console output and browser log entries, in order
	Exceptions      []Exception    // uncaught exceptions, in order
	RenderedDOM     string         // document.documentElement.outerHTML, capped
	Title           string         // document.title after the page settled
	FinalURL        string         // location.href after the page settled
	Blocked         []BlockedRequest
	Warnings        []string // non-fatal problems worth showing next to the evidence
	NavigationError string   // non-empty when navigation failed or never completed
}

// Available reports whether a headless browser could be found.
func Available() bool {
	_, err := pdfexport.New().Browser()
	return err == nil
}

// Defaults for the zero value of an Options field, applied by normalize.
const (
	defaultViewportWidth  = 1280
	defaultViewportHeight = 900
	defaultTimeout        = 20 * time.Second
)

// Timing knobs. They are variables so tests do not wait on the wall clock; the
// values are the ones a real browser needs.
var (
	// devtoolsPoll is how often the browser's HTTP endpoint is checked while it
	// starts up.
	devtoolsPoll = 100 * time.Millisecond
	// devtoolsDeadline bounds how long a browser may take to expose /json/version.
	devtoolsDeadline = 15 * time.Second
	// settleDelay keeps collecting events after the load event, because a late
	// alert or console line is exactly the evidence this package exists for.
	settleDelay = 1500 * time.Millisecond
	// abandonDelay is how long a page that failed to navigate is still watched
	// for dialogs before evidence is captured anyway.
	abandonDelay = 200 * time.Millisecond
	// captureTimeout bounds the DOM/title/screenshot phase.
	captureTimeout = 15 * time.Second
	// teardownTimeout bounds Fetch.disable during teardown.
	teardownTimeout = 2 * time.Second
	// setupTimeout bounds target creation, attach and the domain enables.
	setupTimeout = 10 * time.Second
	// eventCommandTimeout bounds one command the event loop sends (a fulfilled
	// request, a dismissed dialog) so a wedged browser cannot stall the loop.
	eventCommandTimeout = 5 * time.Second
)

// Seams, overridden in tests so the package is exercised without a real
// browser or a real temp directory.
var (
	// discoverBrowser finds a Chrome/Chromium binary exactly the way PDF export
	// does (INTERSEPTOR_CHROME override, then PATH, then the usual install dirs).
	discoverBrowser = func() (string, error) { return pdfexport.New().Browser() }
	// startBrowser launches the browser; a test replaces it with a fake CDP
	// server that answers /json/version and speaks scripted CDP.
	startBrowser launchFunc = launchBrowser
	// makeTempDir creates the throwaway profile directory.
	makeTempDir = func() (string, error) { return os.MkdirTemp("", "interseptor-render-") }
	// removeTempDir deletes it again.
	removeTempDir = os.RemoveAll
)

// renderSlot is the package-wide "one render at a time" guard. A second caller
// waits for its turn, or for its context to end; it never starts a second
// browser.
var renderSlot = make(chan struct{}, 1)

// Render renders o in a throwaway headless Chrome and returns what the page did.
//
// Discovery and launch failures return an error wrapping pdfexport.ErrNoBrowser
// (when there is no browser at all) behind the phrase "cannot render in browser",
// so a caller can render a hint naming INTERSEPTOR_CHROME. A page that fails to
// navigate, a page that never finishes loading, and a failed screenshot are not
// errors: they are recorded in Evidence, because partial evidence is evidence.
func Render(ctx context.Context, o Options) (Evidence, error) {
	opts, defaults := normalize(o)

	flow, err := parseFlowURL(opts.URL)
	if err != nil {
		return Evidence{}, err
	}
	if err := acquireRenderSlot(ctx); err != nil {
		return Evidence{}, fmt.Errorf("render in browser: %w", err)
	}
	defer releaseRenderSlot()

	bin, err := discoverBrowser()
	if err != nil {
		return Evidence{}, fmt.Errorf("cannot render in browser: %w", err)
	}
	dir, err := makeTempDir()
	if err != nil {
		return Evidence{}, fmt.Errorf("cannot render in browser: %w", err)
	}
	defer func() { _ = removeTempDir(dir) }()

	// The profile has to exist before the browser starts: the WebRTC
	// containment is a preference, not a flag current Chrome still reads.
	if err := prepareProfile(dir); err != nil {
		return Evidence{}, fmt.Errorf("cannot render in browser: %w", err)
	}
	port, err := freeLoopbackPort()
	if err != nil {
		return Evidence{}, fmt.Errorf("cannot render in browser: %w", err)
	}
	logPath := filepath.Join(dir, "browser.log")

	proc, err := startBrowser(ctx, bin, chromeArgs(opts, dir, port), logPath)
	if err != nil {
		return Evidence{}, fmt.Errorf("cannot render in browser: %w", err)
	}
	defer proc.Stop()

	wsURL, err := awaitDevtools(ctx, port, proc)
	if err != nil {
		return Evidence{}, fmt.Errorf("cannot render in browser: %w%s", err, logTail(logPath))
	}

	plan, planWarnings := planResponse(opts)
	ev := Evidence{Warnings: append(defaults, planWarnings...)}
	ev, err = renderPage(ctx, wsURL, opts, flow, plan, ev)
	if err != nil {
		// The profile is deleted on the way out, so any explanation the browser
		// gave has to travel with the error.
		return ev, fmt.Errorf("cannot render in browser: %w%s", err, logTail(logPath))
	}
	return ev, nil
}

// normalize fills in the documented defaults. It also returns the warnings the
// defaulting itself deserves, so evidence never silently invents a status.
func normalize(o Options) (Options, []string) {
	var warnings []string
	o.URL = strings.TrimSpace(o.URL)
	o.Method = strings.ToUpper(strings.TrimSpace(o.Method))
	if o.Method == "" {
		o.Method = http.MethodGet
	}
	if o.Status < 100 {
		warnings = append(warnings, fmt.Sprintf(
			"captured response had no usable status (%d); served it as 200 OK", o.Status))
		o.Status = http.StatusOK
	}
	if o.ViewportWidth <= 0 {
		o.ViewportWidth = defaultViewportWidth
	}
	if o.ViewportHeight <= 0 {
		o.ViewportHeight = defaultViewportHeight
	}
	if o.FullPage == nil {
		// A capture is rendered to be looked at, so the default is the full
		// page. A pointer is what lets a caller ask for a viewport-only shot:
		// false is a decision, nil is "no opinion".
		fullPage := true
		o.FullPage = &fullPage
	}
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	return o, warnings
}

// ErrUnrenderable reports that the captured response cannot be rendered at all:
// its URL is missing, invalid, not http(s), or has no host. Callers classify on
// errors.Is(err, ErrUnrenderable) instead of matching message text.
var ErrUnrenderable = errors.New("captured response cannot be rendered")

// unrenderableError carries the caller-facing message while matching
// ErrUnrenderable, so the message stays exact and classification stays typed.
type unrenderableError struct{ msg string }

func (e *unrenderableError) Error() string { return e.msg }

// Is makes errors.Is(err, ErrUnrenderable) true for every parse failure.
func (e *unrenderableError) Is(target error) bool { return target == ErrUnrenderable }

func unrenderablef(format string, args ...any) error {
	return &unrenderableError{msg: fmt.Sprintf(format, args...)}
}

// parseFlowURL validates the URL the captured response belongs to. Every failure
// wraps ErrUnrenderable: the control layer classifies on it.
func parseFlowURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, unrenderablef("render in browser: no URL to render")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, unrenderablef("render in browser: invalid URL %q", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, unrenderablef("render in browser: URL %q must be http or https", raw)
	}
	if u.Hostname() == "" {
		return nil, unrenderablef("render in browser: URL %q has no host", raw)
	}
	return u, nil
}

// acquireRenderSlot takes the one render slot, or reports why it could not.
func acquireRenderSlot(ctx context.Context) error {
	select {
	case renderSlot <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releaseRenderSlot() { <-renderSlot }
