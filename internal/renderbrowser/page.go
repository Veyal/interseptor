package renderbrowser

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Evidence bounds. A rendered page can produce an unbounded amount of console
// output and DOM, so each collector is capped and the evidence says when a cap
// was hit — a silent cap would let a caller believe it saw everything.
const (
	maxConsoleEntries  = 200
	maxExceptionCount  = 50
	maxDialogCount     = 100
	maxDOMBytes        = 512 << 10
	maxScreenshotBytes = 8 << 20
)

// pageRenderer owns one render of one response inside one browser session.
type pageRenderer struct {
	client    *cdpClient
	opts      Options
	flow      *url.URL
	plan      responsePlan
	sessionID string

	ev           Evidence
	navFailed    bool
	loaded       bool
	mainFrameURL string

	blocked            map[string]int
	fulfilled          int
	consoleTruncated   bool
	exceptionTruncated bool
	dialogTruncated    bool
}

// renderPage drives the browser through one render. The evidence so far is
// passed in (it already carries the defaulting warnings) and returned even when
// a later step fails, so a caller always gets what the browser saw.
func renderPage(ctx context.Context, wsURL string, opts Options, flow *url.URL, plan responsePlan, ev Evidence) (Evidence, error) {
	client, err := dialCDP(ctx, wsURL)
	if err != nil {
		return ev, fmt.Errorf("connect to the browser: %w", err)
	}
	r := &pageRenderer{
		client:  client,
		opts:    opts,
		flow:    flow,
		plan:    plan,
		ev:      ev,
		blocked: make(map[string]int),
	}
	// Defers run last-in-first-out: Fetch.disable must reach the browser before
	// the socket is closed.
	defer client.close()
	defer r.teardown(ctx)

	sessionID, err := r.attach(ctx)
	if err != nil {
		return r.ev, err
	}
	r.sessionID = sessionID
	if err := r.enableDomains(ctx); err != nil {
		return r.ev, err
	}

	// Navigation is started asynchronously: a page whose script calls alert()
	// during parsing does not get its Page.navigate response until the dialog is
	// handled, so waiting for that response before reading events would deadlock
	// until the page timeout (the browser is waiting for us, we are waiting for
	// the browser).
	pageCtx, cancelPage := context.WithTimeout(ctx, r.opts.Timeout)
	defer cancelPage()
	navCh := r.startNavigation(pageCtx)
	r.waitForPage(ctx, pageCtx, navCh)
	r.drainEvents(ctx)
	r.capture(ctx)
	r.finish()
	return r.ev, nil
}

// attach creates a fresh target and attaches to it flattened, so every command
// for the page carries one sessionId.
func (r *pageRenderer) attach(ctx context.Context) (string, error) {
	setupCtx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()

	var created struct {
		TargetID string `json:"targetId"`
	}
	if err := r.client.call(setupCtx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &created); err != nil {
		return "", err
	}
	if created.TargetID == "" {
		return "", errors.New("browser returned no targetId")
	}
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	params := map[string]any{"targetId": created.TargetID, "flatten": true}
	if err := r.client.call(setupCtx, "", "Target.attachToTarget", params, &attached); err != nil {
		return "", err
	}
	if attached.SessionID == "" {
		return "", errNoSession
	}
	return attached.SessionID, nil
}

// enableDomains turns on the domains whose events are evidence: page lifecycle,
// runtime console and exceptions, browser log entries, and request interception.
func (r *pageRenderer) enableDomains(ctx context.Context) error {
	setupCtx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()

	steps := []struct {
		method string
		params any
	}{
		{"Page.enable", nil},
		{"Runtime.enable", nil},
		{"Log.enable", nil},
		{"Fetch.enable", map[string]any{
			"patterns": []any{map[string]any{"urlPattern": "*", "requestStage": "Request"}},
		}},
	}
	for _, step := range steps {
		if err := r.client.call(setupCtx, r.sessionID, step.method, step.params, nil); err != nil {
			return err
		}
	}
	// The viewport is cosmetic to the evidence but decides what a full-page
	// screenshot starts from; a browser that rejects the override (an old
	// protocol version) must not fail the render.
	metrics := map[string]any{
		"width":             r.opts.ViewportWidth,
		"height":            r.opts.ViewportHeight,
		"deviceScaleFactor": 1,
		"mobile":            false,
	}
	if err := r.client.call(setupCtx, r.sessionID, "Emulation.setDeviceMetricsOverride", metrics, nil); err != nil {
		r.ev.addWarning("could not set the viewport to %dx%d: %v", r.opts.ViewportWidth, r.opts.ViewportHeight, err)
	}
	return nil
}

// navOutcome is the result of the Page.navigate command, delivered to the event
// loop instead of blocking it.
type navOutcome struct {
	errorText string
	err       error
}

// startNavigation issues Page.navigate on its own goroutine. The command may not
// answer until a dialog opened during parsing has been handled, which only the
// event loop can do — so the loop must be free to run while it waits.
func (r *pageRenderer) startNavigation(ctx context.Context) <-chan navOutcome {
	out := make(chan navOutcome, 1)
	go func() {
		var result struct {
			FrameID   string `json:"frameId"`
			LoaderID  string `json:"loaderId"`
			ErrorText string `json:"errorText"`
		}
		err := r.client.call(ctx, r.sessionID, "Page.navigate", map[string]any{"url": r.opts.URL}, &result)
		out <- navOutcome{errorText: result.ErrorText, err: err}
	}()
	return out
}

// applyNavigation records the navigation result. A navigation failure is
// evidence, not a reason to abandon the render: a page that rendered an error, a
// blank page or a partial document is still worth a screenshot and a DOM.
func (r *pageRenderer) applyNavigation(outcome navOutcome) {
	switch {
	case outcome.err != nil:
		r.navFailed = true
		r.ev.NavigationError = outcome.err.Error()
		r.ev.addWarning("could not navigate to %s: %v", r.opts.URL, outcome.err)
	case outcome.errorText != "":
		r.navFailed = true
		r.ev.NavigationError = outcome.errorText
		r.ev.addWarning("could not navigate to %s: %s", r.opts.URL, outcome.errorText)
	}
}

// waitForPage collects events until the load event and a settle window have
// passed, or the page phase expires. It answers dialogs and intercepted requests
// as they arrive, so a renderer that is blocked on either can continue.
func (r *pageRenderer) waitForPage(ctx, pageCtx context.Context, navCh <-chan navOutcome) {
	var settle <-chan time.Time
	for {
		if r.loaded && settle == nil {
			settle = time.After(settleDelay)
		}
		select {
		case ev := <-r.client.events:
			r.handleEvent(ctx, ev)
		case outcome := <-navCh:
			r.applyNavigation(outcome)
			if r.navFailed && settle == nil {
				settle = time.After(abandonDelay)
			}
		case <-settle:
			return
		case <-pageCtx.Done():
			if !r.loaded {
				r.noteLoadTimeout()
			}
			return
		case <-r.client.done:
			r.ev.addWarning("the browser closed the DevTools connection before the page finished: %v", r.client.err())
			return
		}
	}
}

// noteLoadTimeout records that the page never finished loading, while keeping
// a navigation error that is already known.
func (r *pageRenderer) noteLoadTimeout() {
	if r.ev.NavigationError == "" {
		r.ev.NavigationError = fmt.Sprintf("page did not finish loading within %s", r.opts.Timeout)
	}
	r.ev.addWarning("page did not finish loading within %s; captured what had rendered", r.opts.Timeout)
}

// drainEvents handles every event already queued, without waiting for more.
// A dialog that opened at the end of the settle window would otherwise hold the
// renderer while the DOM is read.
func (r *pageRenderer) drainEvents(ctx context.Context) {
	for {
		select {
		case ev := <-r.client.events:
			r.handleEvent(ctx, ev)
		default:
			return
		}
	}
}

// handleEvent routes one DevTools event. Events from other sessions (and
// browser-level chatter) are ignored: a render must only act on its own page.
func (r *pageRenderer) handleEvent(ctx context.Context, ev cdpEvent) {
	if ev.SessionID == "" || ev.SessionID != r.sessionID {
		return
	}
	switch ev.Method {
	case "Fetch.requestPaused":
		r.onRequestPaused(ctx, ev.Params)
	case "Page.javascriptDialogOpening":
		r.onDialog(ctx, ev.Params)
	case "Runtime.consoleAPICalled":
		r.onConsoleAPICalled(ev.Params)
	case "Log.entryAdded":
		r.onLogEntryAdded(ev.Params)
	case "Runtime.exceptionThrown":
		r.onExceptionThrown(ev.Params)
	case "Page.loadEventFired":
		r.loaded = true
	case "Page.frameNavigated":
		r.onFrameNavigated(ev.Params)
	case "Page.navigatedWithinDocument":
		r.onNavigatedWithinDocument(ev.Params)
	}
}

// --- intercepted requests ---------------------------------------------------

type requestPausedParams struct {
	RequestID string `json:"requestId"`
	Request   struct {
		URL    string `json:"url"`
		Method string `json:"method"`
	} `json:"request"`
}

// onRequestPaused serves the captured response for the captured URL and fails
// every other HTTP request. It does not, and cannot, see WebSockets, preconnects,
// DNS or WebRTC: those are broken at the network layer by the launch flags, not
// by interception. Every matching request is fulfilled, not just the first: a
// redirect, a reload or a subresource fetch can hit the URL again.
func (r *pageRenderer) onRequestPaused(ctx context.Context, raw json.RawMessage) {
	var p requestPausedParams
	if err := json.Unmarshal(raw, &p); err != nil {
		r.ev.addWarning("could not decode an intercepted request: %v", err)
		return
	}
	reqURL, err := url.Parse(p.Request.URL)
	if err != nil || !samePage(r.flow, reqURL) {
		r.block(reqURL, p.Request.URL)
		r.failRequest(ctx, p.RequestID)
		return
	}
	r.fulfilled++
	actx, cancel := context.WithTimeout(ctx, eventCommandTimeout)
	defer cancel()
	if err := r.client.call(actx, r.sessionID, "Fetch.fulfillRequest", fulfillParams(r.plan, r.opts.Status, p.RequestID), nil); err != nil {
		r.ev.addWarning("could not serve the stored response: %v", err)
	}
}

// failRequest blocks one intercepted request.
func (r *pageRenderer) failRequest(ctx context.Context, requestID string) {
	params := map[string]any{"requestId": requestID, "errorReason": "BlockedByClient"}
	actx, cancel := context.WithTimeout(ctx, eventCommandTimeout)
	defer cancel()
	if err := r.client.call(actx, r.sessionID, "Fetch.failRequest", params, nil); err != nil {
		r.ev.addWarning("could not block an intercepted request: %v", err)
	}
}

// block tallies one request that was not served.
func (r *pageRenderer) block(u *url.URL, raw string) {
	host := ""
	if u != nil {
		host = u.Hostname()
	}
	if host == "" {
		host = raw
	}
	r.blocked[host]++
}

// --- dialogs ----------------------------------------------------------------

type dialogParams struct {
	Type          string `json:"type"`
	Message       string `json:"message"`
	DefaultPrompt string `json:"defaultPrompt"`
	URL           string `json:"url"`
}

// onDialog records a dialog and accepts it immediately. A dialog blocks the
// renderer's JS thread until it is handled, so this must answer right away.
func (r *pageRenderer) onDialog(ctx context.Context, raw json.RawMessage) {
	var p dialogParams
	if err := json.Unmarshal(raw, &p); err != nil {
		r.ev.addWarning("could not decode a dialog: %v", err)
		return
	}
	if len(r.ev.Dialogs) >= maxDialogCount {
		if !r.dialogTruncated {
			r.dialogTruncated = true
		}
	} else {
		r.ev.Dialogs = append(r.ev.Dialogs, Dialog{Type: p.Type, Message: p.Message, URL: p.URL})
	}
	actx, cancel := context.WithTimeout(ctx, eventCommandTimeout)
	defer cancel()
	if err := r.client.call(actx, r.sessionID, "Page.handleJavaScriptDialog", map[string]any{"accept": true}, nil); err != nil {
		r.ev.addWarning("could not dismiss a %s dialog: %v", p.Type, err)
	}
}

// --- console, log and exceptions --------------------------------------------

// remoteObject is the part of a Runtime.RemoteObject this package formats.
type remoteObject struct {
	Type                string          `json:"type"`
	Value               json.RawMessage `json:"value"`
	UnserializableValue string          `json:"unserializableValue"`
	Description         string          `json:"description"`
}

type consoleAPICalledParams struct {
	Type string         `json:"type"`
	Args []remoteObject `json:"args"`
}

// onConsoleAPICalled turns console.log("a", 1) into one entry whose text is
// `"a" 1`: strings keep their JSON quoting, so the distinction between the
// string "1" and the number 1 survives.
func (r *pageRenderer) onConsoleAPICalled(raw json.RawMessage) {
	var p consoleAPICalledParams
	if err := json.Unmarshal(raw, &p); err != nil {
		r.ev.addWarning("could not decode a console message: %v", err)
		return
	}
	parts := make([]string, 0, len(p.Args))
	for _, arg := range p.Args {
		parts = append(parts, formatRemoteObject(arg))
	}
	r.addConsole(ConsoleEntry{Level: p.Type, Text: strings.Join(parts, " "), Source: "console"})
}

// onLogEntryAdded collects browser log entries. CSP violations, failed loads and
// blocked requests arrive here, which is often the only trace a render left.
func (r *pageRenderer) onLogEntryAdded(raw json.RawMessage) {
	var p struct {
		Entry struct {
			Level  string `json:"level"`
			Text   string `json:"text"`
			Source string `json:"source"`
			URL    string `json:"url"`
		} `json:"entry"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		r.ev.addWarning("could not decode a browser log entry: %v", err)
		return
	}
	r.addConsole(ConsoleEntry{Level: p.Entry.Level, Text: p.Entry.Text, Source: "browser"})
}

// addConsole appends one entry, capping the list at maxConsoleEntries.
func (r *pageRenderer) addConsole(entry ConsoleEntry) {
	if len(r.ev.Console) >= maxConsoleEntries {
		r.consoleTruncated = true
		return
	}
	r.ev.Console = append(r.ev.Console, entry)
}

type exceptionThrownParams struct {
	ExceptionDetails struct {
		Text       string `json:"text"`
		URL        string `json:"url"`
		LineNumber int64  `json:"lineNumber"`
		Exception  *struct {
			Description string `json:"description"`
		} `json:"exception"`
	} `json:"exceptionDetails"`
}

// onExceptionThrown records an uncaught exception. The description carries the
// stack; the text alone ("Uncaught") does not explain what went wrong.
func (r *pageRenderer) onExceptionThrown(raw json.RawMessage) {
	var p exceptionThrownParams
	if err := json.Unmarshal(raw, &p); err != nil {
		r.ev.addWarning("could not decode an exception: %v", err)
		return
	}
	if len(r.ev.Exceptions) >= maxExceptionCount {
		r.exceptionTruncated = true
		return
	}
	d := p.ExceptionDetails
	text := strings.TrimSpace(d.Text)
	if d.Exception != nil && d.Exception.Description != "" {
		if text != "" {
			text += ": "
		}
		text += d.Exception.Description
	}
	if text == "" {
		text = "uncaught exception"
	}
	r.ev.Exceptions = append(r.ev.Exceptions, Exception{Text: text, URL: d.URL, LineNumber: d.LineNumber})
}

// --- navigation bookkeeping -------------------------------------------------

type frameNavigatedParams struct {
	Frame struct {
		ID       string `json:"id"`
		ParentID string `json:"parentId"`
		URL      string `json:"url"`
	} `json:"frame"`
}

// onFrameNavigated remembers the main frame's URL. It is a fallback for
// FinalURL if location.href cannot be read.
func (r *pageRenderer) onFrameNavigated(raw json.RawMessage) {
	var p frameNavigatedParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return
	}
	if p.Frame.ParentID == "" && p.Frame.URL != "" && p.Frame.URL != "about:blank" {
		r.mainFrameURL = p.Frame.URL
	}
}

// onNavigatedWithinDocument is informational: a same-document navigation (a
// hash change, pushState) does not reload the page.
func (r *pageRenderer) onNavigatedWithinDocument(raw json.RawMessage) {
	var p struct {
		FrameID string `json:"frameId"`
		URL     string `json:"url"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return
	}
	if p.URL != "" {
		r.mainFrameURL = p.URL
	}
}

// --- capture ----------------------------------------------------------------

// capture reads the title, final URL, rendered DOM and a screenshot. Each part
// is best-effort: a page that blocks one read still yields the others.
func (r *pageRenderer) capture(ctx context.Context) {
	capCtx, cancel := context.WithTimeout(ctx, captureTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		r.ev.addWarning("the render was stopped before evidence could be captured: %v", err)
		return
	}
	r.capturePageData(capCtx)
	r.captureScreenshot(capCtx)
}

// capturePageData evaluates the three expressions that describe the rendered
// page.
func (r *pageRenderer) capturePageData(ctx context.Context) {
	if title, ok := r.evaluateString(ctx, "document.title"); ok {
		r.ev.Title = title
	}
	if href, ok := r.evaluateString(ctx, "location.href"); ok {
		r.ev.FinalURL = href
	}
	if dom, ok := r.evaluateString(ctx, "document.documentElement.outerHTML"); ok {
		if dom == "" {
			r.ev.addWarning("the page produced no DOM: document.documentElement was empty")
		}
		capped, removed := capDOM(dom)
		r.ev.RenderedDOM = capped
		if removed > 0 {
			r.ev.RenderedDOM += fmt.Sprintf("\n… truncated (%d bytes)", removed)
		}
	}
	if r.ev.FinalURL == "" && r.mainFrameURL != "" {
		r.ev.FinalURL = r.mainFrameURL
	}
}

// evaluateString runs one expression in the page and returns its string result.
func (r *pageRenderer) evaluateString(ctx context.Context, expression string) (string, bool) {
	var result struct {
		Result remoteObject `json:"result"`
	}
	params := map[string]any{"expression": expression, "returnByValue": true}
	if err := r.client.call(ctx, r.sessionID, "Runtime.evaluate", params, &result); err != nil {
		r.ev.addWarning("could not evaluate %s: %v", expression, err)
		return "", false
	}
	var s string
	if err := json.Unmarshal(result.Result.Value, &s); err != nil {
		r.ev.addWarning("could not read the result of %s: %v", expression, err)
		return "", false
	}
	return s, true
}

// fullPage reports whether the caller wants a full-page screenshot. normalize
// guarantees the pointer is set; the nil case here is unreachable but harmless.
func (r *pageRenderer) fullPage() bool {
	return r.opts.FullPage == nil || *r.opts.FullPage
}

// captureScreenshot takes a PNG, retrying without captureBeyondViewport when the
// browser refuses a full-page capture and again when the full-page PNG is larger
// than the evidence cap.
func (r *pageRenderer) captureScreenshot(ctx context.Context) {
	data, err := r.screenshot(ctx, r.fullPage())
	if err != nil {
		r.ev.addWarning("full-page screenshot failed (%v); retried with the viewport only", err)
		data, err = r.screenshot(ctx, false)
	}
	if err != nil {
		r.ev.addWarning("screenshot failed: %v", err)
		return
	}
	png, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		r.ev.addWarning("the browser returned a screenshot that is not base64: %v", err)
		return
	}
	if len(png) > maxScreenshotBytes {
		r.ev.addWarning("full-page screenshot is %d bytes, over the %d byte cap; retried with the viewport only", len(png), maxScreenshotBytes)
		if small, smallErr := r.screenshot(ctx, false); smallErr == nil {
			if decoded, decodeErr := base64.StdEncoding.DecodeString(small); decodeErr == nil {
				png = decoded
			}
		}
	}
	r.ev.Screenshot = png
}

// screenshot asks the browser for one PNG.
func (r *pageRenderer) screenshot(ctx context.Context, beyondViewport bool) (string, error) {
	var result struct {
		Data string `json:"data"`
	}
	params := map[string]any{"format": "png"}
	if beyondViewport {
		params["captureBeyondViewport"] = true
	}
	if err := r.client.call(ctx, r.sessionID, "Page.captureScreenshot", params, &result); err != nil {
		return "", err
	}
	if result.Data == "" {
		return "", errors.New("browser returned an empty screenshot")
	}
	return result.Data, nil
}

// --- finishing and teardown -------------------------------------------------

// finish adds the warnings that only make sense once the render is over and
// tallies the blocked hosts.
func (r *pageRenderer) finish() {
	if r.opts.Method != http.MethodGet && r.opts.Method != http.MethodHead {
		r.ev.addWarning("captured response was for METHOD %s; the browser issued a GET navigation and was served the stored bytes", r.opts.Method)
	}
	if r.fulfilled > 1 {
		r.ev.addWarning("the stored response was served for %d matching requests", r.fulfilled)
	}
	if r.consoleTruncated {
		r.ev.addWarning("console output was truncated after %d entries", maxConsoleEntries)
	}
	if r.exceptionTruncated {
		r.ev.addWarning("uncaught exceptions were truncated after %d entries", maxExceptionCount)
	}
	if r.dialogTruncated {
		r.ev.addWarning("dialogs were truncated after %d entries", maxDialogCount)
	}
	if dropped := r.client.droppedEvents(); dropped > 0 {
		r.ev.addWarning("dropped %d browser events while the render loop was busy", dropped)
	}
	r.ev.Blocked = sortedBlocked(r.blocked)
}

// sortedBlocked turns the tally into a deterministic list, busiest host first.
func sortedBlocked(counts map[string]int) []BlockedRequest {
	if len(counts) == 0 {
		return nil
	}
	blocked := make([]BlockedRequest, 0, len(counts))
	for host, count := range counts {
		blocked = append(blocked, BlockedRequest{Host: host, Count: count})
	}
	sort.Slice(blocked, func(i, j int) bool {
		if blocked[i].Count != blocked[j].Count {
			return blocked[i].Count > blocked[j].Count
		}
		return blocked[i].Host < blocked[j].Host
	})
	return blocked
}

// teardown turns request interception off and closes the connection. It runs
// with a context that is not cancelled by the caller, so an expired render still
// leaves the browser in a clean state.
func (r *pageRenderer) teardown(ctx context.Context) {
	if r.sessionID != "" {
		tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), teardownTimeout)
		_ = r.client.call(tctx, r.sessionID, "Fetch.disable", nil, nil)
		cancel()
	}
	r.client.close()
}

// addWarning appends one non-fatal problem to the evidence.
func (e *Evidence) addWarning(format string, args ...any) {
	e.Warnings = append(e.Warnings, fmt.Sprintf(format, args...))
}

// formatRemoteObject renders one console argument compactly: its JSON value when
// it has one (so a string keeps its quotes and a number does not), otherwise a
// description, an unserialisable value, or the type name.
func formatRemoteObject(o remoteObject) string {
	if len(o.Value) > 0 {
		var buf bytes.Buffer
		if err := json.Compact(&buf, o.Value); err == nil {
			return buf.String()
		}
		return string(o.Value)
	}
	if o.UnserializableValue != "" {
		return o.UnserializableValue
	}
	if o.Description != "" {
		return o.Description
	}
	if o.Type != "" {
		return o.Type
	}
	return "undefined"
}

// capDOM truncates s to maxDOMBytes on a rune boundary and reports how many
// bytes were removed.
func capDOM(s string) (string, int) {
	if len(s) <= maxDOMBytes {
		return s, 0
	}
	cut := maxDOMBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], len(s) - cut
}
