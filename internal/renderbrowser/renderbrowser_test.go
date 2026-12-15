package renderbrowser

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/pdfexport"
)

// testPNG returns a real 1x1 PNG, so the fake browser's screenshot goes through
// the same base64 round trip a real one does.
func testPNG(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 1, 1))); err != nil {
		t.Fatalf("encode test PNG: %v", err)
	}
	return buf.Bytes()
}

// baseOptions is a captured GET response for a page with a query string, which
// exercises query matching rather than just a host check.
func baseOptions() Options {
	return Options{
		URL:     "https://example.com/login?next=%2Fadmin",
		Method:  http.MethodGet,
		Status:  http.StatusOK,
		Headers: http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:    []byte("<html><body>captured response</body></html>"),
	}
}

// renderedOptions points the fake browser at opts' URL so location.href and the
// frame event agree with the captured flow.
func renderedOptions(f *fakeCDP) Options {
	opts := baseOptions()
	f.finalURL = opts.URL
	return opts
}

func hasWarning(ev Evidence, substr string) bool {
	for _, w := range ev.Warnings {
		if strings.Contains(w, substr) {
			return true
		}
	}
	return false
}

type fulfillRequestParams struct {
	RequestID       string `json:"requestId"`
	ResponseCode    int    `json:"responseCode"`
	ResponseHeaders []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"responseHeaders"`
	Body string `json:"body"`
}

func TestRenderServesTheCapturedResponseAndBlocksEverythingElse(t *testing.T) {
	f := newFake(t)
	opts := renderedOptions(f)
	flowURL := opts.URL
	f.onNavigate = func(f *fakeCDP) {
		f.emit("Fetch.requestPaused", map[string]any{
			"requestId": "REQ-DOC",
			"request":   map[string]any{"url": flowURL, "method": "GET"},
		})
		f.emit("Fetch.requestPaused", map[string]any{
			"requestId": "REQ-JS",
			"request":   map[string]any{"url": "https://cdn.example.com/app.js", "method": "GET"},
		})
		f.emit("Fetch.requestPaused", map[string]any{
			"requestId": "REQ-CSS",
			"request":   map[string]any{"url": "https://cdn.example.com/app.css", "method": "GET"},
		})
		f.emit("Fetch.requestPaused", map[string]any{
			"requestId": "REQ-IMG",
			"request":   map[string]any{"url": "https://img.example.org/logo.png", "method": "GET"},
		})
	}

	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	fulfilled := f.commandsOf("Fetch.fulfillRequest")
	if len(fulfilled) != 1 {
		t.Fatalf("Fetch.fulfillRequest count = %d, want 1", len(fulfilled))
	}
	got := decodeParams[fulfillRequestParams](t, fulfilled[0])
	if got.RequestID != "REQ-DOC" {
		t.Fatalf("fulfilled requestId = %q, want REQ-DOC", got.RequestID)
	}
	if got.ResponseCode != http.StatusOK {
		t.Fatalf("responseCode = %d, want 200", got.ResponseCode)
	}
	if want := base64.StdEncoding.EncodeToString(opts.Body); got.Body != want {
		t.Fatalf("body = %q, want the captured body base64", got.Body)
	}
	if !hasHeader(got.ResponseHeaders, "Content-Type", "text/html; charset=utf-8") {
		t.Fatalf("fulfilled headers = %+v, want the captured Content-Type", got.ResponseHeaders)
	}

	failed := f.commandsOf("Fetch.failRequest")
	if len(failed) != 3 {
		t.Fatalf("Fetch.failRequest count = %d, want 3", len(failed))
	}
	for _, cmd := range failed {
		params := decodeParams[struct {
			ErrorReason string `json:"errorReason"`
		}](t, cmd)
		if params.ErrorReason != "BlockedByClient" {
			t.Fatalf("errorReason = %q, want BlockedByClient", params.ErrorReason)
		}
	}

	want := []BlockedRequest{
		{Host: "cdn.example.com", Count: 2},
		{Host: "img.example.org", Count: 1},
	}
	if !reflect.DeepEqual(ev.Blocked, want) {
		t.Fatalf("Blocked = %+v, want %+v", ev.Blocked, want)
	}
}

func hasHeader(headers []struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}, name, value string) bool {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) && h.Value == value {
			return true
		}
	}
	return false
}

func TestRenderEnablesDomainsOnTheAttachedSessionInOrder(t *testing.T) {
	f := newFake(t)
	opts := renderedOptions(f)
	if _, err := Render(context.Background(), opts); err != nil {
		t.Fatalf("Render: %v", err)
	}

	if cmd := f.mustCommand(t, "Target.createTarget"); cmd.SessionID != "" {
		t.Fatalf("Target.createTarget carried sessionId %q, want none", cmd.SessionID)
	}
	attach := decodeParams[struct {
		TargetID string `json:"targetId"`
		Flatten  bool   `json:"flatten"`
	}](t, f.mustCommand(t, "Target.attachToTarget"))
	if attach.TargetID != fakeTargetID || !attach.Flatten {
		t.Fatalf("attachToTarget = %+v, want target %s flattened", attach, fakeTargetID)
	}

	enable := decodeParams[struct {
		Patterns []struct {
			URLPattern   string `json:"urlPattern"`
			RequestStage string `json:"requestStage"`
		} `json:"patterns"`
	}](t, f.mustCommand(t, "Fetch.enable"))
	if len(enable.Patterns) != 1 || enable.Patterns[0].URLPattern != "*" || enable.Patterns[0].RequestStage != "Request" {
		t.Fatalf("Fetch.enable patterns = %+v", enable.Patterns)
	}

	var enabled []string
	for _, cmd := range f.commands {
		if cmd.Method != "Page.enable" && cmd.Method != "Runtime.enable" &&
			cmd.Method != "Log.enable" && cmd.Method != "Fetch.enable" {
			continue
		}
		if cmd.SessionID != fakeSessionID {
			t.Fatalf("%s carried sessionId %q, want %q", cmd.Method, cmd.SessionID, fakeSessionID)
		}
		enabled = append(enabled, cmd.Method)
	}
	want := []string{"Page.enable", "Runtime.enable", "Log.enable", "Fetch.enable"}
	if !reflect.DeepEqual(enabled, want) {
		t.Fatalf("enabled domains = %v, want %v", enabled, want)
	}
}

func TestRenderDecodesACompressedCapture(t *testing.T) {
	f := newFake(t)
	plain := []byte("<html><body>decoded capture</body></html>")
	wire := gzipBytes(t, plain)

	opts := Options{
		URL:    "https://example.com/compressed",
		Method: http.MethodGet,
		Status: http.StatusCreated,
		Headers: http.Header{
			"Content-Type":        {"text/html"},
			"Content-Encoding":    {"gzip"},
			"Connection":          {"keep-alive"},
			"Keep-Alive":          {"timeout=5"},
			"Transfer-Encoding":   {"chunked"},
			"Content-Length":      {"1234"},
			"TE":                  {"trailers"},
			"Upgrade":             {"h2c"},
			"Trailer":             {"X-Checksum"},
			"Proxy-Authenticate":  {"Basic realm=x"},
			"Proxy-Authorization": {"Basic abc"},
			"Set-Cookie":          {"a=1", "b=2"},
		},
		Body: wire,
	}
	f.finalURL = opts.URL
	f.onNavigate = func(f *fakeCDP) {
		f.emit("Fetch.requestPaused", map[string]any{
			"requestId": "REQ-GZIP",
			"request":   map[string]any{"url": opts.URL, "method": "GET"},
		})
	}

	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	got := decodeParams[fulfillRequestParams](t, f.mustCommand(t, "Fetch.fulfillRequest"))
	if got.RequestID != "REQ-GZIP" {
		t.Fatalf("fulfilled requestId = %q, want REQ-GZIP", got.RequestID)
	}
	// Chrome does not apply Content-Encoding to a fulfilled interception body,
	// so the served body has to be the decoded one and the header has to go.
	if want := base64.StdEncoding.EncodeToString(plain); got.Body != want {
		t.Fatalf("served body is not the decoded capture (got %q, want the base64 of the plain HTML)", got.Body)
	}
	if hasHeaderName(got.ResponseHeaders, "Content-Encoding") {
		t.Fatalf("Content-Encoding must be removed once the body is decoded: %+v", got.ResponseHeaders)
	}
	if got.ResponseCode != http.StatusCreated {
		t.Fatalf("responseCode = %d, want 201", got.ResponseCode)
	}
	if !hasHeader(got.ResponseHeaders, "Content-Type", "text/html") {
		t.Fatalf("Content-Type was dropped: %+v", got.ResponseHeaders)
	}
	for _, dropped := range []string{"Connection", "Keep-Alive", "Transfer-Encoding", "Content-Length", "TE", "Upgrade", "Trailer", "Proxy-Authenticate", "Proxy-Authorization"} {
		if hasHeaderName(got.ResponseHeaders, dropped) {
			t.Fatalf("%s must be stripped from the fulfilled response", dropped)
		}
	}
	if !hasHeader(got.ResponseHeaders, "Set-Cookie", "a=1") || !hasHeader(got.ResponseHeaders, "Set-Cookie", "b=2") {
		t.Fatalf("both Set-Cookie values must be preserved: %+v", got.ResponseHeaders)
	}
	if !hasWarning(ev, "decoded the captured gzip body") {
		t.Fatalf("warnings = %v, want the decode named", ev.Warnings)
	}
	if ev.Screenshot == nil {
		t.Fatalf("no screenshot; warnings: %v", ev.Warnings)
	}
}

func TestRenderServesAnUndecodableCaptureAsCaptured(t *testing.T) {
	f := newFake(t)
	opts := Options{
		URL:    "https://example.com/odd-encoding",
		Method: http.MethodGet,
		Status: http.StatusOK,
		Headers: http.Header{
			"Content-Type":     {"text/html"},
			"Content-Encoding": {"snappy"},
		},
		Body: []byte("<html><body>not actually snappy</body></html>"),
	}
	f.finalURL = opts.URL
	f.onNavigate = func(f *fakeCDP) {
		f.emit("Fetch.requestPaused", map[string]any{
			"requestId": "REQ-ODD",
			"request":   map[string]any{"url": opts.URL, "method": "GET"},
		})
	}

	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	got := decodeParams[fulfillRequestParams](t, f.mustCommand(t, "Fetch.fulfillRequest"))
	if want := base64.StdEncoding.EncodeToString(opts.Body); got.Body != want {
		t.Fatal("an undecodable capture must still be served exactly as captured")
	}
	if !hasHeader(got.ResponseHeaders, "Content-Encoding", "snappy") {
		t.Fatalf("Content-Encoding was dropped for a body that was not decoded: %+v", got.ResponseHeaders)
	}
	if !hasWarning(ev, "could not decode the captured snappy body") {
		t.Fatalf("warnings = %v, want the failed decode named", ev.Warnings)
	}
}

func hasHeaderName(headers []struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}, name string) bool {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return true
		}
	}
	return false
}

func TestRenderRecordsDialogsAndAcceptsThem(t *testing.T) {
	f := newFake(t)
	opts := renderedOptions(f)
	f.onNavigate = func(f *fakeCDP) {
		f.emit("Page.javascriptDialogOpening", map[string]any{
			"type":          "alert",
			"message":       "XSS-PROOF-dialog",
			"defaultPrompt": "",
			"url":           opts.URL,
		})
	}

	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if len(ev.Dialogs) != 1 {
		t.Fatalf("Dialogs = %+v, want one", ev.Dialogs)
	}
	want := Dialog{Type: "alert", Message: "XSS-PROOF-dialog", URL: opts.URL}
	if ev.Dialogs[0] != want {
		t.Fatalf("dialog = %+v, want %+v", ev.Dialogs[0], want)
	}
	handle := decodeParams[struct {
		Accept bool `json:"accept"`
	}](t, f.mustCommand(t, "Page.handleJavaScriptDialog"))
	if !handle.Accept {
		t.Fatal("the dialog was not accepted; a dismissed dialog would hide the proof")
	}
}

func TestRenderCollectsConsoleBrowserLogAndExceptions(t *testing.T) {
	f := newFake(t)
	opts := renderedOptions(f)
	f.onNavigate = func(f *fakeCDP) {
		f.emit("Runtime.consoleAPICalled", map[string]any{
			"type": "log",
			"args": []any{
				map[string]any{"type": "string", "value": "hello"},
				map[string]any{"type": "number", "value": 42},
				map[string]any{"type": "boolean", "value": true},
				map[string]any{"type": "object", "description": "Object"},
				map[string]any{"type": "undefined"},
				map[string]any{"type": "number", "unserializableValue": "NaN"},
			},
		})
		f.emit("Log.entryAdded", map[string]any{
			"entry": map[string]any{
				"level":  "error",
				"text":   "Refused to load the script",
				"source": "security",
				"url":    opts.URL,
			},
		})
		f.emit("Runtime.exceptionThrown", map[string]any{
			"exceptionDetails": map[string]any{
				"text":       "Uncaught",
				"url":        opts.URL,
				"lineNumber": 7,
				"exception":  map[string]any{"description": "Error: boom\n    at <anonymous>:7:1"},
			},
		})
	}

	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if len(ev.Console) != 2 {
		t.Fatalf("Console = %+v, want two entries", ev.Console)
	}
	wantConsole := ConsoleEntry{Level: "log", Text: `"hello" 42 true Object undefined NaN`, Source: "console"}
	if ev.Console[0] != wantConsole {
		t.Fatalf("console entry = %+v, want %+v", ev.Console[0], wantConsole)
	}
	wantLog := ConsoleEntry{Level: "error", Text: "Refused to load the script", Source: "browser"}
	if ev.Console[1] != wantLog {
		t.Fatalf("browser log entry = %+v, want %+v", ev.Console[1], wantLog)
	}

	if len(ev.Exceptions) != 1 {
		t.Fatalf("Exceptions = %+v, want one", ev.Exceptions)
	}
	if !strings.Contains(ev.Exceptions[0].Text, "Uncaught: Error: boom") {
		t.Fatalf("exception text = %q, want text and description", ev.Exceptions[0].Text)
	}
	if ev.Exceptions[0].URL != opts.URL || ev.Exceptions[0].LineNumber != 7 {
		t.Fatalf("exception location = %+v", ev.Exceptions[0])
	}
}

func TestRenderIgnoresEventsFromAnotherSession(t *testing.T) {
	f := newFake(t)
	opts := renderedOptions(f)
	f.onNavigate = func(f *fakeCDP) {
		f.emitFrom("OTHER-SESSION", "Runtime.consoleAPICalled", map[string]any{
			"type": "error",
			"args": []any{map[string]any{"type": "string", "value": "not mine"}},
		})
	}
	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if len(ev.Console) != 0 {
		t.Fatalf("Console = %+v, want nothing from another session", ev.Console)
	}
}

func TestRenderCapturesTitleURLDOMAndScreenshot(t *testing.T) {
	f := newFake(t)
	opts := renderedOptions(f)
	f.title = "Captured Page"
	f.dom = "<html><body><h1>XSS</h1></body></html>"

	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if ev.Title != "Captured Page" {
		t.Fatalf("Title = %q", ev.Title)
	}
	if ev.FinalURL != opts.URL {
		t.Fatalf("FinalURL = %q, want %q", ev.FinalURL, opts.URL)
	}
	if ev.RenderedDOM != f.dom {
		t.Fatalf("RenderedDOM = %q, want the page's outerHTML", ev.RenderedDOM)
	}
	if !bytes.Equal(ev.Screenshot, f.screenshotPNG) {
		t.Fatalf("Screenshot = %d bytes, want the browser's PNG", len(ev.Screenshot))
	}
	if ev.NavigationError != "" {
		t.Fatalf("NavigationError = %q, want empty", ev.NavigationError)
	}
}

func TestRenderLoadTimeoutStillCapturesEvidence(t *testing.T) {
	f := newFake(t)
	f.serveLoad = false
	opts := renderedOptions(f)
	opts.Timeout = 250 * time.Millisecond

	start := time.Now()
	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("a load timeout took %s", elapsed)
	}
	if ev.Screenshot == nil {
		t.Fatalf("a timed-out page must still yield a screenshot; warnings: %v", ev.Warnings)
	}
	if ev.RenderedDOM == "" || ev.Title == "" {
		t.Fatalf("a timed-out page must still yield DOM and title: %+v", ev)
	}
	if ev.NavigationError == "" {
		t.Fatal("a page that never loaded must say so in NavigationError")
	}
	if !hasWarning(ev, "did not finish loading") {
		t.Fatalf("warnings = %v, want the load timeout named", ev.Warnings)
	}
}

func TestRenderNavigationErrorStillCapturesEvidence(t *testing.T) {
	f := newFake(t)
	f.navigateError = "net::ERR_CONNECTION_REFUSED"
	opts := renderedOptions(f)
	opts.Timeout = 2 * time.Second

	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if ev.NavigationError != "net::ERR_CONNECTION_REFUSED" {
		t.Fatalf("NavigationError = %q", ev.NavigationError)
	}
	if ev.Screenshot == nil || ev.RenderedDOM == "" {
		t.Fatalf("a failed navigation must still capture what rendered: %+v", ev)
	}
	if !hasWarning(ev, "could not navigate") {
		t.Fatalf("warnings = %v, want the navigation failure named", ev.Warnings)
	}
}

func TestRenderWarnsAboutANonGETMethod(t *testing.T) {
	f := newFake(t)
	opts := renderedOptions(f)
	opts.Method = http.MethodPost

	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !hasWarning(ev, "captured response was for METHOD POST") {
		t.Fatalf("warnings = %v, want the method mismatch named", ev.Warnings)
	}
}

func TestRenderWarnsWhenTheStoredResponseWasServedMoreThanOnce(t *testing.T) {
	f := newFake(t)
	opts := renderedOptions(f)
	f.onNavigate = func(f *fakeCDP) {
		for _, id := range []string{"REQ-1", "REQ-2"} {
			f.emit("Fetch.requestPaused", map[string]any{
				"requestId": id,
				"request":   map[string]any{"url": opts.URL, "method": "GET"},
			})
		}
	}
	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if got := len(f.commandsOf("Fetch.fulfillRequest")); got != 2 {
		t.Fatalf("fulfillRequest count = %d, want 2", got)
	}
	if !hasWarning(ev, "2 matching requests") {
		t.Fatalf("warnings = %v, want the repeat count named", ev.Warnings)
	}
}

func TestRenderScreenshotFallsBackToTheViewport(t *testing.T) {
	f := newFake(t)
	f.failFullPage = true
	opts := renderedOptions(f)

	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !bytes.Equal(ev.Screenshot, f.screenshotPNG) {
		t.Fatalf("Screenshot = %d bytes, want the fallback PNG", len(ev.Screenshot))
	}
	if !hasWarning(ev, "full-page screenshot failed") {
		t.Fatalf("warnings = %v, want the screenshot fallback named", ev.Warnings)
	}
	if got := len(f.commandsOf("Page.captureScreenshot")); got != 2 {
		t.Fatalf("captureScreenshot count = %d, want the full-page attempt and the fallback", got)
	}
}

func TestRenderWithoutAScreenshotKeepsTheRestOfTheEvidence(t *testing.T) {
	f := newFake(t)
	f.failScreenshot = true
	opts := renderedOptions(f)

	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if ev.Screenshot != nil {
		t.Fatalf("Screenshot = %d bytes, want none", len(ev.Screenshot))
	}
	if ev.RenderedDOM == "" || ev.Title == "" {
		t.Fatalf("a failed screenshot must not cost the rest of the evidence: %+v", ev)
	}
	if !hasWarning(ev, "screenshot failed") {
		t.Fatalf("warnings = %v, want the screenshot failure named", ev.Warnings)
	}
}

func TestRenderHonoursAViewportOnlyRequest(t *testing.T) {
	f := newFake(t)
	opts := renderedOptions(f)
	no := false
	opts.FullPage = &no

	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !bytes.Equal(ev.Screenshot, f.screenshotPNG) {
		t.Fatalf("Screenshot = %d bytes, want the viewport PNG", len(ev.Screenshot))
	}
	captures := f.commandsOf("Page.captureScreenshot")
	if len(captures) != 1 {
		t.Fatalf("captureScreenshot count = %d, want exactly one viewport capture", len(captures))
	}
	params := decodeParams[struct {
		BeyondViewport bool `json:"captureBeyondViewport"`
	}](t, captures[0])
	if params.BeyondViewport {
		t.Fatal("an explicit FullPage=false must not ask for captureBeyondViewport")
	}
}

func TestRenderCapsConsoleAndExceptions(t *testing.T) {
	f := newFake(t)
	opts := renderedOptions(f)
	f.onNavigate = func(f *fakeCDP) {
		for i := 0; i < maxConsoleEntries+25; i++ {
			f.emit("Runtime.consoleAPICalled", map[string]any{
				"type": "log",
				"args": []any{map[string]any{"type": "number", "value": i}},
			})
		}
		for i := 0; i < maxExceptionCount+10; i++ {
			f.emit("Runtime.exceptionThrown", map[string]any{
				"exceptionDetails": map[string]any{"text": "Uncaught", "lineNumber": i},
			})
		}
	}
	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if len(ev.Console) != maxConsoleEntries {
		t.Fatalf("Console = %d entries, want the cap of %d", len(ev.Console), maxConsoleEntries)
	}
	if len(ev.Exceptions) != maxExceptionCount {
		t.Fatalf("Exceptions = %d entries, want the cap of %d", len(ev.Exceptions), maxExceptionCount)
	}
	if !hasWarning(ev, "truncated after") {
		t.Fatalf("warnings = %v, want the caps named", ev.Warnings)
	}
}

func TestRenderCapsTheRenderedDOM(t *testing.T) {
	f := newFake(t)
	opts := renderedOptions(f)
	f.dom = strings.Repeat("a", maxDOMBytes+4096)

	ev, err := Render(context.Background(), opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if len(ev.RenderedDOM) >= len(f.dom) {
		t.Fatalf("RenderedDOM = %d bytes, want it capped", len(ev.RenderedDOM))
	}
	if !strings.Contains(ev.RenderedDOM, "truncated (") {
		t.Fatalf("RenderedDOM does not say it was truncated: %q", ev.RenderedDOM[len(ev.RenderedDOM)-80:])
	}
}

func TestRenderWithoutABrowserWrapsErrNoBrowser(t *testing.T) {
	oldDiscover := discoverBrowser
	defer func() { discoverBrowser = oldDiscover }()
	discoverBrowser = func() (string, error) {
		return "", fmt.Errorf("%w: set %s to a Chrome or Chromium binary", pdfexport.ErrNoBrowser, pdfexport.EnvBrowser)
	}

	ev, err := Render(context.Background(), Options{URL: "https://example.com/"})
	if err == nil {
		t.Fatal("Render succeeded without a browser")
	}
	if !errors.Is(err, pdfexport.ErrNoBrowser) {
		t.Fatalf("err = %v, want it to wrap pdfexport.ErrNoBrowser", err)
	}
	if !strings.HasPrefix(err.Error(), "cannot render in browser:") {
		t.Fatalf("err = %q, want the 'cannot render in browser' prefix", err)
	}
	if ev.Screenshot != nil || ev.Title != "" {
		t.Fatalf("Evidence = %+v, want nothing rendered", ev)
	}
}

func TestRenderWithoutUsableBrowserNamesTheOverride(t *testing.T) {
	// pdfexport deliberately does not wrap ErrNoBrowser for an unusable
	// INTERSEPTOR_CHROME override: an operator who named a binary deserves to be
	// told that binary was not usable. The message must still travel intact.
	t.Setenv(pdfexport.EnvBrowser, filepath.Join(t.TempDir(), "missing-chrome"))

	_, err := Render(context.Background(), Options{URL: "https://example.com/"})
	if err == nil {
		t.Fatal("Render succeeded with an unusable browser override")
	}
	if !strings.HasPrefix(err.Error(), "cannot render in browser:") {
		t.Fatalf("err = %q, want the 'cannot render in browser' prefix", err)
	}
	if !strings.Contains(err.Error(), "is not usable") {
		t.Fatalf("err = %q, want pdfexport's explanation", err)
	}
}

func TestAvailableIsFalseWithoutABrowser(t *testing.T) {
	t.Setenv(pdfexport.EnvBrowser, filepath.Join(t.TempDir(), "missing-chrome"))
	if Available() {
		t.Fatal("Available() = true without a browser")
	}
}

func TestRenderFailsWhenTheBrowserNeverExposesDevTools(t *testing.T) {
	setFastTimings(t)
	devtoolsDeadline = 150 * time.Millisecond

	oldDiscover, oldStart := discoverBrowser, startBrowser
	defer func() { discoverBrowser, startBrowser = oldDiscover, oldStart }()
	discoverBrowser = func() (string, error) { return "/fake/chrome", nil }
	startBrowser = func(_ context.Context, _ string, _ []string, logPath string) (*browserProcess, error) {
		if err := os.WriteFile(logPath, []byte("BOOM-STARTUP-DETAIL"), 0o600); err != nil {
			return nil, err
		}
		return &browserProcess{done: make(chan struct{}), stop: func() {}}, nil
	}

	_, err := Render(context.Background(), Options{URL: "https://example.com/"})
	if err == nil {
		t.Fatal("Render succeeded although the browser never started listening")
	}
	if !strings.HasPrefix(err.Error(), "cannot render in browser:") {
		t.Fatalf("err = %q, want the 'cannot render in browser' prefix", err)
	}
	if !strings.Contains(err.Error(), "DevTools endpoint") {
		t.Fatalf("err = %q, want it to name the DevTools endpoint", err)
	}
	if !strings.Contains(err.Error(), "BOOM-STARTUP-DETAIL") {
		t.Fatalf("err = %q, want the browser log tail quoted", err)
	}
}

func TestRenderWaitsForTheOneRenderSlot(t *testing.T) {
	f := newFake(t)
	renderSlot <- struct{}{}
	defer func() { <-renderSlot }()

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, err := Render(ctx, baseOptions())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the context deadline while waiting for the slot", err)
	}
	if got := len(f.commandsOf("Target.createTarget")); got != 0 {
		t.Fatalf("the browser was started (%d targets) although another render held the slot", got)
	}
}

func TestRenderRemovesItsTempDirectory(t *testing.T) {
	f := newFake(t)
	var created, removed []string

	oldMake, oldRemove := makeTempDir, removeTempDir
	defer func() { makeTempDir, removeTempDir = oldMake, oldRemove }()
	makeTempDir = func() (string, error) {
		dir, err := os.MkdirTemp("", "interseptor-render-test-")
		if err == nil {
			created = append(created, dir)
		}
		return dir, err
	}
	removeTempDir = func(path string) error {
		removed = append(removed, path)
		return os.RemoveAll(path)
	}

	if _, err := Render(context.Background(), renderedOptions(f)); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if len(created) != 1 {
		t.Fatalf("created %d temp dirs, want 1", len(created))
	}
	if !reflect.DeepEqual(created, removed) {
		t.Fatalf("created %v, removed %v", created, removed)
	}
	if _, err := os.Stat(created[0]); !os.IsNotExist(err) {
		t.Fatalf("temp dir %s still exists (%v)", created[0], err)
	}
}

func TestNormalizeFillsDefaults(t *testing.T) {
	got, warnings := normalize(Options{})
	if got.ViewportWidth != defaultViewportWidth || got.ViewportHeight != defaultViewportHeight {
		t.Fatalf("viewport = %dx%d, want defaults", got.ViewportWidth, got.ViewportHeight)
	}
	if got.FullPage == nil || !*got.FullPage {
		t.Fatal("FullPage must default to true")
	}
	if got.Timeout != defaultTimeout {
		t.Fatalf("Timeout = %s, want %s", got.Timeout, defaultTimeout)
	}
	if got.Method != http.MethodGet {
		t.Fatalf("Method = %q, want GET", got.Method)
	}
	if got.Status != http.StatusOK {
		t.Fatalf("Status = %d, want 200", got.Status)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "no usable status") {
		t.Fatalf("warnings = %v, want the defaulted status named", warnings)
	}

	no := false
	explicit, warnings := normalize(Options{
		Method:         " post ",
		Status:         418,
		ViewportWidth:  800,
		ViewportHeight: 600,
		FullPage:       &no,
		Timeout:        time.Second,
	})
	if explicit.Method != http.MethodPost {
		t.Fatalf("Method = %q, want POST", explicit.Method)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}
	if explicit.ViewportWidth != 800 || explicit.ViewportHeight != 600 || explicit.Timeout != time.Second {
		t.Fatalf("normalize changed explicit values: %+v", explicit)
	}
	if explicit.FullPage == nil || *explicit.FullPage {
		t.Fatal("normalize ignored an explicit FullPage=false: a viewport-only shot must stay selectable")
	}
}

func TestRenderRejectsAURLThatCannotBeRendered(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"", "no URL to render"},
		{"http://[::1", "invalid URL"},
		{"not a url", "must be http or https"},
		{"ftp://example.com/x", "must be http or https"},
		{"https://", "has no host"},
	}
	for _, tc := range tests {
		_, err := Render(context.Background(), Options{URL: tc.raw})
		if err == nil {
			t.Fatalf("Render(%q) succeeded, want an error", tc.raw)
		}
		if !errors.Is(err, ErrUnrenderable) {
			t.Fatalf("Render(%q) = %v, want it to wrap ErrUnrenderable", tc.raw, err)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("Render(%q) = %q, want the message to contain %q", tc.raw, err, tc.want)
		}
		if strings.Contains(err.Error(), "cannot render in browser") {
			t.Fatalf("Render(%q) = %v; a bad URL is a caller error, not a missing browser", tc.raw, err)
		}
	}
}

func TestErrUnrenderableIsExportedForClassification(t *testing.T) {
	err := unrenderablef("render in browser: test message")
	if !errors.Is(err, ErrUnrenderable) {
		t.Fatal("errors.Is(err, ErrUnrenderable) = false")
	}
	if err.Error() != "render in browser: test message" {
		t.Fatalf("Error() = %q, want the message unchanged", err.Error())
	}
	if errors.Is(err, context.Canceled) {
		t.Fatal("an unrenderable error matched an unrelated sentinel")
	}
}

func TestPrepareProfileSeedsTheWebRTCPolicyBeforeLaunch(t *testing.T) {
	dir := t.TempDir()
	if err := prepareProfile(dir); err != nil {
		t.Fatalf("prepareProfile: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "profile", "Default", "Preferences"))
	if err != nil {
		t.Fatalf("read seeded Preferences: %v", err)
	}
	var prefs struct {
		WebRTC struct {
			IPHandlingPolicy string `json:"ip_handling_policy"`
		} `json:"webrtc"`
	}
	if err := json.Unmarshal(data, &prefs); err != nil {
		t.Fatalf("seeded Preferences is not valid JSON: %v (%q)", err, data)
	}
	// Chrome 152+ no longer reads the command-line switch, so this preference is
	// what actually keeps STUN inside the dead proxy.
	if prefs.WebRTC.IPHandlingPolicy != "disable_non_proxied_udp" {
		t.Fatalf("webrtc.ip_handling_policy = %q, want disable_non_proxied_udp", prefs.WebRTC.IPHandlingPolicy)
	}
}

func TestChromeArgsContainTheNetworkContainmentFlags(t *testing.T) {
	args := chromeArgs(Options{ViewportWidth: 800, ViewportHeight: 600}, "/tmp/profile", 9222)

	want := []string{
		// A dead loopback port is the only network destination the browser has:
		// URL-loader traffic, WebSockets and preconnects all resolve through it.
		"--proxy-server=http://127.0.0.1:1",
		// Removes Chrome's implicit loopback bypass: a captured loopback flow is
		// same-network for the Local Network Access check.
		"--proxy-bypass-list=<-loopback>",
		// No proseccable UDP exists behind the dead proxy, so WebRTC has no path.
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		// Hostname lookups cannot fall back to DNS.
		"--host-resolver-rules=MAP * ~NOTFOUND",
		// Crash reporting must not phone home either.
		"--disable-breakpad",
		"--disable-crash-reporter",
	}
	for _, flag := range want {
		if !slices.Contains(args, flag) {
			t.Fatalf("chromeArgs is missing %q: %v", flag, args)
		}
	}
	for _, arg := range args {
		if arg == "--no-proxy-server" || strings.HasPrefix(arg, "--proxy-server=direct") {
			t.Fatalf("chromeArgs disables the proxy containment: %q", arg)
		}
	}
	if got := args[len(args)-1]; got != "about:blank" {
		t.Fatalf("last argument = %q, want the about:blank start URL", got)
	}
	if !slices.Contains(args, "--remote-debugging-port=9222") {
		t.Fatal("the DevTools port is missing")
	}
}

func TestJSONRoundTripsBase64Body(t *testing.T) {
	// A guard on the wire shape: the body field must be a JSON string of base64,
	// which is the only form Fetch.fulfillRequest accepts.
	params := fulfillParams(responsePlan{Body: []byte{0x00, 0xff, 0x10}}, 204, "REQ")
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	want := `"body":"AP8Q"`
	if !strings.Contains(string(raw), want) {
		t.Fatalf("fulfillRequest JSON = %s, want %s", raw, want)
	}
}
