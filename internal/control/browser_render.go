package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Veyal/interseptor/internal/pdfexport"
	"github.com/Veyal/interseptor/internal/preview"
	"github.com/Veyal/interseptor/internal/renderbrowser"
	"github.com/Veyal/interseptor/internal/store"
)

// Browser render: serve a captured response to a real headless Chrome and keep
// what the page did. Unlike preview.png (a drawing of the captured bytes) and
// the evidence renders (drawings of recorded data), this is a real browser
// execution: a screenshot, the dialogs it opened, its console, its exceptions
// and the DOM it built. That is why the attached image is source=browser_screenshot
// and not a generated source.

// Caps for one browser render.
const (
	// maxBrowserRenderBodyBytes bounds the stored response body served to the
	// browser (mirrors the 24 MiB body cap the decode paths use). A render of a
	// larger page is not evidence anyone can read, and Chrome would have to
	// build it from hundreds of megabytes of markup.
	maxBrowserRenderBodyBytes int64 = 24 << 20
	// maxBrowserRenderJSONPNG caps the base64 PNG embedded in a JSON answer; the
	// PNG-only format has no such cap. 1 MiB of PNG is already a tall page.
	maxBrowserRenderJSONPNG = 1 << 20
	// maxBrowserRenderRequestBytes bounds the attach body (it carries options,
	// never image bytes).
	maxBrowserRenderRequestBytes int64 = 64 << 10
	// browserRenderHardTimeout is the server-side bound on one render,
	// independent of the page-phase timeout in the query. A Chrome that never
	// answers must not hold a control request open forever.
	browserRenderHardTimeout = 60 * time.Second

	browserRenderDefaultTimeoutMs = 20000
	browserRenderMinTimeoutMs     = 1000
	browserRenderMaxTimeoutMs     = 60000
	browserRenderDefaultWidth     = 1280
	browserRenderDefaultHeight    = 900
	browserRenderMinViewport      = 200
	browserRenderMaxViewport      = 4000
)

// errBrowserRenderBodyTooLarge is the sentinel for the 413 path: the stored
// response body exceeds maxBrowserRenderBodyBytes.
var errBrowserRenderBodyTooLarge = errors.New("browser render body too large")

// browserRenderQuery is the validated GET /api/flows/{id}/browser-render query.
type browserRenderQuery struct {
	Format    string // json | png
	TimeoutMs int
	Width     int
	Height    int
	FullPage  bool
	DOM       bool
	Console   bool
	PNG       bool // include the base64 PNG in a JSON answer
}

// parseBrowserRenderQuery validates the query parameters. Every bound is
// explicit because a render is expensive and serialized: a typo must be a 400,
// not a five-second surprise.
func parseBrowserRenderQuery(q url.Values) (browserRenderQuery, error) {
	out := browserRenderQuery{
		Format:    strings.ToLower(strings.TrimSpace(q.Get("format"))),
		TimeoutMs: browserRenderDefaultTimeoutMs,
		Width:     browserRenderDefaultWidth,
		Height:    browserRenderDefaultHeight,
		FullPage:  true,
		DOM:       true,
		Console:   true,
		PNG:       true,
	}
	if out.Format == "" {
		out.Format = "json"
	}
	if out.Format != "json" && out.Format != "png" {
		return out, fmt.Errorf("format must be json or png")
	}
	var err error
	if out.TimeoutMs, err = queryIntRange(q, "timeoutMs", out.TimeoutMs, browserRenderMinTimeoutMs, browserRenderMaxTimeoutMs); err != nil {
		return out, err
	}
	if out.Width, err = queryIntRange(q, "width", out.Width, browserRenderMinViewport, browserRenderMaxViewport); err != nil {
		return out, err
	}
	if out.Height, err = queryIntRange(q, "height", out.Height, browserRenderMinViewport, browserRenderMaxViewport); err != nil {
		return out, err
	}
	for _, f := range []struct {
		name string
		dst  *bool
	}{
		{"fullPage", &out.FullPage},
		{"dom", &out.DOM},
		{"console", &out.Console},
		{"png", &out.PNG},
	} {
		v, err := queryBool(q, f.name, *f.dst)
		if err != nil {
			return out, err
		}
		*f.dst = v
	}
	return out, nil
}

// queryIntRange reads an optional integer query parameter and enforces its range.
func queryIntRange(q url.Values, name string, def, min, max int) (int, error) {
	raw := strings.TrimSpace(q.Get(name))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("%s must be an integer between %d and %d", name, min, max)
	}
	return n, nil
}

// queryBool reads an optional 0|1 (true|false also accepted) query parameter.
func queryBool(q url.Values, name string, def bool) (bool, error) {
	raw := strings.TrimSpace(q.Get(name))
	if raw == "" {
		return def, nil
	}
	switch strings.ToLower(raw) {
	case "1", "true":
		return true, nil
	case "0", "false":
		return false, nil
	}
	return def, fmt.Errorf("%s must be 0 or 1", name)
}

// getFlowBrowserRender renders the captured response of one flow in a real
// headless Chrome. Query: format=json|png (default json), timeoutMs
// (1000..60000, default 20000), width/height (200..4000, default 1280x900),
// fullPage=0|1 (default 1), dom=0|1 (default 1), console=0|1 (default 1) and
// png=0|1 (default 1: embed the base64 PNG in a JSON answer).
func (h *flowAPI) getFlowBrowserRender(w http.ResponseWriter, r *http.Request) {
	f, ok := h.loadFlow(w, r)
	if !ok {
		return
	}
	q, err := parseBrowserRenderQuery(r.URL.Query())
	if err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ev, renderMs, err := h.runBrowserRender(r.Context(), f, q)
	if err != nil {
		writeBrowserRenderError(w, err)
		return
	}
	if q.Format == "png" {
		if len(ev.Screenshot) == 0 {
			writeBrowserRenderNoScreenshot(w, ev)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf(`inline; filename="flow-%d-browser.png"`, f.ID))
		_, _ = w.Write(ev.Screenshot)
		return
	}
	writeJSON(w, http.StatusOK, browserRenderJSON(ev, renderMs, q))
}

// runBrowserRender maps a stored flow to render options, runs the renderer with
// the server-side timeout and reports how long it took.
func (h *Hub) runBrowserRender(ctx context.Context, f *store.Flow, q browserRenderQuery) (renderbrowser.Evidence, int64, error) {
	opts, err := h.browserRenderOptions(f, q)
	if err != nil {
		return renderbrowser.Evidence{}, 0, err
	}
	renderCtx, cancel := context.WithTimeout(ctx, browserRenderHardTimeout)
	defer cancel()
	render := h.renderBrowserFunc
	if render == nil {
		render = renderbrowser.Render
	}
	start := time.Now()
	ev, err := render(renderCtx, opts)
	renderMs := time.Since(start).Milliseconds()
	if err != nil && ctx.Err() == nil && renderCtx.Err() != nil {
		// The render outlived the hard cap; the renderer's own error may be a
		// bare "context deadline exceeded" wrapped behind its launch phrase.
		err = fmt.Errorf("render timed out: %w", renderCtx.Err())
	}
	return ev, renderMs, err
}

// browserRenderOptions builds renderbrowser.Options from the current capture:
// ResBodyHash/ResHeaders (the bytes the target really served), never the
// pre-interception Original* variant, because the render is about what reached
// the client.
func (h *Hub) browserRenderOptions(f *store.Flow, q browserRenderQuery) (renderbrowser.Options, error) {
	body, err := h.readBrowserRenderBody(f)
	if err != nil {
		return renderbrowser.Options{}, err
	}
	fullPage := q.FullPage
	return renderbrowser.Options{
		URL:            analyzeURL(f),
		Method:         f.Method,
		Status:         f.Status,
		Headers:        http.Header(f.ResHeaders),
		Body:           body,
		ViewportWidth:  q.Width,
		ViewportHeight: q.Height,
		FullPage:       &fullPage,
		Timeout:        time.Duration(q.TimeoutMs) * time.Millisecond,
	}, nil
}

// readBrowserRenderBody reads the stored raw wire body, bounded by
// maxBrowserRenderBodyBytes. The bytes stay compressed: renderbrowser decodes
// Content-Encoding itself (Chrome does not apply it to a fulfilled request) and
// records the decode as a warning.
func (h *Hub) readBrowserRenderBody(f *store.Flow) ([]byte, error) {
	rc, err := h.st.OpenBody(f.ResBodyHash)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	body, err := io.ReadAll(io.LimitReader(rc, maxBrowserRenderBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBrowserRenderBodyBytes {
		return nil, errBrowserRenderBodyTooLarge
	}
	return body, nil
}

// browserRenderJSON is the JSON evidence shape. The PNG is a base64 string
// because encoding/json renders []byte that way.
func browserRenderJSON(ev renderbrowser.Evidence, renderMs int64, q browserRenderQuery) map[string]any {
	dialogs := make([]map[string]any, 0, len(ev.Dialogs))
	for _, d := range ev.Dialogs {
		dialogs = append(dialogs, map[string]any{"type": d.Type, "message": d.Message, "url": d.URL})
	}
	console := make([]map[string]any, 0, len(ev.Console))
	if q.Console {
		for _, c := range ev.Console {
			console = append(console, map[string]any{"level": c.Level, "text": c.Text, "source": c.Source})
		}
	}
	exceptions := make([]map[string]any, 0, len(ev.Exceptions))
	for _, e := range ev.Exceptions {
		exceptions = append(exceptions, map[string]any{"text": e.Text, "url": e.URL, "lineNumber": e.LineNumber})
	}
	blocked := make([]map[string]any, 0, len(ev.Blocked))
	for _, b := range ev.Blocked {
		blocked = append(blocked, map[string]any{"host": b.Host, "count": b.Count})
	}
	warnings := ev.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	out := map[string]any{
		"bytes":      len(ev.Screenshot),
		"dialogs":    dialogs,
		"console":    console,
		"exceptions": exceptions,
		"blocked":    blocked,
		"warnings":   warnings,
		"title":      ev.Title,
		"finalUrl":   ev.FinalURL,
		// Always present so a caller can branch on it without a missing-field
		// special case; an empty string means the page navigated.
		"navigationError": ev.NavigationError,
		"timings":         map[string]any{"renderMs": renderMs},
	}
	if q.DOM {
		out["renderedDom"] = ev.RenderedDOM
	}
	if q.PNG && len(ev.Screenshot) > 0 {
		if len(ev.Screenshot) > maxBrowserRenderJSONPNG {
			// The PNG format still serves the image; a JSON answer says why it
			// is absent instead of silently truncating it.
			out["pngOmitted"] = true
		} else {
			out["png"] = ev.Screenshot
		}
	}
	return out
}

// writeBrowserRenderError maps render failures onto REST statuses. A page that
// fails to navigate is not an error (it is evidence); only discovery, launch,
// sampler and timeout failures reach this function.
func writeBrowserRenderError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errBrowserRenderBodyTooLarge):
		httpErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf(
			"response body is larger than %d MiB: a render of it is not evidence anyone can read",
			maxBrowserRenderBodyBytes>>20))
		return
	case errors.Is(err, fs.ErrNotExist):
		httpErr(w, http.StatusNotFound, "flow body not found")
		return
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		httpErr(w, http.StatusServiceUnavailable, "render timed out; retry")
		return
	case errors.Is(err, pdfexport.ErrNoBrowser):
		msg := err.Error()
		if !strings.Contains(msg, "install-chrome") {
			msg += "; run interseptor install-chrome or set INTERSEPTOR_CHROME"
		}
		httpErr(w, http.StatusServiceUnavailable, msg)
		return
	case errors.Is(err, renderbrowser.ErrUnrenderable):
		// A URL this flow cannot produce (missing/invalid/non-http URL). Classified
		// on the renderer's sentinel, not on message text.
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	httpInternalErr(w, err)
}

// writeBrowserRenderNoScreenshot answers the PNG format when the render itself
// succeeded but produced no image (a navigation failure). The evidence that
// explains it travels with the error so the caller is not left guessing.
func writeBrowserRenderNoScreenshot(w http.ResponseWriter, ev renderbrowser.Evidence) {
	body := map[string]any{
		"error":    "the browser produced no screenshot",
		"warnings": nonNilStrings(ev.Warnings),
	}
	if ev.NavigationError != "" {
		body["navigationError"] = ev.NavigationError
		body["error"] = "the browser could not render this page: " + ev.NavigationError
	}
	writeJSON(w, http.StatusUnprocessableEntity, body)
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// browserRenderAttachInput is the POST /api/findings/{id}/browser-render body.
type browserRenderAttachInput struct {
	FlowID   int64  `json:"flowId"`
	Caption  string `json:"caption"`
	Role     string `json:"role"`
	Proof    string `json:"proof"`
	Position *int   `json:"position"`
	// Render knobs; nil means the documented default.
	TimeoutMs *int  `json:"timeoutMs"`
	Width     *int  `json:"width"`
	Height    *int  `json:"height"`
	FullPage  *bool `json:"fullPage"`
	DOM       *bool `json:"dom"`
	Console   *bool `json:"console"`
}

// renderOptions validates the optional render knobs against the same bounds the
// GET endpoint enforces, so the two paths cannot drift.
func (in browserRenderAttachInput) renderOptions() (browserRenderQuery, error) {
	q := browserRenderQuery{
		Format:    "json",
		TimeoutMs: browserRenderDefaultTimeoutMs,
		Width:     browserRenderDefaultWidth,
		Height:    browserRenderDefaultHeight,
		FullPage:  true,
		DOM:       true,
		Console:   true,
		PNG:       false,
	}
	clamp := func(dst *int, src *int, name string, min, max int) error {
		if src == nil {
			return nil
		}
		if *src < min || *src > max {
			return fmt.Errorf("%s must be an integer between %d and %d", name, min, max)
		}
		*dst = *src
		return nil
	}
	if err := clamp(&q.TimeoutMs, in.TimeoutMs, "timeoutMs", browserRenderMinTimeoutMs, browserRenderMaxTimeoutMs); err != nil {
		return q, err
	}
	if err := clamp(&q.Width, in.Width, "width", browserRenderMinViewport, browserRenderMaxViewport); err != nil {
		return q, err
	}
	if err := clamp(&q.Height, in.Height, "height", browserRenderMinViewport, browserRenderMaxViewport); err != nil {
		return q, err
	}
	if in.FullPage != nil {
		q.FullPage = *in.FullPage
	}
	if in.DOM != nil {
		q.DOM = *in.DOM
	}
	if in.Console != nil {
		q.Console = *in.Console
	}
	return q, nil
}

// attachFindingBrowserRender renders a flow's captured response in a real
// headless Chrome and attaches the screenshot as source=browser_screenshot plus
// a text block summarizing the browser-side evidence (dialogs, console,
// exceptions, warnings). A render with no screenshot attaches nothing: a
// finding must never gain an empty "browser" image block.
func (h *findingsAPI) attachFindingBrowserRender(w http.ResponseWriter, r *http.Request) {
	findingID, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if !h.requireFinding(w, findingID) {
		return
	}
	var in browserRenderAttachInput
	if !decodeLimitedJSON(w, r, maxBrowserRenderRequestBytes, &in) {
		return
	}
	if in.FlowID <= 0 {
		httpErr(w, http.StatusBadRequest, "flowId is required")
		return
	}
	q, err := in.renderOptions()
	if err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	f, err := h.st.GetFlow(in.FlowID)
	if err != nil {
		httpNotFoundOrInternal(w, err, "flow not found")
		return
	}
	if f == nil {
		httpInternalErr(w, fmt.Errorf("flow %d lookup returned nil without error", in.FlowID))
		return
	}
	ev, _, err := h.runBrowserRender(r.Context(), f, q)
	if err != nil {
		writeBrowserRenderError(w, err)
		return
	}
	if len(ev.Screenshot) == 0 {
		// No image, no image block. The reason is the evidence here.
		body := map[string]any{
			"error":    "the browser produced no screenshot, so nothing was attached",
			"warnings": nonNilStrings(ev.Warnings),
		}
		if ev.NavigationError != "" {
			body["error"] = "the browser could not render this page, so nothing was attached: " + ev.NavigationError
			body["navigationError"] = ev.NavigationError
		}
		writeJSON(w, http.StatusUnprocessableEntity, body)
		return
	}
	if len(ev.Screenshot) > preview.MaxPNGBytes {
		httpErr(w, http.StatusUnprocessableEntity, fmt.Sprintf(
			"the screenshot is %d bytes, over the %d-byte finding image limit; render smaller (width/height) or fullPage=0",
			len(ev.Screenshot), preview.MaxPNGBytes))
		return
	}
	caption := strings.TrimSpace(in.Caption)
	if caption == "" {
		caption = browserRenderCaption(f.ID, ev)
	}
	pos := -1
	if in.Position != nil {
		pos = *in.Position
	}
	ref := fmt.Sprintf("flow:%d:browser", f.ID)
	if _, _, err := h.st.PutAndAttachImageRef(findingID, "image/png", ev.Screenshot, caption, pos,
		in.Role, in.Proof, "browser_screenshot", f.ID, ref, findingAPIChange("")); err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.appendBrowserRenderText(findingID, f.ID, ev, q); err != nil {
		if errors.Is(err, store.ErrFindingChanged) {
			httpErr(w, http.StatusConflict, err.Error())
			return
		}
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	h.broadcast(map[string]any{"type": "findings.update"})
	out, err := h.st.GetFinding(findingID)
	if err != nil {
		httpNotFoundOrInternal(w, err, "finding not found")
		return
	}
	writeJSON(w, http.StatusOK, findingAPIResponse(out, nil))
}

// browserRenderCaption is the default caption: what was rendered, and the first
// dialog when one fired (that dialog is the proof the render exists for).
func browserRenderCaption(flowID int64, ev renderbrowser.Evidence) string {
	caption := fmt.Sprintf("Browser render of flow %d", flowID)
	if len(ev.Dialogs) == 0 {
		return caption
	}
	msg := onePrintableLine(ev.Dialogs[0].Message)
	if cut := truncateRunes(msg, 80); cut != msg {
		msg = cut + "…"
	}
	return fmt.Sprintf("%s — %s(): %s", caption, ev.Dialogs[0].Type, msg)
}

// appendBrowserRenderText appends one text evidence block describing the
// browser-side evidence. It is a separate transaction on purpose: the image
// attach already owns the evidence write, and a summary failure must not undo a
// screenshot the operator can see.
func (h *Hub) appendBrowserRenderText(findingID, flowID int64, ev renderbrowser.Evidence, q browserRenderQuery) error {
	return h.appendFindingTextBlock(findingID, browserRenderMarkdown(flowID, ev, q))
}

// browserRenderTextAfterRead is a test seam fired after the body snapshot is
// read and before the guarded write. Nil in production; a test uses it to land
// a concurrent edit in exactly the window the optimistic guard must catch.
var browserRenderTextAfterRead func()

// browserRenderTextAppendAttempts bounds the read-append-retry loop: the finding
// is a shared record (operator autosave, another agent), so a guard mismatch is
// expected occasionally and is retried; three refusals mean it is not settling.
const browserRenderTextAppendAttempts = 3

// appendFindingTextBlock appends a text block to a finding's canonical body and
// saves it through the same store path the findings editor uses. Reading the
// current body (rather than round-tripping enriched blocks) keeps existing
// entries byte-identical.
//
// The write is guarded with the UpdatedTS of the snapshot it was built from —
// the same optimistic-concurrency check the findings PUT passes — and retried
// on a mismatch. Without it a concurrent autosave or agent update between the
// read and the write is silently overwritten, and two simultaneous attaches can
// lose one text block.
func (h *Hub) appendFindingTextBlock(findingID int64, md string) error {
	var lastErr error
	for attempt := 0; attempt < browserRenderTextAppendAttempts; attempt++ {
		f, err := h.st.GetFinding(findingID)
		if err != nil {
			return err
		}
		var recs []map[string]any
		if strings.TrimSpace(f.Body) != "" {
			if err := json.Unmarshal([]byte(f.Body), &recs); err != nil {
				return fmt.Errorf("finding %d body: %w", findingID, err)
			}
		}
		recs = append(recs, map[string]any{"type": "text", "role": "result", "md": md})
		encoded, err := json.Marshal(recs)
		if err != nil {
			return err
		}
		next := string(encoded)
		if hook := browserRenderTextAfterRead; hook != nil {
			hook()
		}
		err = h.st.UpdateFindingCanonical(findingID,
			nil, nil, nil, nil, nil, nil, nil, &next, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil,
			store.FindingMetadataPatch{Change: findingAPIChange("browser render evidence"), IfUpdatedTS: f.UpdatedTS})
		if err == nil {
			return nil
		}
		if !errors.Is(err, store.ErrFindingChanged) {
			return err
		}
		lastErr = err
	}
	return fmt.Errorf("finding %d changed while its browser-render summary was appended (%d attempts): %w; the screenshot is attached but the text summary is missing — retry the render to add it",
		findingID, browserRenderTextAppendAttempts, lastErr)
}

// browserRenderMarkdown renders the browser evidence as one fenced text block.
// Dialog, console, exception, title, final-URL and blocked-host text is hostile
// page output: it goes inside a fence long enough that the page cannot close it,
// and every line is reduced to one line so a message cannot forge markdown.
func browserRenderMarkdown(flowID int64, ev renderbrowser.Evidence, q browserRenderQuery) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**Browser render evidence** — real headless Chrome at the captured URL (flow %d). ", flowID)
	fmt.Fprintf(&b, "%s, %s, %s.\n\n",
		countLabel(len(ev.Dialogs), "dialog"),
		countLabel(len(ev.Console), "console entry"),
		countLabel(len(ev.Exceptions), "uncaught exception"))

	var inner strings.Builder
	if ev.Title != "" {
		fmt.Fprintf(&inner, "title: %s\n", onePrintableLine(ev.Title))
	}
	if ev.FinalURL != "" {
		fmt.Fprintf(&inner, "final url: %s\n", onePrintableLine(ev.FinalURL))
	}
	for i, d := range ev.Dialogs {
		if i >= 20 {
			fmt.Fprintf(&inner, "… %s not shown\n", countLabel(len(ev.Dialogs)-i, "more dialog"))
			break
		}
		fmt.Fprintf(&inner, "%s(): %s\n", d.Type, onePrintableLine(d.Message))
	}
	if q.Console {
		for i, c := range ev.Console {
			if i >= 40 {
				fmt.Fprintf(&inner, "… %s not shown\n", countLabel(len(ev.Console)-i, "more console line"))
				break
			}
			fmt.Fprintf(&inner, "console %s (%s): %s\n", c.Level, c.Source, onePrintableLine(c.Text))
		}
	}
	for i, e := range ev.Exceptions {
		if i >= 20 {
			fmt.Fprintf(&inner, "… %s not shown\n", countLabel(len(ev.Exceptions)-i, "more exception"))
			break
		}
		fmt.Fprintf(&inner, "exception: %s (%s, line %d)\n", onePrintableLine(e.Text), onePrintableLine(e.URL), e.LineNumber)
	}
	for _, bl := range ev.Blocked {
		fmt.Fprintf(&inner, "blocked HTTP request: %s ×%d\n", onePrintableLine(bl.Host), bl.Count)
	}
	if len(ev.Blocked) > 0 {
		// Containment is enforced at the network layer; the tally is not the proof
		// of it. Say so, so nobody reads a short list as "everything was blocked".
		fmt.Fprintf(&inner, "blocked lists only the HTTP requests the interception saw; other connection attempts are broken at the network layer and surface as console errors\n")
	}
	if q.DOM && ev.RenderedDOM != "" {
		fmt.Fprintf(&inner, "rendered DOM bytes: %d\n", len(ev.RenderedDOM))
	}
	text := inner.String()
	if text != "" {
		fence := fenceFor(text)
		b.WriteString(fence + "text\n" + text + fence + "\n\n")
	}
	if len(ev.Warnings) > 0 {
		b.WriteString("Warnings (part of the evidence):\n")
		for i, w := range ev.Warnings {
			if i >= 20 {
				fmt.Fprintf(&b, "- … %s not shown\n", countLabel(len(ev.Warnings)-i, "more warning"))
				break
			}
			fmt.Fprintf(&b, "- %s\n", onePrintableLine(w))
		}
		b.WriteString("\n")
	}
	if ev.NavigationError != "" {
		fmt.Fprintf(&b, "Navigation error: %s\n", onePrintableLine(ev.NavigationError))
	}
	return strings.TrimRight(b.String(), "\n")
}

// fenceFor returns a backtick fence longer than any run of backticks in text, so
// hostile content cannot terminate the block.
func fenceFor(text string) string {
	longest, run := 0, 0
	for _, r := range text {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	return strings.Repeat("`", max(3, longest+1))
}

// oneLine reduces hostile text to one printable line: control characters go
// (including newlines), and the result is trimmed. A page must not be able to
// forge finding markdown or an MCP result line.
func onePrintableLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\t':
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// truncateRunes cuts s to at most n runes without splitting a rune.
func truncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	count := 0
	for i := range s {
		if count == n {
			return s[:i]
		}
		count++
	}
	return s
}

// countLabel is "1 dialog" / "3 dialogs" without a pluralisation table.
func countLabel(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "y") {
		noun = strings.TrimSuffix(noun, "y") + "ies"
	} else {
		noun += "s"
	}
	return strconv.Itoa(n) + " " + noun
}
