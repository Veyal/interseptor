package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/Veyal/interseptor/internal/sender"
)

// Headers-as-typed ("verbatim") sends for the Repeater.
//
// The normal Repeater send builds the request with net/http: header names are
// canonicalised and sorted, a User-Agent is added when none was typed, and the
// body is framed by net/http rather than by the typed Content-Length. That is
// the right default, but a tester reproducing how a server parses an unusual
// request needs the bytes that were typed. This mode writes them itself over
// HTTP/1.1 (sender.SendOptions.RawHeaders); the differences that remain are
// reported to the caller instead of being hidden.

// repeaterWireJSON reports what a headers-as-typed send did: which automatic
// features were configured for this target and skipped, and which header lines
// the wire path synthesised. It is the API counterpart of the editor notice.
type repeaterWireJSON struct {
	HeadersAsTyped bool     `json:"headersAsTyped"`
	AutomaticOff   []string `json:"automaticOff"`
	AddedHeaders   []string `json:"addedHeaders"`
}

// repeaterSendResponse is the flow detail plus the wire notes of a verbatim
// send. The normal mode returns the bare flow detail, as it always has.
type repeaterSendResponse struct {
	flowDetailJSON
	Wire *repeaterWireJSON `json:"wire,omitempty"`
}

// repeaterRawSend validates a headers-as-typed send and returns the wire
// headers in typed order. A non-empty refusal is a 400 for the caller: the mode
// never falls back to the rewriting path, because that would put a request on
// the wire that the operator did not type.
func (h *toolsAPI) repeaterRawSend(in repeaterSendJSON) ([]sender.RawHeader, string) {
	if name := strings.TrimSpace(in.Identity); name != "" {
		return nil, fmt.Sprintf("headers as typed cannot be combined with an identity (%q): an identity rewrites the Authorization/Cookie headers, which would change the bytes you typed; set Identity back to Default, or send with rawHeaders off", name)
	}
	if strings.EqualFold(in.BodyMode, "decoded") {
		return nil, "headers as typed cannot run with a decoded codec body (bodyMode=decoded): a codec can sign headers and rewrite the body, which changes what was typed; switch Body to Raw, or send with rawHeaders off"
	}
	if in.HTTP2 {
		return nil, "headers as typed cannot be sent over HTTP/2: the mode writes an HTTP/1.1 request by hand, so a negotiated h2 connection would carry something else; turn off HTTP/2 (http2), or send with rawHeaders off"
	}
	if up := h.snd.RawWireUpstreamRefusal(); up != "" {
		return nil, fmt.Sprintf("headers as typed cannot go through the HTTP(S) upstream proxy %s: it re-serialises the request, so the typed bytes cannot reach the target; use a SOCKS5 upstream, clear the upstream proxy, or send with rawHeaders off", up)
	}
	if in.Method != "" {
		// The request line is still built by net/http, which rejects a method
		// with a space (or any non-token byte) before anything is dialled.
		if _, err := http.NewRequest(in.Method, "http://example.invalid/", nil); err != nil {
			return nil, fmt.Sprintf("the method %q cannot be sent: %v; both modes build the request line with net/http, which allows only HTTP token characters — use a method name without spaces or control characters, or send with rawHeaders off", in.Method, err)
		}
	}
	return rawHeadersAsTyped(in.Headers)
}

// rawHeadersAsTyped parses the header block keeping order, case and duplicates.
// The "Name: Value" line form is what the Repeater editor sends; a JSON object
// carries no order, so its keys are sorted (and it cannot repeat a name).
func rawHeadersAsTyped(raw json.RawMessage) ([]sender.RawHeader, string) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, ""
	}
	var block string
	if err := json.Unmarshal(raw, &block); err == nil {
		return rawHeaderLines(block)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, `headers must be a "Name: Value" string or a JSON object for rawHeaders; a header list that cannot be read cannot be sent as typed`
	}
	names := make([]string, 0, len(obj))
	for name := range obj {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []sender.RawHeader
	for _, name := range names {
		for _, value := range rawHeaderValues(obj[name]) {
			out = append(out, sender.RawHeader{Name: strings.TrimSpace(name), Value: value})
		}
	}
	if refusal := validateRawHeaders(out); refusal != "" {
		return nil, refusal
	}
	return out, ""
}

// rawHeaderValues flattens one JSON header value: a string, a list of values,
// null (no line), or a scalar rendered the way the map path renders it.
func rawHeaderValues(v any) []string {
	switch t := v.(type) {
	case nil:
		return nil
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			out = append(out, fmt.Sprint(item))
		}
		return out
	default:
		return []string{fmt.Sprint(t)}
	}
}

// rawHeaderLines splits a typed block, one header per line. A line that is not
// "Name: Value" is an error, not a silent drop: this mode exists to send exactly
// what was typed, so a line it cannot send must be reported.
func rawHeaderLines(block string) ([]sender.RawHeader, string) {
	var out []sender.RawHeader
	for i, line := range strings.Split(block, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return nil, fmt.Sprintf("header line %d (%q) is not \"Name: Value\": every line needs a name and a colon; fix the line, or send with rawHeaders off", i+1, clipRawHeaderLine(line))
		}
		out = append(out, sender.RawHeader{Name: name, Value: strings.TrimSpace(value)})
	}
	if refusal := validateRawHeaders(out); refusal != "" {
		return nil, refusal
	}
	return out, ""
}

// validateRawHeaders refuses what would turn one typed header into several on
// the wire: a name with a colon or a line break, or a value that spans lines.
func validateRawHeaders(hdrs []sender.RawHeader) string {
	for _, h := range hdrs {
		if strings.ContainsAny(h.Name, ":\r\n") {
			return fmt.Sprintf("header name %q contains a colon or a line break: a header name is one token with no colon; fix the name, or send with rawHeaders off", h.Name)
		}
		if strings.ContainsAny(h.Value, "\r\n") {
			return fmt.Sprintf("header %q has a line break in its value: a header value cannot span lines — write one header per line, or send with rawHeaders off", h.Name)
		}
	}
	return ""
}

func clipRawHeaderLine(s string) string {
	if len(s) <= 80 {
		return s
	}
	return s[:80] + "..."
}

// repeaterWireNotes builds the wire report for a verbatim send once the body
// and target are final.
func (h *toolsAPI) repeaterWireNotes(raw []sender.RawHeader, u *url.URL, body []byte) *repeaterWireJSON {
	return &repeaterWireJSON{
		HeadersAsTyped: true,
		AutomaticOff:   h.snd.SessionFeatures(u.Hostname()),
		AddedHeaders:   sender.RawAddedHeaders(raw, u.Host, body),
	}
}
