package renderbrowser

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// hopByHop are the response headers that describe one connection rather than
// the response. Fetch.fulfillRequest builds a fresh synthetic exchange, so
// forwarding them would either be rejected by the browser or, worse, make it
// interpret the stored bytes as chunked or as a different connection's frame.
//
// Content-Length is dropped for the same reason: fulfillRequest carries the
// body itself and the browser computes the correct length from it. Content-Type
// is kept exactly as captured; Content-Encoding is handled in planResponse,
// because Chrome does not apply it to a fulfilled interception body.
var hopByHop = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"proxy-connection":    true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"content-length":      true,
}

// samePage reports whether a request URL addresses the captured URL: same
// scheme, host (default ports normalised), path and query. The method is
// deliberately ignored — the browser issues a GET navigation for a captured POST
// response — and the fragment is ignored because it is never sent on the wire.
func samePage(flow, req *url.URL) bool {
	if flow == nil || req == nil {
		return false
	}
	if !strings.EqualFold(flow.Scheme, req.Scheme) {
		return false
	}
	if hostKey(flow) != hostKey(req) {
		return false
	}
	if pagePath(flow) != pagePath(req) {
		return false
	}
	return flow.RawQuery == req.RawQuery
}

// hostKey normalises host:port so "example.com:80" and "example.com" compare
// equal for an http URL.
func hostKey(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	def := defaultPort(u.Scheme)
	if port == "" {
		port = def
	}
	if port == def {
		return host
	}
	return host + ":" + port
}

func defaultPort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	}
	return ""
}

// pagePath returns the escaped path, mapping the empty path to "/" so a URL
// written without a trailing slash matches the request the browser issues.
func pagePath(u *url.URL) string {
	if p := u.EscapedPath(); p != "" {
		return p
	}
	return "/"
}

// fulfillParams builds the Fetch.fulfillRequest parameters for one paused
// request: the captured status, the served headers (minus hop-by-hop ones) and
// the served body, base64 encoded. The body is usually the captured wire body,
// but a compressed capture is decoded first — see planResponse.
func fulfillParams(plan responsePlan, status int, requestID string) map[string]any {
	return map[string]any{
		"requestId":       requestID,
		"responseCode":    status,
		"responseHeaders": responseHeaders(plan.Headers),
		"body":            base64.StdEncoding.EncodeToString(plan.Body),
	}
}

// responseHeaders flattens a captured header map into CDP's name/value list,
// dropping hop-by-hop headers. Names are emitted in sorted order so the same
// response always produces the same command.
func responseHeaders(h http.Header) []map[string]string {
	names := make([]string, 0, len(h))
	for name := range h {
		if hopByHop[strings.ToLower(strings.TrimSpace(name))] {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]map[string]string, 0, len(names))
	for _, name := range names {
		for _, value := range h[name] {
			out = append(out, map[string]string{"name": name, "value": value})
		}
	}
	return out
}
