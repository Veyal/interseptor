package renderbrowser

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/Veyal/interseptor/internal/codec"
)

// responsePlan is the response actually served to the browser. It is usually the
// captured bytes, but not always: see planResponse.
type responsePlan struct {
	Headers http.Header
	Body    []byte
	// Encoding is the captured Content-Encoding that was decoded here, if any.
	Encoding string
}

// planResponse prepares the captured response for Fetch.fulfillRequest.
//
// A captured response is wire bytes, so a compressed body carries
// Content-Encoding. Chrome does not apply that header to a fulfilled
// interception body: it hands the bytes to the renderer as-is, so a gzip capture
// would render as binary soup (verified against Chrome 154 with the live test).
// The body is therefore decoded here and Content-Encoding removed, using the same
// decoder the control UI uses for display, which also covers br and zstd.
//
// When decoding fails the capture is still served as it was, with a warning: a
// page that may render wrong is better than no evidence at all, and the warning
// says why.
func planResponse(o Options) (responsePlan, []string) {
	plan := responsePlan{Headers: o.Headers.Clone(), Body: o.Body}
	if plan.Headers == nil {
		plan.Headers = http.Header{}
	}
	encoding := contentEncoding(plan.Headers)
	if encoding == "" || len(o.Body) == 0 {
		// Nothing to decode. An empty body with Content-Encoding set would make
		// the browser treat an empty response as a broken encoded one.
		plan.Headers.Del("Content-Encoding")
		return plan, nil
	}
	decoded, ok := codec.DecompressBody(encoding, o.Body)
	if !ok {
		return plan, []string{fmt.Sprintf(
			"could not decode the captured %s body; Chrome does not decode an intercepted response, so the page may render the compressed bytes", encoding)}
	}
	plan.Body = decoded
	plan.Encoding = encoding
	plan.Headers.Del("Content-Encoding")
	return plan, []string{fmt.Sprintf(
		"decoded the captured %s body before rendering: Chrome serves an intercepted response body as-is and does not apply Content-Encoding", encoding)}
}

// contentEncoding returns the encoded layers of a captured response, skipping
// identity, or "" when there are none.
func contentEncoding(h http.Header) string {
	var layers []string
	for _, value := range h.Values("Content-Encoding") {
		for _, layer := range strings.Split(value, ",") {
			layer = strings.ToLower(strings.TrimSpace(layer))
			if layer == "" || layer == "identity" {
				continue
			}
			layers = append(layers, layer)
		}
	}
	return strings.Join(layers, ",")
}
