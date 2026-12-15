package renderbrowser

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func TestPlanResponseLeavesAnUncompressedCaptureAlone(t *testing.T) {
	body := []byte("<html><body>plain</body></html>")
	plan, warnings := planResponse(Options{
		Headers: http.Header{"Content-Type": {"text/html"}},
		Body:    body,
	})
	if !bytes.Equal(plan.Body, body) {
		t.Fatal("an uncompressed body must be served as captured")
	}
	if got := plan.Headers.Get("Content-Type"); got != "text/html" {
		t.Fatalf("Content-Type = %q", got)
	}
	if plan.Encoding != "" {
		t.Fatalf("Encoding = %q, want none", plan.Encoding)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}
}

func TestPlanResponseDecodesGzipAndDropsTheHeader(t *testing.T) {
	plain := []byte("<html><body>decoded</body></html>")
	wire := gzipBytes(t, plain)
	plan, warnings := planResponse(Options{
		Headers: http.Header{
			"Content-Type":     {"text/html"},
			"Content-Encoding": {"gzip"},
		},
		Body: wire,
	})
	if !bytes.Equal(plan.Body, plain) {
		t.Fatalf("served body = %q, want the decoded HTML", plan.Body)
	}
	if got := plan.Headers.Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want it removed", got)
	}
	if plan.Encoding != "gzip" {
		t.Fatalf("Encoding = %q, want gzip", plan.Encoding)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "decoded the captured gzip body") {
		t.Fatalf("warnings = %v, want the decode explained", warnings)
	}
}

func TestPlanResponseKeepsAnUndecodableBodyAsCaptured(t *testing.T) {
	body := []byte("this is not really snappy")
	plan, warnings := planResponse(Options{
		Headers: http.Header{"Content-Encoding": {"snappy"}},
		Body:    body,
	})
	if !bytes.Equal(plan.Body, body) {
		t.Fatal("an undecodable body must be served exactly as captured")
	}
	if got := plan.Headers.Get("Content-Encoding"); got != "snappy" {
		t.Fatalf("Content-Encoding = %q, want it preserved", got)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "could not decode the captured snappy body") {
		t.Fatalf("warnings = %v, want the failed decode explained", warnings)
	}
}

func TestPlanResponseDropsEncodingForAnEmptyBody(t *testing.T) {
	plan, warnings := planResponse(Options{
		Headers: http.Header{"Content-Encoding": {"gzip"}},
		Body:    nil,
	})
	if len(plan.Body) != 0 {
		t.Fatalf("body = %q, want empty", plan.Body)
	}
	if got := plan.Headers.Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want it removed for an empty body", got)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}
}

func TestPlanResponseDoesNotMutateTheCallersHeaders(t *testing.T) {
	headers := http.Header{"Content-Encoding": {"gzip"}}
	_, _ = planResponse(Options{Headers: headers, Body: gzipBytes(t, []byte("<html></html>"))})
	if got := headers.Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("the caller's headers were mutated (Content-Encoding = %q)", got)
	}
}

func TestContentEncoding(t *testing.T) {
	tests := []struct {
		name    string
		headers http.Header
		want    string
	}{
		{"none", http.Header{}, ""},
		{"identity", http.Header{"Content-Encoding": {"identity"}}, ""},
		{"gzip", http.Header{"Content-Encoding": {"gzip"}}, "gzip"},
		{"mixed case and spaces", http.Header{"Content-Encoding": {" GZip "}}, "gzip"},
		{"gzip plus identity", http.Header{"Content-Encoding": {"gzip, identity"}}, "gzip"},
		{"several values", http.Header{"Content-Encoding": {"br", "gzip"}}, "br,gzip"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := contentEncoding(tc.headers); got != tc.want {
				t.Fatalf("contentEncoding(%v) = %q, want %q", tc.headers, got, tc.want)
			}
		})
	}
}
