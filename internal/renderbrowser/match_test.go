package renderbrowser

import (
	"net/http"
	"net/url"
	"reflect"
	"testing"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

func TestSamePageIgnoresOnlyWhatTheWireIgnores(t *testing.T) {
	flow := mustURL(t, "https://example.com/admin/login?next=%2Fpanel")
	tests := []struct {
		name string
		req  string
		want bool
	}{
		{"identical", "https://example.com/admin/login?next=%2Fpanel", true},
		{"default https port", "https://example.com:443/admin/login?next=%2Fpanel", true},
		{"explicit non-default port", "https://example.com:8443/admin/login?next=%2Fpanel", false},
		{"fragment is never sent", "https://example.com/admin/login?next=%2Fpanel#section", true},
		{"different query", "https://example.com/admin/login?next=/panel", false},
		{"different path", "https://example.com/admin/login/", false},
		{"different host", "https://other.example.com/admin/login?next=%2Fpanel", false},
		{"different scheme", "http://example.com/admin/login?next=%2Fpanel", false},
		{"empty path is root", "https://example.com/", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := samePage(flow, mustURL(t, tc.req)); got != tc.want {
				t.Fatalf("samePage(%q) = %v, want %v", tc.req, got, tc.want)
			}
		})
	}
}

func TestSamePageNormalisesTheDefaultHTTPPort(t *testing.T) {
	flow := mustURL(t, "http://example.com/")
	if !samePage(flow, mustURL(t, "http://example.com:80/")) {
		t.Fatal("http://example.com/ did not match its :80 form")
	}
}

func TestSamePageMatchesAPathWrittenWithoutASlash(t *testing.T) {
	flow := mustURL(t, "https://example.com")
	req := mustURL(t, "https://example.com/")
	if !samePage(flow, req) {
		t.Fatal("a URL without a path must match the / request a browser issues")
	}
}

func TestSamePageKeepsEscapedPathsDistinct(t *testing.T) {
	flow := mustURL(t, "https://example.com/a%2Fb")
	req := mustURL(t, "https://example.com/a/b")
	if samePage(flow, req) {
		t.Fatal("an escaped slash must not match a real path separator")
	}
}

func TestSamePageHandlesNil(t *testing.T) {
	if samePage(nil, mustURL(t, "https://example.com/")) {
		t.Fatal("nil flow URL matched")
	}
	if samePage(mustURL(t, "https://example.com/"), nil) {
		t.Fatal("nil request URL matched")
	}
}

func TestResponseHeadersDropsHopByHop(t *testing.T) {
	h := http.Header{
		"Content-Type":      {"text/html; charset=utf-8"},
		"Content-Encoding":  {"br"},
		"Connection":        {"close"},
		"Keep-Alive":        {"timeout=5"},
		"Transfer-Encoding": {"chunked"},
		"Content-Length":    {"10"},
		"Proxy-Connection":  {"keep-alive"},
		"Upgrade":           {"h2c"},
		"X-Custom":          {"one", "two"},
	}
	got := responseHeaders(h)

	want := []map[string]string{
		{"name": "Content-Encoding", "value": "br"},
		{"name": "Content-Type", "value": "text/html; charset=utf-8"},
		{"name": "X-Custom", "value": "one"},
		{"name": "X-Custom", "value": "two"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("responseHeaders = %+v, want %+v", got, want)
	}
}

func TestResponseHeadersIsEmptyForNoHeaders(t *testing.T) {
	if got := responseHeaders(nil); len(got) != 0 {
		t.Fatalf("responseHeaders(nil) = %+v, want none", got)
	}
}
