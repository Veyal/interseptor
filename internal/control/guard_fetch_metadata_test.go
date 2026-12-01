package control

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Veyal/interseptor/internal/store"
)

// crossSiteRejected is the guard's refusal message; the exempt-path and
// non-/api/ tests below assert it is absent, so keep it in one place.
const crossSiteRejected = "cross-site request rejected"

func TestSecurityGuardRejectsCrossSiteFetchMetadata(t *testing.T) {
	// Given: a guard in front of a handler that accepts everything.
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	g := (&Hub{}).securityGuard(next)
	code := func(site string) int {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9966/api/version", nil)
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		return rec.Code
	}

	// Then: a browser that names another site, or another port of this host
	// (same-site but not same-origin), is refused.
	for _, site := range []string{"cross-site", "same-site", "Cross-Site"} {
		if c := code(site); c != http.StatusForbidden {
			t.Fatalf("Sec-Fetch-Site %q: want 403, got %d", site, c)
		}
	}
	// Same origin, a direct navigation (none), or no header at all (non-browser
	// client, old browser) must keep working.
	for _, site := range []string{"same-origin", "none", ""} {
		if c := code(site); c != http.StatusNoContent {
			t.Fatalf("Sec-Fetch-Site %q: want pass, got %d", site, c)
		}
	}
}

func TestSecurityGuardCrossSiteMutatingRequestWithoutOrigin(t *testing.T) {
	// Given: a plain POST, no Origin — the shape an <img>/fetch beacon from
	// another page takes, which the Origin-only check cannot see.
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	g := (&Hub{}).securityGuard(next)
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9966/api/scope", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()

	// When
	g.ServeHTTP(rec, req)

	// Then
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), crossSiteRejected) {
		t.Fatalf("body = %q, want the cross-site refusal", rec.Body.String())
	}
}

func TestSecurityGuardCrossSiteFetchExemptPaths(t *testing.T) {
	h, _, _ := newHub(t)
	do := func(method, target string) (int, string) {
		req := httptest.NewRequest(method, target, nil)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		rec := httptest.NewRecorder()
		h.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// The CA certificate is linked from docs and device setup pages.
	if code, body := do(http.MethodGet, "http://127.0.0.1/api/ca.crt"); code == http.StatusForbidden || strings.Contains(body, crossSiteRejected) {
		t.Fatalf("GET /api/ca.crt cross-site: status %d body %q — must not be refused by the fetch-metadata check", code, body)
	}
	// An identity provider redirects the browser here; the one-time state is
	// what authorises it. An unknown state is the route's own 400, not the guard.
	{
		code, body := do(http.MethodGet, "http://127.0.0.1/api/collections/oauth/callback?state=x")
		if code == http.StatusForbidden || strings.Contains(body, crossSiteRejected) {
			t.Fatalf("GET oauth callback cross-site: status %d body %q — must reach the route", code, body)
		}
	}
	// Only GET is exempt: the callback exchange is not a cross-site POST surface.
	if code, body := do(http.MethodPost, "http://127.0.0.1/api/collections/oauth/callback"); code != http.StatusForbidden && code != http.StatusMethodNotAllowed {
		t.Fatalf("POST oauth callback cross-site: status %d body %q, want 403 or 405", code, body)
	}
}

func TestSecurityGuardCrossSiteFetchIgnoresNonAPIPaths(t *testing.T) {
	h, _, _ := newHub(t)
	do := func(target string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		rec := httptest.NewRecorder()
		h.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// The UI itself, and the replay confirmation page, are opened from other
	// sites on purpose (a link in a report, a chat message).
	if code, body := do("http://127.0.0.1/"); code != http.StatusOK {
		t.Fatalf("GET / cross-site: status %d body %q, want 200", code, body)
	}
	if code, body := do("http://127.0.0.1/replay/999999"); code == http.StatusForbidden || strings.Contains(body, crossSiteRejected) {
		t.Fatalf("GET /replay/999999 cross-site: status %d body %q — outside /api/ must not be refused", code, body)
	}
}

func TestSecurityGuardCrossSiteFetchAppliesToKeyAuth(t *testing.T) {
	// Given: a remote (tunnel) connection presenting a valid full-scope key.
	h, st, _ := newHub(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	g := h.securityGuard(next)
	full, _, err := st.CreateAPIKey("agent", store.ScopeFull, 0)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://x.trycloudflare.com/api/version", nil)
	req.Host = "x.trycloudflare.com"
	req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey,
		&net.TCPAddr{IP: net.ParseIP("10.0.0.9"), Port: 9966}))
	req.Header.Set("Authorization", "Bearer "+full)
	req.Header.Set("Sec-Fetch-Site", "same-site")
	rec := httptest.NewRecorder()

	// When
	g.ServeHTTP(rec, req)

	// Then: the check runs before the trust branches, so a valid key does not
	// let a page on another local port drive the API.
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), crossSiteRejected) {
		t.Fatalf("body = %q, want the cross-site refusal", rec.Body.String())
	}
}

func TestSecurityGuardRejectsCrossSiteSessionEndpoints(t *testing.T) {
	h, _, _ := newHub(t)
	do := func(method, target, site string) (int, string) {
		req := httptest.NewRequest(method, target, nil)
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		rec := httptest.NewRecorder()
		h.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	for _, path := range []string{"/api/session/logout", "/api/session/auth"} {
		for _, site := range []string{"cross-site", "same-site"} {
			code, body := do(http.MethodPost, "http://127.0.0.1:9966"+path, site)
			if code != http.StatusForbidden || !strings.Contains(body, crossSiteRejected) {
				t.Fatalf("POST %s (%s): status=%d body=%q, want 403 %q", path, site, code, body, crossSiteRejected)
			}
		}
	}
	if code, body := do(http.MethodPost, "http://127.0.0.1:9966/api/session/logout", "same-origin"); code == http.StatusForbidden || strings.Contains(body, crossSiteRejected) {
		t.Fatalf("POST /api/session/logout (same-origin): status=%d body=%q, must pass guard", code, body)
	}
	if code, body := do(http.MethodGet, "http://127.0.0.1:9966/login", "cross-site"); code == http.StatusForbidden || strings.Contains(body, crossSiteRejected) {
		t.Fatalf("GET /login (cross-site): status=%d body=%q, must pass guard", code, body)
	}
}

func TestCrossSiteFetch(t *testing.T) {
	cases := map[string]bool{
		"":             false, // no header: non-browser client or old browser
		" none ":       false,
		"SAME-ORIGIN":  false,
		"same-origin":  false,
		"none":         false,
		"cross-site":   true,
		"same-site":    true,
		"bogus":        true,
		" cross-site ": true,
	}
	for header, want := range cases {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9966/api/version", nil)
		if header != "" {
			req.Header.Set("Sec-Fetch-Site", header)
		}
		if got := crossSiteFetch(req); got != want {
			t.Errorf("crossSiteFetch(Sec-Fetch-Site: %q) = %v, want %v", header, got, want)
		}
	}
}
