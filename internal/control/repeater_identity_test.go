package control

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Veyal/interseptor/internal/mcp"
)

func TestRepeaterSendWithIdentityOverridesCaseInsensitively(t *testing.T) {
	var gotHeader http.Header
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Clone()
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer target.Close()

	h, st, _ := newHub(t)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()

	// Configure a global session that would otherwise overwrite auth headers unless
	// explicit identity sends skip session auto-apply (NoSession).
	postJSONDecode(t, ts.URL+"/api/session", `{"enabled":true,"unscoped":true,"headers":"Cookie: session=GLOBAL\nX-Session: active"}`, nil)

	if err := st.SetSetting("authz.identities", `[
		{"name":"low","headers":"Cookie: session=LOW\nX-Tenant: 2"}
	]`); err != nil {
		t.Fatal(err)
	}

	payload, _ := json.Marshal(map[string]any{
		"method":   "GET",
		"url":      target.URL + "/api/account",
		"headers":  "cookie: session=VICTIM\nauthorization: Bearer VICTIM\nx-tenant: 1\nAccept: application/json",
		"identity": "low",
	})
	var out map[string]any
	postJSONDecode(t, ts.URL+"/api/repeater/send", string(payload), &out)
	if out["status"] != float64(http.StatusOK) {
		t.Fatalf("status = %v, want 200", out["status"])
	}
	if got := gotHeader.Values("Cookie"); len(got) != 1 || got[0] != "session=LOW" {
		t.Fatalf("Cookie = %v, want [session=LOW]", got)
	}
	if got := gotHeader.Values("Authorization"); len(got) != 0 {
		t.Fatalf("Authorization = %v, want stripped by applyIdentityHeaders", got)
	}
	if got := gotHeader.Values("X-Tenant"); len(got) != 1 || got[0] != "2" {
		t.Fatalf("X-Tenant = %v, want [2]", got)
	}
	if got := gotHeader.Get("Accept"); got != "application/json" {
		t.Fatalf("Accept = %q, want application/json", got)
	}
	if got := gotHeader.Get("X-Session"); got != "" {
		t.Fatalf("X-Session = %q, global session must not overwrite explicit identity", got)
	}
}

func TestRepeaterSendWithAnonymousIdentityStripsAuth(t *testing.T) {
	var gotHeader http.Header
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Clone()
		_, _ = w.Write([]byte(`ok`))
	}))
	defer target.Close()

	h, st, _ := newHub(t)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()

	if err := st.SetSetting("authz.identities", `[{"name":"anonymous","headers":""}]`); err != nil {
		t.Fatal(err)
	}

	payload, _ := json.Marshal(map[string]any{
		"method":   "GET",
		"url":      target.URL + "/public",
		"headers":  "Cookie: admin=1\nAuthorization: Bearer SECRET\nX-Api-Key: k1\nX-Custom: keep",
		"identity": "anonymous",
	})
	var out map[string]any
	postJSONDecode(t, ts.URL+"/api/repeater/send", string(payload), &out)
	if out["status"] != float64(http.StatusOK) {
		t.Fatalf("status = %v, want 200", out["status"])
	}
	for _, k := range []string{"Cookie", "Authorization", "X-Api-Key"} {
		if vs := gotHeader.Values(k); len(vs) != 0 {
			t.Fatalf("%s = %v, want stripped for anonymous identity", k, vs)
		}
	}
	if got := gotHeader.Get("X-Custom"); got != "keep" {
		t.Fatalf("X-Custom = %q, want keep", got)
	}
}

func TestRepeaterSendWithUnknownIdentityReturns404(t *testing.T) {
	h, _, _ := newHub(t)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/api/repeater/send", "application/json", strings.NewReader(`{"method":"GET","url":"https://example.com/","identity":"does-not-exist"}`))
	if err != nil {
		t.Fatalf("POST repeater send: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d (%s), want 404", resp.StatusCode, body)
	}
	if !strings.Contains(strings.ToLower(string(body)), "unknown identity") {
		t.Fatalf("body = %q, want unknown identity error", body)
	}
}

func TestRepeaterSendWithIdentityPreservesCodecDecodedSigning(t *testing.T) {
	var gotBody, gotSig, gotCookie string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		gotSig = r.Header.Get("X-Pos-Signature")
		gotCookie = r.Header.Get("Cookie")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer target.Close()

	hub, st, _ := newHub(t)
	hub.ProjectDir = t.TempDir()
	if err := os.MkdirAll(hub.CodecsDir(), 0o755); err != nil {
		t.Fatalf("mkdir codecs: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hub.CodecsDir(), "signed.star"), []byte(signingCodec), 0o644); err != nil {
		t.Fatalf("write codec: %v", err)
	}
	if err := st.SetSetting("authz.identities", `[{"name":"signer-user","headers":"Cookie: s=user"}]`); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(hub.Handler())
	defer ts.Close()

	body, _ := json.Marshal(map[string]any{
		"method":   "POST",
		"url":      target.URL + "/pay",
		"headers":  "Content-Type: application/json\nCookie: s=captured",
		"body":     `{"qty":3}`,
		"bodyMode": "decoded",
		"codecId":  "signed",
		"identity": "signer-user",
	})
	var out map[string]any
	postJSONDecode(t, ts.URL+"/api/repeater/send", string(body), &out)
	if gotBody != `enc({"qty":3})` {
		t.Fatalf("body = %q, want re-encoded body", gotBody)
	}
	if gotSig == "" {
		t.Fatal("X-Pos-Signature missing: codec sign() was not applied")
	}
	if gotCookie != "s=user" {
		t.Fatalf("Cookie = %q, want s=user", gotCookie)
	}
}

func TestRepeaterSendWithIdentityViaMCP(t *testing.T) {
	var gotAuth string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"role":"mcp-role"}`))
	}))
	defer target.Close()

	h, st, _ := newHub(t)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()

	// AI send_request requires scope inclusion.
	scopeResp, err := http.Post(ts.URL+"/api/scope", "application/json", strings.NewReader(`{"action":"include","enabled":true,"host":"127.0.0.1"}`))
	if err != nil {
		t.Fatalf("POST scope: %v", err)
	}
	scopeResp.Body.Close()
	if scopeResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/scope status = %d, want 201", scopeResp.StatusCode)
	}
	if err := st.SetSetting("authz.identities", `[{"name":"mcp-role","headers":"Authorization: Bearer mcp-tok"}]`); err != nil {
		t.Fatal(err)
	}

	srv := mcp.New(ts.URL)
	out, err := srv.Call("send_request", map[string]any{
		"method":   "POST",
		"url":      target.URL + "/mcp-check",
		"headers":  "Authorization: Bearer old-tok",
		"body":     "x=1",
		"identity": "mcp-role",
	})
	if err != nil {
		t.Fatalf("MCP send_request: %v", err)
	}
	if !strings.Contains(out, "200") {
		t.Fatalf("unexpected MCP output: %s", out)
	}
	if gotAuth != "Bearer mcp-tok" {
		t.Fatalf("Authorization = %q, want Bearer mcp-tok", gotAuth)
	}
}
