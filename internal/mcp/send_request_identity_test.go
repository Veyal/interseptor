package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSendRequestForwardsIdentityOption(t *testing.T) {
	var got map[string]any
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/repeater/send" {
			_ = json.NewDecoder(r.Body).Decode(&got)
			io.WriteString(w, `{"id":9,"status":200,"method":"GET"}`)
			return
		}
		w.WriteHeader(404)
	}))
	defer mock.Close()

	s := New(mock.URL)
	s.report = func(Activity) {}

	if _, err := s.Call("send_request", map[string]any{
		"url":      "https://example.com/profile",
		"identity": "admin",
	}); err != nil {
		t.Fatalf("send_request with identity: %v", err)
	}
	if got["identity"] != "admin" {
		t.Fatalf("forwarded payload identity = %v, want admin (payload=%v)", got["identity"], got)
	}

	got = nil
	if _, err := s.Call("send_request", map[string]any{
		"url": "https://example.com/profile",
	}); err != nil {
		t.Fatalf("send_request without identity: %v", err)
	}
	if _, present := got["identity"]; present {
		t.Fatalf("identity field should be omitted when unset, got %v", got)
	}
}
