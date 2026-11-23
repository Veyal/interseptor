package mcp

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestFlowColorMCPTools(t *testing.T) {
	var gotMethod string
	st := newReviewStub(t, func(r *http.Request) string {
		gotMethod = r.Method
		return `{"ok":true}`
	})
	s := New(st.srv.URL)

	// 1. list_flows passes color filter query param.
	if _, err := s.Call("list_flows", map[string]any{"color": "red,yellow"}); err != nil {
		t.Fatalf("list_flows color: %v", err)
	}
	if st.path != "/api/flows" || !strings.Contains(st.query, "color=red%2Cyellow") {
		t.Fatalf("list_flows hit %s?%s, want color=red%%2Cyellow", st.path, st.query)
	}

	// 2. set_flow_color single id.
	if _, err := s.Call("set_flow_color", map[string]any{"id": 42, "color": "red"}); err != nil {
		t.Fatalf("set_flow_color single: %v", err)
	}
	if gotMethod != http.MethodPut || st.path != "/api/flows/42/color" || st.body["color"] != "red" {
		t.Fatalf("single call = %s %s body=%v", gotMethod, st.path, st.body)
	}

	// 3. set_flow_color clear with "".
	if _, err := s.Call("set_flow_color", map[string]any{"id": 42, "color": ""}); err != nil {
		t.Fatalf("set_flow_color clear: %v", err)
	}
	if gotMethod != http.MethodPut || st.path != "/api/flows/42/color" || st.body["color"] != "" {
		t.Fatalf("clear call = %s %s body=%v", gotMethod, st.path, st.body)
	}

	// 4. set_flow_color bulk ids.
	if _, err := s.Call("set_flow_color", map[string]any{"ids": []any{float64(1), float64(2)}, "color": "Orange"}); err != nil {
		t.Fatalf("set_flow_color bulk: %v", err)
	}
	if gotMethod != http.MethodPost || st.path != "/api/flows/color" {
		t.Fatalf("bulk call = %s %s, want POST /api/flows/color", gotMethod, st.path)
	}
	if gotIDs := strList(st.body["ids"]); len(gotIDs) != 2 || gotIDs[0] != "1" || gotIDs[1] != "2" {
		t.Fatalf("bulk body ids = %#v", st.body["ids"])
	}

	// 5. Invalid color rejected before hitting HTTP server.
	callsBefore := st.calls
	if _, err := s.Call("set_flow_color", map[string]any{"id": 42, "color": "magenta"}); err == nil {
		t.Fatal("expected error for invalid color")
	}
	if st.calls != callsBefore {
		t.Fatalf("invalid color made %d HTTP call(s)", st.calls-callsBefore)
	}

	// 6. Missing id and ids rejected.
	if _, err := s.Call("set_flow_color", map[string]any{"color": "blue"}); err == nil {
		t.Fatal("expected error when neither id nor ids is provided")
	}

	// 7. Exposed in both full and web-pentest profiles.
	if !slices.Contains(ProfileTools(ProfileFull), "set_flow_color") {
		t.Error("set_flow_color missing from full profile")
	}
	if !slices.Contains(ProfileTools(ProfileWebPentest), "set_flow_color") {
		t.Error("set_flow_color missing from web-pentest profile")
	}
}
