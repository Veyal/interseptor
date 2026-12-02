package mcp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// argSchema builds the minimal input schema the arg helpers read.
func argSchema(props ...string) map[string]any {
	m := make(map[string]any, len(props))
	for _, p := range props {
		m[p] = map[string]any{"type": "string"}
	}
	return map[string]any{"properties": m}
}

func TestUnknownArgs(t *testing.T) {
	cases := []struct {
		name   string
		tool   string
		schema map[string]any
		args   map[string]any
		want   []string
	}{
		{
			name:   "declared key is known",
			schema: argSchema("id", "limit"),
			args:   map[string]any{"id": "1", "limit": "5"},
		},
		{
			name:   "alias of a declared key is known",
			schema: argSchema("id"),
			args:   map[string]any{"flowId": "1"},
		},
		{
			name:   "alias in the other direction is known",
			schema: argSchema("flowId"),
			args:   map[string]any{"id": "1"},
		},
		{
			name:   "multi-alias schema key accepts every alias",
			schema: argSchema("a", "b"),
			args:   map[string]any{"id1": "1", "flowB": "2"},
		},
		{
			name:   "global keys are known",
			schema: argSchema("id"),
			args:   map[string]any{"id": "1", "intent": "check", "expectedProject": "demo"},
		},
		{
			name:   "nil values are ignored",
			schema: argSchema("id"),
			args:   map[string]any{"id": "1", "foo": nil},
		},
		{
			name:   "unknown keys are reported sorted",
			schema: argSchema("id"),
			args:   map[string]any{"id": "1", "foo": "x", "bar": 2},
			want:   []string{"bar", "foo"},
		},
		{
			name:   "includeIssues is known on export_report",
			tool:   "export_report",
			schema: argSchema("format"),
			args:   map[string]any{"includeIssues": "true"},
		},
		{
			name:   "includeIssues is unknown on another tool",
			tool:   "list_flows",
			schema: argSchema("limit"),
			args:   map[string]any{"includeIssues": "true"},
			want:   []string{"includeIssues"},
		},
		{
			name:   "empty args report nothing",
			schema: argSchema("id"),
			args:   map[string]any{},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := unknownArgs(c.tool, c.schema, c.args)
			if !slices.Equal(got, c.want) {
				t.Errorf("unknownArgs = %v, want %v", got, c.want)
			}
		})
	}
}

func TestNearestArg(t *testing.T) {
	schema := argSchema("flowId", "findingId", "maxBytes")
	cases := []struct{ unknown, want string }{
		{"flow_id", "flowId"},
		{"finding-id", "findingId"},
		{"FLOW_ID", "flowId"},
		{"flowid", "flowId"},
		{"maxbytes", "maxBytes"},
		{"foo", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := nearestArg(c.unknown, schema); got != c.want {
			t.Errorf("nearestArg(%q) = %q, want %q", c.unknown, got, c.want)
		}
	}
}

// The end-to-end note is the contract an agent reads: exact wording, one note,
// and on success it lands before the project footer.
func TestCallAppendsNoNoteForDeclaredArguments(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"flows":[]}`)
	}))
	defer mock.Close()
	s := New(mock.URL)
	text, err := s.Call("list_flows", map[string]any{"limit": 5, "intent": "triage"})
	if err != nil {
		t.Fatalf("list_flows: %v", err)
	}
	if strings.Contains(text, "NOTE:") {
		t.Fatalf("declared arguments produced a note: %q", text)
	}
}

func TestCallNotesUnknownArgumentWithSuggestion(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Interseptor-Project", "demo")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer mock.Close()
	s := New(mock.URL)
	text, err := s.Call("add_finding_poc", map[string]any{"findingId": 1, "flowId": 2, "flow_id": 3})
	if err != nil {
		t.Fatalf("add_finding_poc: %v", err)
	}
	note := `NOTE: argument(s) not in this tool's input schema: flow_id (did you mean "flowId"?). They were probably ignored. Check the parameter names with tools/list.`
	if !strings.Contains(text, note) {
		t.Fatalf("result lacks the unknown-argument note: %q", text)
	}
	if n := strings.Count(text, "NOTE:"); n != 1 {
		t.Fatalf("result carries %d notes, want 1: %q", n, text)
	}
	if footer := strings.Index(text, "project: demo"); footer < 0 || strings.Index(text, note) > footer {
		t.Fatalf("note must come before the project footer: %q", text)
	}
}

func TestCallNotesUnknownArgumentInError(t *testing.T) {
	s := New("http://127.0.0.1:1")
	_, err := s.Call("add_finding_poc", map[string]any{"flow_id": 3})
	if err == nil {
		t.Fatal("add_finding_poc without required arguments should fail")
	}
	note := `NOTE: argument(s) not in this tool's input schema: flow_id (did you mean "flowId"?). They were probably ignored. Check the parameter names with tools/list.`
	if !strings.Contains(err.Error(), note) {
		t.Fatalf("error lacks the unknown-argument note: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "findingId is required") {
		t.Fatalf("error lost the validation problem: %q", err.Error())
	}
}
