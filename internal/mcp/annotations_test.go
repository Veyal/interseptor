package mcp

import (
	"testing"
)

// annotationsOf returns the annotations object tools/list advertises for name,
// failing the test when the tool is missing or carries none.
func annotationsOf(t *testing.T, list []map[string]any, name string) map[string]any {
	t.Helper()
	for _, entry := range list {
		if entry["name"] != name {
			continue
		}
		ann, ok := entry["annotations"].(map[string]any)
		if !ok {
			t.Fatalf("tool %q has no annotations object (got %#v)", name, entry["annotations"])
		}
		return ann
	}
	t.Fatalf("tool %q is not in tools/list", name)
	return nil
}

// A tool registered without a class must fail here rather than reach a client
// unannotated, and the table must not name a tool that no longer exists.
func TestEveryRegisteredToolHasARiskClass(t *testing.T) {
	names := New("http://127.0.0.1:1").ToolNames()
	registered := make(map[string]bool, len(names))
	for _, name := range names {
		registered[name] = true
		if _, ok := toolClasses[name]; !ok {
			t.Errorf("tool %q is registered without a risk class; add it to toolClasses", name)
		}
	}
	for name := range toolClasses {
		if !registered[name] {
			t.Errorf("toolClasses names %q, which is not registered", name)
		}
	}
}

func TestToolListAnnotatesEveryTool(t *testing.T) {
	s := New("http://127.0.0.1:1")
	list := s.toolList()
	if len(list) != len(s.ToolNames()) {
		t.Fatalf("tools/list has %d entries, want %d", len(list), len(s.ToolNames()))
	}
	for _, entry := range list {
		name, _ := entry["name"].(string)
		ann, ok := entry["annotations"].(map[string]any)
		if !ok {
			t.Errorf("tool %q has no annotations object (got %#v)", name, entry["annotations"])
			continue
		}
		readOnly, ok := ann["readOnlyHint"].(bool)
		if !ok {
			t.Errorf("tool %q readOnlyHint = %#v, want a boolean", name, ann["readOnlyHint"])
		}
		if _, ok := ann["openWorldHint"].(bool); !ok {
			t.Errorf("tool %q openWorldHint = %#v, want a boolean", name, ann["openWorldHint"])
		}
		destructive, hasDestructive := ann["destructiveHint"]
		if readOnly && hasDestructive {
			t.Errorf("tool %q is read-only but carries destructiveHint %#v", name, destructive)
		}
		if !readOnly {
			if _, ok := destructive.(bool); !ok {
				t.Errorf("tool %q is not read-only but destructiveHint = %#v, want a boolean", name, destructive)
			}
		}
	}
}

// The project-pin guard already treats these as destructive; the annotation
// must agree, or a client that gates on annotations misses exactly the calls
// the guard was built for.
func TestDestructiveGuardToolsAreAnnotatedDestructive(t *testing.T) {
	list := New("http://127.0.0.1:1").toolList()
	for name := range destructiveTools {
		ann := annotationsOf(t, list, name)
		if ann["readOnlyHint"] != false || ann["destructiveHint"] != true {
			t.Errorf("%q annotations = %#v, want readOnlyHint=false destructiveHint=true", name, ann)
		}
	}
}

func TestSpotCheckAnnotations(t *testing.T) {
	list := New("http://127.0.0.1:1").toolList()
	cases := []struct {
		name                  string
		readOnly, destructive bool
		openWorld             bool
	}{
		{"list_flows", true, false, false},
		{"get_flow", true, false, false},
		{"export_report", true, false, false},
		{"send_request", false, true, true},
		{"start_intruder", false, true, true},
		{"run_collection", false, true, true},
		{"delete_finding", false, true, false},
		{"prune_history", false, true, false},
		{"set_notes", false, true, false},
		{"create_finding", false, false, false},
		{"tag_flow", false, false, false},
		{"vault_list", true, false, true},
	}
	for _, c := range cases {
		ann := annotationsOf(t, list, c.name)
		if ann["readOnlyHint"] != c.readOnly {
			t.Errorf("%q readOnlyHint = %#v, want %v", c.name, ann["readOnlyHint"], c.readOnly)
		}
		if ann["openWorldHint"] != c.openWorld {
			t.Errorf("%q openWorldHint = %#v, want %v", c.name, ann["openWorldHint"], c.openWorld)
		}
		destructive, hasDestructive := ann["destructiveHint"]
		if c.readOnly {
			if hasDestructive {
				t.Errorf("%q is read-only and must omit destructiveHint, got %#v", c.name, destructive)
			}
			continue
		}
		if destructive != c.destructive {
			t.Errorf("%q destructiveHint = %#v, want %v", c.name, destructive, c.destructive)
		}
	}
}

// A curated profile is built from the same registry, so its tools must carry
// the same annotations instead of an unannotated subset.
func TestReducedProfileAnnotatesItsTools(t *testing.T) {
	s := NewProfile("http://127.0.0.1:1", ProfileReporting)
	list := s.toolList()
	if len(list) != len(ProfileTools(ProfileReporting)) {
		t.Fatalf("reporting tools/list has %d entries, want %d", len(list), len(ProfileTools(ProfileReporting)))
	}
	for _, entry := range list {
		name, _ := entry["name"].(string)
		ann, ok := entry["annotations"].(map[string]any)
		if !ok {
			t.Errorf("tool %q has no annotations object (got %#v)", name, entry["annotations"])
			continue
		}
		if _, ok := ann["readOnlyHint"].(bool); !ok {
			t.Errorf("tool %q readOnlyHint = %#v, want a boolean", name, ann["readOnlyHint"])
		}
		if _, ok := ann["openWorldHint"].(bool); !ok {
			t.Errorf("tool %q openWorldHint = %#v, want a boolean", name, ann["openWorldHint"])
		}
	}
	if ann := annotationsOf(t, list, "export_report"); ann["readOnlyHint"] != true {
		t.Errorf("export_report readOnlyHint = %#v, want true", ann["readOnlyHint"])
	}
}
