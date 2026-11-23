package abilities

import (
	"sync"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/store"
)

func TestFlowHookColorAppliesNormalizesAndKeepsTagsOnInvalid(t *testing.T) {
	projectDir := t.TempDir()

	abValid := createSampleAbility(t, projectDir, "color-valid", "1.0.0")
	writeTestAbilityFiles(t, abValid, map[string]string{
		"hooks/on_flow.star": `
def on_flow(flow):
    if flow["path"] == "/admin":
        return {"tags": ["admin"], "note": "flagged", "color": " ORANGE "}
    if flow["path"] == "/badcolor":
        return {"tags": ["kept-tag"], "note": "kept-note", "color": "neon-pink"}
    if flow["path"] == "/nonstring":
        return {"tags": ["still-kept"], "color": 42}
    return None
`,
	})

	fs := newFakeFlowStore()
	fs.flows[1] = &store.Flow{ID: 1, Host: "example.com", Path: "/admin", Method: "GET", Status: 200}
	fs.flows[2] = &store.Flow{ID: 2, Host: "example.com", Path: "/badcolor", Method: "GET", Status: 200}
	fs.flows[3] = &store.Flow{ID: 3, Host: "example.com", Path: "/nonstring", Method: "GET", Status: 200}

	var mu sync.Mutex
	var events []struct {
		id    int64
		color string
	}
	mgr, err := NewManager(Config{
		GlobalDir:  t.TempDir(),
		ProjectDir: projectDir,
		Store:      fs,
		OnFlowColor: func(flowID int64, color string) {
			mu.Lock()
			events = append(events, struct {
				id    int64
				color string
			}{id: flowID, color: color})
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	if _, err := mgr.TrustAndEnable("color-valid", true); err != nil {
		t.Fatal(err)
	}

	mgr.HandleFlowCaptured(1)
	mgr.HandleFlowCaptured(2)
	mgr.HandleFlowCaptured(3)
	mgr.WaitHooks()

	fs.mu.Lock()
	c1 := fs.colors[1]
	t1 := append([]string(nil), fs.tags[1]...)
	n1 := fs.notes[1]
	c2 := fs.colors[2]
	t2 := append([]string(nil), fs.tags[2]...)
	n2 := fs.notes[2]
	c3 := fs.colors[3]
	t3 := append([]string(nil), fs.tags[3]...)
	fs.mu.Unlock()

	if c1 != "orange" || len(t1) != 1 || t1[0] != "admin" || n1 != "flagged" {
		t.Fatalf("flow 1 = color:%q tags:%v note:%q", c1, t1, n1)
	}
	if c2 != "" || len(t2) != 1 || t2[0] != "kept-tag" || n2 != "kept-note" {
		t.Fatalf("flow 2 (invalid color must not break tags/note) = color:%q tags:%v note:%q", c2, t2, n2)
	}
	if c3 != "" || len(t3) != 1 || t3[0] != "still-kept" {
		t.Fatalf("flow 3 (non-string color must not break tags) = color:%q tags:%v", c3, t3)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 || events[0].id != 1 || events[0].color != "orange" {
		t.Fatalf("OnFlowColor events = %+v, want [{id:1 color:orange}]", events)
	}
}

func TestFlowHookColorRealStoreIntegration(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	flowID, err := st.InsertFlow(&store.Flow{
		TS:     time.UnixMilli(1_700_000_000_000),
		Method: "POST",
		Scheme: "https",
		Host:   "example.com",
		Port:   443,
		Path:   "/login",
		Status: 200,
	})
	if err != nil {
		t.Fatalf("InsertFlow: %v", err)
	}

	projectDir := t.TempDir()
	abDir := createSampleAbility(t, projectDir, "real-color", "1.0.0")
	writeTestAbilityFiles(t, abDir, map[string]string{
		"hooks/on_flow.star": "def on_flow(flow):\n    return {'color': 'red'}\n",
	})

	mgr, err := NewManager(Config{GlobalDir: t.TempDir(), ProjectDir: projectDir, Store: st})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	if _, err := mgr.TrustAndEnable("real-color", true); err != nil {
		t.Fatal(err)
	}

	mgr.HandleFlowCaptured(flowID)
	mgr.WaitHooks()

	got, err := st.GetFlow(flowID)
	if err != nil {
		t.Fatalf("GetFlow: %v", err)
	}
	if got.Color != "red" {
		t.Fatalf("persisted flow Color = %q, want red", got.Color)
	}
}
