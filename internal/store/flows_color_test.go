package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestFlowColorNormalizeAndPalette(t *testing.T) {
	want := []string{"red", "orange", "yellow", "green", "blue", "purple"}
	if len(ValidFlowColors) != len(want) {
		t.Fatalf("ValidFlowColors = %v, want %v", ValidFlowColors, want)
	}
	for i, c := range want {
		if ValidFlowColors[i] != c {
			t.Fatalf("ValidFlowColors[%d] = %q, want %q", i, ValidFlowColors[i], c)
		}
	}

	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"", "", true},
		{"   ", "", true},
		{"red", "red", true},
		{" RED ", "red", true},
		{"Orange", "orange", true},
		{"YeLLoW", "yellow", true},
		{"green", "green", true},
		{"BLUE", "blue", true},
		{"PuRpLe", "purple", true},
		{"pink", "", false},
		{"#ff0000", "", false},
		{"red,blue", "", false},
		{"amber", "", false},
	} {
		got, ok := NormalizeFlowColor(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("NormalizeFlowColor(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestFlowColorPersistenceAndSet(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	id1, err := s.InsertFlow(&Flow{
		TS: time.Now().UTC(), Method: "GET", Scheme: "https", Host: "example.com", Port: 443, Path: "/a", Status: 200,
	})
	if err != nil {
		t.Fatalf("InsertFlow: %v", err)
	}
	got, err := s.GetFlow(id1)
	if err != nil {
		t.Fatalf("GetFlow: %v", err)
	}
	if got.Color != "" {
		t.Fatalf("default Color = %q, want empty", got.Color)
	}

	if err := s.SetFlowColor(id1, " RED "); err != nil {
		t.Fatalf("SetFlowColor(RED): %v", err)
	}
	got, err = s.GetFlow(id1)
	if err != nil {
		t.Fatalf("GetFlow after set: %v", err)
	}
	if got.Color != "red" {
		t.Fatalf("Color = %q, want red", got.Color)
	}

	list, err := s.QueryFlowsListFilter(FlowFilter{Limit: 10})
	if err != nil || len(list) != 1 || list[0].Color != "red" {
		t.Fatalf("QueryFlowsListFilter: len=%d err=%v", len(list), err)
	}
	full, err := s.QueryFlowsFilter(FlowFilter{Limit: 10})
	if err != nil || len(full) != 1 || full[0].Color != "red" {
		t.Fatalf("QueryFlowsFilter: len=%d err=%v", len(full), err)
	}

	if err := s.SetFlowColor(id1, "crimson"); err == nil {
		t.Fatal("expected error for invalid color")
	}
	got, _ = s.GetFlow(id1)
	if got.Color != "red" {
		t.Fatalf("invalid SetFlowColor mutated row to %q", got.Color)
	}

	if err := s.SetFlowColor(id1, ""); err != nil {
		t.Fatalf("SetFlowColor clear: %v", err)
	}
	got, _ = s.GetFlow(id1)
	if got.Color != "" {
		t.Fatalf("Color after clear = %q, want empty", got.Color)
	}

	if err := s.SetFlowColor(999999, "blue"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing flow SetFlowColor err = %v, want sql.ErrNoRows", err)
	}

	// Queued write-behind insert must be drained before SetFlowColor runs.
	qf := &Flow{
		TS: time.Now().UTC(), Method: "POST", Scheme: "https", Host: "example.com", Port: 443, Path: "/queued", Status: 201,
	}
	ok, err := s.EnqueueInsertFlow(qf)
	if err != nil || !ok {
		t.Fatalf("EnqueueInsertFlow: ok=%v err=%v", ok, err)
	}
	if err := s.SetFlowColor(qf.ID, "purple"); err != nil {
		t.Fatalf("SetFlowColor on queued flow: %v", err)
	}
	qgot, err := s.GetFlow(qf.ID)
	if err != nil || qgot.Color != "purple" {
		t.Fatalf("queued GetFlow = %+v, err=%v", qgot, err)
	}
}

func TestFlowColorFiltersAndFTS(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	insert := func(path, color string) int64 {
		id, err := s.InsertFlow(&Flow{
			TS: time.Now().UTC(), Method: "GET", Scheme: "https", Host: "api.example.com", Port: 443, Path: path, Status: 200,
			Color: color,
		})
		if err != nil {
			t.Fatalf("InsertFlow(%s): %v", path, err)
		}
		return id
	}
	idRed := insert("/users/token", "red")
	idBlue := insert("/orders/token", "BLUE")
	_ = insert("/health", "")

	byRed, err := s.QueryFlowsListFilter(FlowFilter{Colors: []string{"RED"}, Limit: 10})
	if err != nil || len(byRed) != 1 || byRed[0].ID != idRed {
		t.Fatalf("filter RED = %+v, err=%v", byRed, err)
	}

	byMulti, err := s.QueryFlowsListFilter(FlowFilter{Colors: []string{"red", "blue"}, Limit: 10})
	if err != nil || len(byMulti) != 2 {
		t.Fatalf("filter red,blue len = %d, err=%v", len(byMulti), err)
	}

	// Combined FTS + Colors filter must go through buildFlowFilterWhere on FTS path.
	byFTS, err := s.QueryFlowsListFilter(FlowFilter{Search: "token", Colors: []string{"blue"}, Limit: 10})
	if err != nil || len(byFTS) != 1 || byFTS[0].ID != idBlue {
		t.Fatalf("FTS + blue filter = %+v, err=%v", byFTS, err)
	}

	byBogus, err := s.QueryFlowsListFilter(FlowFilter{Colors: []string{"notacolor"}, Limit: 10})
	if err != nil || len(byBogus) != 0 {
		t.Fatalf("unknown color filter len = %d, err=%v", len(byBogus), err)
	}
}

func TestFlowColorBulkUpdateAndChunking(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	var ids []int64
	for i := range 450 {
		id, err := s.InsertFlow(&Flow{
			TS: time.Now().UTC(), Method: "GET", Scheme: "https", Host: "example.com", Port: 443, Path: fmt.Sprintf("/p/%d", i), Status: 200,
		})
		if err != nil {
			t.Fatalf("InsertFlow %d: %v", i, err)
		}
		ids = append(ids, id)
	}

	if _, err := s.BulkSetFlowColor(ids[:3], "nope"); err == nil {
		t.Fatal("expected error on invalid bulk color")
	}

	// Include duplicates and a nonexistent id to verify chunking, dedup, and changed count.
	withExtra := append([]int64{ids[0], ids[1], 99999999}, ids...)
	changed, err := s.BulkSetFlowColor(withExtra, "Green")
	if err != nil {
		t.Fatalf("BulkSetFlowColor: %v", err)
	}
	if changed != 450 {
		t.Fatalf("changed = %d, want 450", changed)
	}
	first, _ := s.GetFlow(ids[0])
	last, _ := s.GetFlow(ids[len(ids)-1])
	if first.Color != "green" || last.Color != "green" {
		t.Fatalf("bulk colors = %q, %q; want green", first.Color, last.Color)
	}

	cleared, err := s.BulkSetFlowColor(ids[:10], "")
	if err != nil || cleared != 10 {
		t.Fatalf("BulkSetFlowColor clear = %d, err=%v", cleared, err)
	}
	firstAfter, _ := s.GetFlow(ids[0])
	if firstAfter.Color != "" {
		t.Fatalf("first Color after clear = %q, want empty", firstAfter.Color)
	}
}

func TestFlowColorMigrationFromLegacyDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "interseptor.db")
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	_, err = raw.Exec(`CREATE TABLE flows (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts INTEGER NOT NULL,
		method TEXT, scheme TEXT, host TEXT, port INTEGER, path TEXT,
		http_version TEXT, status INTEGER,
		req_headers TEXT, res_headers TEXT,
		req_body_hash TEXT, res_body_hash TEXT,
		req_len INTEGER, res_len INTEGER,
		mime TEXT, duration_ms INTEGER, client_addr TEXT, error TEXT,
		flags INTEGER NOT NULL DEFAULT 0
	);
	INSERT INTO flows (ts, method, scheme, host, port, path, http_version, status, req_headers, res_headers,
		req_body_hash, res_body_hash, req_len, res_len, mime, duration_ms, client_addr, error)
	VALUES (1700000000000, 'GET', 'https', 'legacy.example.com', 443, '/old', 'HTTP/1.1', 200, '{}', '{}',
		'', '', 0, 0, '', 0, '', '');`)
	raw.Close()
	if err != nil {
		t.Fatalf("seed legacy db: %v", err)
	}

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open migrated db: %v", err)
	}
	defer s.Close()

	f, err := s.GetFlow(1)
	if err != nil {
		t.Fatalf("GetFlow migrated: %v", err)
	}
	if f.Color != "" {
		t.Fatalf("migrated Color = %q, want empty", f.Color)
	}
	if err := s.SetFlowColor(1, "orange"); err != nil {
		t.Fatalf("SetFlowColor on migrated row: %v", err)
	}
	list, err := s.QueryFlowsListFilter(FlowFilter{Colors: []string{"orange"}, Limit: 10})
	if err != nil || len(list) != 1 || list[0].Color != "orange" {
		t.Fatalf("list migrated row: len=%d err=%v", len(list), err)
	}
}

func TestFlowColorPreservedOnMerge(t *testing.T) {
	mainStore, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open main: %v", err)
	}
	defer mainStore.Close()

	peerDir := t.TempDir()
	peerStore, err := Open(peerDir)
	if err != nil {
		t.Fatalf("open peer: %v", err)
	}
	pid, err := peerStore.InsertFlow(&Flow{
		TS: time.Now().UTC(), Method: "GET", Scheme: "https", Host: "peer.example.com", Port: 443, Path: "/color", Status: 200,
	})
	if err != nil {
		t.Fatalf("peer InsertFlow: %v", err)
	}
	if err := peerStore.SetFlowColor(pid, "yellow"); err != nil {
		t.Fatalf("peer SetFlowColor: %v", err)
	}
	peerStore.Close()

	stats, err := mainStore.MergeFrom(filepath.Join(peerDir, "interseptor.db"), filepath.Join(peerDir, "bodies"), "peer")
	if err != nil {
		t.Fatalf("MergeFrom: %v", err)
	}
	if stats.FlowsAdded != 1 {
		t.Fatalf("FlowsAdded = %d, want 1", stats.FlowsAdded)
	}
	merged, err := mainStore.QueryFlows(10)
	if err != nil || len(merged) != 1 || merged[0].Color != "yellow" {
		t.Fatalf("merged flows = %+v, err=%v", merged, err)
	}
}
