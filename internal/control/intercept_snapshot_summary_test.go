package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/intercept"
	"github.com/Veyal/interseptor/internal/store"
)

// wireHeldJSON is one held message as a client sees it in a snapshot.
type wireHeldJSON struct {
	ID  int64  `json:"id"`
	Len int    `json:"len"`
	Raw string `json:"raw"`
}

type wireInterceptJSON struct {
	Seq           int64          `json:"seq"`
	Enabled       bool           `json:"enabled"`
	Queue         []wireHeldJSON `json:"queue"`
	ResponseQueue []wireHeldJSON `json:"responseQueue"`
}

// holdForSnapshot holds one request and one response, so a snapshot exercises
// both queues, and releases both when the test ends.
func holdForSnapshot(t *testing.T, h *Hub, eng *intercept.Engine) (reqRaw, respRaw []byte) {
	t.Helper()
	eng.SetEnabled(true)
	eng.SetResponseEnabled(true)
	req, reqRaw, flow := newHeldRequest(t, "/held-for-snapshot")
	go eng.Hold(flow, req, reqRaw)
	waitEngQueue(t, h, 1)
	reqID := eng.Snapshot().Queue[0].ID

	respFlow := &store.Flow{Method: "GET", Scheme: "https", Host: "example.com", Path: "/held-for-snapshot-resp"}
	respRaw = []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	go func() { eng.HoldResponse(respFlow, respRaw) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(eng.Snapshot().ResponseQueue) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if len(eng.Snapshot().ResponseQueue) == 0 {
		t.Fatal("held response never reached the queue")
	}
	respID := eng.Snapshot().ResponseQueue[0].ID
	t.Cleanup(func() {
		_ = eng.DropResponse(respID)
		_ = eng.Drop(reqID)
	})
	return reqRaw, respRaw
}

func getInterceptSnapshot(t *testing.T, url string) wireInterceptJSON {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status = %d", url, res.StatusCode)
	}
	var out wireInterceptJSON
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatalf("GET %s decode: %v", url, err)
	}
	return out
}

// A resync must not retransmit every held body: ?summary=1 answers with the
// bounded SSE shape (seq, ids, lengths, labels), while the default response
// keeps raw for older clients (MCP and anything else that reconciles from it).
func TestInterceptSnapshotSummaryOptInOmitsHeldRaw(t *testing.T) {
	h, _, eng := newHub(t)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()
	reqRaw, respRaw := holdForSnapshot(t, h, eng)

	full := getInterceptSnapshot(t, ts.URL+"/api/intercept")
	if len(full.Queue) != 1 || len(full.ResponseQueue) != 1 {
		t.Fatalf("default snapshot queues = %d/%d, want 1/1", len(full.Queue), len(full.ResponseQueue))
	}
	if full.Queue[0].Raw != string(reqRaw) || full.Queue[0].Len != len(reqRaw) {
		t.Fatalf("default request item = %+v, want raw %q (len %d)", full.Queue[0], reqRaw, len(reqRaw))
	}
	if full.ResponseQueue[0].Raw != string(respRaw) || full.ResponseQueue[0].Len != len(respRaw) {
		t.Fatalf("default response item = %+v, want raw %q (len %d)", full.ResponseQueue[0], respRaw, len(respRaw))
	}

	summary := getInterceptSnapshot(t, ts.URL+"/api/intercept?summary=1")
	if summary.Seq != full.Seq || summary.Enabled != full.Enabled {
		t.Fatalf("summary seq/enabled = %d/%v, want the default snapshot's %d/%v", summary.Seq, summary.Enabled, full.Seq, full.Enabled)
	}
	if len(summary.Queue) != 1 || len(summary.ResponseQueue) != 1 {
		t.Fatalf("summary queues = %d/%d, want 1/1", len(summary.Queue), len(summary.ResponseQueue))
	}
	if summary.Queue[0].Raw != "" || summary.Queue[0].Len != len(reqRaw) || summary.Queue[0].ID != full.Queue[0].ID {
		t.Fatalf("summary request item = %+v, want id %d and len %d with no raw", summary.Queue[0], full.Queue[0].ID, len(reqRaw))
	}
	if summary.ResponseQueue[0].Raw != "" || summary.ResponseQueue[0].Len != len(respRaw) || summary.ResponseQueue[0].ID != full.ResponseQueue[0].ID {
		t.Fatalf("summary response item = %+v, want id %d and len %d with no raw", summary.ResponseQueue[0], full.ResponseQueue[0].ID, len(respRaw))
	}
}

// The UI-only opt-in applies to the toggle answers too: they carry the queue the
// switch just changed, so a default answer would resend every held body.
func TestInterceptToggleSnapshotSummaryOptIn(t *testing.T) {
	h, _, eng := newHub(t)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()
	reqRaw, respRaw := holdForSnapshot(t, h, eng)

	// Legacy default: a toggle still answers with the full queue. Enabling an
	// already-enabled side keeps the held items, so this asserts the shape only.
	code, body := postJSON(t, ts.URL+"/api/intercept/toggle", `{"enabled":true}`)
	if code != http.StatusOK {
		t.Fatalf("legacy request toggle status = %d, body %s", code, body)
	}
	var legacyReq wireInterceptJSON
	if err := json.Unmarshal([]byte(body), &legacyReq); err != nil {
		t.Fatalf("decode legacy request toggle: %v", err)
	}
	if len(legacyReq.Queue) != 1 || legacyReq.Queue[0].Raw != string(reqRaw) {
		t.Fatalf("legacy request toggle queue = %+v, want raw %q", legacyReq.Queue, reqRaw)
	}
	code, body = postJSON(t, ts.URL+"/api/intercept/response/toggle", `{"enabled":true}`)
	if code != http.StatusOK {
		t.Fatalf("legacy response toggle status = %d, body %s", code, body)
	}
	var legacyResp wireInterceptJSON
	if err := json.Unmarshal([]byte(body), &legacyResp); err != nil {
		t.Fatalf("decode legacy response toggle: %v", err)
	}
	if len(legacyResp.ResponseQueue) != 1 || legacyResp.ResponseQueue[0].Raw != string(respRaw) {
		t.Fatalf("legacy response toggle queue = %+v, want raw %q", legacyResp.ResponseQueue, respRaw)
	}

	// UI opt-in: metadata only, still a usable snapshot.
	code, body = postJSON(t, ts.URL+"/api/intercept/toggle?summary=1", `{"enabled":true}`)
	if code != http.StatusOK {
		t.Fatalf("summary request toggle status = %d, body %s", code, body)
	}
	var sumReq wireInterceptJSON
	if err := json.Unmarshal([]byte(body), &sumReq); err != nil {
		t.Fatalf("decode summary request toggle: %v", err)
	}
	if sumReq.Seq == 0 || len(sumReq.Queue) != 1 || sumReq.Queue[0].Raw != "" || sumReq.Queue[0].Len != len(reqRaw) {
		t.Fatalf("summary request toggle = %+v, want seq, the held id and len %d with no raw", sumReq, len(reqRaw))
	}
	code, body = postJSON(t, ts.URL+"/api/intercept/response/toggle?summary=1", `{"enabled":true}`)
	if code != http.StatusOK {
		t.Fatalf("summary response toggle status = %d, body %s", code, body)
	}
	var sumResp wireInterceptJSON
	if err := json.Unmarshal([]byte(body), &sumResp); err != nil {
		t.Fatalf("decode summary response toggle: %v", err)
	}
	if sumResp.Seq == 0 || len(sumResp.ResponseQueue) != 1 || sumResp.ResponseQueue[0].Raw != "" || sumResp.ResponseQueue[0].Len != len(respRaw) {
		t.Fatalf("summary response toggle = %+v, want seq, the held id and len %d with no raw", sumResp, len(respRaw))
	}
}
