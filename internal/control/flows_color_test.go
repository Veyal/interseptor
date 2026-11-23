package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/store"
)

func seedColorFlow(t *testing.T, st *store.Store, path, color string) int64 {
	t.Helper()
	id, err := st.InsertFlow(&store.Flow{
		TS:          time.Now().UTC(),
		Method:      "GET",
		Scheme:      "https",
		Host:        "example.com",
		Port:        443,
		Path:        path,
		HTTPVersion: "HTTP/1.1",
		Status:      200,
		Color:       color,
	})
	if err != nil {
		t.Fatalf("InsertFlow(%s): %v", path, err)
	}
	return id
}

func doJSONReq(t *testing.T, method, url, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest(%s %s): %v", method, url, err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s): %v", method, url, err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.Bytes()
}

func TestFlowColorSingleEndpointAndSSE(t *testing.T) {
	h, st, _ := newHub(t)
	id := seedColorFlow(t, st, "/item", "")
	ch, unsub := subscribeRaw(h, 32)
	defer unsub()

	ts := httptest.NewServer(h.Handler())
	defer ts.Close()
	idStr := strconv.FormatInt(id, 10)

	code, raw := doJSONReq(t, http.MethodPut, ts.URL+"/api/flows/"+idStr+"/color", `{"color":" RED "}`)
	if code != http.StatusOK {
		t.Fatalf("PUT color status=%d body=%s", code, raw)
	}
	var putOut struct {
		ID    int64  `json:"id"`
		Color string `json:"color"`
	}
	if err := json.Unmarshal(raw, &putOut); err != nil || putOut.ID != id || putOut.Color != "red" {
		t.Fatalf("PUT color out=%s err=%v", raw, err)
	}

	select {
	case msg := <-ch:
		var ev struct {
			Type  string `json:"type"`
			ID    int64  `json:"id"`
			Color string `json:"color"`
		}
		if err := json.Unmarshal([]byte(msg), &ev); err != nil {
			t.Fatalf("unmarshal SSE %s: %v", msg, err)
		}
		if ev.Type != "flow.color" || ev.ID != id || ev.Color != "red" {
			t.Fatalf("SSE event = %+v, want flow.color id=%d red", ev, id)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for flow.color SSE event")
	}

	// Flow detail and list expose color.
	resp, err := http.Get(ts.URL + "/api/flows/" + idStr)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var detail map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&detail)
	if detail["color"] != "red" {
		t.Fatalf("detail color = %v, want red", detail["color"])
	}

	// Invalid color rejected with 400 and does not clear existing color.
	code, _ = doJSONReq(t, http.MethodPut, ts.URL+"/api/flows/"+idStr+"/color", `{"color":"magenta"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid color status = %d, want 400", code)
	}
	if f, _ := st.GetFlow(id); f.Color != "red" {
		t.Fatalf("invalid PUT altered flow color to %q", f.Color)
	}

	// Clear color with "".
	code, raw = doJSONReq(t, http.MethodPut, ts.URL+"/api/flows/"+idStr+"/color", `{"color":""}`)
	if code != http.StatusOK {
		t.Fatalf("clear color status=%d body=%s", code, raw)
	}
	_ = json.Unmarshal(raw, &putOut)
	if putOut.Color != "" {
		t.Fatalf("clear PUT color = %q, want empty", putOut.Color)
	}
	if f, _ := st.GetFlow(id); f.Color != "" {
		t.Fatalf("cleared color still %q", f.Color)
	}

	// Invalid ID and missing flow.
	code, _ = doJSONReq(t, http.MethodPut, ts.URL+"/api/flows/not-an-id/color", `{"color":"blue"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("bad id status = %d, want 400", code)
	}
	code, _ = doJSONReq(t, http.MethodPut, ts.URL+"/api/flows/999999/color", `{"color":"blue"}`)
	if code != http.StatusNotFound {
		t.Fatalf("missing flow status = %d, want 404", code)
	}
}

func TestFlowColorBulkEndpointAndSSE(t *testing.T) {
	h, st, _ := newHub(t)
	id1 := seedColorFlow(t, st, "/one", "")
	id2 := seedColorFlow(t, st, "/two", "")
	id3 := seedColorFlow(t, st, "/three", "")
	ch, unsub := subscribeRaw(h, 32)
	defer unsub()

	ts := httptest.NewServer(h.Handler())
	defer ts.Close()

	body, _ := json.Marshal(map[string]any{"ids": []int64{id1, id2}, "color": "Orange"})
	code, raw := doJSONReq(t, http.MethodPost, ts.URL+"/api/flows/color", string(body))
	if code != http.StatusOK {
		t.Fatalf("POST bulk color status=%d body=%s", code, raw)
	}
	var out struct {
		Changed int64  `json:"changed"`
		Color   string `json:"color"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Changed != 2 || out.Color != "orange" {
		t.Fatalf("bulk out=%s err=%v", raw, err)
	}

	select {
	case msg := <-ch:
		var ev struct {
			Type  string  `json:"type"`
			IDs   []int64 `json:"ids"`
			Color string  `json:"color"`
		}
		if err := json.Unmarshal([]byte(msg), &ev); err != nil {
			t.Fatalf("unmarshal SSE %s: %v", msg, err)
		}
		if ev.Type != "flow.color" || ev.Color != "orange" || len(ev.IDs) != 2 {
			t.Fatalf("bulk SSE event = %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for bulk flow.color SSE event")
	}

	if f3, _ := st.GetFlow(id3); f3.Color != "" {
		t.Fatalf("unselected flow got color %q", f3.Color)
	}

	// Reject empty ids, invalid color, and oversized id slices.
	code, _ = doJSONReq(t, http.MethodPost, ts.URL+"/api/flows/color", `{"ids":[],"color":"green"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("empty ids status = %d, want 400", code)
	}
	code, _ = doJSONReq(t, http.MethodPost, ts.URL+"/api/flows/color", `{"ids":[1],"color":"pink"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid bulk color status = %d, want 400", code)
	}

	tooMany := make([]int64, maxBulkItems+1)
	for i := range tooMany {
		tooMany[i] = int64(i + 1)
	}
	overBody, _ := json.Marshal(map[string]any{"ids": tooMany, "color": "green"})
	rec := httptest.NewRecorder()
	(&flowAPI{h}).setFlowColorBulk(rec, httptest.NewRequest(http.MethodPost, "/api/flows/color", bytes.NewReader(overBody)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("over-cap bulk status = %d, want 400", rec.Code)
	}
}

func TestListFlowsColorFilter(t *testing.T) {
	h, st, _ := newHub(t)
	idRed := seedColorFlow(t, st, "/r", "red")
	idBlue := seedColorFlow(t, st, "/b", "blue")
	idGreen := seedColorFlow(t, st, "/g", "green")
	_ = seedColorFlow(t, st, "/n", "")

	ts := httptest.NewServer(h.Handler())
	defer ts.Close()

	getIDs := func(query string) []int64 {
		t.Helper()
		resp, err := http.Get(ts.URL + "/api/flows" + query)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d", query, resp.StatusCode)
		}
		var out struct {
			Flows []flowJSON `json:"flows"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		ids := make([]int64, len(out.Flows))
		for i, f := range out.Flows {
			ids[i] = f.ID
		}
		return ids
	}

	if got := getIDs("?color=red"); len(got) != 1 || got[0] != idRed {
		t.Fatalf("?color=red -> %v, want [%d]", got, idRed)
	}
	if got := getIDs("?color=red,BLUE"); len(got) != 2 || (got[0] != idBlue && got[1] != idBlue) {
		t.Fatalf("?color=red,BLUE -> %v, want %d & %d", got, idRed, idBlue)
	}
	if got := getIDs("?color=red&color=green"); len(got) != 2 || (got[0] != idGreen && got[1] != idGreen) {
		t.Fatalf("?color=red&color=green -> %v, want %d & %d", got, idRed, idGreen)
	}
	if got := getIDs("?color="); len(got) != 4 {
		t.Fatalf("?color= empty -> len=%d, want 4", len(got))
	}

	resp, err := http.Get(ts.URL + "/api/flows?color=invalid")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("?color=invalid status=%d, want 400", resp.StatusCode)
	}
}
