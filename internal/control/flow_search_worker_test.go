package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/searchscript"
	"github.com/Veyal/interseptor/internal/searchworker"
	"github.com/Veyal/interseptor/internal/store"
)

const searchWorkerEnv = "CONTROL_TEST_SEARCHWORKER"

// TestMain lets this test binary double as the search worker, as cmd does with
// `interseptor __searchworker`: tests that wire a searchworker.Subprocess
// re-exec os.Args[0] with CONTROL_TEST_SEARCHWORKER set.
func TestMain(m *testing.M) {
	if os.Getenv(searchWorkerEnv) == "1" {
		os.Exit(searchworker.Main(os.Stdin, os.Stdout))
	}
	os.Exit(m.Run())
}

// searchHogScript accepts the empty flow, so it can be saved, and asks for
// 1.6 GB (200 MB per step) on any captured flow.
const searchHogScript = `def match(flow):
    if flow.host == "":
        return True
    held = []
    for i in range(8):
        held.append("x" * 200000000)
        for j in range(4):
            held[i].count("y")
    for j in range(200):
        held[0].count("y")
    return True`

// searchBusyScript accepts the empty flow and then runs for many seconds
// inside the step limit, because every step scans 20 MB.
const searchBusyScript = `def match(flow):
    if flow.host == "":
        return True
    s = "x" * 20000000
    n = 0
    for i in range(20000):
        n += s.count("y")
    return n == 0`

func searchWorker() *searchworker.Subprocess {
	return &searchworker.Subprocess{
		Path: os.Args[0], Args: []string{"-test.run=^$"}, Env: []string{searchWorkerEnv + "=1"},
		Timeout: 20 * time.Second,
	}
}

// searchServer serves a Hub whose search scripts go through runner; nil keeps
// the Hub's zero value.
func searchServer(t *testing.T, runner SearchScriptRunner) (*httptest.Server, *store.Store) {
	t.Helper()
	h, st, _ := newHub(t)
	if runner != nil {
		h.SearchScripts = runner
	}
	server := httptest.NewServer(h.Handler())
	t.Cleanup(server.Close)
	return server, st
}

type searchReply struct {
	status int
	body   string
}

func searchCall(t *testing.T, server *httptest.Server, method, path string, payload any) searchReply {
	t.Helper()
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, server.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return searchReply{status: response.StatusCode, body: strings.TrimSpace(string(raw))}
}

func insertSearchFlow(t *testing.T, st *store.Store, flow store.Flow) int64 {
	t.Helper()
	id, err := st.InsertFlow(&flow)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func listedFlowIDs(t *testing.T, reply searchReply) []int64 {
	t.Helper()
	var listed struct {
		Flows []flowJSON `json:"flows"`
	}
	if err := json.Unmarshal([]byte(reply.body), &listed); err != nil {
		t.Fatalf("list reply %d %s: %v", reply.status, reply.body, err)
	}
	ids := make([]int64, 0, len(listed.Flows))
	for _, flow := range listed.Flows {
		ids = append(ids, flow.ID)
	}
	return ids
}

// Moving evaluation into a worker must not show in the API: every request gets
// the same status and the same body as when the script runs in-process.
func Test_FlowSearch_worker_answers_exactly_like_the_in_process_path(t *testing.T) {
	type step struct {
		method, path string
		payload      map[string]any
	}
	search := func(script string, flowID int64) map[string]any {
		payload := map[string]any{"name": "s", "scope": "anywhere", "script": script}
		if flowID != 0 {
			payload["flowId"] = flowID
		}
		return payload
	}
	const (
		okScript       = `def match(flow): return flow.status == 200`
		failsOnFlow    = "def match(flow):\n    if flow.host != \"\":\n        fail(\"boom\")\n    return True"
		nonBoolOnFlow  = `def match(flow): return True if flow.host == "" else "yes"`
		syntaxError    = `def match(flow) return True`
		nonBoolAlways  = `def match(flow): return "yes"`
		stepLimitFlow  = "def match(flow):\n    if flow.host != \"\":\n        for i in range(1000000000): pass\n    return True"
		firstFlow      = 1 // status 200
		secondFlow     = 2 // status 404
		missingFlow    = 999999
		listSavedQuery = "/api/flows?savedSearch=s"
	)
	cases := map[string][]step{
		"test: valid script, no flow":            {{"POST", "/api/flow-searches/test", search(okScript, 0)}},
		"test: matching flow":                    {{"POST", "/api/flow-searches/test", search(okScript, firstFlow)}},
		"test: flow that does not match":         {{"POST", "/api/flow-searches/test", search(okScript, secondFlow)}},
		"test: syntax error":                     {{"POST", "/api/flow-searches/test", search(syntaxError, firstFlow)}},
		"test: missing match":                    {{"POST", "/api/flow-searches/test", search(`x = 1`, 0)}},
		"test: non-bool":                         {{"POST", "/api/flow-searches/test", search(nonBoolAlways, firstFlow)}},
		"test: non-bool only on a captured flow": {{"POST", "/api/flow-searches/test", search(nonBoolOnFlow, firstFlow)}},
		"test: error on a captured flow":         {{"POST", "/api/flow-searches/test", search(failsOnFlow, firstFlow)}},
		"test: step limit on a captured flow":    {{"POST", "/api/flow-searches/test", search(stepLimitFlow, firstFlow)}},
		"test: rejected script and missing flow": {{"POST", "/api/flow-searches/test", search(syntaxError, missingFlow)}},
		"test: valid script and missing flow":    {{"POST", "/api/flow-searches/test", search(okScript, missingFlow)}},
		"test: invalid name":                     {{"POST", "/api/flow-searches/test", map[string]any{"name": "a/b", "script": syntaxError}}},
		"create: rejected script":                {{"POST", "/api/flow-searches", search(nonBoolAlways, 0)}, {"GET", "/api/flow-searches", nil}},
		"update: rejected script":                {{"PUT", "/api/flow-searches/s", search(syntaxError, 0)}, {"GET", "/api/flow-searches", nil}},
		"list: saved search filters History": {
			{"POST", "/api/flow-searches", search(okScript, 0)},
			{"GET", listSavedQuery, nil},
		},
		"list: updated saved search": {
			{"POST", "/api/flow-searches", search(okScript, 0)},
			{"PUT", "/api/flow-searches/s", search(`def match(flow): return flow.status == 404`, 0)},
			{"GET", listSavedQuery, nil},
		},
		"list: saved search that matches nothing": {
			{"POST", "/api/flow-searches", search(`def match(flow): return flow.status == 500`, 0)},
			{"GET", listSavedQuery, nil},
		},
		"list: saved search that fails on a captured flow": {
			{"POST", "/api/flow-searches", search(failsOnFlow, 0)},
			{"GET", listSavedQuery, nil},
		},
		"list: unknown saved search": {{"GET", listSavedQuery, nil}},
	}
	for name, steps := range cases {
		t.Run(name, func(t *testing.T) {
			run := func(runner SearchScriptRunner) []searchReply {
				server, st := searchServer(t, runner)
				insertSearchFlow(t, st, store.Flow{TS: time.UnixMilli(1), Method: "GET", Scheme: "https", Host: "example.com", Path: "/ok", Status: 200})
				insertSearchFlow(t, st, store.Flow{TS: time.UnixMilli(2), Method: "GET", Scheme: "https", Host: "example.com", Path: "/gone", Status: 404})
				replies := make([]searchReply, 0, len(steps))
				for _, s := range steps {
					var payload any
					if s.payload != nil {
						payload = s.payload
					}
					replies = append(replies, searchCall(t, server, s.method, s.path, payload))
				}
				return replies
			}
			want := run(nil)

			got := run(searchWorker())

			for i := range steps {
				if got[i] != want[i] {
					t.Errorf("%s %s\n   worker: %d %s\nin-process: %d %s", steps[i].method, steps[i].path, got[i].status, got[i].body, want[i].status, want[i].body)
				}
			}
		})
	}
}

// A normal saved search still filters History when it runs in a worker, and
// the flow reaches the script byte for byte: bodies are not always text.
func Test_ListFlows_saved_search_filters_history_through_the_worker(t *testing.T) {
	server, st := searchServer(t, searchWorker())
	jpeg, _ := putBodyR2(t, st, []byte("\xff\xd8\xff\xe0 image"))
	text, _ := putBodyR2(t, st, []byte("plain text"))
	insertSearchFlow(t, st, store.Flow{TS: time.UnixMilli(1), Method: "GET", Scheme: "https", Host: "example.com", Path: "/a.txt", Status: 200, ResBodyHash: text})
	wantID := insertSearchFlow(t, st, store.Flow{
		TS: time.UnixMilli(2), Method: "POST", Scheme: "https", Host: "example.com", Path: "/a.jpg", Status: 200,
		ReqHeaders: map[string][]string{"X-Test": {"needle"}}, ResBodyHash: jpeg,
	})
	insertSearchFlow(t, st, store.Flow{TS: time.UnixMilli(3), Method: "GET", Scheme: "https", Host: "example.com", Path: "/b.jpg", Status: 404, ResBodyHash: jpeg})
	script := `def match(flow):
    return flow.status == 200 and flow.req_header("x-test") == "needle" and list(flow.res_body.elem_ords())[:4] == [255, 216, 255, 224]`
	created := searchCall(t, server, "POST", "/api/flow-searches", map[string]any{"name": "jpegs", "scope": "anywhere", "script": script})
	if created.status != http.StatusCreated {
		t.Fatalf("create = %d %s", created.status, created.body)
	}

	listed := searchCall(t, server, "GET", "/api/flows?savedSearch=jpegs", nil)

	if ids := listedFlowIDs(t, listed); listed.status != http.StatusOK || len(ids) != 1 || ids[0] != wantID {
		t.Fatalf("list = %d %v, want only flow %d (%s)", listed.status, ids, wantID, listed.body)
	}
}

// The reason the worker exists: a script that asks for gigabytes costs the
// requester a 400 and costs this process nothing.
func Test_FlowSearch_memory_hog_is_stopped_and_this_process_stays_small(t *testing.T) {
	const wantBody = `{"error":"search script: exceeded the memory limit and was stopped"}`
	worker := searchWorker()
	worker.MaxRSS = 64 << 20
	server, st := searchServer(t, worker)
	flowID := insertSearchFlow(t, st, store.Flow{TS: time.UnixMilli(1), Method: "GET", Scheme: "https", Host: "example.com", Path: "/", Status: 200})
	alwaysHog := strings.Replace(searchHogScript, "    if flow.host == \"\":\n        return True\n", "", 1)
	saved := searchCall(t, server, "POST", "/api/flow-searches", map[string]any{"name": "hog", "scope": "anywhere", "script": searchHogScript})
	if saved.status != http.StatusCreated {
		t.Fatalf("saving the hog (harmless on the empty flow) = %d %s", saved.status, saved.body)
	}
	requests := map[string]func() searchReply{
		"test against a flow": func() searchReply {
			return searchCall(t, server, "POST", "/api/flow-searches/test", map[string]any{"name": "t", "script": searchHogScript, "flowId": flowID})
		},
		"test without a flow": func() searchReply {
			return searchCall(t, server, "POST", "/api/flow-searches/test", map[string]any{"name": "t", "script": alwaysHog})
		},
		"create": func() searchReply {
			return searchCall(t, server, "POST", "/api/flow-searches", map[string]any{"name": "always", "script": alwaysHog})
		},
		"update": func() searchReply {
			return searchCall(t, server, "PUT", "/api/flow-searches/always", map[string]any{"name": "always", "script": alwaysHog})
		},
		"History with the saved search": func() searchReply {
			return searchCall(t, server, "GET", "/api/flows?savedSearch=hog", nil)
		},
	}
	for name, request := range requests {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			begin := time.Now()

			reply := request()

			elapsed := time.Since(begin)
			runtime.GC()
			runtime.ReadMemStats(&after)
			if reply.status != http.StatusBadRequest || reply.body != wantBody {
				t.Fatalf("reply = %d %s, want 400 %s", reply.status, reply.body, wantBody)
			}
			if elapsed > 10*time.Second {
				t.Fatalf("answered after %v", elapsed)
			}
			if grew := int64(after.Sys) - int64(before.Sys); grew > 64<<20 {
				t.Fatalf("this process grew by %d MiB while a search asked for 1.6 GB", grew>>20)
			}
		})
	}
	if list := searchCall(t, server, "GET", "/api/flow-searches", nil); strings.Contains(list.body, "always") {
		t.Fatalf("a script that was stopped while being checked was saved: %s", list.body)
	}
	if ok := searchCall(t, server, "POST", "/api/flow-searches/test", map[string]any{"name": "t", "script": `def match(flow): return True`, "flowId": flowID}); ok.status != http.StatusOK {
		t.Fatalf("search after the hogs = %d %s", ok.status, ok.body)
	}
}

func Test_FlowSearch_script_that_outlives_the_time_limit_gets_a_400(t *testing.T) {
	worker := searchWorker()
	worker.Timeout = 300 * time.Millisecond
	server, st := searchServer(t, worker)
	flowID := insertSearchFlow(t, st, store.Flow{TS: time.UnixMilli(1), Method: "GET", Scheme: "https", Host: "example.com", Path: "/", Status: 200})
	begin := time.Now()

	reply := searchCall(t, server, "POST", "/api/flow-searches/test", map[string]any{"name": "t", "script": searchBusyScript, "flowId": flowID})

	if want := `{"error":"search script: exceeded the time limit and was stopped"}`; reply.status != http.StatusBadRequest || reply.body != want {
		t.Fatalf("reply = %d %s, want 400 %s", reply.status, reply.body, want)
	}
	if elapsed := time.Since(begin); elapsed > 5*time.Second {
		t.Fatalf("answered after %v", elapsed)
	}
}

// failingRunner fails every search with err.
type failingRunner struct{ err error }

func (f failingRunner) Validate(context.Context, string) error { return f.err }
func (f failingRunner) Match(context.Context, string, func() []searchscript.Flow) ([]bool, error) {
	return nil, f.err
}

// What a runner reports instead of a script error has a fixed text and its own
// status, on every route, and never the reason behind a failed worker.
func Test_FlowSearch_runner_failures_get_fixed_messages(t *testing.T) {
	tests := map[string]struct {
		err    error
		status int
		body   string
	}{
		"memory limit": {searchscript.ErrMemoryLimit, http.StatusBadRequest, `{"error":"search script: exceeded the memory limit and was stopped"}`},
		"time limit":   {searchscript.ErrTimeLimit, http.StatusBadRequest, `{"error":"search script: exceeded the time limit and was stopped"}`},
		"too large":    {searchscript.ErrTooLarge, http.StatusBadRequest, `{"error":"search script: the flows to search are too large, narrow the filter"}`},
		"busy":         {searchscript.ErrBusy, http.StatusTooManyRequests, `{"error":"search script: too many searches are running, try again"}`},
		"worker failed": {
			fmt.Errorf("%w: fork/exec /private/path/interseptor: no such file or directory", searchscript.ErrWorker),
			http.StatusServiceUnavailable, `{"error":"search script: the search worker failed"}`,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			// The saved search is written straight to the store: the runner
			// under test would refuse to save it.
			h, st, _ := newHub(t)
			flowID := insertSearchFlow(t, st, store.Flow{TS: time.UnixMilli(1), Method: "GET", Scheme: "https", Host: "example.com", Path: "/", Status: 200})
			if err := st.SetSetting(flowSearchesSettingKey, `[{"name":"s","scope":"anywhere","script":"def match(flow): return True"}]`); err != nil {
				t.Fatal(err)
			}
			h.SearchScripts = failingRunner{err: tc.err}
			broken := httptest.NewServer(h.Handler())
			t.Cleanup(broken.Close)

			replies := map[string]searchReply{
				"test without a flow": searchCall(t, broken, "POST", "/api/flow-searches/test", map[string]any{"name": "t", "script": `def match(flow): return True`}),
				"test against a flow": searchCall(t, broken, "POST", "/api/flow-searches/test", map[string]any{"name": "t", "script": `def match(flow): return True`, "flowId": flowID}),
				"create":              searchCall(t, broken, "POST", "/api/flow-searches", map[string]any{"name": "n", "script": `def match(flow): return True`}),
				"update":              searchCall(t, broken, "PUT", "/api/flow-searches/s", map[string]any{"name": "s", "script": `def match(flow): return True`}),
				"History":             searchCall(t, broken, "GET", "/api/flows?savedSearch=s", nil),
			}

			for route, reply := range replies {
				if reply.status != tc.status || reply.body != tc.body {
					t.Errorf("%s = %d %s, want %d %s", route, reply.status, reply.body, tc.status, tc.body)
				}
			}
		})
	}
}

// A runner that answers for the wrong number of flows must not index History
// out of range or silently drop flows.
func Test_ListFlows_saved_search_rejects_a_result_of_the_wrong_length(t *testing.T) {
	h, st, _ := newHub(t)
	insertSearchFlow(t, st, store.Flow{TS: time.UnixMilli(1), Method: "GET", Scheme: "https", Host: "example.com", Path: "/", Status: 200})
	if err := st.SetSetting(flowSearchesSettingKey, `[{"name":"s","scope":"anywhere","script":"def match(flow): return True"}]`); err != nil {
		t.Fatal(err)
	}
	h.SearchScripts = miscountingRunner{}
	server := httptest.NewServer(h.Handler())
	t.Cleanup(server.Close)

	listed := searchCall(t, server, "GET", "/api/flows?savedSearch=s", nil)
	tested := searchCall(t, server, "POST", "/api/flow-searches/test", map[string]any{"name": "t", "script": `def match(flow): return True`, "flowId": 1})

	for route, reply := range map[string]searchReply{"History": listed, "test": tested} {
		if reply.status != http.StatusServiceUnavailable || reply.body != `{"error":"search script: the search worker failed"}` {
			t.Errorf("%s = %d %s, want 503", route, reply.status, reply.body)
		}
	}
}

// miscountingRunner loads the flows and answers for two more than it was given.
type miscountingRunner struct{}

func (miscountingRunner) Validate(context.Context, string) error { return nil }
func (miscountingRunner) Match(_ context.Context, _ string, flows func() []searchscript.Flow) ([]bool, error) {
	return make([]bool, len(flows())+2), nil
}
