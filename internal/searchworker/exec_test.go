package searchworker

import (
	"context"
	"errors"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/searchscript"
)

const okSrc = `def match(flow): return flow.status == 200`

// hogSrc asks for 1.6 GB, 200 MB per step, and then keeps it for seconds. The
// scans between allocations slow its growth to about 200 MB per 50ms, so a
// watchdog that is late by a poll or two still stops it far below 1.6 GB, and
// the scans at the end make sure it cannot finish before it is stopped.
const hogSrc = `def match(flow):
    held = []
    for i in range(8):
        held.append("x" * 200000000)
        for j in range(4):
            held[i].count("y")
    for j in range(200):
        held[0].count("y")
    return True`

// busySrc stays far inside the step limit yet runs for many seconds, because
// every step scans 20 MB. Only a wall-clock limit stops it.
const busySrc = `def match(flow):
    s = "x" * 20000000
    n = 0
    for i in range(20000):
        n += s.count("y")
    return n == 0`

func worker(mode string) *Subprocess {
	return &Subprocess{
		Path: os.Args[0], Args: []string{"-test.run=^$"},
		Env:    []string{testModeEnv + "=" + mode},
		MaxRSS: 256 << 20, Timeout: 20 * time.Second, PollInterval: 20 * time.Millisecond,
	}
}

func flowsOf(flows ...searchscript.Flow) func() []searchscript.Flow {
	return func() []searchscript.Flow { return flows }
}

// reapedState records the worker's final state. Non-nil means the process was
// waited for, so nothing is left behind.
func reapedState(w *Subprocess) **os.ProcessState {
	state := new(*os.ProcessState)
	w.reaped = func(s *os.ProcessState) { *state = s }
	return state
}

func TestSubprocess_matches_flows_in_order(t *testing.T) {
	w := worker("worker")
	state := reapedState(w)

	matched, err := w.Match(context.Background(), okSrc, flowsOf(
		searchscript.Flow{Status: 200}, searchscript.Flow{Status: 404}, searchscript.Flow{Status: 200}))

	if err != nil || !slices.Equal(matched, []bool{true, false, true}) {
		t.Fatalf("matched=%v err=%v, want [true false true]", matched, err)
	}
	if *state == nil || (*state).ExitCode() != ExitOK {
		t.Fatalf("worker state = %v, want a reaped process that exited 0", *state)
	}
	t.Logf("worker peak %d MiB resident for three small flows", peakRSS(*state)>>20)
}

func TestSubprocess_Validate_accepts_a_predicate_without_flows(t *testing.T) {
	if err := worker("worker").Validate(context.Background(), okSrc); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

// The worker must be invisible in the API: same text, and the same split
// between a rejected source and a failure on a captured flow.
func TestSubprocess_reports_script_errors_like_the_in_process_path(t *testing.T) {
	flows := flowsOf(searchscript.Flow{Host: "example.com", Status: 200})
	tests := map[string]string{
		"syntax error":                  `def match(flow) return True`,
		"missing match":                 `x = 1`,
		"match is not a function":       `match = 1`,
		"load":                          "load(\"other.star\", \"x\")\ndef match(flow): return True",
		"non-bool on the empty flow":    `def match(flow): return "yes"`,
		"non-bool on a captured flow":   `def match(flow): return True if flow.host == "" else "yes"`,
		"error on a captured flow":      "def match(flow):\n    if flow.host != \"\":\n        return 1 // 0 == 0\n    return True",
		"step limit at module level":    "x = [i for i in range(1000000000)]\ndef match(flow): return True",
		"step limit on a captured flow": "def match(flow):\n    if flow.host != \"\":\n        for i in range(1000000000): pass\n    return True",
		"oversized source":              strings.Repeat("#", 64<<10+1),
	}
	for name, src := range tests {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			_, want := searchscript.InProcess{}.Match(ctx, src, flows)
			wantValidate := searchscript.InProcess{}.Validate(ctx, src)

			_, got := worker("worker").Match(ctx, src, flows)
			gotValidate := worker("worker").Validate(ctx, src)

			if want == nil || got == nil || got.Error() != want.Error() {
				t.Fatalf("Match error\n got: %v\nwant: %v", got, want)
			}
			var gotRun, wantRun *searchscript.RunError
			if errors.As(got, &gotRun) != errors.As(want, &wantRun) {
				t.Fatalf("RunError = %v, in-process = %v (%v)", gotRun != nil, wantRun != nil, want)
			}
			if (gotValidate == nil) != (wantValidate == nil) || (wantValidate != nil && gotValidate.Error() != wantValidate.Error()) {
				t.Fatalf("Validate error\n got: %v\nwant: %v", gotValidate, wantValidate)
			}
		})
	}
}

// Flow fields are byte strings. A text encoding of the request would replace
// every byte that is not valid UTF-8 and a predicate over a binary body would
// silently stop matching.
func TestSubprocess_passes_flow_bytes_through_unchanged(t *testing.T) {
	flow := searchscript.Flow{
		Method: "GET", Scheme: "https", Host: "example.com", Port: 8443, Path: "/a?q=\xff", Status: 200, Mime: "image/jpeg",
		ReqHeaders: map[string][]string{"X-Raw": {"\xfe\xff", "second"}},
		ResHeaders: map[string][]string{"Set-Cookie": {"a=1", "b=2"}},
		ReqBody:    "\x00\x01", ResBody: "\xff\xd8\xff\x00tail",
	}
	src := `def match(flow):
    return (flow.method == "GET" and flow.scheme == "https" and flow.host == "example.com" and flow.port == 8443
        and flow.status == 200 and flow.mime == "image/jpeg"
        and list(flow.path.elem_ords())[-1] == 255
        and list(flow.req_header("x-raw").elem_ords()) == [254, 255]
        and flow.req_header_all("X-Raw")[1] == "second"
        and flow.res_header_all("Set-Cookie")[1] == "b=2"
        and list(flow.req_body.elem_ords()) == [0, 1]
        and list(flow.res_body.elem_ords())[:4] == [255, 216, 255, 0] and flow.res_body.endswith("tail"))`
	want, err := searchscript.InProcess{}.Match(context.Background(), src, flowsOf(flow))
	if err != nil || !slices.Equal(want, []bool{true}) {
		t.Fatalf("in-process baseline: matched=%v err=%v", want, err)
	}

	got, err := worker("worker").Match(context.Background(), src, flowsOf(flow))

	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("matched=%v err=%v, want %v", got, err, want)
	}
}

func TestSubprocess_does_not_inherit_the_environment(t *testing.T) {
	t.Setenv("SEARCHWORKER_CANARY", "canary-env-value")

	matched, err := worker("env").Match(context.Background(), okSrc, flowsOf(searchscript.Flow{}, searchscript.Flow{}))

	if err != nil || !slices.Equal(matched, []bool{false, true}) {
		t.Fatalf("[canary inherited, GOMEMLIMIT set] = %v err=%v, want [false true]", matched, err)
	}
}

func TestSubprocess_kills_a_memory_hog_and_the_parent_stays_small(t *testing.T) {
	sources := map[string]string{
		"while the source is checked": hogSrc,
		"on a captured flow":          strings.Replace(hogSrc, "    held = []", "    if flow.status != 200:\n        return False\n    held = []", 1),
	}
	for name, src := range sources {
		t.Run(name, func(t *testing.T) {
			w := worker("worker")
			w.MaxRSS = 64 << 20
			state := reapedState(w)
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			begin := time.Now()

			_, err := w.Match(context.Background(), src, flowsOf(searchscript.Flow{Status: 200}))

			elapsed := time.Since(begin)
			runtime.GC()
			runtime.ReadMemStats(&after)
			if !errors.Is(err, searchscript.ErrMemoryLimit) {
				t.Fatalf("err = %v, want ErrMemoryLimit", err)
			}
			if elapsed > 10*time.Second {
				t.Fatalf("returned after %v", elapsed)
			}
			if *state == nil {
				t.Fatal("the worker was not reaped")
			}
			if grew := int64(after.Sys) - int64(before.Sys); grew > 32<<20 {
				t.Fatalf("the parent grew by %d MiB while a worker was asked for 1.6 GB", grew>>20)
			}
			// The ceiling is enforced by a 10ms poll, so a worker can pass it
			// by what it maps and touches in one interval. That overshoot must
			// stay a small fraction of the 1.6 GB the script asked for.
			// (The race detector's shadow memory is resident but is not the
			// script's, so the measurement means nothing in a race build.)
			if peak := peakRSS(*state); !raceEnabled && peak > 800<<20 {
				t.Fatalf("worker peaked at %d MiB resident under a 64 MiB ceiling", peak>>20)
			}
			t.Logf("killed after %v, exit code %d, worker peak %d MiB resident, parent grew %d KiB",
				elapsed, (*state).ExitCode(), peakRSS(*state)>>20, (int64(after.Sys)-int64(before.Sys))>>10)
		})
	}
	if matched, err := worker("worker").Match(context.Background(), okSrc, flowsOf(searchscript.Flow{Status: 200})); err != nil || !matched[0] {
		t.Fatalf("follow-up search failed: %v %v", matched, err)
	}
}

// The largest single allocation Starlark permits is 1 GiB, in one step. The
// worker cannot interrupt the step, so it ends itself while the step runs.
func TestSubprocess_stops_the_largest_single_step_allocation(t *testing.T) {
	w := &Subprocess{Path: os.Args[0], Args: []string{"-test.run=^$"}, Env: []string{testModeEnv + "=worker"}} // server defaults
	state := reapedState(w)
	begin := time.Now()

	err := w.Validate(context.Background(), "def match(flow):\n    return len(\"x\" * 1000000000) > 0")

	if !errors.Is(err, searchscript.ErrMemoryLimit) {
		t.Fatalf("err = %v, want ErrMemoryLimit", err)
	}
	if elapsed := time.Since(begin); elapsed > 10*time.Second {
		t.Fatalf("returned after %v", elapsed)
	}
	t.Logf("stopped after %v, worker peak %d MiB resident under the default ceiling", time.Since(begin), peakRSS(*state)>>20)
}

// The ceiling must not get in the way of the largest search the control plane
// sends: 64 flows carrying 8 MiB of bodies, and a predicate that copies each
// body it looks at.
func TestSubprocess_default_ceiling_fits_the_largest_search(t *testing.T) {
	body := strings.Repeat("a", 64<<10-6) + "needle"
	flows := make([]searchscript.Flow, 64)
	for i := range flows {
		flows[i] = searchscript.Flow{
			Method: "POST", Scheme: "https", Host: "example.com", Path: "/upload", Status: 200,
			ReqHeaders: map[string][]string{"Content-Type": {"text/plain"}}, ReqBody: body, ResBody: body,
		}
	}
	w := &Subprocess{Path: os.Args[0], Args: []string{"-test.run=^$"}, Env: []string{testModeEnv + "=worker"}} // server defaults
	state := reapedState(w)
	begin := time.Now()

	matched, err := w.Match(context.Background(),
		`def match(flow): return "NEEDLE" in flow.req_body.upper() and "NEEDLE" in flow.res_body.upper()`, flowsOf(flows...))

	if err != nil || len(matched) != len(flows) || slices.Contains(matched, false) {
		t.Fatalf("matched=%v err=%v, want %d matches", matched, err, len(flows))
	}
	t.Logf("%d flows, %d MiB of bodies: %v, worker peak %d MiB resident (ceiling %d MiB)",
		len(flows), len(flows)*2*len(body)>>20, time.Since(begin), peakRSS(*state)>>20, defaultMaxRSS>>20)
}

// A worker that polices nothing itself (or cannot: see ProcessRSS on Windows)
// is still stopped by the parent's resident-memory poll.
func TestSubprocess_parent_poll_stops_a_worker_with_no_watchdog(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("resident memory of another process is not read on Windows")
	}
	w := worker("hog")
	w.MaxRSS = 64 << 20
	state := reapedState(w)
	begin := time.Now()

	err := w.Validate(context.Background(), okSrc)

	if !errors.Is(err, searchscript.ErrMemoryLimit) {
		t.Fatalf("err = %v, want ErrMemoryLimit", err)
	}
	if elapsed := time.Since(begin); elapsed > 10*time.Second {
		t.Fatalf("returned after %v", elapsed)
	}
	if *state == nil {
		t.Fatal("the worker was not reaped")
	}
}

func TestSubprocess_kills_a_worker_at_the_deadline(t *testing.T) {
	tests := map[string]struct {
		mode string
		src  string
	}{
		"a worker that never answers":                {mode: "sleep", src: okSrc},
		"a script the step limit does not stop soon": {mode: "worker", src: busySrc},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			w := worker(tc.mode)
			w.Timeout, w.MaxRSS = 300*time.Millisecond, 1<<30
			state := reapedState(w)
			begin := time.Now()

			err := w.Validate(context.Background(), tc.src)

			if !errors.Is(err, searchscript.ErrTimeLimit) {
				t.Fatalf("err = %v, want ErrTimeLimit", err)
			}
			if elapsed := time.Since(begin); elapsed > 5*time.Second {
				t.Fatalf("returned after %v", elapsed)
			}
			if *state == nil {
				t.Fatal("the worker was not reaped")
			}
		})
	}
}

func TestSubprocess_kills_the_worker_when_the_request_is_cancelled(t *testing.T) {
	w := worker("sleep")
	state := reapedState(w)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	begin := time.Now()

	err := w.Validate(ctx, okSrc)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(begin); elapsed > 5*time.Second {
		t.Fatalf("returned after %v", elapsed)
	}
	if *state == nil {
		t.Fatal("the worker was not reaped")
	}
}

func TestSubprocess_turns_a_broken_worker_into_an_error(t *testing.T) {
	for _, mode := range []string{"garbage", "oversized", "crash", "wrong-count"} {
		t.Run(mode, func(t *testing.T) {
			w := worker(mode)
			state := reapedState(w)
			begin := time.Now()

			matched, err := w.Match(context.Background(), okSrc, flowsOf(searchscript.Flow{}, searchscript.Flow{}))

			if !errors.Is(err, searchscript.ErrWorker) || matched != nil {
				t.Fatalf("matched=%v err=%v, want ErrWorker", matched, err)
			}
			if elapsed := time.Since(begin); elapsed > 5*time.Second {
				t.Fatalf("returned after %v", elapsed)
			}
			if *state == nil {
				t.Fatal("the worker was not reaped")
			}
		})
	}
	t.Run("missing binary", func(t *testing.T) {
		w := &Subprocess{Path: "/nonexistent/searchworker"}
		if err := w.Validate(context.Background(), okSrc); !errors.Is(err, searchscript.ErrWorker) {
			t.Fatalf("err = %v, want ErrWorker", err)
		}
	})
}

// A request that cannot get a worker waits holding nothing: its flows are only
// loaded once a slot is free.
func TestSubprocess_queues_behind_the_concurrency_limit_without_loading_flows(t *testing.T) {
	w := worker("worker")
	w.MaxConcurrent, w.QueueTimeout = 1, 300*time.Millisecond
	holding, release := make(chan struct{}), make(chan struct{})
	first := make(chan error, 1)
	go func() {
		_, err := w.Match(context.Background(), okSrc, func() []searchscript.Flow {
			close(holding)
			<-release
			return []searchscript.Flow{{}}
		})
		first <- err
	}()
	<-holding
	loaded := false

	_, err := w.Match(context.Background(), okSrc, func() []searchscript.Flow { loaded = true; return nil })

	if !errors.Is(err, searchscript.ErrBusy) || loaded {
		t.Fatalf("err=%v loaded=%v, want ErrBusy and no flows loaded", err, loaded)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("the search holding the slot failed: %v", err)
	}
	if _, err := w.Match(context.Background(), okSrc, flowsOf(searchscript.Flow{})); err != nil {
		t.Fatalf("the slot was not released: %v", err)
	}
}

func TestSubprocess_refuses_flows_beyond_the_wire_bound_before_spawning(t *testing.T) {
	w := &Subprocess{Path: "/nonexistent/searchworker"} // spawning would be searchscript.ErrWorker

	_, err := w.Match(context.Background(), okSrc, flowsOf(searchscript.Flow{ResBody: strings.Repeat("x", maxPayloadBytes+1)}))

	if !errors.Is(err, searchscript.ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}
