package searchscript

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Documents the risk internal/searchworker exists for: steps and source size
// are bounded, memory is not. One Starlark step allocates 64 MiB here and the
// in-process path accepts it (the library allows up to 1 GiB per repeat), so a
// handful of such steps is gigabytes inside whichever process runs the script.
// Kept at 64 MiB so the test is harmless on any machine.
func TestInProcess_has_no_memory_bound(t *testing.T) {
	const size = 64 << 20
	src := "def match(flow):\n    return len(\"x\" * (64 << 20)) == (64 << 20)\n"

	matched, err := InProcess{}.Match(context.Background(), src, func() []Flow { return []Flow{{}} })

	if err != nil || !slices.Equal(matched, []bool{true}) {
		t.Fatalf("a %d MiB allocation in one step: matched=%v err=%v; the in-process path was expected to allow it", size>>20, matched, err)
	}
}

func TestMatchAll_returns_one_result_per_flow_in_order(t *testing.T) {
	src := `def match(flow): return flow.status == 200`

	matched, err := MatchAll(context.Background(), src, []Flow{{Status: 200}, {Status: 404}, {Status: 200}})

	if err != nil || !slices.Equal(matched, []bool{true, false, true}) {
		t.Fatalf("matched=%v err=%v, want [true false true]", matched, err)
	}
}

// A rejected source and a failure on a captured flow are told apart: only the
// second can carry flow data in its text, so callers mask only that one.
func TestMatchAll_marks_only_failures_on_a_flow_as_RunError(t *testing.T) {
	flows := []Flow{{Host: "example.com"}}
	tests := []struct {
		name    string
		src     string
		wantRun bool
	}{
		{name: "missing match", src: `x = 1`},
		{name: "non-bool on the empty flow", src: `def match(flow): return "yes"`},
		{name: "non-bool on a real flow", src: `def match(flow): return True if flow.host == "" else "yes"`, wantRun: true},
		{name: "fail on a real flow", src: "def match(flow):\n    if flow.host != \"\":\n        fail(flow.host)\n    return True", wantRun: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := MatchAll(context.Background(), tc.src, flows)

			if err == nil {
				t.Fatal("error = nil, want a script error")
			}
			var run *RunError
			if got := errors.As(err, &run); got != tc.wantRun {
				t.Fatalf("RunError = %v, want %v (%v)", got, tc.wantRun, err)
			}
			if !strings.HasPrefix(err.Error(), "search script: ") {
				t.Fatalf("error %q lost the search script prefix", err)
			}
		})
	}
}

// Crossing a process boundary must not change the text a caller sees.
func TestMatchAll_RunError_text_is_the_MatchContext_error(t *testing.T) {
	src := "def match(flow):\n    if flow.host != \"\":\n        return 1 // 0\n    return True"
	flow := Flow{Host: "example.com"}
	script, err := Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	_, want := script.Match(flow)

	_, got := MatchAll(context.Background(), src, []Flow{flow})

	if want == nil || got == nil || got.Error() != want.Error() {
		t.Fatalf("MatchAll error = %v, want the MatchContext text %v", got, want)
	}
}

func TestMatchAll_stops_when_context_is_already_cancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := MatchAll(ctx, `def match(flow): return True`, []Flow{{}})

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestInProcess_Validate_reports_the_compile_error(t *testing.T) {
	_, want := Compile(`x = 1`)

	got := InProcess{}.Validate(context.Background(), `x = 1`)

	if got == nil || got.Error() != want.Error() {
		t.Fatalf("Validate = %v, want %v", got, want)
	}
	if err := (InProcess{}).Validate(context.Background(), `def match(flow): return True`); err != nil {
		t.Fatalf("valid source rejected: %v", err)
	}
}

func TestInProcess_Match_does_not_load_flows_for_a_rejected_source(t *testing.T) {
	loaded := false

	_, err := InProcess{}.Match(context.Background(), `x = 1`, func() []Flow { loaded = true; return nil })

	if err == nil || loaded {
		t.Fatalf("err=%v loaded=%v, want an error and no flows loaded", err, loaded)
	}
}
