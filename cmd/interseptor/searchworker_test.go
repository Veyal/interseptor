package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Veyal/interseptor/internal/searchscript"
)

// The test binary re-execs itself with "__searchworker", exercising the same
// init hook and the same defaults the real binary uses.
func TestSearchWorkerReexec(t *testing.T) {
	flows := func() []searchscript.Flow {
		return []searchscript.Flow{{Host: "example.com", Status: 200}, {Host: "example.com", Status: 404}}
	}

	matched, err := newSearchScripts().Match(context.Background(), `def match(flow): return flow.status == 200`, flows)

	if err != nil || !slices.Equal(matched, []bool{true, false}) {
		t.Fatalf("matched=%v err=%v, want [true false]", matched, err)
	}
}

// With the defaults the server runs with, a predicate that asks for 1.6 GB
// (200 MB per step) is stopped instead of answered.
func TestSearchWorkerReexecStopsAMemoryHog(t *testing.T) {
	hog := `def match(flow):
    held = []
    for i in range(8):
        held.append("x" * 200000000)
        for j in range(4):
            held[i].count("y")
    for j in range(200):
        held[0].count("y")
    return True`

	err := newSearchScripts().Validate(context.Background(), hog)

	if !errors.Is(err, searchscript.ErrMemoryLimit) {
		t.Fatalf("err = %v, want ErrMemoryLimit", err)
	}
}

// A Hub that is not handed a runner evaluates search scripts in-process, where
// nothing bounds their memory, so the one line that hands the server its
// worker is the whole fix. Nothing else in this package would fail without it.
func TestServerEvaluatesSearchScriptsInAWorker(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(src), "hub.SearchScripts = newSearchScripts()") {
		t.Fatal("main.go no longer wires hub.SearchScripts to the search worker")
	}
}
