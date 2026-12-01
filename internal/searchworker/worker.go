package searchworker

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime/debug"
	"time"

	"github.com/Veyal/interseptor/internal/scriptworker"
	"github.com/Veyal/interseptor/internal/searchscript"
)

// Main is the worker process: it reads one request from stdin, evaluates it,
// writes one reply to stdout and returns the exit code. It touches nothing else
// (no listener, file or store) and ends the process itself, with ExitMemory or
// ExitTimeout, when the request's limits are crossed.
func Main(stdin io.Reader, stdout io.Writer) int {
	req, err := readRequest(stdin)
	if err != nil {
		return ExitProto
	}
	defer guard(req)()
	if err := writeReply(stdout, evaluate(req)); err != nil {
		return ExitProto
	}
	return ExitOK
}

// guard arms the worker's own limits. Both end the process rather than the
// script, because a single Starlark step (one large allocation, one scan of a
// large string) cannot be interrupted from inside the interpreter.
func guard(req request) (stop func()) {
	stops := []func(){}
	if req.Deadline > 0 {
		// The parent kills at the same deadline. This one is for a worker whose
		// parent died first and so can no longer kill it.
		timer := time.AfterFunc(req.Deadline, func() { os.Exit(ExitTimeout) })
		stops = append(stops, func() { timer.Stop() })
	}
	if req.MemLimit > 0 {
		// The soft limit makes the collector work before the ceiling is
		// reached, so garbage alone does not trip the watchdog. The watchdog
		// is the hard stop: this process does nothing but run the script, so
		// a process-wide reading is the script's memory.
		debug.SetMemoryLimit(int64(softLimit(req.MemLimit)))
		stops = append(stops, scriptworker.WatchMemory(context.Background(), req.MemLimit, 0, func() { os.Exit(ExitMemory) }))
	}
	return func() {
		for _, stop := range stops {
			stop()
		}
	}
}

// softLimit is the collector's target for a hard ceiling of limit bytes.
func softLimit(limit uint64) uint64 { return limit / 4 * 3 }

func evaluate(req request) reply {
	matched, err := searchscript.MatchAll(context.Background(), req.Source, req.Flows)
	if err != nil {
		var run *searchscript.RunError
		return reply{V: protocolVersion, Error: clipError(err.Error()), Run: errors.As(err, &run)}
	}
	return reply{V: protocolVersion, Matched: matched}
}
