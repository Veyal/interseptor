package searchscript

import (
	"context"
	"errors"
)

// What a runner that isolates predicates reports instead of a script error.
// Each is a fixed message with no script and no flow content, so it is safe to
// show to any caller.
var (
	// ErrMemoryLimit: the predicate outgrew its memory ceiling and was stopped.
	ErrMemoryLimit = errors.New("search script: exceeded the memory limit and was stopped")
	// ErrTimeLimit: the predicate outlived its deadline and was stopped.
	ErrTimeLimit = errors.New("search script: exceeded the time limit and was stopped")
	// ErrTooLarge: the flows to search do not fit in one evaluation.
	ErrTooLarge = errors.New("search script: the flows to search are too large, narrow the filter")
	// ErrBusy: no evaluation slot came free in time. Not the script's fault.
	ErrBusy = errors.New("search script: too many searches are running, try again")
	// ErrWorker: the runner itself failed. Not known to be the script's fault.
	ErrWorker = errors.New("search script: the search worker failed")
)

// RunError marks a failure raised while a predicate evaluated a captured flow,
// as opposed to a source that was rejected before any captured flow was seen.
// Its text is the script's own error and can therefore repeat flow data (a
// script may pass anything to fail()), so a caller that must not echo flow
// content checks for it with errors.As and shows a fixed message instead.
type RunError struct{ Err error }

func (e *RunError) Error() string { return e.Err.Error() }
func (e *RunError) Unwrap() error { return e.Err }

// MatchAll compiles src once and evaluates it against every flow in order. A
// rejected source is returned as is; a failure on a flow is a *RunError.
func MatchAll(ctx context.Context, src string, flows []Flow) ([]bool, error) {
	script, err := Compile(src)
	if err != nil {
		return nil, err
	}
	return script.matchAll(ctx, flows)
}

func (s *Script) matchAll(ctx context.Context, flows []Flow) ([]bool, error) {
	matched := make([]bool, 0, len(flows))
	for _, flow := range flows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ok, err := s.MatchContext(ctx, flow)
		if err != nil {
			return nil, &RunError{Err: err}
		}
		matched = append(matched, ok)
	}
	return matched, nil
}

// InProcess evaluates predicates in the calling process. Steps and source size
// are bounded but memory is not (one step can allocate up to 1 GiB), so it is
// for tests and trusted callers only; internal/searchworker runs the same
// operations in a child process that is killed when it grows too large.
type InProcess struct{}

// Validate reports why src is not a usable predicate, or nil.
func (InProcess) Validate(_ context.Context, src string) error {
	_, err := Compile(src)
	return err
}

// Match is MatchAll over flows(), which is called only for a source that
// compiled.
func (InProcess) Match(ctx context.Context, src string, flows func() []Flow) ([]bool, error) {
	script, err := Compile(src)
	if err != nil {
		return nil, err
	}
	return script.matchAll(ctx, flows())
}
