package searchworker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Veyal/interseptor/internal/scriptworker"
	"github.com/Veyal/interseptor/internal/searchscript"
)

const (
	// defaultMaxRSS is the memory ceiling of one worker. A search needs the
	// flows it was handed (at most maxPayloadBytes, 16 MiB, plus one more flow
	// while it is being decoded), the runtime of this binary (about 20 MiB
	// resident) and the predicate's own working memory, which for a predicate
	// over 64 KiB bodies is small. 128 MiB leaves most of the ceiling to the
	// predicate and is a quarter of what a collection script may use.
	defaultMaxRSS = 128 << 20
	// defaultTimeout is the wall-clock limit of one search. The step limit
	// does not bound time (one step may scan megabytes), so this is the only
	// bound on a worker's CPU. A search of 64 flows takes tens of
	// milliseconds including the spawn; 5s is the default of a collection
	// script and leaves two orders of magnitude of room.
	defaultTimeout = 5 * time.Second
	// defaultMaxConcurrent bounds how many workers exist at once, and so the
	// memory and the cores searches can take together: two ceilings, two cores.
	defaultMaxConcurrent = 2
	defaultPollInterval  = 100 * time.Millisecond
)

// Subprocess evaluates each search in a freshly spawned worker process and
// stops that process on a memory breach, at the deadline, when the caller goes
// away or when it answers with something that is not a reply. Every failure is
// returned as an error; it does not panic and does not outlive its deadline.
// Use it by pointer: it carries the slots shared by all searches.
type Subprocess struct {
	// Path and Args start the worker. Default: the running binary with
	// "__searchworker".
	Path string
	Args []string
	// Env is the worker's whole environment. Nothing is inherited from this
	// process, so its secrets never reach a script; GOMEMLIMIT is added.
	Env []string
	// MaxRSS is the memory ceiling of one worker in bytes (default 128 MiB).
	MaxRSS uint64
	// Timeout is the wall-clock limit of one search (default 5s).
	Timeout time.Duration
	// QueueTimeout is how long a search may wait for a free worker before it
	// fails with ErrBusy (default: Timeout).
	QueueTimeout time.Duration
	// MaxConcurrent is how many workers may run at once (default 2).
	MaxConcurrent int
	// PollInterval is the resident-memory poll period (default 100ms).
	PollInterval time.Duration

	once  sync.Once
	slots chan struct{}
	// reaped, when set, receives the final state of each worker. Test hook.
	reaped func(*os.ProcessState)
}

// Validate reports why src is not a usable predicate, or nil.
func (s *Subprocess) Validate(ctx context.Context, src string) error {
	_, err := s.run(ctx, src, nil)
	return err
}

// Match validates src and evaluates it against flows(), returning one result
// per flow in order. flows is called at most once and only when a worker slot
// is held, so searches waiting for a slot hold no flow data.
func (s *Subprocess) Match(ctx context.Context, src string, flows func() []searchscript.Flow) ([]bool, error) {
	return s.run(ctx, src, flows)
}

func (s *Subprocess) run(ctx context.Context, src string, load func() []searchscript.Flow) ([]bool, error) {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	wait := s.QueueTimeout
	if wait <= 0 {
		wait = timeout
	}
	release, err := s.acquire(ctx, wait)
	if err != nil {
		return nil, err
	}
	defer release()
	var flows []searchscript.Flow
	if load != nil {
		flows = load()
	}
	if len(flows) > maxFlows || payloadSize(src, flows) > maxPayloadBytes {
		return nil, searchscript.ErrTooLarge
	}
	maxRSS := s.MaxRSS
	if maxRSS == 0 {
		maxRSS = defaultMaxRSS
	}
	return s.spawn(ctx, request{V: protocolVersion, Source: src, Flows: flows, MemLimit: maxRSS, Deadline: timeout})
}

// acquire takes a worker slot, waiting at most wait for one.
func (s *Subprocess) acquire(ctx context.Context, wait time.Duration) (release func(), err error) {
	s.once.Do(func() {
		n := s.MaxConcurrent
		if n <= 0 {
			n = defaultMaxConcurrent
		}
		s.slots = make(chan struct{}, n)
	})
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case s.slots <- struct{}{}:
		return func() { <-s.slots }, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-timer.C:
		return nil, searchscript.ErrBusy
	}
}

func (s *Subprocess) command() (string, []string, error) {
	if s.Path != "" {
		return s.Path, s.Args, nil
	}
	path, err := os.Executable()
	if err != nil {
		return "", nil, err
	}
	if s.Args != nil {
		return path, s.Args, nil
	}
	return path, []string{"__searchworker"}, nil
}

// spawn runs one worker for req. Whatever stops the worker early cancels
// runCtx with the reason, and the command is bound to runCtx, so there is one
// kill path and the reason is what the caller gets.
func (s *Subprocess) spawn(ctx context.Context, req request) ([]bool, error) {
	path, args, err := s.command()
	if err != nil {
		return nil, workerFailed(err)
	}
	runCtx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	runCtx, cancelDeadline := context.WithTimeoutCause(runCtx, req.Deadline, searchscript.ErrTimeLimit)
	defer cancelDeadline()

	cmd := exec.CommandContext(runCtx, path, args...)
	cmd.Env = append(slices.Clone(s.Env), "GOMEMLIMIT="+strconv.FormatUint(softLimit(req.MemLimit), 10))
	cmd.WaitDelay = time.Second // do not wait on pipes a dead worker left open
	out := &replyBuffer{tooLarge: func() { stop(workerFailed(errReplyTooLarge)) }}
	cmd.Stdout = out
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, workerFailed(err)
	}
	if err := cmd.Start(); err != nil {
		return nil, workerFailed(err)
	}

	// The request is handed over from its own goroutine: a worker that never
	// reads stdin would otherwise block this one inside the write, where the
	// deadline could not reach it. Killing the worker closes the pipe and
	// unblocks the write.
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_ = writeRequest(stdin, req)
		_ = stdin.Close()
	}()
	go s.watchRSS(runCtx, cmd.Process.Pid, req.MemLimit, stop)

	waitErr := cmd.Wait()
	cause := context.Cause(runCtx) // nil unless the worker was stopped from here
	stop(nil)
	<-sent
	if s.reaped != nil {
		s.reaped(cmd.ProcessState)
	}
	if err := failure(cause, cmd.ProcessState.ExitCode(), waitErr); err != nil {
		return nil, err
	}
	return decodeReply(out.buf.Bytes(), len(req.Flows))
}

// failure names why a reaped worker has no usable reply, or returns nil. cause
// is why this side stopped it, if it did; otherwise the exit code says whether
// the worker stopped itself.
func failure(cause error, exitCode int, waitErr error) error {
	switch {
	case cause != nil:
		return cause
	case exitCode == ExitMemory:
		return searchscript.ErrMemoryLimit
	case exitCode == ExitTimeout:
		return searchscript.ErrTimeLimit
	case waitErr != nil:
		return workerFailed(waitErr)
	}
	return nil
}

// workerFailed is searchscript.ErrWorker with the reason attached. The reason
// is for the operator's log: it can name local paths, so a caller answering an
// untrusted client shows ErrWorker's own text instead.
func workerFailed(reason error) error {
	return fmt.Errorf("%w: %v", searchscript.ErrWorker, reason)
}

// watchRSS stops a worker whose resident memory passes limit. It is the second
// line of defence: the worker polices its own heap ten times as often (see
// guard), but a worker that is stuck, or is not the worker at all, does not.
// ProcessRSS cannot read another process on Windows and returns 0 there, so on
// Windows the worker's own watchdog and the deadline are the guard.
func (s *Subprocess) watchRSS(ctx context.Context, pid int, limit uint64, stop context.CancelCauseFunc) {
	every := s.PollInterval
	if every <= 0 {
		every = defaultPollInterval
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if scriptworker.ProcessRSS(pid) > limit {
				stop(searchscript.ErrMemoryLimit)
				return
			}
		}
	}
}

var errReplyTooLarge = errors.New("searchworker: reply too large")

// replyBuffer collects the worker's stdout up to maxReplyBytes. A worker that
// says more is not answering a search, so it is stopped instead of drained.
type replyBuffer struct {
	buf      bytes.Buffer
	tooLarge func()
}

func (b *replyBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > maxReplyBytes {
		b.tooLarge()
		return 0, errReplyTooLarge
	}
	return b.buf.Write(p)
}
