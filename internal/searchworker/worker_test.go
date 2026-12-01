package searchworker

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/searchscript"
)

// lyingInput announces one 512 MiB gob message and then never ends. It records
// how much of it was read.
type lyingInput struct {
	prefix []byte
	n      int
}

func newLyingInput() *lyingInput {
	return &lyingInput{prefix: []byte{0xFC, 0x20, 0x00, 0x00, 0x00}} // gob length prefix: 1<<29
}

func (in *lyingInput) Read(p []byte) (int, error) {
	clear(p)
	n := len(p)
	if len(in.prefix) > 0 {
		n = copy(p, in.prefix)
		in.prefix = in.prefix[n:]
	}
	in.n += n
	return n, nil
}

func TestMain_rejects_what_is_not_a_request(t *testing.T) {
	var out bytes.Buffer

	code := Main(strings.NewReader("not a request"), &out)

	if code != ExitProto || out.Len() != 0 {
		t.Fatalf("exit %d, wrote %q; want exit %d and no reply", code, out.String(), ExitProto)
	}
}

func TestMain_reads_a_bounded_amount_of_input(t *testing.T) {
	in := newLyingInput()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	code := Main(in, &bytes.Buffer{})

	runtime.ReadMemStats(&after)
	if code != ExitProto {
		t.Fatalf("exit %d, want %d", code, ExitProto)
	}
	if in.n < maxRequestBytes/2 || in.n > maxRequestBytes+64<<10 {
		t.Fatalf("read %d bytes of an endless input, want it to stop at the bound of %d", in.n, maxRequestBytes)
	}
	if grew := int64(after.Sys) - int64(before.Sys); grew > 128<<20 {
		t.Fatalf("an announced length of 512 MiB made the worker map %d MiB", grew>>20)
	}
}

func TestMain_refuses_another_protocol_version(t *testing.T) {
	var in bytes.Buffer
	if err := writeRequest(&in, request{V: protocolVersion + 1, Source: okSrc}); err != nil {
		t.Fatal(err)
	}

	if code := Main(&in, &bytes.Buffer{}); code != ExitProto {
		t.Fatalf("exit %d, want %d", code, ExitProto)
	}
}

func TestMain_answers_one_request(t *testing.T) {
	var in, out bytes.Buffer
	req := request{V: protocolVersion, Source: okSrc, Flows: []searchscript.Flow{{Status: 200}, {Status: 500}}}
	if err := writeRequest(&in, req); err != nil {
		t.Fatal(err)
	}

	code := Main(&in, &out)

	if code != ExitOK || strings.TrimSpace(out.String()) != `{"v":1,"matched":[true,false]}` {
		t.Fatalf("exit %d, reply %q", code, out.String())
	}
}

// A script chooses its own error text; the reply must stay small whatever it is.
func TestEvaluate_clips_a_long_script_error(t *testing.T) {
	rep := evaluate(request{V: protocolVersion, Source: "fail(\"x\" * 1000000)\ndef match(flow): return True"})

	if rep.Error == "" || len(rep.Error) > maxErrorBytes+16 || rep.Run {
		t.Fatalf("error of %d bytes (run=%v), want a clipped source error", len(rep.Error), rep.Run)
	}
	var out bytes.Buffer
	if err := writeReply(&out, rep); err != nil || out.Len() > maxReplyBytes {
		t.Fatalf("reply of %d bytes (err %v), bound is %d", out.Len(), err, maxReplyBytes)
	}
}

// The worst case for the reply bound: every byte of the clipped text is one
// the encoding has to escape.
func TestEvaluate_clipped_error_fits_the_reply_bound_when_every_byte_is_escaped(t *testing.T) {
	for name, char := range map[string]string{"invalid UTF-8": `\xff`, "control characters": `\x01`} {
		rep := evaluate(request{V: protocolVersion, Source: `fail("` + char + `" * 1000000)` + "\ndef match(flow): return True"})
		var out bytes.Buffer
		if err := writeReply(&out, rep); err != nil || out.Len() > maxReplyBytes {
			t.Fatalf("%s: reply of %d bytes (err %v), bound is %d", name, out.Len(), err, maxReplyBytes)
		}
		if _, err := decodeReply(out.Bytes(), 0); err == nil || errors.Is(err, searchscript.ErrWorker) {
			t.Fatalf("%s: decoded as %v, want the script's error", name, err)
		}
	}
}

func TestDecodeReply_rejects_malformed_answers(t *testing.T) {
	for name, raw := range map[string]string{
		"empty":         ``,
		"not json":      `matched`,
		"wrong version": `{"v":2,"matched":[true]}`,
		"wrong count":   `{"v":1,"matched":[true,false]}`,
		"trailing data": `{"v":1,"matched":[true]}{"v":1}`,
	} {
		if matched, err := decodeReply([]byte(raw), 1); !errors.Is(err, searchscript.ErrWorker) || matched != nil {
			t.Errorf("%s: matched=%v err=%v, want ErrWorker", name, matched, err)
		}
	}
}

// The worker ends itself when its deadline passes, so a worker whose parent
// died (and can no longer kill it) does not keep a CPU busy.
func TestWorker_stops_itself_at_its_deadline(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = []string{testModeEnv + "=worker"}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	backstop := time.AfterFunc(20*time.Second, func() { _ = cmd.Process.Kill() })
	defer backstop.Stop()
	begin := time.Now()
	if err := writeRequest(stdin, request{V: protocolVersion, Source: busySrc, Deadline: 200 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	_ = stdin.Close()

	_ = cmd.Wait()

	if code := cmd.ProcessState.ExitCode(); code != ExitTimeout {
		t.Fatalf("exit code %d after %v, want %d", code, time.Since(begin), ExitTimeout)
	}
	if elapsed := time.Since(begin); elapsed > 5*time.Second {
		t.Fatalf("stopped after %v", elapsed)
	}
}
