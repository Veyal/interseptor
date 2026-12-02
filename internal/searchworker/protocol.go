// Package searchworker runs saved-search predicates out of process.
//
// A search predicate is Starlark from a caller that is not trusted: the
// flow-search routes are open to external agents. internal/searchscript bounds
// a predicate's steps and its source size but not its memory, and one step can
// allocate up to 1 GiB. So the parent re-execs the interseptor binary as
// `interseptor __searchworker`, one short-lived child per search, hands it the
// source and the candidate flows on stdin and reads one small reply from
// stdout. The child opens no listener, file or store and inherits no
// environment variable. It is stopped when it outgrows its memory ceiling or
// its deadline, and only that child dies: the process that forwards traffic and
// holds the CA key is never the one running the script.
//
// Subprocess is the parent side and Main the child side.
// searchscript.InProcess offers the same two operations without isolation.
package searchworker

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"

	"github.com/Veyal/interseptor/internal/searchscript"
)

const protocolVersion = 1

// Exit codes of the worker process.
const (
	ExitOK      = 0
	ExitMemory  = 87 // stopped itself after crossing the memory ceiling
	ExitProto   = 88 // unreadable request or unwritable reply
	ExitTimeout = 89 // stopped itself at its deadline
)

// Bounds on what crosses the pipe, enforced by whichever side reads.
const (
	// maxFlows and maxPayloadBytes bound one search: the source plus every
	// string of every flow. The control plane sends at most 64 flows carrying
	// 8 MiB of bodies; the rest of the allowance is for headers and paths,
	// which the store does not cap.
	maxFlows        = 1024
	maxPayloadBytes = 16 << 20
	// maxRequestBytes is what the worker will read: the payload plus the
	// encoding around it (payloadSize already counts a margin per string).
	maxRequestBytes = maxPayloadBytes + 1<<20
	// maxErrorBytes clips a script's error text, which the script chooses.
	maxErrorBytes = 4 << 10
	// maxReplyBytes is what the parent will read: one boolean per flow or one
	// clipped error, with room to spare.
	maxReplyBytes = 64 << 10
)

// request is one search: validate Source, then match it against Flows.
type request struct {
	V      int
	Source string
	Flows  []searchscript.Flow
	// MemLimit is the ceiling in bytes the worker enforces on itself and
	// Deadline how long it may live once it has the request; 0 means none.
	MemLimit uint64
	Deadline time.Duration
}

// requestHead precedes the flows on the wire. Each flow follows as its own
// value so neither side ever holds a second copy of all of them at once.
type requestHead struct {
	V        int
	Source   string
	Flows    int
	MemLimit uint64
	Deadline time.Duration
}

// The request is gob, not JSON: flow fields are byte strings (a body can be
// binary) and JSON would replace every byte that is not valid UTF-8.
func writeRequest(w io.Writer, req request) error {
	enc := gob.NewEncoder(w)
	head := requestHead{V: req.V, Source: req.Source, Flows: len(req.Flows), MemLimit: req.MemLimit, Deadline: req.Deadline}
	if err := enc.Encode(head); err != nil {
		return err
	}
	for i := range req.Flows {
		if err := enc.Encode(&req.Flows[i]); err != nil {
			return err
		}
	}
	return nil
}

// readRequest reads at most maxRequestBytes. The request is written by the
// parent, which is trusted; the bound keeps a confused parent from filling the
// worker before its watchdog is armed.
func readRequest(r io.Reader) (request, error) {
	dec := gob.NewDecoder(io.LimitReader(r, maxRequestBytes))
	var head requestHead
	if err := dec.Decode(&head); err != nil {
		return request{}, fmt.Errorf("searchworker: read request: %w", err)
	}
	if head.V != protocolVersion {
		return request{}, fmt.Errorf("searchworker: protocol version %d unsupported", head.V)
	}
	if head.Flows < 0 || head.Flows > maxFlows {
		return request{}, fmt.Errorf("searchworker: %d flows in one request", head.Flows)
	}
	req := request{V: head.V, Source: head.Source, MemLimit: head.MemLimit, Deadline: head.Deadline}
	req.Flows = make([]searchscript.Flow, head.Flows)
	for i := range req.Flows {
		if err := dec.Decode(&req.Flows[i]); err != nil {
			return request{}, fmt.Errorf("searchworker: read flow %d: %w", i, err)
		}
	}
	return req, nil
}

// payloadSize is an upper estimate of a request on the wire: every string plus
// a margin for its framing.
func payloadSize(src string, flows []searchscript.Flow) int {
	const perString = 16
	size := len(src) + perString
	for i := range flows {
		f := &flows[i]
		size += len(f.Method) + len(f.Scheme) + len(f.Host) + len(f.Path) + len(f.Mime) + len(f.ReqBody) + len(f.ResBody) + 16*perString
		size += headersSize(f.ReqHeaders, perString) + headersSize(f.ResHeaders, perString)
	}
	return size
}

func headersSize(headers map[string][]string, perString int) int {
	size := 0
	for name, values := range headers {
		size += len(name) + perString
		for _, value := range values {
			size += len(value) + perString
		}
	}
	return size
}

// reply is the worker's whole answer: one result per flow, or the script's
// error. Run says the error was raised on a captured flow rather than by the
// source alone (see searchscript.RunError).
type reply struct {
	V       int    `json:"v"`
	Matched []bool `json:"matched,omitempty"`
	Error   string `json:"error,omitempty"`
	Run     bool   `json:"run,omitempty"`
}

func writeReply(w io.Writer, rep reply) error {
	return json.NewEncoder(w).Encode(rep)
}

// decodeReply turns the worker's output into the result for a request of flows
// flows. The output is treated as hostile: anything that is not exactly one
// well-formed reply to that request is searchscript.ErrWorker.
func decodeReply(raw []byte, flows int) ([]bool, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rep reply
	if err := dec.Decode(&rep); err != nil || rep.V != protocolVersion {
		return nil, searchscript.ErrWorker
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, searchscript.ErrWorker
	}
	if rep.Error != "" {
		err := errors.New(rep.Error)
		if rep.Run {
			return nil, &searchscript.RunError{Err: err}
		}
		return nil, err
	}
	if len(rep.Matched) != flows {
		return nil, searchscript.ErrWorker
	}
	if rep.Matched == nil {
		rep.Matched = []bool{}
	}
	return rep.Matched, nil
}

// clipError bounds an error text chosen by the script, cutting on a character
// boundary. Every byte left can grow sixfold when the reply is encoded, which
// still fits maxReplyBytes.
func clipError(msg string) string {
	if len(msg) <= maxErrorBytes {
		return msg
	}
	cut := maxErrorBytes
	for cut > 0 && !utf8.RuneStart(msg[cut]) {
		cut--
	}
	return msg[:cut] + "… (truncated)"
}
