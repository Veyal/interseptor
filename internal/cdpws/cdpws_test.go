package cdpws

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// The tests here spin a real net/http server, hijack the connection and speak
// the server half of RFC 6455 themselves. That is the only way to assert what a
// WebSocket client actually put on the wire — the masking bit, the handshake
// headers, the pong answering a ping — without a mock that could encode the
// same misunderstanding as the code under test.

// clientFrame is one frame the client sent, as the server saw it.
type clientFrame struct {
	fin     bool
	opcode  byte
	masked  bool
	payload []byte
}

// wsTestServer is the server half of the exchange: it completes the upgrade and
// keeps the hijacked connection for frame-level reads and writes.
type wsTestServer struct {
	t     *testing.T
	srv   *httptest.Server
	ready chan struct{}

	mu     sync.Mutex
	conn   net.Conn
	reader *bufio.Reader
	writer *bufio.Writer
	req    *http.Request
	key    string
}

func newWSTestServer(t *testing.T) *wsTestServer {
	t.Helper()
	s := &wsTestServer{t: t, ready: make(chan struct{})}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handleUpgrade))
	t.Cleanup(func() {
		s.close()
		s.srv.Close()
	})
	return s
}

// wsURL is the endpoint the client dials.
func (s *wsTestServer) wsURL() string {
	return "ws" + strings.TrimPrefix(s.srv.URL, "http") + "/devtools/browser/test"
}

// httpURL is the same endpoint expressed as an http URL, which Dial also takes.
func (s *wsTestServer) httpURL() string {
	return s.srv.URL + "/devtools/browser/test"
}

func (s *wsTestServer) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\n\r\n", acceptKey(key))
	if err := brw.Flush(); err != nil {
		conn.Close()
		return
	}
	s.mu.Lock()
	s.conn, s.reader, s.writer = conn, brw.Reader, brw.Writer
	s.req, s.key = r.Clone(context.Background()), key
	s.mu.Unlock()
	close(s.ready)
}

func (s *wsTestServer) close() {
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (s *wsTestServer) waitReady() {
	s.t.Helper()
	select {
	case <-s.ready:
	case <-time.After(5 * time.Second):
		s.t.Fatal("client never completed the handshake")
	}
}

func (s *wsTestServer) request() *http.Request {
	s.waitReady()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.req
}

// writeFrame sends one unmasked server frame; fin=false marks a fragment.
func (s *wsTestServer) writeFrame(fin bool, opcode byte, payload []byte) {
	s.t.Helper()
	s.waitReady()
	s.mu.Lock()
	writer := s.writer
	s.mu.Unlock()
	if err := writeServerFrame(writer, fin, opcode, payload); err != nil {
		s.t.Fatalf("write server frame: %v", err)
	}
	if err := writer.Flush(); err != nil {
		s.t.Fatalf("flush server frame: %v", err)
	}
}

// writeMessage sends one complete server message (single frame).
func (s *wsTestServer) writeMessage(payload string) {
	s.t.Helper()
	s.writeFrame(true, opText, []byte(payload))
}

// readFrame reads one client frame and reports whether the MASK bit was set and
// what the unmasked payload was. Clients MUST mask (RFC 6455 §5.3), so the
// tests assert it rather than trusting it.
func (s *wsTestServer) readFrame() clientFrame {
	s.t.Helper()
	s.waitReady()
	s.mu.Lock()
	br := s.reader
	s.mu.Unlock()
	return readClientFrame(s.t, br)
}

func writeServerFrame(w io.Writer, fin bool, opcode byte, payload []byte) error {
	header := make([]byte, 0, 10)
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	header = append(header, b0)
	switch n := len(payload); {
	case n < 126:
		header = append(header, byte(n))
	case n < 1<<16:
		header = append(header, 126)
		header = binary.BigEndian.AppendUint16(header, uint16(n))
	default:
		header = append(header, 127)
		header = binary.BigEndian.AppendUint64(header, uint64(n))
	}
	_, err := w.Write(append(header, payload...))
	return err
}

func readClientFrame(t *testing.T, br *bufio.Reader) clientFrame {
	t.Helper()
	b0 := mustReadByte(t, br)
	b1 := mustReadByte(t, br)
	f := clientFrame{fin: b0&0x80 != 0, opcode: b0 & 0x0f, masked: b1&0x80 != 0}
	n := uint64(b1 & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		mustReadFull(t, br, ext[:])
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		mustReadFull(t, br, ext[:])
		n = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if f.masked {
		mustReadFull(t, br, mask[:])
	}
	f.payload = make([]byte, n)
	mustReadFull(t, br, f.payload)
	if f.masked {
		for i := range f.payload {
			f.payload[i] ^= mask[i%4]
		}
	}
	return f
}

func mustReadByte(t *testing.T, br *bufio.Reader) byte {
	t.Helper()
	b, err := br.ReadByte()
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	return b
}

func mustReadFull(t *testing.T, br *bufio.Reader, p []byte) {
	t.Helper()
	if _, err := io.ReadFull(br, p); err != nil {
		t.Fatalf("read frame body: %v", err)
	}
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// dialTest completes the handshake against a fresh test server.
func dialTest(t *testing.T) (*Conn, *wsTestServer) {
	t.Helper()
	srv := newWSTestServer(t)
	conn, err := Dial(testContext(t), srv.wsURL())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, srv
}

func TestDialUpgradesWithoutAnOriginHeader(t *testing.T) {
	conn, srv := dialTest(t)
	if conn == nil {
		t.Fatal("nil connection")
	}
	req := srv.request()
	if got := req.Header.Get("Origin"); got != "" {
		t.Fatalf("Origin header must be absent, got %q", got)
	}
	if got := req.Header.Get("Sec-WebSocket-Version"); got != "13" {
		t.Fatalf("Sec-WebSocket-Version = %q, want 13", got)
	}
	if got := req.Header.Get("Upgrade"); !strings.EqualFold(got, "websocket") {
		t.Fatalf("Upgrade = %q, want websocket", got)
	}
	if got := req.Header.Get("Connection"); !strings.EqualFold(got, "Upgrade") {
		t.Fatalf("Connection = %q, want Upgrade", got)
	}
	if req.URL.Path != "/devtools/browser/test" {
		t.Fatalf("path = %q", req.URL.Path)
	}
	// Dial only returns after checking Sec-WebSocket-Accept, so reaching here
	// with a 101 means the accept key was validated.
}

func TestDialAcceptsAnHTTPURL(t *testing.T) {
	srv := newWSTestServer(t)
	conn, err := Dial(testContext(t), srv.httpURL())
	if err != nil {
		t.Fatalf("Dial(http URL): %v", err)
	}
	defer conn.Close()
}

func TestDialRejectsAnInvalidURL(t *testing.T) {
	for _, raw := range []string{"", "mailto:a@b.c", "ftp://example.com/x", "http://", "ws://"} {
		if _, err := Dial(testContext(t), raw); err == nil {
			t.Fatalf("Dial(%q) succeeded, want an error", raw)
		}
	}
}

func TestDialReportsARejectedHandshake(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer srv.Close()

	_, err := Dial(testContext(t), "ws"+strings.TrimPrefix(srv.URL, "http"))
	if err == nil {
		t.Fatal("Dial accepted a non-101 response")
	}
	if !strings.Contains(err.Error(), "403") {
		t.Fatalf("error should name the status: %v", err)
	}
}

func TestWriteJSONSendsAMaskedTextFrame(t *testing.T) {
	conn, srv := dialTest(t)
	if err := conn.WriteJSON(map[string]any{"id": 1, "method": "Page.enable"}); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	frame := srv.readFrame()
	if !frame.masked {
		t.Fatal("client frame is not masked (RFC 6455 §5.3 requires it)")
	}
	if frame.opcode != opText {
		t.Fatalf("opcode = %d, want text", frame.opcode)
	}
	if !frame.fin {
		t.Fatal("single frame must set FIN")
	}
	var got map[string]any
	if err := json.Unmarshal(frame.payload, &got); err != nil {
		t.Fatalf("payload is not JSON: %v (%q)", err, frame.payload)
	}
	if got["method"] != "Page.enable" {
		t.Fatalf("method = %v", got["method"])
	}
}

func TestReadMessageReturnsOneTextMessage(t *testing.T) {
	conn, srv := dialTest(t)
	srv.writeMessage(`{"id":1,"result":{}}`)

	msg, err := conn.ReadMessage(testContext(t))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if string(msg) != `{"id":1,"result":{}}` {
		t.Fatalf("message = %q", msg)
	}
}

func TestReadMessageReassemblesFragmentsAndAnswersPing(t *testing.T) {
	conn, srv := dialTest(t)

	// A CDP screenshot reply is several megabytes and arrives fragmented. A ping
	// may legally sit between the fragments; it must be answered immediately and
	// must not become part of the message.
	srv.writeFrame(false, opText, []byte(`{"id":1,`))
	srv.writeFrame(true, opPing, []byte("heartbeat"))
	srv.writeFrame(false, opContinuation, []byte(`"result":`))
	srv.writeFrame(true, opContinuation, []byte(`{"data":"AAAA"}}`))

	msg, err := conn.ReadMessage(testContext(t))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	want := `{"id":1,"result":{"data":"AAAA"}}`
	if string(msg) != want {
		t.Fatalf("message = %q, want %q", msg, want)
	}

	pong := srv.readFrame()
	if pong.opcode != opPong {
		t.Fatalf("opcode = %d, want pong", pong.opcode)
	}
	if string(pong.payload) != "heartbeat" {
		t.Fatalf("pong payload = %q, want the ping payload echoed", pong.payload)
	}
	if !pong.masked {
		t.Fatal("pong must be masked")
	}
}

func TestReadMessageHandlesALargeFragmentedMessage(t *testing.T) {
	conn, srv := dialTest(t)

	const total = 512 << 10
	body := strings.Repeat("a", total)
	chunk := total / 4
	go func() {
		for i := 0; i < 4; i++ {
			part := body[i*chunk : (i+1)*chunk]
			fin := i == 3
			op := byte(opContinuation)
			if i == 0 {
				op = opText
			}
			srv.writeFrame(fin, op, []byte(part))
		}
	}()

	msg, err := conn.ReadMessage(testContext(t))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if len(msg) != total {
		t.Fatalf("message length = %d, want %d", len(msg), total)
	}
	if string(msg) != body {
		t.Fatal("reassembled payload differs")
	}
}

func TestReadMessageAnswersAServerClose(t *testing.T) {
	conn, srv := dialTest(t)
	srv.writeFrame(true, opClose, []byte{0x03, 0xe8}) // 1000

	_, err := conn.ReadMessage(testContext(t))
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("err = %v, want ErrClosed", err)
	}
	reply := srv.readFrame()
	if reply.opcode != opClose {
		t.Fatalf("opcode = %d, want close", reply.opcode)
	}
	if len(reply.payload) != 2 || binary.BigEndian.Uint16(reply.payload) != 1000 {
		t.Fatalf("close reply payload = %v, want status 1000", reply.payload)
	}
}

func TestReadMessageHonoursContextCancellation(t *testing.T) {
	conn, srv := dialTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := conn.ReadMessage(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("ReadMessage took %s to observe the deadline", elapsed)
	}

	// The deadline the watcher set must not poison the connection: a later read
	// with a live context has to work.
	srv.writeMessage("after")
	msg, err := conn.ReadMessage(testContext(t))
	if err != nil {
		t.Fatalf("ReadMessage after deadline: %v", err)
	}
	if string(msg) != "after" {
		t.Fatalf("message = %q", msg)
	}
}

func TestCloseEndsTheConnection(t *testing.T) {
	conn, srv := dialTest(t)
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	frame := srv.readFrame()
	if frame.opcode != opClose {
		t.Fatalf("opcode = %d, want close", frame.opcode)
	}
	// Close is safe to call twice: Render tears down on every path.
	if err := conn.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := conn.ReadMessage(testContext(t)); err == nil {
		t.Fatal("ReadMessage after Close succeeded")
	}
}
