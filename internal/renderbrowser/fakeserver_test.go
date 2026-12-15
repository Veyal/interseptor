package renderbrowser

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// The tests here run without a real browser. A fake "chrome" is a Go HTTP server
// that answers GET /json/version with a WebSocket URL and then speaks scripted
// CDP on that URL: it records every command the package sends and emits the
// events a page would. That keeps the evidence contract under test on every
// machine, and leaves the real browser to one opt-in live test.

const (
	fakeSessionID = "FAKE-SESSION"
	fakeTargetID  = "FAKE-TARGET"
)

// fakeCommand is one CDP command, as the fake browser received it.
type fakeCommand struct {
	Method    string
	SessionID string
	Params    json.RawMessage
}

// fakeCDP is a scripted headless browser.
type fakeCDP struct {
	t *testing.T

	// Scripted behaviour, set before Render. The zero values are sensible: a
	// page that loads, with no dialog, no console output and a title.
	serveLoad      bool
	onNavigate     func(*fakeCDP)
	navigateError  string
	title          string
	finalURL       string
	dom            string
	screenshotPNG  []byte
	failFullPage   bool
	failScreenshot bool
	failEvaluate   bool

	mu       sync.Mutex
	commands []fakeCommand
	conn     net.Conn
	reader   *bufio.Reader
	writer   *bufio.Writer
}

// newFake installs a fake browser for one test and shrinks every timing knob so
// the suite does not wait on wall-clock deadlines.
func newFake(t *testing.T) *fakeCDP {
	t.Helper()
	setFastTimings(t)
	f := &fakeCDP{
		t:             t,
		serveLoad:     true,
		title:         "Test Title",
		dom:           "<html><head><title>Test Title</title></head><body>rendered</body></html>",
		screenshotPNG: testPNG(t),
	}
	oldDiscover, oldStart := discoverBrowser, startBrowser
	discoverBrowser = func() (string, error) { return "/fake/chrome", nil }
	startBrowser = f.launch
	t.Cleanup(func() {
		discoverBrowser, startBrowser = oldDiscover, oldStart
		f.closeConn()
	})
	return f
}

// setFastTimings shortens the package's waits for the duration of one test.
func setFastTimings(t *testing.T) {
	t.Helper()
	oldSettle, oldPoll, oldDeadline, oldAbandon := settleDelay, devtoolsPoll, devtoolsDeadline, abandonDelay
	settleDelay = 20 * time.Millisecond
	devtoolsPoll = 5 * time.Millisecond
	devtoolsDeadline = 2 * time.Second
	abandonDelay = 20 * time.Millisecond
	t.Cleanup(func() {
		settleDelay, devtoolsPoll, devtoolsDeadline, abandonDelay = oldSettle, oldPoll, oldDeadline, oldAbandon
	})
}

// launch stands in for launchBrowser: it starts the fake CDP server on the port
// the package allocated and hands back a process handle.
func (f *fakeCDP) launch(_ context.Context, bin string, args []string, _ string) (*browserProcess, error) {
	port, err := remoteDebuggingPort(args)
	if err != nil {
		return nil, err
	}
	var ln net.Listener
	for attempt := 0; ; attempt++ {
		ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			break
		}
		if attempt >= 3 {
			return nil, err
		}
		time.Sleep(time.Duration(attempt+1) * 20 * time.Millisecond)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"Browser":"FakeChrome/1.0","Protocol-Version":"1.3",`+
			`"webSocketDebuggerUrl":"ws://127.0.0.1:%d/devtools/browser/fake"}`, port)
	})
	mux.HandleFunc("/devtools/browser/fake", f.handleWebSocket)
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()

	proc := &browserProcess{
		done: make(chan struct{}),
		stop: func() {
			_ = srv.Close()
			f.closeConn()
		},
	}
	return proc, nil
}

func remoteDebuggingPort(args []string) (int, error) {
	const prefix = "--remote-debugging-port="
	for _, arg := range args {
		if strings.HasPrefix(arg, prefix) {
			var port int
			if _, err := fmt.Sscanf(strings.TrimPrefix(arg, prefix), "%d", &port); err != nil {
				return 0, err
			}
			if port <= 0 {
				return 0, fmt.Errorf("invalid debugging port in %q", arg)
			}
			return port, nil
		}
	}
	return 0, fmt.Errorf("no --remote-debugging-port in %v", args)
}

func (f *fakeCDP) handleWebSocket(w http.ResponseWriter, r *http.Request) {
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
		"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\n\r\n", wsAccept(key))
	if err := brw.Flush(); err != nil {
		conn.Close()
		return
	}
	f.mu.Lock()
	f.conn, f.reader, f.writer = conn, brw.Reader, brw.Writer
	f.mu.Unlock()
	f.serve()
}

func wsAccept(key string) string {
	h := sha1.New() //nolint:gosec // RFC 6455 requires SHA-1 for the accept key
	h.Write([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// serve is the fake's CDP loop: read one command, record it, answer it, repeat.
func (f *fakeCDP) serve() {
	f.mu.Lock()
	br := f.reader
	f.mu.Unlock()
	for {
		frame, err := readFakeFrame(br)
		if err != nil {
			return
		}
		if frame.opcode != 0x1 {
			continue
		}
		var msg struct {
			ID        json.Number     `json:"id"`
			Method    string          `json:"method"`
			SessionID string          `json:"sessionId"`
			Params    json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(frame.payload, &msg); err != nil {
			continue
		}
		f.record(msg.Method, msg.SessionID, msg.Params)
		f.answer(msg.ID, msg.Method, msg.Params)
	}
}

func (f *fakeCDP) record(method, sessionID string, params json.RawMessage) {
	f.mu.Lock()
	f.commands = append(f.commands, fakeCommand{Method: method, SessionID: sessionID, Params: params})
	f.mu.Unlock()
}

// answer replies to one command and emits whatever events that command makes a
// real page produce.
func (f *fakeCDP) answer(id json.Number, method string, params json.RawMessage) {
	switch method {
	case "Target.createTarget":
		f.reply(id, map[string]any{"targetId": fakeTargetID})
	case "Target.attachToTarget":
		f.reply(id, map[string]any{"sessionId": fakeSessionID})
	case "Page.enable", "Runtime.enable", "Log.enable", "Fetch.enable",
		"Fetch.disable", "Emulation.setDeviceMetricsOverride",
		"Fetch.fulfillRequest", "Fetch.failRequest", "Page.handleJavaScriptDialog":
		f.reply(id, map[string]any{})
	case "Page.navigate":
		if f.navigateError != "" {
			f.reply(id, map[string]any{"frameId": "FAKE-FRAME", "loaderId": "", "errorText": f.navigateError})
			if f.onNavigate != nil {
				f.onNavigate(f)
			}
			return
		}
		f.reply(id, map[string]any{"frameId": "FAKE-FRAME", "loaderId": "FAKE-LOADER"})
		f.emit("Page.frameNavigated", map[string]any{
			"frame": map[string]any{"id": "FAKE-FRAME", "loaderId": "FAKE-LOADER", "url": f.finalURL},
		})
		if f.onNavigate != nil {
			f.onNavigate(f)
		}
		if f.serveLoad {
			f.emit("Page.loadEventFired", map[string]any{"timestamp": 1.0})
		}
	case "Runtime.evaluate":
		if f.failEvaluate {
			f.replyError(id, -32000, "evaluate failed")
			return
		}
		var p struct {
			Expression string `json:"expression"`
		}
		_ = json.Unmarshal(params, &p)
		value := ""
		switch p.Expression {
		case "document.title":
			value = f.title
		case "location.href":
			value = f.finalURL
		case "document.documentElement.outerHTML":
			value = f.dom
		}
		f.reply(id, map[string]any{"result": map[string]any{"type": "string", "value": value}})
	case "Page.captureScreenshot":
		if f.failScreenshot {
			f.replyError(id, -32000, "no screenshot")
			return
		}
		var p struct {
			BeyondViewport bool `json:"captureBeyondViewport"`
		}
		_ = json.Unmarshal(params, &p)
		if f.failFullPage && p.BeyondViewport {
			f.replyError(id, -32000, "Unable to capture screenshot")
			return
		}
		f.reply(id, map[string]any{"data": base64.StdEncoding.EncodeToString(f.screenshotPNG)})
	default:
		f.reply(id, map[string]any{})
	}
}

func (f *fakeCDP) reply(id json.Number, result any) {
	if id == "" {
		return
	}
	body, err := json.Marshal(result)
	if err != nil {
		f.t.Errorf("marshal fake result: %v", err)
		return
	}
	f.write([]byte(fmt.Sprintf(`{"id":%s,"result":%s}`, id, body)))
}

func (f *fakeCDP) replyError(id json.Number, code int, message string) {
	if id == "" {
		return
	}
	f.write([]byte(fmt.Sprintf(`{"id":%s,"error":{"code":%d,"message":%q}}`, id, code, message)))
}

// emit sends one DevTools event from the page's session.
func (f *fakeCDP) emit(method string, params any) {
	f.emitFrom(fakeSessionID, method, params)
}

// emitFrom sends one DevTools event tagged with an arbitrary session, so a test
// can prove events from another target are ignored.
func (f *fakeCDP) emitFrom(sessionID, method string, params any) {
	body, err := json.Marshal(params)
	if err != nil {
		f.t.Errorf("marshal fake event: %v", err)
		return
	}
	f.write([]byte(fmt.Sprintf(`{"method":%q,"params":%s,"sessionId":%q}`, method, body, sessionID)))
}

func (f *fakeCDP) write(payload []byte) {
	f.mu.Lock()
	writer := f.writer
	f.mu.Unlock()
	if writer == nil {
		return
	}
	if err := writeFakeFrame(writer, 0x1, payload); err != nil {
		f.t.Logf("fake browser write: %v", err)
		return
	}
	_ = writer.Flush()
}

func (f *fakeCDP) closeConn() {
	f.mu.Lock()
	conn := f.conn
	f.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

// commandsOf returns every received command with the given method.
func (f *fakeCDP) commandsOf(method string) []fakeCommand {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeCommand
	for _, c := range f.commands {
		if c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

// mustCommand returns the first command with the given method, failing if the
// browser never saw it.
func (f *fakeCDP) mustCommand(t *testing.T, method string) fakeCommand {
	t.Helper()
	cmds := f.commandsOf(method)
	if len(cmds) == 0 {
		t.Fatalf("the fake browser never received %s", method)
	}
	return cmds[0]
}

// decodeParams decodes a command's params into T.
func decodeParams[T any](t *testing.T, cmd fakeCommand) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(cmd.Params, &out); err != nil {
		t.Fatalf("decode %s params: %v (%s)", cmd.Method, err, cmd.Params)
	}
	return out
}

// --- minimal server half of WebSocket ---------------------------------------

type fakeFrame struct {
	opcode  byte
	payload []byte
}

func readFakeFrame(br *bufio.Reader) (fakeFrame, error) {
	var head [2]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return fakeFrame{}, err
	}
	f := fakeFrame{opcode: head[0] & 0x0f}
	masked := head[1]&0x80 != 0
	n := uint64(head[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return fakeFrame{}, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return fakeFrame{}, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return fakeFrame{}, err
		}
	}
	f.payload = make([]byte, n)
	if _, err := io.ReadFull(br, f.payload); err != nil {
		return fakeFrame{}, err
	}
	if masked {
		for i := range f.payload {
			f.payload[i] ^= mask[i%4]
		}
	}
	return f, nil
}

func writeFakeFrame(w io.Writer, opcode byte, payload []byte) error {
	header := []byte{0x80 | opcode}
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
