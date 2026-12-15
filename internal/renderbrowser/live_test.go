package renderbrowser

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// EnvLiveTest opts into the tests here that start a real browser. They are off
// by default: a test that launches the operator's browser should never be a side
// effect of `go test ./...`.
const EnvLiveTest = "INTERSEPTOR_RENDER_LIVE_TEST"

// TestLiveRenderExecutesTheCapturedPayload renders a stored response in a real
// headless Chrome and checks the evidence a fake cannot vouch for: that the
// payload actually ran, that the alert text and console line came back, and that
// the screenshot is a real PNG.
//
// Run it with INTERSEPTOR_RENDER_LIVE_TEST=1 after changing the command line or
// the CDP sequence, because the flags and the browser's behaviour are the parts
// the fakes cannot check.
func TestLiveRenderExecutesTheCapturedPayload(t *testing.T) {
	requireLiveBrowser(t)
	marker, ev := renderLivePage(t, "XSS-PROOF-", false)
	assertPageRan(t, ev, marker)
}

// TestLiveRenderServesAGzipEncodedCapture proves that a compressed capture is
// rendered as a page. The captured body is gzip and Content-Encoding is present;
// renderbrowser decodes it before fulfilling, because Chrome serves an
// intercepted response body as-is (the failure this test was written from:
// Chrome parsed the gzip bytes as text and no alert fired).
func TestLiveRenderServesAGzipEncodedCapture(t *testing.T) {
	requireLiveBrowser(t)
	marker, ev := renderLivePage(t, "XSS-GZIP-", true)
	assertPageRan(t, ev, marker)
}

// TestLiveRenderIsNetworkContained is the regression test for the containment
// blocker: a rendered page must not be able to reach anything but the stored
// response.
//
// The captured page opens a WebSocket and a preconnect to a local TCP trap and
// starts WebRTC ICE gathering against a local UDP trap. Fetch interception
// cannot see any of those (they are not HTTP requests), so the dead-proxy launch
// flags are what stop them. If a trap ever fires, a page got a live channel out
// of a render documented as contained.
func TestLiveRenderIsNetworkContained(t *testing.T) {
	requireLiveBrowser(t)

	tcp := startTCPTrap(t)
	udp := startUDPTrap(t)
	tcp.selftest(t)
	udp.selftest(t)

	marker := "CONTAINED-" + randomToken(t)
	t.Logf("traps: tcp 127.0.0.1:%d, udp 127.0.0.1:%d", tcp.port, udp.port)

	ev := renderCapturedPage(t, containmentPageHTML(tcp.port, udp.port, marker), false)
	assertPageRan(t, ev, marker)

	if tcp.accepted.Load() {
		t.Fatal("a TCP connection reached the local trap: a WebSocket or preconnect escaped the render's proxy policy")
	}
	if udp.received.Load() {
		t.Fatalf("a UDP datagram reached the local trap: WebRTC escaped the render's proxy policy (%v)", udp.last.Load())
	}

	// The attempt is evidence even though the connection is broken: the page's
	// own error line proves onerror fired instead of onopen, and the browser's
	// network log records what it could not reach.
	pageSawError := false
	browserLogged := false
	opened := false
	for _, entry := range ev.Console {
		t.Logf("console %s/%s: %s", entry.Source, entry.Level, entry.Text)
		switch {
		case entry.Source == "console" && strings.Contains(entry.Text, "ws-error"):
			pageSawError = true
		case entry.Source == "console" && strings.Contains(entry.Text, "ws-open"):
			opened = true
		case entry.Source == "browser" && strings.Contains(entry.Text, "WebSocket"):
			browserLogged = true
		}
	}
	if opened {
		t.Fatal("the page's WebSocket opened")
	}
	if !pageSawError {
		t.Fatalf("the page's WebSocket onerror never ran; console: %+v", ev.Console)
	}
	if !browserLogged {
		t.Fatalf("the browser never logged the blocked WebSocket; console: %+v", ev.Console)
	}
}

// renderLivePage builds a page with an alert and a console line, then renders it
// from a captured response.
func renderLivePage(t *testing.T, markerPrefix string, gzipBody bool) (string, Evidence) {
	t.Helper()
	marker := markerPrefix + randomToken(t)
	return marker, renderCapturedPage(t, livePageHTML(marker), gzipBody)
}

// renderCapturedPage serves page, captures the response the way the proxy would,
// stops the server so only the captured bytes can explain what rendered, and
// renders that capture in a real browser.
func renderCapturedPage(t *testing.T, page string, gzipBody bool) Evidence {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Captured-Marker", "stored-response")
		body := []byte(page)
		if gzipBody {
			body = gzipBytes(t, body)
			w.Header().Set("Content-Encoding", "gzip")
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	captured := captureResponse(t, srv.URL+"/page")
	// Stop serving: a live fetch must not be able to make a broken fulfill path
	// look healthy.
	srv.Close()
	if gzipBody {
		if got := captured.Headers.Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("captured Content-Encoding = %q, want gzip", got)
		}
		if len(captured.Body) < 2 || captured.Body[0] != 0x1f || captured.Body[1] != 0x8b {
			t.Fatalf("captured body is not gzip (%d bytes)", len(captured.Body))
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	start := time.Now()
	ev, err := Render(ctx, Options{
		URL:            captured.URL,
		Method:         http.MethodGet,
		Status:         captured.Status,
		Headers:        captured.Headers,
		Body:           captured.Body,
		ViewportWidth:  800,
		ViewportHeight: 600,
		Timeout:        25 * time.Second,
	})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	t.Logf("rendered %d captured bytes in %s: %d dialogs, %d console entries, %d exceptions, %d warnings, %d byte PNG, %d byte DOM",
		len(captured.Body), time.Since(start).Round(time.Millisecond), len(ev.Dialogs),
		len(ev.Console), len(ev.Exceptions), len(ev.Warnings), len(ev.Screenshot), len(ev.RenderedDOM))
	for _, w := range ev.Warnings {
		t.Logf("warning: %s", w)
	}
	if ev.NavigationError != "" {
		t.Logf("navigation: %s", ev.NavigationError)
		t.Fatalf("navigation failed: %s", ev.NavigationError)
	}
	return ev
}

// requireLiveBrowser skips a live test unless the operator opted in and a
// browser could be found.
func requireLiveBrowser(t *testing.T) {
	t.Helper()
	if os.Getenv(EnvLiveTest) == "" {
		t.Skipf("set %s=1 to render with a real browser", EnvLiveTest)
	}
	if !Available() {
		t.Skip("no headless Chrome found; set INTERSEPTOR_CHROME to one")
	}
}

// livePageHTML is the page the general live tests render.
func livePageHTML(marker string) string {
	return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Rendered evidence</title></head><body>` +
		`<h1 id="proof">captured response</h1>` +
		`<script>console.log('xss-console'); alert('` + marker + `');</script>` +
		`</body></html>`
}

// containmentPageHTML is the page the containment test renders: every way out of
// a renderer that is not an HTTP request, aimed at a local trap.
func containmentPageHTML(tcpPort, udpPort int, marker string) string {
	return fmt.Sprintf(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Rendered evidence</title>`+
		`<link rel="preconnect" href="http://127.0.0.1:%d">`+
		`</head><body>`+
		`<h1 id="proof">captured response</h1>`+
		`<script>`+
		`console.log('containment-probe');`+
		`console.log('xss-console');`+
		`try { var ws = new WebSocket('ws://127.0.0.1:%d');`+
		`ws.onopen = function () { console.log('ws-open'); };`+
		`ws.onerror = function () { console.error('ws-error'); }; }`+
		`catch (e) { console.error('ws-error'); }`+
		`try { var pc = new RTCPeerConnection({iceServers:[{urls:'stun:127.0.0.1:%d'}]});`+
		`pc.createDataChannel('probe');`+
		`pc.createOffer().then(function (o) { return pc.setLocalDescription(o); }).catch(function () {}); }`+
		`catch (e) { console.error('rtc-error'); }`+
		`setTimeout(function () { alert('%s'); }, 400);`+
		`</script></body></html>`, tcpPort, tcpPort, udpPort, marker)
}

// --- local traps ------------------------------------------------------------

// tcpTrap listens for any TCP connection. It must stay silent for a contained
// render; selftest proves the trap itself works so a green test is not vacuous.
type tcpTrap struct {
	port     int
	accepted atomic.Bool
	ln       net.Listener
}

func startTCPTrap(t *testing.T) *tcpTrap {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start TCP trap: %v", err)
	}
	trap := &tcpTrap{ln: ln, port: ln.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			trap.accepted.Store(true)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return trap
}

// selftest connects to the trap once and clears the flag again.
func (t *tcpTrap) selftest(tb *testing.T) {
	tb.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", t.port), 2*time.Second)
	if err != nil {
		tb.Fatalf("TCP trap selftest could not connect: %v", err)
	}
	_ = conn.Close()
	if !waitForFlag(&t.accepted, 2*time.Second) {
		tb.Fatal("TCP trap selftest did not observe its own connection")
	}
	t.accepted.Store(false)
}

// udpTrap listens for any UDP datagram.
type udpTrap struct {
	port     int
	received atomic.Bool
	conn     net.PacketConn
	last     atomic.Value // string: sender, length and payload prefix of the last datagram
}

func startUDPTrap(t *testing.T) *udpTrap {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start UDP trap: %v", err)
	}
	trap := &udpTrap{conn: conn, port: conn.LocalAddr().(*net.UDPAddr).Port}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, readErr := conn.ReadFrom(buf)
			if readErr != nil {
				return
			}
			prefix := n
			if prefix > 16 {
				prefix = 16
			}
			trap.last.Store(fmt.Sprintf("%s sent %d bytes: %x", from, n, buf[:prefix]))
			trap.received.Store(true)
		}
	}()
	t.Cleanup(func() { _ = conn.Close() })
	return trap
}

// selftest sends one datagram to the trap and clears the flag again.
func (t *udpTrap) selftest(tb *testing.T) {
	tb.Helper()
	conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", t.port))
	if err != nil {
		tb.Fatalf("UDP trap selftest could not dial: %v", err)
	}
	if _, err := conn.Write([]byte("selftest")); err != nil {
		tb.Fatalf("UDP trap selftest could not send: %v", err)
	}
	_ = conn.Close()
	if !waitForFlag(&t.received, 2*time.Second) {
		tb.Fatal("UDP trap selftest did not observe its own datagram")
	}
	t.received.Store(false)
}

func waitForFlag(flag *atomic.Bool, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if flag.Load() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return flag.Load()
}

// capturedResponse is one response captured as the proxy would see it.
type capturedResponse struct {
	URL     string
	Status  int
	Headers http.Header
	Body    []byte
}

// captureResponse fetches rawURL without letting Go decode the body, so the
// bytes passed to Render are exactly the wire bytes.
func captureResponse(t *testing.T, rawURL string) capturedResponse {
	t.Helper()
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{DisableCompression: true},
	}
	resp, err := client.Get(rawURL)
	if err != nil {
		t.Fatalf("capture %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read captured body: %v", err)
	}
	return capturedResponse{URL: rawURL, Status: resp.StatusCode, Headers: resp.Header.Clone(), Body: body}
}

// assertPageRan checks the execution evidence every live render owes.
func assertPageRan(t *testing.T, ev Evidence, marker string) {
	t.Helper()
	if len(ev.Dialogs) == 0 {
		t.Fatalf("the page's alert never opened; evidence: %+v", ev)
	}
	if !strings.Contains(ev.Dialogs[0].Message, marker) {
		t.Fatalf("dialog message = %q, want it to contain %q", ev.Dialogs[0].Message, marker)
	}
	if ev.Dialogs[0].Type != "alert" {
		t.Fatalf("dialog type = %q, want alert", ev.Dialogs[0].Type)
	}

	foundConsole := false
	for _, entry := range ev.Console {
		if strings.Contains(entry.Text, "xss-console") {
			foundConsole = true
			break
		}
	}
	if !foundConsole {
		t.Fatalf("console.log from the page was not captured: %+v", ev.Console)
	}

	if !bytes.HasPrefix(ev.Screenshot, []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatalf("screenshot is not a PNG (%d bytes)", len(ev.Screenshot))
	}
	if _, err := png.DecodeConfig(bytes.NewReader(ev.Screenshot)); err != nil {
		t.Fatalf("screenshot does not decode as PNG: %v", err)
	}
	if !strings.Contains(ev.RenderedDOM, `<h1 id="proof">captured response</h1>`) {
		t.Fatalf("rendered DOM does not contain the page body: %q", ev.RenderedDOM)
	}
	if ev.Title != "Rendered evidence" {
		t.Fatalf("title = %q, want %q", ev.Title, "Rendered evidence")
	}
	if ev.FinalURL == "" || !strings.HasSuffix(ev.FinalURL, "/page") {
		t.Fatalf("final URL = %q, want the captured /page URL", ev.FinalURL)
	}
}

// gzipBytes compresses body the way a server with gzip enabled would.
func gzipBytes(t *testing.T, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(body); err != nil {
		t.Fatalf("gzip body: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip body: %v", err)
	}
	return buf.Bytes()
}

// randomToken returns a short random hex string, so the alert text cannot be
// confused with anything already on screen or in the captured page.
func randomToken(t *testing.T) string {
	t.Helper()
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("random token: %v", err)
	}
	return hex.EncodeToString(b[:])
}
