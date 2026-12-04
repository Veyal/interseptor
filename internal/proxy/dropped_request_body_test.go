package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/capture"
	"github.com/Veyal/interseptor/internal/intercept"
	"github.com/Veyal/interseptor/internal/store"
	"golang.org/x/net/http2"
)

// droppedBody is a 100 KiB body of every byte value — NULs, bare CR/LF, CRLF
// pairs and 8-bit bytes included — so a body that was truncated, re-encoded or
// read back as text cannot compare equal.
func droppedBody() []byte {
	b := make([]byte, 100<<10)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// newBodyCaptureServer returns a Server backed by a real store and capturer, so
// a test can open whatever body the proxy stored for a flow.
func newBodyCaptureServer(t *testing.T, eng *intercept.Engine) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New(st, capture.New(st), nil, eng, nil), st
}

func requireStoredBody(t *testing.T, st *store.Store, hash string, n int64, want []byte) {
	t.Helper()
	if hash == "" {
		t.Fatal("dropped request has no stored body hash — History cannot show what was dropped")
	}
	if n != int64(len(want)) {
		t.Fatalf("flow.ReqLen = %d, want %d", n, len(want))
	}
	rc, err := st.OpenBody(hash)
	if err != nil {
		t.Fatalf("open stored body %q: %v", hash, err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read stored body: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("stored body differs from the dropped body (%d bytes stored, %d sent)", len(got), len(want))
	}
}

// A held request that the operator drops never reaches the body tee on the
// forward path, so its request body must be stored where it was dumped for the
// hold — otherwise History records a drop without showing what was dropped.
func TestDroppedHeldRequestStoresBody(t *testing.T) {
	body := droppedBody()
	eng := intercept.New()
	eng.SetEnabled(true)
	srv, st := newBodyCaptureServer(t, eng)
	r := httptest.NewRequest(http.MethodPost, "http://example.com/upload", bytes.NewReader(body))
	flow := srv.newFlow(&store.Flow{Host: "example.com", Port: 80, Scheme: "http", Method: "POST", Path: "/upload"})

	done := make(chan bool, 1)
	go func() {
		_, dropped, _ := srv.gateAndForward(flow, r)
		done <- dropped
	}()
	eng.Drop(waitHeld(t, eng))
	if !<-done {
		t.Fatal("gateAndForward did not report the request as dropped")
	}

	requireStoredBody(t, st, flow.ReqBodyHash, flow.ReqLen, body)
	// The drop itself must stay exactly as it was.
	if flow.Flags&store.FlagDropped == 0 {
		t.Fatalf("flags = %d, want FlagDropped", flow.Flags)
	}
	if flow.Error != errDroppedByUser {
		t.Fatalf("flow.Error = %q, want %q", flow.Error, errDroppedByUser)
	}
}

// A dropped request with no body must not invent one.
func TestDroppedHeldRequestWithoutBodyStoresNothing(t *testing.T) {
	eng := intercept.New()
	eng.SetEnabled(true)
	srv, _ := newBodyCaptureServer(t, eng)
	r := httptest.NewRequest(http.MethodGet, "http://example.com/held", nil)
	flow := srv.newFlow(&store.Flow{Host: "example.com", Port: 80, Scheme: "http", Method: "GET", Path: "/held"})

	done := make(chan bool, 1)
	go func() {
		_, dropped, _ := srv.gateAndForward(flow, r)
		done <- dropped
	}()
	eng.Drop(waitHeld(t, eng))
	if !<-done {
		t.Fatal("gateAndForward did not report the request as dropped")
	}
	if flow.ReqBodyHash != "" || flow.ReqLen != 0 {
		t.Fatalf("bodyless drop stored hash=%q len=%d, want none", flow.ReqBodyHash, flow.ReqLen)
	}
}

// A client that goes away while its request is held drops the request too, and
// the body must be kept for the same reason.
func TestDroppedHeldRequestStoresBodyWhenClientCanceled(t *testing.T) {
	body := droppedBody()
	eng := intercept.New()
	eng.SetEnabled(true)
	srv, st := newBodyCaptureServer(t, eng)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequest(http.MethodPost, "http://example.com/upload", bytes.NewReader(body)).WithContext(ctx)
	flow := srv.newFlow(&store.Flow{Host: "example.com", Port: 80, Scheme: "http", Method: "POST", Path: "/upload"})

	done := make(chan bool, 1)
	go func() {
		_, dropped, _ := srv.gateAndForward(flow, r)
		done <- dropped
	}()
	waitHeld(t, eng)
	cancel()
	if !<-done {
		t.Fatal("gateAndForward did not report the request as dropped")
	}

	requireStoredBody(t, st, flow.ReqBodyHash, flow.ReqLen, body)
	if flow.Error != errClientCanceledHeld {
		t.Fatalf("flow.Error = %q, want %q", flow.Error, errClientCanceledHeld)
	}
}

// A Server with no capturer (unit tests, and any wiring miss) must still drop a
// held request without panicking.
func TestDroppedHeldRequestWithoutCapturerDoesNotPanic(t *testing.T) {
	eng := intercept.New()
	eng.SetEnabled(true)
	srv := &Server{eng: eng}
	r := httptest.NewRequest(http.MethodPost, "http://example.com/upload", bytes.NewReader(droppedBody()))
	flow := srv.newFlow(&store.Flow{Host: "example.com", Port: 80, Scheme: "http", Method: "POST", Path: "/upload"})

	done := make(chan bool, 1)
	go func() {
		_, dropped, _ := srv.gateAndForward(flow, r)
		done <- dropped
	}()
	eng.Drop(waitHeld(t, eng))
	if !<-done {
		t.Fatal("gateAndForward did not report the request as dropped")
	}
	if flow.ReqBodyHash != "" {
		t.Fatalf("capturer-less server stored a body hash %q", flow.ReqBodyHash)
	}
}

// End to end through the proxy handler: the History row for a dropped request
// must carry the body hash, and that hash must open the dropped bytes.
func TestDroppedHeldRequestBodyReachesHistory(t *testing.T) {
	body := droppedBody()
	eng := intercept.New()
	eng.SetEnabled(true)
	srv, st := newBodyCaptureServer(t, eng)
	originHit := make(chan struct{}, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		originHit <- struct{}{}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	pl := httptest.NewServer(srv)
	defer pl.Close()
	pu, _ := url.Parse(pl.URL)
	transport := &http.Transport{Proxy: http.ProxyURL(pu)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	status := make(chan int, 1)
	go func() {
		resp, err := client.Post(origin.URL+"/upload", "application/octet-stream", bytes.NewReader(body))
		if err != nil {
			status <- 0
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		status <- resp.StatusCode
	}()
	if err := eng.Drop(waitHeld(t, eng)); err != nil {
		t.Fatal(err)
	}
	if got := <-status; got != http.StatusBadGateway {
		t.Fatalf("dropped request returned %d, want 502", got)
	}
	select {
	case <-originHit:
		t.Fatal("dropped request reached the origin")
	default:
	}

	f := waitFlows(t, st, 1)[0]
	if f.Flags&store.FlagDropped == 0 {
		t.Fatalf("history row is not flagged as dropped: flags=%d error=%q", f.Flags, f.Error)
	}
	requireStoredBody(t, st, f.ReqBodyHash, f.ReqLen, body)
}

// postUntilDropped sends body through the proxy server under test, waits for
// the request to enter the intercept hold, drops it, and returns the status the
// client saw. It fails the test if the dropped request reached the origin.
func postUntilDropped(t *testing.T, srv *Server, eng *intercept.Engine, body []byte) int {
	t.Helper()
	originHit := make(chan struct{}, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		originHit <- struct{}{}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	pl := httptest.NewServer(srv)
	defer pl.Close()
	pu, _ := url.Parse(pl.URL)
	transport := &http.Transport{Proxy: http.ProxyURL(pu)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	status := make(chan int, 1)
	go func() {
		resp, err := client.Post(origin.URL+"/upload", "application/octet-stream", bytes.NewReader(body))
		if err != nil {
			status <- 0
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		status <- resp.StatusCode
	}()
	if err := eng.Drop(waitHeld(t, eng)); err != nil {
		t.Fatalf("drop held request: %v", err)
	}
	code := <-status
	select {
	case <-originHit:
		t.Fatal("dropped request reached the origin")
	default:
	}
	return code
}

// scopeFlip reports in scope for the intercept gate and for the capture
// decision, then out of scope. That is the exact window a live scope edit used
// to open: the dropped request's body was stored under the first persistability
// decision and its History row written under a second one.
type scopeFlip struct {
	mu    sync.Mutex
	calls int
}

func (f *scopeFlip) InScope(*store.Flow) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.calls <= 2
}

// A drop must take ONE persistence decision. If it takes one, a policy change
// landing mid-drop can no longer store the held body and then skip the History
// row that publishes it: the body's pending-publication claim is released only
// by the flow write that carries its hash, so a skipped write leaves retention
// treating the orphan as live forever.
func TestDroppedHeldRequestBodyAndRowShareOnePolicyDecision(t *testing.T) {
	body := droppedBody()
	eng := intercept.New()
	eng.SetEnabled(true)
	srv, st := newBodyCaptureServer(t, eng)
	srv.Scope = &scopeFlip{}
	srv.SetCaptureScopeOnly(true) // makes every persistability check consult Scope

	if got := postUntilDropped(t, srv, eng, body); got != http.StatusBadGateway {
		t.Fatalf("dropped request returned %d, want 502", got)
	}

	f := waitFlows(t, st, 1)[0]
	if f.Flags&store.FlagDropped == 0 || f.Error != errDroppedByUser {
		t.Fatalf("dropped row flags=%d error=%q, want FlagDropped and %q", f.Flags, f.Error, errDroppedByUser)
	}
	requireStoredBody(t, st, f.ReqBodyHash, f.ReqLen, body)

	// The row's write released the body's pending-publication claim, so once the
	// row is deleted the body is an ordinary orphan GC may reclaim. A body that
	// is still claim-protected here would have been leaked.
	if err := st.FlushFlows(); err != nil {
		t.Fatalf("flush flows: %v", err)
	}
	if _, err := st.DeleteFlows([]int64{f.ID}); err != nil {
		t.Fatalf("delete dropped flow: %v", err)
	}
	removed, _, err := st.GCBodies()
	if err != nil {
		t.Fatalf("GCBodies: %v", err)
	}
	if removed != 1 {
		t.Fatalf("GC reclaimed %d bodies, want 1 — the stored body is still claim-protected after its row was deleted", removed)
	}
}

// A body capture that fails must not lose the drop itself: the row keeps its
// dropped flags and terminal error, and marks the capture failure with a
// truthful length, exactly as the forwarding path does.
func TestDroppedHeldRequestCaptureFailureStillRecordsDrop(t *testing.T) {
	body := droppedBody()
	eng := intercept.New()
	eng.SetEnabled(true)
	srv, st := newBodyCaptureServer(t, eng)
	// Make every capture temp-file creation fail, as a full/unwritable data
	// directory would.
	if err := os.RemoveAll(st.BodiesDir()); err != nil {
		t.Fatalf("remove bodies dir: %v", err)
	}

	if got := postUntilDropped(t, srv, eng, body); got != http.StatusBadGateway {
		t.Fatalf("dropped request returned %d, want 502", got)
	}

	f := waitFlows(t, st, 1)[0]
	if f.Flags&store.FlagDropped == 0 || f.Error != errDroppedByUser {
		t.Fatalf("dropped row flags=%d error=%q, want FlagDropped and %q", f.Flags, f.Error, errDroppedByUser)
	}
	if f.Flags&store.FlagCaptureError == 0 {
		t.Fatalf("failed capture not flagged on the dropped row: flags=%d", f.Flags)
	}
	if f.ReqBodyHash != "" {
		t.Fatalf("failed capture recorded a body hash %q", f.ReqBodyHash)
	}
	if f.ReqLen != int64(len(body)) {
		t.Fatalf("ReqLen = %d, want the truthful length %d", f.ReqLen, len(body))
	}
}

// A request dropped inside an intercepted HTTPS/1.1 tunnel is finalized by the
// same gate branch as plain HTTP — its MITM call site only answers 502 — so it
// must keep the same body/flags/terminal error in History.
func TestMITMDroppedHeldRequestRecordsBody(t *testing.T) {
	body := droppedBody()
	rig := newMITMHoldRig(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("dropped MITM request reached the origin")
		w.WriteHeader(http.StatusNoContent)
	})
	rig.eng.SetEnabled(true)
	tc, br := rig.dial(t)
	fmt.Fprintf(tc, "POST /upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", rig.originHP, len(body))
	if _, err := tc.Write(body); err != nil {
		t.Fatalf("write request body: %v", err)
	}
	if err := rig.eng.Drop(waitHeld(t, rig.eng)); err != nil {
		t.Fatalf("drop held MITM request: %v", err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read dropped response: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("dropped MITM request returned %d, want 502", resp.StatusCode)
	}

	f := waitFlows(t, rig.srv.st, 1)[0]
	if f.Flags&store.FlagDropped == 0 || f.Error != errDroppedByUser {
		t.Fatalf("dropped MITM row flags=%d error=%q, want FlagDropped and %q", f.Flags, f.Error, errDroppedByUser)
	}
	requireStoredBody(t, rig.srv.st, f.ReqBodyHash, f.ReqLen, body)
}

// A request dropped on the HTTP/2 MITM path is finalized by the same gate
// branch too; the h2 handler only answers 502 on the stream.
func TestH2DroppedHeldRequestRecordsBody(t *testing.T) {
	body := droppedBody()
	rig := newMITMHoldRig(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("dropped HTTP/2 request reached the origin")
		w.WriteHeader(http.StatusNoContent)
	})
	rig.eng.SetEnabled(true)
	cc := dialMITMH2(t, rig)
	defer cc.Close()

	req, err := http.NewRequest(http.MethodPost, "https://"+rig.originHP+"/upload", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new h2 request: %v", err)
	}
	type result struct {
		status int
		err    error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := cc.RoundTrip(req)
		if err != nil {
			done <- result{err: err}
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		done <- result{status: resp.StatusCode}
	}()
	if err := rig.eng.Drop(waitHeld(t, rig.eng)); err != nil {
		t.Fatalf("drop held HTTP/2 request: %v", err)
	}
	got := <-done
	if got.err != nil {
		t.Fatalf("dropped HTTP/2 request: %v", got.err)
	}
	if got.status != http.StatusBadGateway {
		t.Fatalf("dropped HTTP/2 request returned %d, want 502", got.status)
	}

	f := waitFlows(t, rig.srv.st, 1)[0]
	if f.HTTPVersion != "HTTP/2.0" {
		t.Fatalf("dropped HTTP/2 flow version = %q, want HTTP/2.0", f.HTTPVersion)
	}
	if f.Flags&store.FlagDropped == 0 || f.Error != errDroppedByUser {
		t.Fatalf("dropped HTTP/2 row flags=%d error=%q, want FlagDropped and %q", f.Flags, f.Error, errDroppedByUser)
	}
	requireStoredBody(t, rig.srv.st, f.ReqBodyHash, f.ReqLen, body)
}

// dialMITMH2 opens a CONNECT tunnel through the rig's proxy and negotiates
// HTTP/2 on the forged leaf, so a test can drive the h2 MITM handler.
func dialMITMH2(t *testing.T, rig *mitmHoldRig) *http2.ClientConn {
	t.Helper()
	raw, err := net.Dial("tcp", rig.addr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { raw.Close() })
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", rig.originHP, rig.originHP)
	cr, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: "CONNECT"})
	if err != nil || cr.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v / %+v", err, cr)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(rig.ca.CertPEM())
	host, _, _ := net.SplitHostPort(rig.originHP)
	tc := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: host, NextProtos: []string{"h2"}})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("client TLS handshake: %v", err)
	}
	if got := tc.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("client leg ALPN = %q, want h2", got)
	}
	cc, err := (&http2.Transport{}).NewClientConn(tc)
	if err != nil {
		t.Fatalf("h2 NewClientConn: %v", err)
	}
	return cc
}
