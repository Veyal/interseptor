package proxy

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/capture"
	"github.com/Veyal/interseptor/internal/store"
	"github.com/Veyal/interseptor/internal/tlsca"
)

// connectRig starts a proxy whose auto-bypass is on, so a test can see which
// CONNECT outcomes are treated as pinning.
type connectRig struct {
	t   *testing.T
	srv *Server
	st  *store.Store
	ln  net.Listener
}

func newConnectRig(t *testing.T) *connectRig {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	ca, err := tlsca.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	srv := New(st, capture.New(st), ca, nil, nil)
	srv.SetAutoBypassOnPinFailure(true)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go srv.Serve(ln)
	return &connectRig{t: t, srv: srv, st: st, ln: ln}
}

// connect opens a CONNECT tunnel and returns the raw (post-200) connection.
func (r *connectRig) connect(host string) net.Conn {
	r.t.Helper()
	raw, err := net.Dial("tcp", r.ln.Addr().String())
	if err != nil {
		r.t.Fatalf("dial: %v", err)
	}
	r.t.Cleanup(func() { raw.Close() })
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	resp, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		r.t.Fatalf("CONNECT %s: %v / %v", host, err, resp)
	}
	return raw
}

// A client that opens CONNECT and then speaks a non-TLS protocol (plain HTTP,
// SSH) is not rejecting a certificate. Recording that as pinning used to
// auto-bypass the host, so later real HTTPS to it was no longer intercepted.
func TestConnectNonTLSProtocolIsNotPinning(t *testing.T) {
	rig := newConnectRig(t)
	host := "plain.example.com:443"
	conn := rig.connect(host)

	// What a misconfigured client (or a non-TLS service on 443) sends.
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: plain.example.com\r\n\r\n"); err != nil {
		t.Fatalf("write plaintext request: %v", err)
	}
	// The proxy closes the tunnel; whatever it answers is not a certificate error.
	_, _ = conn.Read(make([]byte, 256))

	flows := waitFlows(t, rig.st, 1)
	f := flows[0]
	if !strings.Contains(f.Error, "non-TLS") {
		t.Fatalf("flow error = %q, want it to name a non-TLS protocol", f.Error)
	}
	if f.Flags&store.FlagTLSFailed != 0 {
		t.Fatalf("flow flags = %d, must not carry FlagTLSFailed (no certificate was rejected)", f.Flags)
	}
	tags, err := rig.st.FlowTags(f.ID)
	if err != nil {
		t.Fatalf("FlowTags: %v", err)
	}
	if len(tags) != 1 || tags[0] != "non-tls-connect" {
		t.Fatalf("tags = %v, want exactly [non-tls-connect]", tags)
	}
	if hosts := rig.srv.TLSBypassHosts(); len(hosts) != 0 {
		t.Fatalf("bypass list = %v, want empty: a non-TLS client is not a pinning signal", hosts)
	}
}

// A client that does start TLS but rejects the minted certificate is still a
// pinning/CA signal: it keeps the flag, the tags, and the auto-bypass.
func TestConnectCertificateRejectionStillAutoBypasses(t *testing.T) {
	rig := newConnectRig(t)
	host := "pinned.example.com:443"
	conn := rig.connect(host)

	// No RootCAs: the client rejects the proxy's leaf.
	tlsClient := tls.Client(conn, &tls.Config{ServerName: "pinned.example.com"})
	if err := tlsClient.Handshake(); err == nil {
		t.Fatal("client handshake succeeded; the proxy CA is not trusted by this client")
	}

	flows := waitFlows(t, rig.st, 1)
	f := flows[0]
	if f.Flags&store.FlagTLSFailed == 0 {
		t.Fatalf("flow flags = %d, want FlagTLSFailed for a rejected certificate", f.Flags)
	}
	tags, err := rig.st.FlowTags(f.ID)
	if err != nil {
		t.Fatalf("FlowTags: %v", err)
	}
	// The source tag is "ssl-pinning?"; the store's tag normalizer drops the
	// question mark, so the stored form is what a reader sees.
	for _, want := range []string{"tls-failed", "ssl-pinning"} {
		if !hasTag(tags, want) {
			t.Fatalf("tags = %v, want %q", tags, want)
		}
	}
	if !hasHost(rig.srv.TLSBypassHosts(), "pinned.example.com") {
		t.Fatalf("bypass list = %v, want pinned.example.com added", rig.srv.TLSBypassHosts())
	}
}

func hasTag(tags []string, want string) bool {
	for _, tag := range tags {
		if tag == want {
			return true
		}
	}
	return false
}

func hasHost(hosts []string, want string) bool {
	for _, h := range hosts {
		if h == want {
			return true
		}
	}
	return false
}
