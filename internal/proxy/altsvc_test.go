package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/capture"
	"github.com/Veyal/interseptor/internal/store"
	"github.com/Veyal/interseptor/internal/tlsca"
	"golang.org/x/net/http2"
)

// altSvcH3 is the advertisement an origin uses to send clients to HTTP/3.
const altSvcH3 = `h3=":443"; ma=86400`

// altSvcHandler answers with an Alt-Svc advertisement plus a header that must
// survive, so a test can tell "one header stripped" from "headers dropped".
func altSvcHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", altSvcH3)
		w.Header().Set("X-Origin", "kept")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	}
}

// assertAltSvcStripped checks the client response lost Alt-Svc and nothing else,
// and that the recorded flow still holds the origin's header.
func assertAltSvcStripped(t *testing.T, resp *http.Response, flows []*store.Flow) {
	t.Helper()
	if got := resp.Header.Get("Alt-Svc"); got != "" {
		t.Fatalf("client received Alt-Svc %q; want it stripped (HTTP/3 is not proxied)", got)
	}
	if got := resp.Header.Get("X-Origin"); got != "kept" {
		t.Fatalf("client X-Origin = %q, want kept (other headers must pass unchanged)", got)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/plain" {
		t.Fatalf("client Content-Type = %q, want text/plain", got)
	}
	if len(flows) == 0 {
		t.Fatal("no flow recorded")
	}
	if got := http.Header(flows[0].ResHeaders).Get("Alt-Svc"); got != altSvcH3 {
		t.Fatalf("recorded flow Alt-Svc = %q, want %q (capture keeps the origin header)", got, altSvcH3)
	}
}

func TestProxyStripsAltSvcFromPlainHTTP(t *testing.T) {
	origin := httptest.NewServer(altSvcHandler())
	defer origin.Close()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	srv := New(st, capture.New(st), nil, nil, nil)
	proxyServer := httptest.NewServer(srv)
	defer proxyServer.Close()
	proxyURL, _ := url.Parse(proxyServer.URL)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	resp, err := client.Get(origin.URL + "/page")
	if err != nil {
		t.Fatalf("plain HTTP through proxy: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	assertAltSvcStripped(t, resp, waitFlows(t, st, 1))
}

func TestProxyMITMStripsAltSvc(t *testing.T) {
	origin := httptest.NewTLSServer(altSvcHandler())
	defer origin.Close()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	ca, err := tlsca.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	srv := New(st, capture.New(st), ca, nil, nil)
	srv.tr.TLSClientConfig = &tls.Config{RootCAs: originPool(origin)}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go srv.Serve(ln)

	clientPool := x509.NewCertPool()
	clientPool.AppendCertsFromPEM(ca.CertPEM())
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: clientPool},
		},
		Timeout: 5 * time.Second,
	}

	resp, err := client.Get(origin.URL + "/page")
	if err != nil {
		t.Fatalf("intercepted HTTPS through proxy: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if resp.ProtoMajor != 1 {
		t.Fatalf("client leg proto = %s, want HTTP/1.1", resp.Proto)
	}
	assertAltSvcStripped(t, resp, waitFlows(t, st, 1))
}

func TestProxyMITMHTTP2StripsAltSvc(t *testing.T) {
	origin := httptest.NewUnstartedServer(altSvcHandler())
	origin.EnableHTTP2 = true
	origin.StartTLS()
	defer origin.Close()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	ca, err := tlsca.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("proxy CA: %v", err)
	}
	srv := New(st, capture.New(st), ca, nil, nil)
	srv.tr.TLSClientConfig = &tls.Config{
		RootCAs:    originPool(origin),
		NextProtos: []string{"h2", "http/1.1"},
	}
	srv.tr.ForceAttemptHTTP2 = true

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go srv.Serve(ln)

	originHost := strings.TrimPrefix(origin.URL, "https://")
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", originHost, originHost)
	connResp, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: "CONNECT"})
	if err != nil || connResp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %v / %v", err, connResp)
	}

	clientPool := x509.NewCertPool()
	clientPool.AppendCertsFromPEM(ca.CertPEM())
	host, _, _ := net.SplitHostPort(originHost)
	tlsClient := tls.Client(raw, &tls.Config{
		RootCAs:    clientPool,
		ServerName: host,
		NextProtos: []string{"h2"},
	})
	if err := tlsClient.Handshake(); err != nil {
		t.Fatalf("client TLS handshake: %v", err)
	}
	if got := tlsClient.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Skipf("proxy did not negotiate h2 on the client leg (got %q); no h2 client leg to test", got)
	}

	cc, err := (&http2.Transport{}).NewClientConn(tlsClient)
	if err != nil {
		t.Fatalf("h2 NewClientConn: %v", err)
	}
	defer cc.Close()
	req, err := http.NewRequest(http.MethodGet, "https://"+originHost+"/page", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("h2 round trip: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	assertAltSvcStripped(t, resp, waitFlows(t, st, 1))
}
