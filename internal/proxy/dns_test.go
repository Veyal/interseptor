package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Veyal/interseptor/internal/capture"
	"github.com/Veyal/interseptor/internal/dnsroute"
	"github.com/Veyal/interseptor/internal/store"
	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers every A query with ip and counts queries.
func fakeDNS(t *testing.T, ip string) (string, *int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var n int32
	go func() {
		buf := make([]byte, 512)
		for {
			l, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:l]) != nil || len(m.Questions) == 0 {
				continue
			}
			atomic.AddInt32(&n, 1)
			q := m.Questions[0]
			r := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RecursionAvailable: true}, Questions: m.Questions}
			if q.Type == dnsmessage.TypeA {
				a := net.ParseIP(ip).To4()
				r.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1},
					Body:   &dnsmessage.AResource{A: [4]byte(a)},
				}}
			}
			out, _ := r.Pack()
			pc.WriteTo(out, from)
		}
	}()
	return pc.LocalAddr().String(), &n
}

func newDNSServer(t *testing.T, dns string, via bool) *Server {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := New(st, capture.New(st), nil, nil, nil)
	c, err := dnsroute.Parse(dns, via)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetDNS(c)
	return srv
}

func originAt(t *testing.T, h http.HandlerFunc) (string, int) {
	t.Helper()
	o := httptest.NewServer(h)
	t.Cleanup(o.Close)
	_, p, _ := net.SplitHostPort(o.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	return "127.0.0.1", port
}

func TestDNSDialTargetPinsResolvedIPKeepsHost(t *testing.T) {
	_, port := originAt(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "host="+r.Host) })
	dns, n := fakeDNS(t, "127.0.0.1")
	srv := newDNSServer(t, dns, false)
	target := net.JoinHostPort("nx.example.invalid", strconv.Itoa(port))
	for _, via := range []string{"ctx", "upgrade", "raw"} {
		var c net.Conn
		var err error
		switch via {
		case "ctx":
			c, err = srv.dialContext(context.Background(), "tcp", target)
		case "upgrade":
			c, err = srv.dialUpstream("http", "nx.example.invalid", port)
		case "raw":
			c, err = srv.dialRawUpstream("nx.example.invalid", port)
		}
		if err != nil {
			t.Fatalf("%s: %v", via, err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: nx.example.invalid\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("%s: %v", via, err)
		}
		b, _ := io.ReadAll(resp.Body)
		c.Close()
		if !strings.Contains(string(b), "host=nx.example.invalid") {
			t.Fatalf("%s: body %q", via, b)
		}
	}
	if atomic.LoadInt32(n) == 0 {
		t.Fatal("custom DNS server never queried")
	}
}

func TestDNSNoLocalFallback(t *testing.T) {
	// DNS server answers nothing useful (closed port) → must fail, not use system DNS.
	srv := newDNSServer(t, "127.0.0.1:1", false)
	srv.tr.DialContext = nil
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if c, err := srv.dialContext(ctx, "tcp", "localhost:80"); err == nil {
		c.Close()
		t.Fatal("expected failure without local fallback")
	}
}

func TestDNSSelfGuardAppliesToResolvedIP(t *testing.T) {
	ownPort, hits := ownListener(t)
	dns, _ := fakeDNS(t, "127.0.0.1")
	srv := newDNSServer(t, dns, false)
	srv.SetSelfPorts([]int{ownPort})
	_, err := srv.dialContext(context.Background(), "tcp", net.JoinHostPort("alias.example.invalid", strconv.Itoa(ownPort)))
	if err == nil {
		t.Fatal("dial to own listener via DNS alias succeeded")
	}
	if atomic.LoadInt32(hits) != 0 {
		t.Fatal("own listener reached")
	}
}

func TestDNSPlainHTTPThroughHTTPUpstreamUsesConnect(t *testing.T) {
	_, port := originAt(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	var sawConnect atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			sawConnect.Store("non-connect " + r.Method)
			http.Error(w, "x", 400)
			return
		}
		sawConnect.Store(r.Host)
		d, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		h := w.(http.Hijacker)
		c, _, _ := h.Hijack()
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		go io.Copy(d, c)
		io.Copy(c, d)
		c.Close()
		d.Close()
	}))
	defer up.Close()
	dns, _ := fakeDNS(t, "127.0.0.1")
	srv := newDNSServer(t, dns, false)
	if err := srv.SetUpstreamProxy(up.URL); err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go srv.Serve(ln)
	pu, _ := url.Parse("http://" + ln.Addr().String())
	cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second}
	resp, err := cl.Get("http://plain.example.invalid:" + strconv.Itoa(port) + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got, _ := sawConnect.Load().(string); got != "127.0.0.1:"+strconv.Itoa(port) {
		t.Fatalf("upstream saw %q, want CONNECT to pinned IP", got)
	}
}

func TestDNSViaProxyWithoutUpstreamFailsClosed(t *testing.T) {
	srv := newDNSServer(t, "", true)
	if c, err := srv.dialContext(context.Background(), "tcp", "localhost:9"); err == nil {
		c.Close()
		t.Fatal("dialContext should fail closed")
	}
	if c, err := srv.dialRawUpstream("localhost", 9); err == nil {
		c.Close()
		t.Fatal("dialRawUpstream should fail closed")
	}
	if c, err := srv.dialUpstream("http", "localhost", 9); err == nil {
		c.Close()
		t.Fatal("dialUpstream should fail closed")
	}
}

func TestDNSDelegateUsesSocks5H(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	atyp := make(chan byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 3)
		io.ReadFull(c, b)
		c.Write([]byte{5, 0})
		h := make([]byte, 4)
		io.ReadFull(c, h)
		atyp <- h[3]
	}()
	srv := newDNSServer(t, "", true)
	if err := srv.SetUpstreamProxy("socks5://" + ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	srv.dialContext(ctx, "tcp", "host.example.invalid:80")
	select {
	case a := <-atyp:
		if a != 3 {
			t.Fatalf("ATYP=%d, want 3 (domain name)", a)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no SOCKS request")
	}
}

func TestSetDNSZeroRestoresDefault(t *testing.T) {
	srv := newDNSServer(t, "127.0.0.1:5353", true)
	srv.SetDNS(dnsroute.Config{})
	if srv.dns.Load() != nil || srv.customDNS() {
		t.Fatal("zero config should clear DNS")
	}
}

// Live SetDNS changes must never panic or mix routes mid-dial.
func TestDNSLiveChangeStress(t *testing.T) {
	_, port := originAt(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	dns, _ := fakeDNS(t, "127.0.0.1")
	srv := newDNSServer(t, dns, false)
	custom, err := dnsroute.Parse(dns, false)
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				srv.SetDNS(dnsroute.Config{})
			} else {
				srv.SetDNS(custom)
			}
			if i%3 == 0 {
				srv.SetUpstreamProxy(up.URL)
			} else {
				srv.SetUpstreamProxy("")
			}
		}
	}()
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if c, err := srv.dialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
			c.Close()
		}
		if c, err := srv.dialContext(ctx, "tcp", net.JoinHostPort("stress.example.invalid", strconv.Itoa(port))); err == nil {
			c.Close()
		}
		if c, err := srv.dialUpstream("http", "stress.example.invalid", port); err == nil {
			c.Close()
		}
		if c, err := srv.dialRawUpstream("stress.example.invalid", port); err == nil {
			c.Close()
		}
		cancel()
	}
	close(stop)
	<-done
}

// A route change must not let a request ride a connection (an active HTTP/2
// stream survives CloseIdleConnections) opened under the previous route.
func TestRouteChangeDoesNotReuseActiveH2ConnFromOldRoute(t *testing.T) {
	release := make(chan struct{})
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			w.(http.Flusher).Flush()
			io.WriteString(w, "x")
			w.(http.Flusher).Flush()
			<-release
		}
		io.WriteString(w, "ok")
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	defer origin.Close()
	defer close(release)
	var connects int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "x", 400)
			return
		}
		atomic.AddInt32(&connects, 1)
		d, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		c, _, _ := w.(http.Hijacker).Hijack()
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		go io.Copy(d, c)
		io.Copy(c, d)
		c.Close()
		d.Close()
	}))
	defer up.Close()
	srv := New(nil, nil, nil, nil, nil)
	srv.tr.TLSClientConfig = &tls.Config{RootCAs: originPool(origin), NextProtos: []string{"h2", "http/1.1"}}
	get := func(path string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, origin.URL+path, nil)
		resp, err := srv.roundTrip(req)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return resp
	}
	hold := get("/hold") // active h2 stream keeps the direct connection alive
	defer hold.Body.Close()
	if err := srv.SetUpstreamProxy(up.URL); err != nil {
		t.Fatal(err)
	}
	get("/fast").Body.Close()
	if n := atomic.LoadInt32(&connects); n != 1 {
		t.Fatalf("CONNECTs through new upstream = %d; request reused the old route's connection", n)
	}
}

func TestPrepareRouteValidatesWithoutSideEffects(t *testing.T) {
	srv := New(nil, nil, nil, nil, nil)
	if err := srv.SetUpstreamProxy("http://old.example:3128"); err != nil {
		t.Fatal(err)
	}
	before := srv.snapshot()
	for _, tc := range []struct {
		raw string
		ca  []byte
	}{
		{"ftp://user:s3cret@x.example:1", nil},
		{"http://", nil},
		{"http://ok.example:1", []byte("not a pem")},
	} {
		pub, err := srv.PrepareRoute(tc.raw, tc.ca, dnsroute.Config{Server: "127.0.0.1:53"})
		if err == nil || pub != nil {
			t.Fatalf("%q: want error and nil publish, got %v", tc.raw, err)
		}
		if strings.Contains(err.Error(), "s3cret") {
			t.Fatalf("error leaks credentials: %v", err)
		}
	}
	pub, err := srv.PrepareRoute("socks5://new.example:1080", nil, dnsroute.Config{Server: "127.0.0.1:53", ViaProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.snapshot(); got != before {
		t.Fatalf("PrepareRoute mutated state: %+v", got)
	}
	pub()
	got := srv.snapshot()
	if got.up == nil || got.up.Host != "new.example:1080" || got.cfg.Server != "127.0.0.1:53" || !got.cfg.ViaProxy {
		t.Fatalf("publish did not apply all components: %+v", got)
	}
}

func TestPrepareRoutePublishIsAtomic(t *testing.T) {
	srv := New(nil, nil, nil, nil, nil)
	a, err := srv.PrepareRoute("http://a.example:1", nil, dnsroute.Config{Server: "127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := srv.PrepareRoute("http://b.example:1", nil, dnsroute.Config{Server: "127.0.0.2:2", ViaProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				a()
			} else {
				b()
			}
		}
	}()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		r := srv.snapshot()
		if r.up == nil {
			continue
		}
		okA := r.up.Host == "a.example:1" && r.cfg.Server == "127.0.0.1:1" && !r.cfg.ViaProxy
		okB := r.up.Host == "b.example:1" && r.cfg.Server == "127.0.0.2:2" && r.cfg.ViaProxy
		if !okA && !okB {
			close(stop)
			<-done
			t.Fatalf("torn snapshot: up=%s cfg=%+v", r.up.Host, r.cfg)
		}
	}
	close(stop)
	<-done
}

// With explicitly delegated DNS an alias cannot be verified locally, so any
// name on one of our own ports is refused before reaching the proxy.
func TestDelegatedDNSRefusesUnverifiableSelfPortNames(t *testing.T) {
	ownPort, hits := ownListener(t)
	var upHits int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upHits, 1)
		http.Error(w, "x", 502)
	}))
	defer up.Close()
	srv := newDNSServer(t, "", true)
	srv.SetSelfPorts([]int{ownPort})
	if err := srv.SetUpstreamProxy(up.URL); err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(ownPort)
	alias := net.JoinHostPort("alias.example.invalid", port)

	if c, err := srv.dialContext(context.Background(), "tcp", alias); err == nil {
		c.Close()
		t.Fatal("dialContext allowed alias")
	}
	if c, err := srv.dialOriginRaw(context.Background(), "tcp", alias); err == nil {
		c.Close()
		t.Fatal("dialOriginRaw allowed alias")
	}
	if c, err := srv.dialUpstream("http", "alias.example.invalid", ownPort); err == nil {
		c.Close()
		t.Fatal("dialUpstream allowed alias")
	}
	if c, err := srv.dialRawUpstream("alias.example.invalid", ownPort); err == nil {
		c.Close()
		t.Fatal("dialRawUpstream allowed alias")
	}
	if c, err := srv.dialRawUpstream("127.0.0.1", ownPort); err == nil {
		c.Close()
		t.Fatal("dialRawUpstream allowed loopback literal")
	}
	// Plain HTTP goes through the Transport's Proxy hook (no target dial).
	req, _ := http.NewRequest(http.MethodGet, "http://alias.example.invalid:"+port+"/", nil)
	if resp, err := srv.roundTrip(req); err == nil {
		resp.Body.Close()
		t.Fatal("roundTrip allowed alias on self port")
	}
	if atomic.LoadInt32(&upHits) != 0 || atomic.LoadInt32(hits) != 0 {
		t.Fatalf("traffic escaped: upstream=%d own=%d", upHits, atomic.LoadInt32(hits))
	}
	// Other ports and non-delegated mode stay unchanged.
	if err := srv.guardDelegatedSelf(srv.snapshot(), "alias.example.invalid:1"); err != nil {
		t.Fatalf("non-self port refused: %v", err)
	}
}

func TestDefaultRouteIgnoresDelegatedSelfGuard(t *testing.T) {
	srv := New(nil, nil, nil, nil, nil)
	srv.SetSelfPorts([]int{9966})
	if err := srv.guardDelegatedSelf(srv.snapshot(), "alias.example.invalid:9966"); err != nil {
		t.Fatalf("default behavior changed: %v", err)
	}
}

// net/http builds the absolute-form request line from req.Host when set, so a
// Host override could name a different target than the one the guards checked.
func TestDelegatedPlainHTTPRefusesMismatchedHostAuthority(t *testing.T) {
	var seen int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&seen, 1)
		io.WriteString(w, r.RequestURI)
	}))
	defer up.Close()
	srv := newDNSServer(t, "", true)
	if err := srv.SetUpstreamProxy(up.URL); err != nil {
		t.Fatal(err)
	}
	send := func(urlStr, host string) error {
		req, _ := http.NewRequest(http.MethodGet, urlStr, nil)
		req.Host = host
		resp, err := srv.roundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := send("http://a.example.invalid:8080/", "b.example.invalid:8080"); err == nil {
		t.Fatal("mismatched Host accepted")
	}
	if err := send("http://a.example.invalid/", "a.example.invalid:81"); err == nil {
		t.Fatal("mismatched port accepted")
	}
	if err := send("http://b\u00fccher.example.com/", "B\u00dcCHER.example.com"); err == nil {
		t.Fatal("IDN authority mismatch accepted")
	}
	if n := atomic.LoadInt32(&seen); n != 0 {
		t.Fatalf("upstream saw %d mismatched requests", n)
	}
	// Same authority (default port semantics, case) and empty Host pass.
	if err := send("http://a.example.invalid/", "A.example.invalid:80"); err != nil {
		t.Fatalf("matching authority refused: %v", err)
	}
	if err := send("http://a.example.invalid/", ""); err != nil {
		t.Fatalf("empty Host refused: %v", err)
	}
	// Default (non-delegated) behavior is unchanged: Host overrides stay allowed.
	plain := New(nil, nil, nil, nil, nil)
	if err := plain.SetUpstreamProxy(up.URL); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://a.example.invalid/", nil)
	req.Host = "other.example.invalid"
	if resp, err := plain.roundTrip(req); err != nil {
		t.Fatalf("default route refused Host override: %v", err)
	} else {
		resp.Body.Close()
	}
}
