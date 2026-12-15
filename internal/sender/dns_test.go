package sender

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Veyal/interseptor/internal/capture"
	"github.com/Veyal/interseptor/internal/dnsroute"
	"github.com/Veyal/interseptor/internal/store"
	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers every A query with ip and counts queries.
func fakeDNS(t *testing.T, ip string) (addr string, queries *int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var n int32
	go func() {
		buf := make([]byte, 1500)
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
			r := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true}, Questions: m.Questions}
			if q.Type == dnsmessage.TypeA {
				var a [4]byte
				copy(a[:], net.ParseIP(ip).To4())
				r.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1}, Body: &dnsmessage.AResource{A: a}}}
			}
			out, _ := r.Pack()
			pc.WriteTo(out, from)
		}
	}()
	return pc.LocalAddr().String(), &n
}

// connectProxy is a minimal HTTP CONNECT proxy; it records the CONNECT targets.
func connectProxy(t *testing.T) (*url.URL, *[]string, func() int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var targets []string
	var cnt int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				atomic.AddInt32(&cnt, 1)
				targets = append(targets, req.Host)
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
				go io.Copy(up, br)
				io.Copy(c, up)
			}()
		}
	}()
	u, _ := url.Parse("http://" + ln.Addr().String())
	return u, &targets, func() int32 { return atomic.LoadInt32(&cnt) }
}

func newDNSSender(t *testing.T) *Sender {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return New(st, capture.New(st))
}

func originHost(t *testing.T) (port string, hosts chan string) {
	t.Helper()
	hosts = make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hosts <- r.Host
		w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	_, port, _ = net.SplitHostPort(srv.Listener.Addr().String())
	return port, hosts
}

func mustDNS(t *testing.T, server string, via bool) dnsroute.Config {
	t.Helper()
	c, err := dnsroute.Parse(server, via)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCustomDNSResolvesTargetDefaultAndOptions(t *testing.T) {
	dnsAddr, queries := fakeDNS(t, "127.0.0.1")
	port, hosts := originHost(t)
	s := newDNSSender(t)
	s.SetDNS(mustDNS(t, dnsAddr, false))
	for name, opts := range map[string]*SendOptions{
		"default": nil,
		"options": {},
		"raw":     {RawWire: true},
	} {
		f, err := s.Send(Request{Method: "GET", URL: "http://target.invalid:" + port + "/", Options: opts})
		if err != nil || f.Error != "" || f.Status != 200 {
			t.Fatalf("%s: err=%v flow=%+v", name, err, f)
		}
		if h := <-hosts; h != "target.invalid:"+port {
			t.Fatalf("%s: Host = %q", name, h)
		}
	}
	if atomic.LoadInt32(queries) == 0 {
		t.Fatal("custom DNS server was never queried")
	}
}

func TestCustomDNSNoSystemFallback(t *testing.T) {
	port, _ := originHost(t)
	s := newDNSSender(t)
	// Nothing listens on this DNS port: the send must fail, not fall back.
	s.SetDNS(mustDNS(t, "127.0.0.1:1", false))
	f, _ := s.Send(Request{Method: "GET", URL: "http://localhost:" + port + "/"})
	if f == nil || f.Error == "" {
		t.Fatalf("send succeeded without DNS: %+v", f)
	}
}

func TestCustomDNSKeepsGuardsAndOverrides(t *testing.T) {
	dnsAddr, _ := fakeDNS(t, "127.0.0.1")
	port, hosts := originHost(t)
	s := newDNSSender(t)
	s.SetDNS(mustDNS(t, dnsAddr, false))
	g := &IPGuard{BlockPrivate: true}
	f, _ := s.Send(Request{Method: "GET", URL: "http://target.invalid:" + port + "/", Options: &SendOptions{Guard: g}})
	if f == nil || !strings.Contains(f.Error, "blocked by IP guard") {
		t.Fatalf("guard did not block resolved private IP: %+v", f)
	}
	select {
	case <-hosts:
		t.Fatal("origin reached despite guard")
	default:
	}
	// DNS override wins over the custom server.
	f, _ = s.Send(Request{Method: "GET", URL: "http://override.invalid:" + port + "/", Options: &SendOptions{DNSOverride: map[string]string{"override.invalid": "127.0.0.1"}}})
	if f == nil || f.Status != 200 {
		t.Fatalf("override send: %+v", f)
	}
	// Own listener on the resolved IP is refused.
	pn, _ := net.LookupPort("tcp", port)
	s.SetOwnListenerCheck(func(ip net.IP, p int) bool { return p == pn && ip.IsLoopback() })
	f, _ = s.Send(Request{Method: "GET", URL: "http://target.invalid:" + port + "/"})
	if f == nil || !strings.Contains(f.Error, "own listener") {
		t.Fatalf("own-listener check skipped: %+v", f)
	}
}

func TestCustomDNSViaHTTPProxyTunnelsPinnedIP(t *testing.T) {
	dnsAddr, _ := fakeDNS(t, "127.0.0.1")
	port, hosts := originHost(t)
	proxy, targets, count := connectProxy(t)
	s := newDNSSender(t)
	if err := s.SetUpstreamProxy(proxy.String()); err != nil {
		t.Fatal(err)
	}
	s.SetDNS(mustDNS(t, dnsAddr, false))
	for name, opts := range map[string]*SendOptions{
		"default": nil,
		"options": {},
		"raw":     {RawWire: true}, // CONNECT carries the verbatim bytes
	} {
		f, err := s.Send(Request{Method: "GET", URL: "http://target.invalid:" + port + "/", Options: opts})
		if err != nil || f.Status != 200 {
			t.Fatalf("%s: err=%v flow=%+v", name, err, f)
		}
		if h := <-hosts; h != "target.invalid:"+port {
			t.Fatalf("%s: Host = %q", name, h)
		}
	}
	if count() != 3 {
		t.Fatalf("CONNECT count = %d, want 3 (even for plain HTTP)", count())
	}
	for _, tg := range *targets {
		if tg != "127.0.0.1:"+port {
			t.Fatalf("CONNECT target %q is not the pinned IP", tg)
		}
	}
	if s.RawWireUpstreamRefusal() != "" {
		t.Fatal("raw refused although the proxy only tunnels")
	}
}

func TestCustomDNSHTTPSKeepsOriginTLSPolicy(t *testing.T) {
	dnsAddr, _ := fakeDNS(t, "127.0.0.1")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	proxy, _, count := connectProxy(t)
	s := newDNSSender(t)
	s.SetUpstreamProxy(proxy.String())
	s.SetDNS(mustDNS(t, dnsAddr, false))
	// Self-signed origin: default and options clients accept it (VerifyTLS false).
	for name, opts := range map[string]*SendOptions{"default": nil, "options": {ServerName: "sni.example.com"}} {
		f, err := s.Send(Request{Method: "GET", URL: "https://target.invalid:" + port + "/", Options: opts})
		if err != nil || f.Status != 200 {
			t.Fatalf("%s: err=%v flow=%+v", name, err, f)
		}
	}
	// VerifyTLS still verifies the origin (self-signed fails).
	f, _ := s.Send(Request{Method: "GET", URL: "https://target.invalid:" + port + "/", Options: &SendOptions{VerifyTLS: true}})
	if f == nil || f.Error == "" {
		t.Fatalf("VerifyTLS ignored under custom DNS: %+v", f)
	}
	if count() < 2 {
		t.Fatalf("CONNECT count = %d", count())
	}
}

func TestDNSViaProxyWithoutServerDelegatesNames(t *testing.T) {
	port, _ := originHost(t)
	s := newDNSSender(t)
	s.SetDNS(mustDNS(t, "", true))
	// No upstream: refuse rather than resolve locally.
	f, _ := s.Send(Request{Method: "GET", URL: "http://localhost:" + port + "/"})
	if f == nil || !strings.Contains(f.Error, "requires an upstream proxy") {
		t.Fatalf("missing upstream not rejected: %+v", f)
	}
	f, _ = s.Send(Request{Method: "GET", URL: "http://localhost:" + port + "/", Options: &SendOptions{}})
	if f == nil || !strings.Contains(f.Error, "requires an upstream proxy") {
		t.Fatalf("options: missing upstream not rejected: %+v", f)
	}
}

// socksNames starts a SOCKS5 server that records the address type and host it
// is asked to connect to, then replies with failure.
func socksNames(t *testing.T) (*url.URL, func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 262)
				io.ReadFull(c, b[:2])
				io.ReadFull(c, b[:int(b[1])])
				c.Write([]byte{5, 0})
				io.ReadFull(c, b[:4])
				switch b[3] {
				case 1:
					io.ReadFull(c, b[:6])
					ch <- net.IP(b[:4]).String()
				case 3:
					io.ReadFull(c, b[:1])
					n := int(b[0])
					io.ReadFull(c, b[:n+2])
					ch <- string(b[:n])
				}
				c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			}()
		}
	}()
	u, _ := url.Parse("socks5://" + ln.Addr().String())
	return u, func() []string {
		var out []string
		for {
			select {
			case v := <-ch:
				out = append(out, v)
			default:
				return out
			}
		}
	}
}

func TestDNSViaProxyDelegatesNameToSocks5AndFailsClosed(t *testing.T) {
	up, seen := socksNames(t)
	s := newDNSSender(t)
	if err := s.SetUpstreamProxy(up.String()); err != nil {
		t.Fatal(err)
	}
	s.SetDNS(mustDNS(t, "", true))
	// Plain socks5 behaves like socks5h: the name goes to the proxy unresolved.
	for _, opts := range []*SendOptions{nil, {}} {
		s.Send(Request{Method: "GET", URL: "http://never-resolves.invalid:80/", Options: opts})
	}
	got := seen()
	if len(got) != 2 || got[0] != "never-resolves.invalid" || got[1] != "never-resolves.invalid" {
		t.Fatalf("proxy saw %v, want the unresolved name twice", got)
	}
	// Fail closed under a private-blocking guard.
	f, _ := s.Send(Request{Method: "GET", URL: "http://never-resolves.invalid:80/", Options: &SendOptions{Guard: &IPGuard{BlockPrivate: true}}})
	if f == nil || !strings.Contains(f.Error, "blocked by IP guard") {
		t.Fatalf("guard did not fail closed: %+v", f)
	}
	if got := seen(); len(got) != 0 {
		t.Fatalf("name leaked to proxy: %v", got)
	}
	// Own ports fail closed too.
	s.SetOwnPorts(func() []int { return []int{9966} })
	f, _ = s.Send(Request{Method: "GET", URL: "http://never-resolves.invalid:9966/"})
	if f == nil || !strings.Contains(f.Error, "own listener") {
		t.Fatalf("own port not refused: %+v", f)
	}
}

func TestSetDNSInvalidatesPooledClients(t *testing.T) {
	s := newDNSSender(t)
	if _, err := s.clientFor(&SendOptions{}, s.curRoute()); err != nil {
		t.Fatal(err)
	}
	s.SetDNS(mustDNS(t, "127.0.0.1:5353", false))
	s.optCl.mu.Lock()
	n := len(s.optCl.m)
	s.optCl.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d cached clients survive SetDNS", n)
	}
	if got := s.curRoute().dns.Server; got != "127.0.0.1:5353" {
		t.Fatalf("server = %q", got)
	}
}

func TestZeroDNSConfigUnchanged(t *testing.T) {
	port, hosts := originHost(t)
	s := newDNSSender(t)
	f, err := s.Send(Request{Method: "GET", URL: "http://localhost:" + port + "/"})
	if err != nil || f.Status != 200 {
		t.Fatalf("%v %+v", err, f)
	}
	<-hosts
}
