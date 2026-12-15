package sender

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// forwardProxy is an HTTP proxy that answers absolute-URI requests itself and
// records them.
func forwardProxy(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.String())
		mu.Unlock()
		w.Write([]byte("via-proxy"))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), seen...) }
}

// A route change between the proxy decision and the dial must not mix the old
// proxy choice with the new DNS config (the origin name would reach a direct
// dialer): a send keeps the route it started with.
func TestDNSSwitchMidSendKeepsStartingRoute(t *testing.T) {
	for name, opts := range map[string]*SendOptions{"default": nil, "options": {}} {
		t.Run(name, func(t *testing.T) {
			dnsAddr, queries := fakeDNS(t, "127.0.0.1")
			port, _ := originHost(t)
			fwd, seen := forwardProxy(t)
			s := newDNSSender(t)
			if err := s.SetUpstreamProxy(fwd.URL); err != nil {
				t.Fatal(err)
			}
			var once sync.Once
			s.SetOwnPorts(func() []int { // runs after the proxy hook chose the proxy
				once.Do(func() { s.SetDNS(mustDNS(t, dnsAddr, false)) })
				return nil
			})
			f, err := s.Send(Request{Method: "GET", URL: "http://target.invalid:" + port + "/", Options: opts})
			if err != nil || f.Error != "" || f.Status != 200 {
				t.Fatalf("err=%v flow=%+v", err, f)
			}
			if got := seen(); len(got) != 1 || !strings.Contains(got[0], "target.invalid") {
				t.Fatalf("proxy saw %v, want the original-route absolute request", got)
			}
			if n := atomic.LoadInt32(queries); n != 0 {
				t.Fatalf("custom DNS queried %d times by a send started on the old route", n)
			}
		})
	}
}

// Switching to pinned DNS between the TCP connect to an HTTPS proxy and the TLS
// handshake must not drop proxy certificate verification.
func TestDNSSwitchDuringProxyDialKeepsProxyTLSVerification(t *testing.T) {
	for name, opts := range map[string]*SendOptions{"default": nil, "options": {}} {
		t.Run(name, func(t *testing.T) {
			dnsAddr, _ := fakeDNS(t, "127.0.0.1")
			port, _ := originHost(t)
			proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("via-proxy")) }))
			defer proxy.Close()
			s := newDNSSender(t)
			if err := s.SetUpstreamProxy(proxy.URL); err != nil { // self-signed, no CA configured
				t.Fatal(err)
			}
			var once sync.Once
			s.SetOwnListenerCheck(func(net.IP, int) bool { // runs at TCP connect time
				once.Do(func() { s.SetDNS(mustDNS(t, dnsAddr, false)) })
				return false
			})
			f, _ := s.Send(Request{Method: "GET", URL: "http://target.invalid:" + port + "/", Options: opts})
			if f == nil || f.Error == "" || f.Status == 200 {
				t.Fatalf("proxy certificate went unverified after a mid-dial switch: %+v", f)
			}
		})
	}
}

// A held in-flight request survives SetDNS on its own route, and the next send
// uses the new one.
func TestSetDNSWithHeldRequest(t *testing.T) {
	dnsAddr, queries := fakeDNS(t, "127.0.0.1")
	hold, started := make(chan struct{}), make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			started <- struct{}{}
			<-hold
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	s := newDNSSender(t)
	type res struct {
		status int
		err    string
	}
	done := make(chan res, 1)
	go func() {
		f, err := s.Send(Request{Method: "GET", URL: "http://localhost:" + port + "/hold"})
		if err != nil {
			done <- res{err: err.Error()}
			return
		}
		done <- res{f.Status, f.Error}
	}()
	<-started
	s.SetDNS(mustDNS(t, dnsAddr, false))
	close(hold)
	if r := <-done; r.status != 200 {
		t.Fatalf("held request: %+v", r)
	}
	if n := atomic.LoadInt32(queries); n != 0 {
		t.Fatalf("held request re-resolved through the new DNS (%d queries)", n)
	}
	f, _ := s.Send(Request{Method: "GET", URL: "http://target.invalid:" + port + "/"})
	if f == nil || f.Status != 200 || atomic.LoadInt32(queries) == 0 {
		t.Fatalf("next send did not use the new DNS: %+v", f)
	}
}
