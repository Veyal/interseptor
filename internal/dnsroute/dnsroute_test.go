package dnsroute

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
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

	"golang.org/x/net/dns/dnsmessage"
)

func TestParse(t *testing.T) {
	ok := map[string]string{
		"": "", " 1.1.1.1 ": "1.1.1.1:53", "1.1.1.1:5353": "1.1.1.1:5353",
		"::1": "[::1]:53", "[::1]": "[::1]:53", "[2001:db8::1]:853": "[2001:db8::1]:853",
	}
	for in, want := range ok {
		c, err := Parse(in, true)
		if err != nil || c.Server != want || !c.ViaProxy {
			t.Errorf("Parse(%q)=%+v,%v want %q", in, c, err, want)
		}
	}
	for _, in := range []string{"dns.example.com", "1.1.1.1:0", "1.1.1.1:65536", "1.1.1.1:x", "[::1", "1.1.1.1:"} {
		if _, err := Parse(in, false); err == nil {
			t.Errorf("Parse(%q) should fail", in)
		}
	}
}

func TestLiteralAndDelegate(t *testing.T) {
	c := Config{Server: "127.0.0.1:1"}
	ips, err := c.LookupIPAddr(context.Background(), "192.0.2.7", nil, nil, nil)
	if err != nil || len(ips) != 1 || ips[0].IP.String() != "192.0.2.7" {
		t.Fatalf("literal: %v %v", ips, err)
	}
	if _, err := (Config{ViaProxy: true}).LookupIPAddr(context.Background(), "example.com", nil, nil, nil); err != ErrDelegate {
		t.Fatalf("want ErrDelegate got %v", err)
	}
	if _, err := (Config{Server: "127.0.0.1:53", ViaProxy: true}).LookupIPAddr(context.Background(), "example.com", nil, nil, nil); err == nil {
		t.Fatal("via proxy without upstream must fail")
	}
}

func answer(wire []byte, trunc bool) []byte {
	var m dnsmessage.Message
	if m.Unpack(wire) != nil || len(m.Questions) == 0 {
		return nil
	}
	q := m.Questions[0]
	m.Header.Response = true
	m.Header.Truncated = trunc
	m.Answers = nil
	if !trunc && strings.HasPrefix(q.Name.String(), "nx.") {
		m.Header.RCode = dnsmessage.RCodeNameError
	} else if !trunc {
		rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 1}
		if q.Type == dnsmessage.TypeA {
			m.Answers = []dnsmessage.Resource{{Header: rh, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}
		} else if q.Type == dnsmessage.TypeAAAA {
			m.Answers = []dnsmessage.Resource{{Header: rh, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0xd, 0xb8, 15: 1}}}}
		}
	}
	out, _ := m.Pack()
	return out
}

func serveTCPDNS(t *testing.T, l net.Listener) {
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				r := answer(q, false)
				binary.BigEndian.PutUint16(lb[:], uint16(len(r)))
				c.Write(append(lb[:], r...))
			}()
		}
	}()
}

func startDNS(t *testing.T, truncUDP bool) (addr string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	serveTCPDNS(t, l)
	pc, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(answer(buf[:n], truncUDP), from)
		}
	}()
	return l.Addr().String()
}

func ipset(ips []net.IPAddr) string {
	var s []string
	for _, i := range ips {
		s = append(s, i.IP.String())
	}
	return strings.Join(s, ",")
}

func TestDirectUDPAndTCPFallback(t *testing.T) {
	for _, trunc := range []bool{false, true} {
		addr := startDNS(t, trunc)
		ips, err := Config{Server: addr}.LookupIPAddr(context.Background(), "host.example.com", nil, nil, nil)
		if err != nil || ipset(ips) != "192.0.2.1,2001:db8::1" {
			t.Fatalf("trunc=%v: %v %v", trunc, ips, err)
		}
	}
}

func TestLookupFailures(t *testing.T) {
	addr := startDNS(t, false)
	if _, err := (Config{Server: addr}).LookupIPAddr(context.Background(), "nx.example.com", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "no such host") {
		t.Fatalf("nxdomain: %v", err)
	}
	// Silent UDP server: bounded by context.
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := (Config{Server: pc.LocalAddr().String()}).LookupIPAddr(ctx, "a.example.com", nil, nil, nil); err == nil {
		t.Fatal("expected timeout")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("not bounded by context")
	}
}

// connectProxy is an HTTP CONNECT proxy that checks auth and counts tunnels.
func connectProxy(t *testing.T, tls bool, wantAuth string, n *atomic.Int32) *httptest.Server {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "no", 400)
			return
		}
		if wantAuth != "" && r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(wantAuth)) {
			http.Error(w, "auth", http.StatusProxyAuthRequired)
			return
		}
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		n.Add(1)
		w.WriteHeader(200)
		cc, _, _ := w.(http.Hijacker).Hijack()
		go func() { io.Copy(up, cc); up.Close() }()
		go func() { io.Copy(cc, up); cc.Close() }()
	})
	if tls {
		s := httptest.NewTLSServer(h)
		t.Cleanup(s.Close)
		return s
	}
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

func TestTunneledDNSHTTPAndHTTPS(t *testing.T) {
	dns := startDNS(t, false)
	var n atomic.Int32
	for _, secure := range []bool{false, true} {
		p := connectProxy(t, secure, "u:p w", &n)
		u, _ := url.Parse(p.URL)
		u.User = url.UserPassword("u", "p w")
		before := n.Load()
		ips, err := Config{Server: dns, ViaProxy: true}.LookupIPAddr(context.Background(), "host.example.com", u, rootsOf(p), nil)
		if err != nil || ipset(ips) != "192.0.2.1,2001:db8::1" || n.Load() <= before {
			t.Fatalf("secure=%v: %v %v tunnels=%d", secure, ips, err, n.Load())
		}
	}
}

func TestTunnelAuthAndTLSFailures(t *testing.T) {
	dns := startDNS(t, false)
	var n atomic.Int32
	p := connectProxy(t, false, "u:p", &n)
	u, _ := url.Parse(p.URL)
	if _, err := Tunnel(context.Background(), u, nil, nil, dns); err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("missing auth: %v", err)
	}
	u.User = url.UserPassword("u", "bad")
	if _, err := Tunnel(context.Background(), u, nil, nil, dns); err == nil {
		t.Fatal("bad auth must fail")
	}
	ps := connectProxy(t, true, "", &n)
	us, _ := url.Parse(ps.URL)
	if _, err := Tunnel(context.Background(), us, nil, nil, dns); err == nil {
		t.Fatal("untrusted proxy cert must fail")
	}
	if _, err := Tunnel(context.Background(), u, nil, nil, "dns.example.com:53"); err == nil {
		t.Fatal("hostname destination must be rejected")
	}
	if _, err := Tunnel(context.Background(), u, nil, nil, "1.1.1.1:0"); err == nil {
		t.Fatal("bad port must be rejected")
	}
	if _, err := Tunnel(context.Background(), &url.URL{Scheme: "ftp", Host: "x"}, nil, nil, dns); err == nil {
		t.Fatal("bad scheme")
	}
}

func TestTunnelCancel(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close() // never answers
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	u := &url.URL{Scheme: "http", Host: l.Addr().String()}
	if _, err := Tunnel(ctx, u, nil, nil, "192.0.2.1:53"); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("expected prompt cancel, got %v after %v", err, time.Since(start))
	}
}

// fakeSOCKS speaks just enough SOCKS5 (user/pass auth, CONNECT by IP) to test.
func fakeSOCKS(t *testing.T, user, pass string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				br := bufio.NewReader(c)
				hdr := make([]byte, 2)
				io.ReadFull(br, hdr)
				io.ReadFull(br, make([]byte, hdr[1]))
				c.Write([]byte{5, 2})
				v := make([]byte, 2)
				io.ReadFull(br, v)
				u := make([]byte, v[1])
				io.ReadFull(br, u)
				pl, _ := br.ReadByte()
				p := make([]byte, pl)
				io.ReadFull(br, p)
				if string(u) != user || string(p) != pass {
					c.Write([]byte{1, 1})
					c.Close()
					return
				}
				c.Write([]byte{1, 0})
				req := make([]byte, 4)
				io.ReadFull(br, req)
				var ip net.IP
				switch req[3] {
				case 1:
					ip = make(net.IP, 4)
				case 4:
					ip = make(net.IP, 16)
				default:
					c.Close()
					return
				}
				io.ReadFull(br, ip)
				pb := make([]byte, 2)
				io.ReadFull(br, pb)
				up, err := net.Dial("tcp", net.JoinHostPort(ip.String(), itoa(binary.BigEndian.Uint16(pb))))
				if err != nil {
					c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					c.Close()
					return
				}
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go func() { io.Copy(up, br); up.Close() }()
				io.Copy(c, up)
				c.Close()
			}()
		}
	}()
	return l.Addr().String()
}

func itoa(n uint16) string { return strconv.Itoa(int(n)) }

func rootsOf(s *httptest.Server) *x509.CertPool {
	if s.TLS == nil {
		return nil
	}
	p := x509.NewCertPool()
	p.AddCert(s.Certificate())
	return p
}

func TestTunneledDNSSOCKS(t *testing.T) {
	dns := startDNS(t, false)
	s := fakeSOCKS(t, "su", "sp")
	u := &url.URL{Scheme: "socks5h", Host: s, User: url.UserPassword("su", "sp")}
	ips, err := Config{Server: dns, ViaProxy: true}.LookupIPAddr(context.Background(), "host.example.com", u, nil, nil)
	if err != nil || ipset(ips) != "192.0.2.1,2001:db8::1" {
		t.Fatalf("%v %v", ips, err)
	}
	u.User = url.UserPassword("su", "wrong")
	if _, err := (Config{Server: dns, ViaProxy: true}).LookupIPAddr(context.Background(), "host.example.com", u, nil, nil); err == nil {
		t.Fatal("bad SOCKS auth must fail")
	}
}

func TestProxyAddrDefaults(t *testing.T) {
	for s, want := range map[string]string{"http://p": "p:80", "https://p": "p:443", "socks5://p": "p:1080", "socks5h://p:9": "p:9"} {
		u, _ := url.Parse(s)
		if got := proxyAddr(u); got != want {
			t.Errorf("%s: %s want %s", s, got, want)
		}
	}
}

func mkResp(t *testing.T, id uint16, mut func(*dnsmessage.Message)) []byte {
	t.Helper()
	n := dnsmessage.MustNewName("host.example.com.")
	rh := dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 1}
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, Response: true},
		Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers:   []dnsmessage.Resource{{Header: rh, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}},
	}
	if mut != nil {
		mut(&m)
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseAnswerStrict(t *testing.T) {
	n := dnsmessage.MustNewName("host.example.com.")
	cn := dnsmessage.MustNewName("alias.example.net.")
	other := dnsmessage.MustNewName("evil.example.org.")
	a := func(name dnsmessage.Name, cls dnsmessage.Class) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: cls}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 9}}}
	}
	cname := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: cn}}
	cases := []struct {
		name string
		id   uint16
		mut  func(*dnsmessage.Message)
		want string // "" = error
	}{
		{"ok", 7, nil, "192.0.2.1"},
		{"wrong id", 8, nil, ""},
		{"not response", 7, func(m *dnsmessage.Message) { m.Response = false }, ""},
		{"bad opcode", 7, func(m *dnsmessage.Message) { m.OpCode = 2 }, ""},
		{"no question", 7, func(m *dnsmessage.Message) { m.Questions = nil }, ""},
		{"two questions", 7, func(m *dnsmessage.Message) { m.Questions = append(m.Questions, m.Questions[0]) }, ""},
		{"wrong qname", 7, func(m *dnsmessage.Message) { m.Questions[0].Name = other }, ""},
		{"wrong qtype", 7, func(m *dnsmessage.Message) { m.Questions[0].Type = dnsmessage.TypeAAAA }, ""},
		{"wrong qclass", 7, func(m *dnsmessage.Message) { m.Questions[0].Class = dnsmessage.ClassCHAOS }, ""},
		{"case-insensitive qname", 7, func(m *dnsmessage.Message) { m.Questions[0].Name = dnsmessage.MustNewName("HOST.Example.COM.") }, "192.0.2.1"},
		{"unrelated owner dropped", 7, func(m *dnsmessage.Message) { m.Answers = []dnsmessage.Resource{a(other, dnsmessage.ClassINET)} }, ""},
		{"non-IN dropped", 7, func(m *dnsmessage.Message) { m.Answers = []dnsmessage.Resource{a(n, dnsmessage.ClassCHAOS)} }, ""},
		{"cname chain", 7, func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{a(cn, dnsmessage.ClassINET), cname}
		}, "192.0.2.9"},
		{"extra unrelated ignored", 7, func(m *dnsmessage.Message) { m.Answers = append(m.Answers, a(other, dnsmessage.ClassINET)) }, "192.0.2.1"},
	}
	for _, c := range cases {
		ips, err := parseAnswer(mkResp(t, 7, c.mut), c.id, "host.example.com", dnsmessage.TypeA)
		if c.want == "" {
			if err == nil && len(ips) > 0 {
				t.Errorf("%s: accepted %v", c.name, ips)
			}
			continue
		}
		if err != nil || ipset(ips) != c.want {
			t.Errorf("%s: %v %v", c.name, ips, err)
		}
	}
}

func TestTCPRejectsTruncated(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var lb [2]byte
		io.ReadFull(c, lb[:])
		q := make([]byte, binary.BigEndian.Uint16(lb[:]))
		io.ReadFull(c, q)
		r := answer(q, true)
		binary.BigEndian.PutUint16(lb[:], uint16(len(r)))
		c.Write(append(lb[:], r...))
	}()
	resp, err := exchangeTCP(context.Background(), []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1}, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
	})
	if err == nil {
		t.Fatalf("truncated TCP response accepted: %d bytes", len(resp))
	}
}

func TestRejectScopesAndBadPorts(t *testing.T) {
	for _, in := range []string{"fe80::1%en0", "[fe80::1%en0]:53", "1.1.1.1:+53", "1.1.1.1:5 3", "1.1.1.1:053x", "1.1.1.1:-1"} {
		if _, err := Parse(in, false); err == nil {
			t.Errorf("Parse(%q) should fail", in)
		} else if strings.Contains(err.Error(), in) {
			t.Errorf("error echoes input: %v", err)
		}
	}
	u := &url.URL{Scheme: "socks5h", Host: "127.0.0.1:1"}
	for _, a := range []string{"[fe80::1%en0]:53", "1.1.1.1:+53", "1.1.1.1: 53"} {
		if _, err := Tunnel(context.Background(), u, nil, nil, a); err == nil {
			t.Errorf("Tunnel(%q) should fail", a)
		}
	}
}

func TestConnectErrorBodyDoesNotBlock(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		bufio.NewReader(c).ReadString('\n')
		c.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 1000000\r\n\r\npartial"))
		time.Sleep(3 * time.Second)
	}()
	start := time.Now()
	u := &url.URL{Scheme: "http", Host: l.Addr().String()}
	if _, err := Tunnel(context.Background(), u, nil, nil, "192.0.2.1:53"); err == nil || time.Since(start) > time.Second {
		t.Fatalf("err=%v after %v", err, time.Since(start))
	}
}

func TestConnectHugeHeadersBounded(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		bufio.NewReader(c).ReadString('\n')
		c.Write([]byte("HTTP/1.1 200 OK\r\nX: "))
		junk := []byte(strings.Repeat("a", 4096))
		for i := 0; i < 64; i++ {
			if _, err := c.Write(junk); err != nil {
				return
			}
		}
	}()
	u := &url.URL{Scheme: "http", Host: l.Addr().String()}
	if _, err := Tunnel(context.Background(), u, nil, nil, "192.0.2.1:53"); err == nil {
		t.Fatal("oversized CONNECT headers accepted")
	}
}
