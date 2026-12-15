// Package dnsroute implements target-name resolution through a user-chosen DNS
// server, optionally reached through the upstream proxy, plus the shared TCP
// tunnel dialer used for traffic pinned to an IP address.
package dnsroute

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/proxy"
)

// ErrDelegate is returned when a lookup must be delegated to the caller: the
// config asks for proxy-side resolution without naming a DNS server, so the
// hostname itself has to be handed to the proxy.
var ErrDelegate = errors.New("dnsroute: hostname resolution delegated to upstream proxy")

const (
	defaultTimeout = 30 * time.Second
	queryTimeout   = 5 * time.Second
	maxConnectHead = 16 << 10
)

// Config selects the DNS server for target names.
type Config struct {
	Server   string // normalized "ip:port"; empty means system resolver
	ViaProxy bool   // reach the DNS server (and resolve names) via the upstream proxy
}

// Parse validates and normalizes a DNS server ("ip", "ip:port", "[v6]:port").
func Parse(server string, viaProxy bool) (Config, error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return Config{ViaProxy: viaProxy}, nil
	}
	host, port := server, "53"
	if h, p, err := net.SplitHostPort(server); err == nil {
		host, port = h, p
	} else if strings.HasPrefix(server, "[") && strings.HasSuffix(server, "]") {
		host = server[1 : len(server)-1]
	}
	ip, err := parseIP(host)
	if err != nil {
		return Config{}, errors.New("invalid DNS server: host must be an unscoped IP address")
	}
	n, err := parsePort(port)
	if err != nil {
		return Config{}, errors.New("invalid DNS server: port must be 1-65535")
	}
	return Config{Server: net.JoinHostPort(ip.String(), strconv.Itoa(n)), ViaProxy: viaProxy}, nil
}

// parseIP accepts only unscoped IP literals (no zones).
func parseIP(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, errors.New("invalid IP")
	}
	return ip.Unmap(), nil
}

// parsePort accepts only 1-5 ASCII digits in 1..65535.
func parsePort(s string) (int, error) {
	if s == "" || len(s) > 5 {
		return 0, errors.New("invalid port")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, errors.New("invalid port")
		}
	}
	n, _ := strconv.Atoi(s)
	if n < 1 || n > 65535 {
		return 0, errors.New("invalid port")
	}
	return n, nil
}

// LookupIPAddr resolves host. IP literals are returned as-is. With a custom
// Server the query goes directly (UDP, TCP on truncation) or, if ViaProxy,
// over TCP through up. There is no fallback to local resolution.
func (c Config) LookupIPAddr(ctx context.Context, host string, up *url.URL, roots *x509.CertPool, d *net.Dialer) ([]net.IPAddr, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return nil, errors.New("dnsroute: empty host")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return nil, errors.New("dnsroute: scoped IP addresses are not supported")
		}
		return []net.IPAddr{{IP: net.IP(ip.AsSlice())}}, nil
	}
	if c.Server == "" {
		if c.ViaProxy {
			return nil, ErrDelegate
		}
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
	if c.ViaProxy && up == nil {
		return nil, errors.New("dnsroute: DNS via proxy requires an upstream proxy")
	}
	if d == nil {
		d = &net.Dialer{}
	}
	ctx, cancel := context.WithTimeout(ctx, boundOf(d))
	defer cancel()
	type res struct {
		ips []net.IPAddr
		err error
	}
	types := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	out := make([]res, len(types))
	var wg sync.WaitGroup
	for i, t := range types {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i].ips, out[i].err = c.query(ctx, host, t, up, roots, d)
		}()
	}
	wg.Wait()
	var all []net.IPAddr
	var errs []error
	for _, r := range out {
		all = append(all, r.ips...)
		if r.err != nil {
			errs = append(errs, r.err)
		}
	}
	if len(all) > 0 {
		return all, nil
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("dnsroute: lookup %s via %s: %w", host, c.Server, errors.Join(errs...))
	}
	return nil, fmt.Errorf("dnsroute: lookup %s via %s: no such host", host, c.Server)
}

func boundOf(d *net.Dialer) time.Duration {
	if d != nil && d.Timeout > 0 {
		return d.Timeout
	}
	return defaultTimeout
}

func (c Config) query(ctx context.Context, host string, t dnsmessage.Type, up *url.URL, roots *x509.CertPool, d *net.Dialer) ([]net.IPAddr, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, fmt.Errorf("invalid host %q: %w", host, err)
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: t, Class: dnsmessage.ClassINET}},
	}
	wire, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	var resp []byte
	if c.ViaProxy {
		resp, err = exchangeTCP(ctx, wire, func(qc context.Context) (net.Conn, error) { return Tunnel(qc, up, roots, d, c.Server) })
	} else {
		resp, err = exchangeUDP(ctx, wire, c.Server, d)
		if err == nil && truncated(resp) {
			resp, err = exchangeTCP(ctx, wire, func(qc context.Context) (net.Conn, error) { return d.DialContext(qc, "tcp", c.Server) })
		}
	}
	if err != nil {
		return nil, err
	}
	return parseAnswer(resp, id, host, t)
}

func truncated(resp []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	return err == nil && h.Truncated
}

func parseAnswer(resp []byte, id uint16, host string, t dnsmessage.Type) ([]net.IPAddr, error) {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return nil, err
	}
	if h.ID != id {
		return nil, errors.New("DNS response ID mismatch")
	}
	if !h.Response || h.OpCode != 0 {
		return nil, errors.New("not a DNS query response")
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil, err
	}
	want := canon(host)
	if len(qs) != 1 || canon(qs[0].Name.String()) != want || qs[0].Type != t || qs[0].Class != dnsmessage.ClassINET {
		return nil, errors.New("DNS response question mismatch")
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, errors.New("no such host")
	default:
		return nil, fmt.Errorf("DNS server returned %s", h.RCode)
	}
	cnames := map[string]string{}
	addrs := map[string][]net.IPAddr{}
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, err
		}
		owner := canon(rh.Name.String())
		if rh.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				return nil, err
			}
			continue
		}
		switch {
		case rh.Type == dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return nil, err
			}
			cnames[owner] = canon(r.CNAME.String())
		case rh.Type == dnsmessage.TypeA && t == dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return nil, err
			}
			addrs[owner] = append(addrs[owner], net.IPAddr{IP: net.IP(r.A[:])})
		case rh.Type == dnsmessage.TypeAAAA && t == dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return nil, err
			}
			addrs[owner] = append(addrs[owner], net.IPAddr{IP: net.IP(r.AAAA[:])})
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, err
			}
		}
	}
	name := want
	for hops := 0; hops < 10; hops++ {
		if ips := addrs[name]; len(ips) > 0 {
			return ips, nil
		}
		next, ok := cnames[name]
		if !ok {
			break
		}
		name = next
	}
	return nil, nil
}

func canon(n string) string { return strings.ToLower(strings.TrimSuffix(n, ".")) }

func exchangeUDP(ctx context.Context, wire []byte, server string, d *net.Dialer) ([]byte, error) {
	qctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conn, err := d.DialContext(qctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := qctx.Deadline()
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(qctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 2 && binary.BigEndian.Uint16(buf) == binary.BigEndian.Uint16(wire) {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

func exchangeTCP(ctx context.Context, wire []byte, dial func(context.Context) (net.Conn, error)) ([]byte, error) {
	qctx, cancel := context.WithTimeout(ctx, queryTimeout*2)
	defer cancel()
	conn, err := dial(qctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := qctx.Deadline()
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(qctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	buf := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(buf, uint16(len(wire)))
	copy(buf[2:], wire)
	if _, err := conn.Write(buf); err != nil {
		return nil, err
	}
	var lenb [2]byte
	if _, err := io.ReadFull(conn, lenb[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lenb[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if truncated(resp) {
		return nil, errors.New("truncated DNS response over TCP")
	}
	return resp, nil
}

// Tunnel opens a TCP connection to addr (an "ip:port" literal) through the
// upstream proxy up (http, https, socks5, socks5h). The proxy host itself is
// reached with d, so it bootstraps through the system resolver. The returned
// connection has no deadline; setup is bounded by ctx and d.Timeout.
func Tunnel(ctx context.Context, up *url.URL, roots *x509.CertPool, d *net.Dialer, addr string) (net.Conn, error) {
	if up == nil {
		return nil, errors.New("dnsroute: no upstream proxy")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip, err := parseIP(host)
	if err != nil {
		return nil, errors.New("dnsroute: tunnel destination must be an unscoped IP address")
	}
	n, err := parsePort(port)
	if err != nil {
		return nil, errors.New("dnsroute: invalid tunnel port")
	}
	addr = net.JoinHostPort(ip.String(), strconv.Itoa(n))
	if d == nil {
		d = &net.Dialer{}
	}
	ctx, cancel := context.WithTimeout(ctx, boundOf(d))
	defer cancel()
	switch strings.ToLower(up.Scheme) {
	case "http", "https":
		return tunnelHTTP(ctx, up, roots, d, addr)
	case "socks5", "socks5h":
		return tunnelSOCKS(ctx, up, d, addr)
	default:
		return nil, errors.New("dnsroute: unsupported upstream proxy scheme")
	}
}

func proxyAddr(up *url.URL) string {
	port := up.Port()
	if port == "" {
		switch strings.ToLower(up.Scheme) {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(up.Hostname(), port)
}

func tunnelSOCKS(ctx context.Context, up *url.URL, d *net.Dialer, addr string) (net.Conn, error) {
	var auth *proxy.Auth
	if up.User != nil {
		pw, _ := up.User.Password()
		auth = &proxy.Auth{User: up.User.Username(), Password: pw}
	}
	fwd := *d
	fwd.Timeout = 0
	if fwd.KeepAlive == 0 {
		fwd.KeepAlive = 30 * time.Second
	}
	sd, err := proxy.SOCKS5("tcp", proxyAddr(up), auth, &fwd)
	if err != nil {
		return nil, err
	}
	cd, ok := sd.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("dnsroute: SOCKS dialer lacks context support")
	}
	return cd.DialContext(ctx, "tcp", addr)
}

func tunnelHTTP(ctx context.Context, up *url.URL, roots *x509.CertPool, d *net.Dialer, addr string) (net.Conn, error) {
	conn, err := d.DialContext(ctx, "tcp", proxyAddr(up))
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	fail := func(err error) (net.Conn, error) {
		stop()
		conn.Close()
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	var c net.Conn = conn
	if strings.EqualFold(up.Scheme, "https") {
		tc := tls.Client(conn, &tls.Config{ServerName: up.Hostname(), RootCAs: roots, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			return fail(err)
		}
		c = tc
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: make(http.Header)}
	if a := authorization(up); a != "" {
		req.Header.Set("Proxy-Authorization", a)
	}
	if err := req.Write(c); err != nil {
		return fail(err)
	}
	br := bufio.NewReader(io.LimitReader(c, maxConnectHead))
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return fail(err)
	}
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("upstream CONNECT %s: %s", addr, resp.Status))
	}
	if !stop() && ctx.Err() != nil {
		return fail(ctx.Err())
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	if br.Buffered() > 0 {
		return &bufConn{Conn: c, r: br}, nil
	}
	return c, nil
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

// Read serves bytes already buffered while parsing the CONNECT head, then the raw conn.
func (b *bufConn) Read(p []byte) (int, error) {
	if n := b.r.Buffered(); n > 0 {
		if len(p) > n {
			p = p[:n]
		}
		return b.r.Read(p)
	}
	return b.Conn.Read(p)
}

func authorization(up *url.URL) string {
	if up.User == nil {
		return ""
	}
	user := up.User.Username()
	pw, has := up.User.Password()
	if user == "" && !has {
		return ""
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pw))
}
