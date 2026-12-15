package sender

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Veyal/interseptor/internal/store"
	"golang.org/x/net/http2"
)

// RawHeader is one header line exactly as it should appear on the wire.
type RawHeader struct {
	Name  string
	Value string
}

// Meta ties a send to the collection run that produced it. The sender does not
// interpret it; it is handed back to SendOptions.OnFlow after each flow is
// persisted so callers can write flow context rows.
type Meta struct {
	RunID     string
	ItemID    string
	Iteration int
	Phase     string // e.g. "pre", "main", "script"
}

// SendOptions tunes one send. A nil *SendOptions (the Repeater/Intruder path)
// keeps the historical behaviour: no redirects, no timeout, no TLS verification,
// the globally configured upstream proxy and no destination guard.
type SendOptions struct {
	Timeout         time.Duration // whole exchange incl. body; 0 = none
	FollowRedirects bool          // each hop is its own flow
	MaxRedirects    int           // 0 = 10 when FollowRedirects
	VerifyTLS       bool          // default false: origin certs are not verified
	ServerName      string        // SNI / verification name override
	// HTTP2 offers ALPN "h2" to the origin so an HTTPS send negotiates HTTP/2
	// when the server supports it (plain HTTP and the raw-headers wire path stay
	// HTTP/1.1). Default false keeps the historical HTTP/1.1-only behaviour.
	HTTP2         bool
	ClientCertPEM []byte // optional mTLS client certificate chain
	ClientKeyPEM  []byte
	ProxyURL      string            // overrides the global upstream proxy
	NoProxy       bool              // ignore the global upstream proxy
	DNSOverride   map[string]string // lowercase host -> IP literal
	Guard         *IPGuard          // dial-time destination vetting
	// RawHeaders, when non-empty, are written verbatim in order (duplicates
	// kept, no canonicalisation) over HTTP/1.1. Session headers and the token
	// macro are not injected: the caller owns the exact wire request. Not
	// supported through HTTP(S) upstream proxies.
	RawHeaders []RawHeader
	// RawWire forces the hand-written HTTP/1.1 path even when RawHeaders is
	// empty, so a request whose typed block carries no header lines still gets
	// no rewriting. Implied by non-empty RawHeaders.
	RawWire bool
	Meta    Meta
	// OnFlow runs after each flow (every redirect hop) has been persisted and
	// the sender's persist hook has returned.
	OnFlow func(*store.Flow, Meta)
}

// Send issues r and follows redirects when r.Options asks for it. The timeout is
// one budget for the whole send: a redirect chain must not restart it per hop,
// which would let MaxRedirects hops run far past the timeout the caller set.
func (s *Sender) Send(r Request) (*store.Flow, error) {
	o := r.Options
	if o != nil && o.Timeout > 0 && o.FollowRedirects {
		ctx := r.Context
		if ctx == nil {
			ctx = context.Background()
		}
		ctx, cancel := context.WithTimeout(ctx, o.Timeout)
		defer cancel()
		r.Context = ctx // inherited by every redirect hop via nextRedirect
	}
	flow, err := s.sendOne(r)
	if err != nil || o == nil || !o.FollowRedirects {
		return flow, err
	}
	max := o.MaxRedirects
	if max <= 0 {
		max = 10
	}
	for hop := 0; hop < max; hop++ {
		next, ok := nextRedirect(r, flow)
		if !ok {
			break
		}
		r = next
		if flow, err = s.sendOne(r); err != nil {
			return flow, err
		}
	}
	return flow, nil
}

// nextRedirect builds the follow-up request for a 3xx flow.
func nextRedirect(r Request, flow *store.Flow) (Request, bool) {
	switch flow.Status {
	case 301, 302, 303, 307, 308:
	default:
		return r, false
	}
	loc := http.Header(flow.ResHeaders).Get("Location")
	base, err := url.Parse(r.URL)
	if loc == "" || err != nil {
		return r, false
	}
	target, err := base.Parse(loc)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return r, false
	}
	n := r
	n.URL = target.String()
	// A Host override names a virtual host rather than a credential, so a
	// redirect that stays on the same hostname keeps it: dropping it would
	// silently retarget the next hop at the default vhost. It must never be
	// carried to a different host.
	sameVhost := strings.EqualFold(base.Hostname(), target.Hostname())
	if !sameVhost {
		n.Host = ""
	}
	n.retried401 = false
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	dropBody := flow.Status == 303 && method != http.MethodHead ||
		(flow.Status == 301 || flow.Status == 302) && method == http.MethodPost
	if dropBody {
		n.Method, n.Body = http.MethodGet, nil
	}
	// An https → http hop would expose credentials in clear text: treat a
	// scheme downgrade like a cross-host hop for credential stripping.
	downgrade := strings.EqualFold(base.Scheme, "https") && strings.EqualFold(target.Scheme, "http")
	crossHost := !strings.EqualFold(base.Host, target.Host) || downgrade
	skip := func(k string) bool {
		c := http.CanonicalHeaderKey(k)
		if c == "Host" {
			return !sameVhost
		}
		if dropBody && (c == "Content-Length" || c == "Content-Type" || c == "Transfer-Encoding") {
			return true
		}
		return crossHost && (c == "Authorization" || c == "Cookie" || c == "Proxy-Authorization")
	}
	n.Headers = make(map[string][]string, len(r.Headers))
	for k, vs := range r.Headers {
		if !skip(k) {
			n.Headers[k] = append([]string(nil), vs...)
		}
	}
	if r.Options != nil {
		oc := *r.Options
		oc.RawHeaders = nil
		for _, h := range r.Options.RawHeaders {
			if !skip(h.Name) {
				oc.RawHeaders = append(oc.RawHeaders, h)
			}
		}
		n.Options = &oc
	}
	return n, true
}

// persistFor persists the flow and then runs the caller's OnFlow hook.
func (s *Sender) persistFor(r Request, flow *store.Flow) {
	s.persist(flow)
	if o := r.Options; o != nil && o.OnFlow != nil {
		o.OnFlow(flow, o.Meta)
	}
}

// do performs the round trip, honouring per-send options.
func (s *Sender) do(r Request, req *http.Request) (*http.Response, error) {
	o := r.Options
	rt := s.curRoute() // one route for the whole send
	if rawWire(o) {
		return s.rawRoundTrip(rt, req, r.Body, o)
	}
	if len(req.Header.Values("Transfer-Encoding")) > 0 && isChunkFramed(r.Body) {
		// net/http drops a Transfer-Encoding header and re-frames the body by
		// length; a template that carries its own framing goes out verbatim.
		return s.rawRoundTrip(rt, req, r.Body, framedOptions(o, req))
	}
	if o == nil {
		return s.cl.Do(req)
	}
	cl, err := s.clientFor(o, rt)
	if err != nil {
		return nil, err
	}
	return cl.Do(req)
}

// rawWire reports whether this send writes its own request bytes: a typed
// header block, or RawWire for a request that has none.
func rawWire(o *SendOptions) bool {
	return o != nil && (len(o.RawHeaders) > 0 || o.RawWire)
}

// isChunkFramed reports whether body is already chunked transfer-coded (as a
// raw chunked template is). A decoded body with a stale Transfer-Encoding
// header, e.g. from an import, keeps net/http's length framing.
func isChunkFramed(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	_, err := io.Copy(io.Discard, httputil.NewChunkedReader(bytes.NewReader(body)))
	return err == nil
}

// framedOptions returns a copy of o (defaults when nil) whose RawHeaders are
// req's final headers, Host first, so the raw wire path writes them as-is.
func framedOptions(o *SendOptions, req *http.Request) *SendOptions {
	var oc SendOptions
	if o != nil {
		oc = *o
	}
	oc.RawHeaders = nil
	if req.Host != "" {
		oc.RawHeaders = append(oc.RawHeaders, RawHeader{Name: "Host", Value: req.Host})
	}
	keys := make([]string, 0, len(req.Header))
	for k := range req.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range req.Header[k] {
			oc.RawHeaders = append(oc.RawHeaders, RawHeader{Name: k, Value: v})
		}
	}
	return &oc
}

// --- client cache ---------------------------------------------------------

const maxOptionClients = 32

type optionClients struct {
	mu sync.Mutex
	m  map[string]*http.Client
}

func (o *SendOptions) cacheKey(rt *route) string {
	dns := make([]string, 0, len(o.DNSOverride))
	for k, v := range o.DNSOverride {
		dns = append(dns, strings.ToLower(k)+"="+v)
	}
	sort.Strings(dns)
	cert := sha256.Sum256(append(append([]byte{}, o.ClientCertPEM...), o.ClientKeyPEM...))
	return fmt.Sprintf("r%d|v%t|h2=%t|sn=%s|c=%x|p=%s|np=%t|dns=%v|g=%s",
		rt.id, o.VerifyTLS, o.HTTP2, o.ServerName, cert[:8], o.ProxyURL, o.NoProxy, dns, o.Guard.fingerprint())
}

// clientFor returns the cached client for the transport-affecting parts of o.
func (s *Sender) clientFor(o *SendOptions, rt *route) (*http.Client, error) {
	key := o.cacheKey(rt)
	s.optCl.mu.Lock()
	defer s.optCl.mu.Unlock()
	if c, ok := s.optCl.m[key]; ok {
		return c, nil
	}
	tr, err := s.newOptionsTransport(o, rt)
	if err != nil {
		return nil, err
	}
	if s.optCl.m == nil || len(s.optCl.m) >= maxOptionClients {
		s.closeOptionClientsLocked()
		s.optCl.m = map[string]*http.Client{}
	}
	c := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	s.optCl.m[key] = c
	return c, nil
}

func (s *Sender) closeOptionClientsLocked() {
	for _, c := range s.optCl.m {
		if tr, ok := c.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}

// closeOptionClients drops idle connections of every cached client (called when
// the global upstream proxy or its CA changes).
func (s *Sender) closeOptionClients() {
	s.optCl.mu.Lock()
	s.closeOptionClientsLocked()
	s.optCl.mu.Unlock()
}

func (s *Sender) effectiveUpstream(o *SendOptions, rt *route) *url.URL {
	switch {
	case o.NoProxy:
		return nil
	case o.ProxyURL != "":
		u, err := parseUpstream(o.ProxyURL)
		if err != nil {
			return nil
		}
		return u
	}
	return rt.up
}

func parseUpstream(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL %q", raw)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if !senderSupportedUpstreamScheme(u.Scheme) {
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	return u, nil
}

func (s *Sender) tlsConfigFor(o *SendOptions, host string) (*tls.Config, error) {
	cfg := &tls.Config{InsecureSkipVerify: !o.VerifyTLS, ServerName: host} //nolint:gosec // opt-in verification; default mirrors Repeater
	if o.ServerName != "" {
		cfg.ServerName = o.ServerName
	}
	if o.HTTP2 {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	if len(o.ClientCertPEM) > 0 || len(o.ClientKeyPEM) > 0 {
		cert, err := tls.X509KeyPair(o.ClientCertPEM, o.ClientKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

func (s *Sender) newOptionsTransport(o *SendOptions, rt *route) (*http.Transport, error) {
	if o.ProxyURL != "" {
		if _, err := parseUpstream(o.ProxyURL); err != nil {
			return nil, err
		}
	}
	tlsCfg, err := s.tlsConfigFor(o, "")
	if err != nil {
		return nil, err
	}
	ert := rt.withUpstream(s.effectiveUpstream(o, rt)) // immutable for this transport
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		up := ert.up
		if up != nil && !senderSOCKSUpstream(up) && !rt.pinned() && addr == senderUpstreamAddress(up) {
			return senderNetDialer().DialContext(ctx, network, addr) // proxy hop, vetted in Proxy()
		}
		return s.dialRouted(ctx, ert, o.Guard, o.DNSOverride, network, addr)
	}
	tr := &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			up := ert.up
			if up == nil || senderSOCKSUpstream(up) || rt.pinned() {
				return nil, nil // pinned DNS: the dial tunnels to the resolved IP
			}
			if err := checkDelegatedAuthority(rt, up, req); err != nil {
				return nil, err
			}
			port, _ := strconv.Atoi(req.URL.Port())
			if port == 0 {
				port = defaultPort(req.URL.Scheme)
			}
			// The proxy resolves and connects on our behalf, so the dial-time
			// own-listener guard never runs for this destination: vet it here.
			if err := checkProxiedOwnPortMode(req.Context(), s.ownPortList(), o.DNSOverride, req.URL.Hostname(), port, rt.delegated()); err != nil {
				return nil, err
			}
			if o.Guard != nil {
				check := checkProxiedHost
				if rt.delegated() {
					check = func(_ context.Context, g *IPGuard, dns map[string]string, host string, port int) error {
						return checkProxiedHostDelegated(g, dns, host, port)
					}
				}
				if err := check(req.Context(), o.Guard, o.DNSOverride, req.URL.Hostname(), port); err != nil {
					return nil, err
				}
			}
			return up, nil
		},
		DialContext: dial,
		// net/http performs the origin handshake itself when the request goes
		// through a proxy (CONNECT, then addTLS with this config), so the
		// per-send TLS policy has to live here as well as in DialTLSContext.
		// Without it a proxied send verifies a self-signed origin and silently
		// drops the ServerName/client-certificate overrides. The proxy hop
		// itself is dialled by DialTLSContext, which builds its own config.
		TLSClientConfig: tlsCfg,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			host, _, _ := net.SplitHostPort(addr)
			cfg, err := s.tlsConfigFor(o, host)
			if err != nil {
				raw.Close()
				return nil, err
			}
			if up := ert.up; up != nil && up.Scheme == "https" && !rt.pinned() && addr == senderUpstreamAddress(up) {
				cfg = &tls.Config{ServerName: up.Hostname(), RootCAs: rt.roots}
			}
			c := tls.Client(raw, cfg)
			if err := c.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			return c, nil
		},
		DisableCompression:  true,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	}
	if o.HTTP2 {
		// Register the HTTP/2 upgrade so a "h2"-negotiated DialTLSContext conn is
		// handed to the h2 transport. ALPN "h2" is offered in tlsConfigFor; a
		// server without h2 falls back to HTTP/1.1 on the same transport.
		if err := http2.ConfigureTransport(tr); err != nil {
			return nil, err
		}
	}
	return tr, nil
}

// --- raw header wire path ---------------------------------------------------

type closeWith struct {
	io.ReadCloser
	extra func()
}

func (c closeWith) Close() error { err := c.ReadCloser.Close(); c.extra(); return err }

func (s *Sender) rawRoundTrip(rt *route, req *http.Request, body []byte, o *SendOptions) (*http.Response, error) {
	if o.ProxyURL != "" {
		if _, err := parseUpstream(o.ProxyURL); err != nil {
			return nil, err
		}
	}
	ert := rt.withUpstream(s.effectiveUpstream(o, rt))
	up := ert.up
	if up != nil && !senderSOCKSUpstream(up) && !rt.pinned() {
		return nil, fmt.Errorf("raw headers are not supported through an HTTP(S) upstream proxy")
	}
	ctx := req.Context()
	u := req.URL
	port := u.Port()
	if port == "" {
		port = strconv.Itoa(defaultPort(u.Scheme))
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	conn, err := s.dialRouted(ctx, ert, o.Guard, o.DNSOverride, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "https" {
		cfg, err := s.tlsConfigFor(o, u.Hostname())
		if err != nil {
			conn.Close()
			return nil, err
		}
		// This path writes HTTP/1.1 bytes by hand, so never negotiate h2 here:
		// a server that picks h2 answers with binary frames ReadResponse cannot
		// parse. The HTTP2 option only applies to the net/http paths.
		cfg.NextProtos = []string{"http/1.1"}
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		conn = tc
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	if _, err := conn.Write(buildRawRequest(req.Method, u, o.RawHeaders, body)); err != nil {
		stop()
		conn.Close()
		return nil, err
	}
	reportRawContentLength(ctx, o.RawHeaders, body)
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		stop()
		conn.Close()
		return nil, err
	}
	resp.Body = closeWith{resp.Body, func() { stop(); conn.Close() }}
	return resp, nil
}

// rawAddsContentLength reports whether buildRawRequest adds its own
// Content-Length: the body is not empty and the caller's headers frame nothing.
func rawAddsContentLength(hdrs []RawHeader, body []byte) bool {
	if len(body) == 0 {
		return false
	}
	for _, h := range hdrs {
		if n := strings.ToLower(h.Name); n == "content-length" || n == "transfer-encoding" {
			return false
		}
	}
	return true
}

// reportRawContentLength tells the request's write hook about the
// Content-Length the raw path added, so it is recorded like one the transport
// writes. Every other raw header is the caller's and already on the flow.
func reportRawContentLength(ctx context.Context, hdrs []RawHeader, body []byte) {
	if !rawAddsContentLength(hdrs, body) {
		return
	}
	if t := httptrace.ContextClientTrace(ctx); t != nil && t.WroteHeaderField != nil {
		t.WroteHeaderField("Content-Length", []string{strconv.Itoa(len(body))})
	}
}

// buildRawRequest serialises the request with headers in the given order.
// Host and Content-Length are added only when the caller did not supply them.
func buildRawRequest(method string, u *url.URL, hdrs []RawHeader, body []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, u.RequestURI())
	has := rawHeaderSet(hdrs)
	if !has["host"] {
		fmt.Fprintf(&b, "Host: %s\r\n", u.Host)
	}
	for _, h := range hdrs {
		fmt.Fprintf(&b, "%s: %s\r\n", h.Name, h.Value)
	}
	if rawAddsContentLength(hdrs, body) {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	if !has["connection"] {
		b.WriteString("Connection: close\r\n")
	}
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes()
}

// rawHeaderSet indexes the typed names lower-case, the only case-insensitive
// part of the verbatim path: the written names keep their spelling.
func rawHeaderSet(hdrs []RawHeader) map[string]bool {
	has := make(map[string]bool, len(hdrs))
	for _, h := range hdrs {
		has[strings.ToLower(h.Name)] = true
	}
	return has
}

// RawAddedHeaders lists, in wire order, the header lines buildRawRequest
// synthesises for a typed block that omits them, so a caller can report
// exactly what it added to the bytes the operator typed.
func RawAddedHeaders(hdrs []RawHeader, host string, body []byte) []string {
	has := rawHeaderSet(hdrs)
	out := make([]string, 0, 3)
	if !has["host"] {
		out = append(out, "Host: "+host)
	}
	if rawAddsContentLength(hdrs, body) {
		out = append(out, "Content-Length: "+strconv.Itoa(len(body)))
	}
	if !has["connection"] {
		out = append(out, "Connection: close")
	}
	return out
}
