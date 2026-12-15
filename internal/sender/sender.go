// Package sender issues one-off HTTP/HTTPS requests directly to a target
// (bypassing the proxy listener) and records each as a flow. It backs the
// Repeater and Intruder modules.
package sender

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Veyal/interseptor/internal/capture"
	"github.com/Veyal/interseptor/internal/dnsroute"
	"github.com/Veyal/interseptor/internal/httplines"
	"github.com/Veyal/interseptor/internal/store"
	"github.com/Veyal/interseptor/internal/strutil"
	xproxy "golang.org/x/net/proxy"
)

// Request describes a request to send.
type Request struct {
	Method     string
	URL        string // connection target; never changed by the wire Host header
	Host       string // optional wire Host override, kept separate from URL
	Headers    map[string][]string
	Body       []byte
	Flags      int64           // e.g. store.FlagRepeater / store.FlagIntruder, OR'd onto the flow
	Context    context.Context // optional: cancel an in-flight send
	NoSession  bool            // skip the global session headers + token macro (authz replays carry their own identity)
	Options    *SendOptions    // optional per-send tuning (collections); nil keeps Repeater defaults
	retried401 bool            // internal: prevents infinite 401 re-auth loops
}

// Header is a single session header applied to outgoing sends.
type Header struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// session holds auth headers auto-applied to outgoing sends so a
// tester (or the AI) need not re-paste a token on each request. Guarded for
// concurrent reads (sends) and writes (settings changes).
type session struct {
	mu          sync.RWMutex
	enabled     bool
	headers     []Header            // global — applied to all in-scope sends
	hostHeaders map[string][]Header // per-host override: lowercase hostname → headers
}

// SessionScope decides whether session headers may be attached to a send target.
// When nil, session headers are not injected (fail closed).
type SessionScope func(host, scheme string, port int, path string) bool

// Macro defines a token-refresh request whose response feeds a value into every
// subsequent send — for CSRF tokens that rotate per request, or to re-auth. The
// refresh request is sent with a plain client (never recorded, never recursive).
type Macro struct {
	Enabled    bool   `json:"enabled"`
	Target     string `json:"target"`     // scheme://host[:port] for the refresh request
	Request    string `json:"request"`    // raw HTTP request (request line + headers + optional body)
	Extract    string `json:"extract"`    // regex with one capture group, run over the refresh RESPONSE
	InjectMode string `json:"injectMode"` // "header" | "placeholder"
	InjectName string `json:"injectName"` // header name, or the placeholder text to replace (e.g. §CSRF§)
}

// Sender sends requests and persists them as flows.
type Sender struct {
	st  *store.Store
	cap *capture.Capturer
	cl  *http.Client

	route   atomic.Pointer[route] // immutable upstream/roots/DNS snapshot (dns.go)
	routeMu sync.Mutex
	trc     transportCache // default transport bound to one route
	sess    session

	macroMu sync.RWMutex
	macro   Macro

	sessionScopeMu sync.RWMutex
	sessionScope   SessionScope

	login       loginState
	refreshSess func([]Header) error

	optCl optionClients // per-options client cache (options.go)

	ownCheck atomic.Pointer[func(net.IP, int) bool] // refuses the tool's own listeners at dial time
	ownPorts atomic.Pointer[func() []int]           // own listener ports, for the proxied hop

	persistMu sync.Mutex
	onPersist func(*store.Flow) // optional: live UI/MCP refresh after InsertFlow
}

// SetMacro configures the token-refresh macro applied before each send.
func (s *Sender) SetMacro(m Macro) {
	s.macroMu.Lock()
	s.macro = m
	s.macroMu.Unlock()
}

// macroToken runs the refresh request (if enabled) and returns the extracted
// value plus where to inject it. Best-effort: any failure yields "".
func (s *Sender) macroToken(parent context.Context) (token, name, mode string) {
	s.macroMu.RLock()
	m := s.macro
	s.macroMu.RUnlock()
	if !m.Enabled || m.Target == "" || m.Request == "" || m.Extract == "" || m.InjectName == "" {
		return "", "", ""
	}
	re, err := regexp.Compile(m.Extract)
	if err != nil {
		return "", "", ""
	}
	method, path, headers, body, err := httplines.ParseRawRequest(m.Request)
	if err != nil {
		return "", "", ""
	}
	macroURL, err := TargetURL(m.Target, path)
	if err != nil {
		return "", "", ""
	}
	ctx, cancel := macroContext(parent)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, macroURL, bytes.NewReader(body))
	if err != nil {
		return "", "", ""
	}
	for k, vs := range headers {
		if http.CanonicalHeaderKey(k) == "Host" {
			if len(vs) > 0 {
				req.Host = vs[0]
			}
			continue
		}
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	applyMacroUserAgent(req)
	resp, err := s.cl.Do(req)
	if err != nil {
		return "", "", ""
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	// Only the first 1 MB is matched, but the remainder must still be read:
	// closing with bytes left over makes net/http drop the connection, so every
	// send would re-handshake against the macro endpoint. The macro timeout
	// bounds how long the drain can take.
	_, _ = io.Copy(io.Discard, resp.Body)
	// Match over status line + headers + body so the token can come from anywhere
	// (Set-Cookie, a header, or an HTML/JSON body).
	var sb strings.Builder
	fmt.Fprintf(&sb, "HTTP/1.1 %d\r\n", resp.StatusCode)
	_ = resp.Header.Write(&sb)
	sb.WriteString("\r\n")
	sb.Write(rb)
	mt := re.FindStringSubmatch(sb.String())
	if len(mt) < 2 {
		return "", "", ""
	}
	mode = m.InjectMode
	if mode == "" {
		mode = "header"
	}
	return mt[1], m.InjectName, mode
}

// macroUserAgent is the User-Agent of the send a macro request serves. A
// macro that sets no User-Agent of its own sends this one, so the target sees
// one client for the macro and the attack instead of Go's default for one of
// them. set is false when nothing defines a User-Agent: the macro then goes
// out exactly as before.
type macroUserAgent struct {
	value string
	set   bool
}

type macroUserAgentKey struct{}

func withMacroUserAgent(ctx context.Context, ua macroUserAgent) context.Context {
	if !ua.set {
		return ctx // may be nil: callers treat nil as "no context"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, macroUserAgentKey{}, ua)
}

// applyMacroUserAgent gives a macro request the User-Agent carried by its
// context unless the macro's own headers set one (explicit headers win). An
// empty value suppresses the header, as it does on the send itself.
func applyMacroUserAgent(req *http.Request) {
	ua, _ := req.Context().Value(macroUserAgentKey{}).(macroUserAgent)
	if !ua.set {
		return
	}
	if _, own := req.Header["User-Agent"]; !own {
		req.Header.Set("User-Agent", ua.value)
	}
}

// attackUserAgent reports the User-Agent the send r will carry: the session's
// when the session defines one (it overrides the template in applySession),
// else the template's. A raw-header send carries only its own headers.
func (s *Sender) attackUserAgent(r Request, u *url.URL) macroUserAgent {
	var ua macroUserAgent
	if r.Options != nil && len(r.Options.RawHeaders) > 0 {
		for _, h := range r.Options.RawHeaders {
			if http.CanonicalHeaderKey(h.Name) == "User-Agent" && !ua.set {
				ua = macroUserAgent{h.Value, true}
			}
		}
		return ua
	}
	for k, vs := range r.Headers {
		if http.CanonicalHeaderKey(k) == "User-Agent" && len(vs) > 0 {
			ua = macroUserAgent{vs[0], true}
		}
	}
	if sess := s.sessionUserAgent(u.Hostname()); sess.set {
		ua = sess
	}
	return ua
}

// sessionUserAgent reports the User-Agent the enabled session headers define
// for host (per-host headers replace the global ones, as in applySession).
func (s *Sender) sessionUserAgent(host string) macroUserAgent {
	s.sess.mu.RLock()
	defer s.sess.mu.RUnlock()
	var ua macroUserAgent
	if !s.sess.enabled {
		return ua
	}
	hdrs := s.sess.headers
	if hh, ok := s.sess.hostHeaders[strings.ToLower(host)]; ok && len(hh) > 0 {
		hdrs = hh
	}
	for _, h := range hdrs {
		if http.CanonicalHeaderKey(h.Key) == "User-Agent" {
			ua = macroUserAgent{h.Value, true}
		}
	}
	return ua
}

// SetSession configures the session headers auto-applied to outgoing sends.
func (s *Sender) SetSession(enabled bool, headers []Header) {
	s.sess.mu.Lock()
	s.sess.enabled = enabled
	s.sess.headers = append([]Header(nil), headers...)
	s.sess.mu.Unlock()
}

// SetSessionHostHeaders configures per-host auth header overrides. When a
// send target's hostname matches a key, those headers replace the global
// headers for that request. Pass nil to clear all per-host overrides.
func (s *Sender) SetSessionHostHeaders(hh map[string][]Header) {
	s.sess.mu.Lock()
	s.sess.hostHeaders = cloneHostHeaders(hh)
	s.sess.mu.Unlock()
}

func cloneHostHeaders(headers map[string][]Header) map[string][]Header {
	if headers == nil {
		return nil
	}
	cloned := make(map[string][]Header, len(headers))
	for host, values := range headers {
		cloned[host] = append([]Header(nil), values...)
	}
	return cloned
}

// SetSessionScope sets the host gate for session injection (typically target scope).
func (s *Sender) SetSessionScope(fn SessionScope) {
	s.sessionScopeMu.Lock()
	s.sessionScope = fn
	s.sessionScopeMu.Unlock()
}

func (s *Sender) sessionAllowed(host, scheme string, port int, path string) bool {
	s.sessionScopeMu.RLock()
	fn := s.sessionScope
	s.sessionScopeMu.RUnlock()
	if fn == nil {
		return false
	}
	return fn(host, scheme, port, path)
}

// applySession forces the configured session headers onto req (replacing any
// existing value). Per-host overrides take priority over global headers — if
// the request hostname matches a key in hostHeaders, only those headers are
// applied. No-op when disabled.
func (s *Sender) applySession(req *http.Request) {
	s.sess.mu.RLock()
	defer s.sess.mu.RUnlock()
	if !s.sess.enabled {
		return
	}
	hdrs := s.sess.headers
	if hh, ok := s.sess.hostHeaders[strings.ToLower(req.URL.Hostname())]; ok && len(hh) > 0 {
		hdrs = hh
	}
	for _, h := range hdrs {
		if h.Key == "" {
			continue
		}
		if http.CanonicalHeaderKey(h.Key) == "Host" {
			req.Host = h.Value
			continue
		}
		req.Header.Set(h.Key, h.Value)
	}
}

// New builds a Sender. The client does not follow redirects (each hop is its own
// flow, like Burp) and does not verify TLS — a security-testing tool routinely
// talks to targets with self-signed or invalid certificates.
func New(st *store.Store, cap *capture.Capturer) *Sender {
	s := &Sender{st: st, cap: cap}
	s.cl = &http.Client{
		// No overall / response-header timeout — Repeater waits as long as
		// the target takes (long polls, slow APIs). Dial still times out.
		Transport:     routedTransport{s},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return s
}

func (s *Sender) newDefaultTransport(rt *route) *http.Transport {
	return &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) { return s.proxyForRoute(rt, req) },
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.dialContextRoute(rt, ctx, network, addr)
		},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.dialTLSRoute(rt, ctx, network, addr)
		},
		DisableCompression:  true,                                  // preserve wire evidence; display/grep decode explicitly
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // origin testing, by design
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
	}
}

func (s *Sender) proxyForRoute(rt *route, req *http.Request) (*url.URL, error) {
	up := rt.up
	if up == nil || senderSOCKSUpstream(up) || rt.pinned() {
		return nil, nil // pinned DNS: the dial tunnels to the resolved IP
	}
	if err := checkDelegatedAuthority(rt, up, req); err != nil {
		return nil, err
	}
	// The upstream proxy resolves and connects on our behalf, so the dial-time
	// own-listener guard never sees this destination: vet it before proxying.
	port, _ := strconv.Atoi(req.URL.Port())
	if port == 0 {
		port = defaultPort(req.URL.Scheme)
	}
	if err := checkProxiedOwnPortMode(req.Context(), s.ownPortList(), nil, req.URL.Hostname(), port, rt.delegated()); err != nil {
		return nil, err
	}
	return up, nil
}

// parseUpstreamRaw validates an upstream proxy URL without side effects. Errors
// never echo the input: it may carry credentials.
func parseUpstreamRaw(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream proxy URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if !senderSupportedUpstreamScheme(u.Scheme) {
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q", u.Scheme)
	}
	return u, nil
}

// parseUpstreamCA builds the root pool for an HTTPS upstream proxy; empty PEM
// means the system roots (nil pool).
func parseUpstreamCA(pemBytes []byte) (*x509.CertPool, error) {
	if len(bytes.TrimSpace(pemBytes)) == 0 {
		return nil, nil
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load system certificate roots: %w", err)
	}
	if roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("invalid upstream proxy CA PEM")
	}
	return roots, nil
}

// PrepareRoute validates the upstream proxy URL (empty clears it), its CA PEM
// and an already-validated DNS config without touching the Sender. The returned
// closure publishes all three as one route generation and drops the pooled
// transports; nothing changes until it is called.
func (s *Sender) PrepareRoute(raw string, ca []byte, cfg dnsroute.Config) (func(), error) {
	var up *url.URL
	if strings.TrimSpace(raw) != "" {
		var err error
		if up, err = parseUpstreamRaw(raw); err != nil {
			return nil, err
		}
	}
	roots, err := parseUpstreamCA(ca)
	if err != nil {
		return nil, err
	}
	return func() {
		s.updateRoute(func(r *route) { r.up, r.roots, r.dns = up, roots, cfg })
	}, nil
}

// SetUpstreamProxy applies the same second-hop route used by captured proxy
// traffic to Repeater, Intruder, and other Sender consumers.
func (s *Sender) SetUpstreamProxy(raw string) error {
	if strings.TrimSpace(raw) == "" {
		s.updateRoute(func(r *route) { r.up = nil })
		return nil
	}
	u, err := parseUpstreamRaw(raw)
	if err != nil {
		return err
	}
	s.updateRoute(func(r *route) { r.up = u })
	return nil
}

// SetUpstreamProxyCA configures trust for HTTPS upstream proxies only. Origin
// TLS remains permissive for security testing, matching Sender's prior policy.
func (s *Sender) SetUpstreamProxyCA(pemBytes []byte) error {
	roots, err := parseUpstreamCA(pemBytes)
	if err != nil {
		return err
	}
	s.updateRoute(func(r *route) { r.roots = roots })
	return nil
}

func (s *Sender) dialContextRoute(rt *route, ctx context.Context, network, addr string) (net.Conn, error) {
	if rt.routed() {
		return s.dialRouted(ctx, rt, nil, nil, network, addr)
	}
	return s.dialViaRoute(rt, ctx, network, addr)
}

// RawWireUpstreamRefusal reports the configured chained proxy when it cannot
// carry a hand-written request, and "" otherwise. A SOCKS5 upstream passes the
// bytes through untouched; an HTTP(S) proxy has to re-serialise the request to
// forward it, which would defeat the verbatim path. Callers answer 4xx with the
// returned proxy instead of sending something the operator did not type.
func (s *Sender) RawWireUpstreamRefusal() string {
	rt := s.curRoute()
	up := rt.up
	if up == nil || senderSOCKSUpstream(up) || rt.pinned() {
		return "" // pinned DNS tunnels the bytes through CONNECT untouched
	}
	return up.String()
}

// SessionFeatures names the request-rewriting features a normal send to host
// would apply, in a stable order: session headers configured for that host, the
// CSRF token macro, and the login macro. A send that owns its wire bytes
// (SendOptions.RawHeaders) turns all of them off, so the control plane can
// report which of them were configured and therefore skipped.
func (s *Sender) SessionFeatures(host string) []string {
	var out []string
	if s.sessionHeaderCount(host) > 0 {
		out = append(out, "sessionHeaders")
	}
	s.macroMu.RLock()
	macroOn := s.macro.Enabled
	s.macroMu.RUnlock()
	if macroOn {
		out = append(out, "tokenMacro")
	}
	if m, _ := s.login.get(); m.Enabled {
		out = append(out, "loginMacro")
	}
	return out
}

// sessionHeaderCount reports how many headers the enabled session would force
// onto a send to host (per-host overrides replace the global list).
func (s *Sender) sessionHeaderCount(host string) int {
	s.sess.mu.RLock()
	defer s.sess.mu.RUnlock()
	if !s.sess.enabled {
		return 0
	}
	hdrs := s.sess.headers
	if hh, ok := s.sess.hostHeaders[strings.ToLower(host)]; ok && len(hh) > 0 {
		hdrs = hh
	}
	n := 0
	for _, h := range hdrs {
		if h.Key != "" {
			n++
		}
	}
	return n
}

// SetOwnListenerCheck installs fn, which reports whether a resolved ip:port is
// one of the tool's own listeners. Direct dials to such an address are refused,
// so a target name resolving to loopback (or a redirect to it) cannot reach the
// control API, without giving up the shared transport.
func (s *Sender) SetOwnListenerCheck(fn func(net.IP, int) bool) {
	if fn == nil {
		s.ownCheck.Store(nil)
		return
	}
	s.ownCheck.Store(&fn)
}

// refuseOwnListener is a net.Dialer Control hook run on the resolved address.
func (s *Sender) refuseOwnListener(_, address string, _ syscall.RawConn) error {
	fn := s.ownCheck.Load()
	if fn == nil {
		return nil
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !(*fn)(ip, port) {
		return nil
	}
	return fmt.Errorf("%w: %s is the tool's own listener", ErrGuardBlocked, address)
}

// dialVia dials addr directly, or through up when up is a SOCKS proxy.
func (s *Sender) dialVia(up *url.URL, ctx context.Context, network, addr string) (net.Conn, error) {
	return s.dialViaRoute(&route{up: up}, ctx, network, addr)
}

// dialViaRoute is dialVia under the DNS mode of rt (rt.up is the proxy).
func (s *Sender) dialViaRoute(rt *route, ctx context.Context, network, addr string) (net.Conn, error) {
	up := rt.up
	if up == nil || !senderSOCKSUpstream(up) {
		d := senderNetDialer()
		d.Control = s.refuseOwnListener
		return d.DialContext(ctx, network, addr)
	}
	// The Control hook above only sees the address this process connects to,
	// which here is the SOCKS proxy: vet the destination itself, as the
	// HTTP-proxy hop does in proxyForRequest.
	delegate := rt.delegated()
	if err := s.checkSOCKSOwnPort(ctx, addr, delegate); err != nil {
		return nil, err
	}
	if up.Scheme == "socks5" && !delegate {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve SOCKS destination %q: no addresses", host)
		}
		addr = net.JoinHostPort(ips[0].IP.String(), port)
	}
	var auth *xproxy.Auth
	if up.User != nil {
		password, _ := up.User.Password()
		auth = &xproxy.Auth{User: up.User.Username(), Password: password}
	}
	dialer, err := xproxy.SOCKS5(network, senderUpstreamAddress(up), auth, senderNetDialer())
	if err != nil {
		return nil, err
	}
	contextDialer, ok := dialer.(xproxy.ContextDialer)
	if !ok {
		return nil, fmt.Errorf("SOCKS dialer does not support context")
	}
	return contextDialer.DialContext(ctx, network, addr)
}

// checkSOCKSOwnPort refuses a SOCKS-proxied destination that lands on one of
// the tool's own listener ports on a loopback, unspecified or local address.
func (s *Sender) checkSOCKSOwnPort(ctx context.Context, addr string, delegate bool) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil // the dial reports the malformed address
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil
	}
	return checkProxiedOwnPortMode(ctx, s.ownPortList(), nil, host, port, delegate)
}

func (s *Sender) dialTLSRoute(rt *route, ctx context.Context, network, addr string) (net.Conn, error) {
	raw, err := s.dialContextRoute(rt, ctx, network, addr)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // target origins are intentionally permissive
	if up := rt.up; up != nil && up.Scheme == "https" && !rt.pinned() && addr == senderUpstreamAddress(up) {
		cfg = &tls.Config{ServerName: up.Hostname(), RootCAs: rt.roots}
	} else if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
		cfg.ServerName = host
	}
	tlsConn := tls.Client(raw, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return tlsConn, nil
}

func senderNetDialer() *net.Dialer {
	return &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
}

func senderSupportedUpstreamScheme(scheme string) bool {
	return scheme == "http" || scheme == "https" || scheme == "socks5" || scheme == "socks5h"
}

func senderSOCKSUpstream(up *url.URL) bool { return up.Scheme == "socks5" || up.Scheme == "socks5h" }

func senderUpstreamAddress(up *url.URL) string {
	port := up.Port()
	if port == "" {
		switch up.Scheme {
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

// sendOne issues r once (Send adds redirect following), captures the response, and persists a flow. Transport-level
// failures are recorded as an errored flow (502) rather than returned as errors;
// only malformed input returns an error.
func (s *Sender) sendOne(r Request) (*store.Flow, error) {
	if o := r.Options; o != nil && o.Timeout > 0 {
		ctx := r.Context
		if ctx == nil {
			ctx = context.Background()
		}
		var cancel context.CancelFunc
		r.Context, cancel = context.WithTimeout(ctx, o.Timeout)
		defer cancel()
	}
	u, err := url.Parse(r.URL)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return nil, fmt.Errorf("invalid request URL %q", r.URL)
	}
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	port := strutil.AtoiOr(u.Port(), defaultPort(u.Scheme))
	scopeOK := !r.NoSession && !rawWire(r.Options) && s.sessionAllowed(u.Hostname(), u.Scheme, port, u.Path)

	// Token macro: fetch a fresh value (e.g. CSRF) and inject it. Placeholder mode
	// rewrites the outgoing headers/body before the request is built; header mode is
	// applied to req below. Skipped when the send target is out of session scope.
	var macroTok, macroName, macroMode string
	if scopeOK {
		// The macros serve this send: they go out as the same client.
		r.Context = withMacroUserAgent(r.Context, s.attackUserAgent(r, u))
		s.maybeRefreshLogin(r.Context)
		macroTok, macroName, macroMode = s.macroToken(r.Context)
	}
	loginGen := s.login.generation() // a login after this point makes a 401 stale
	template := r                    // unsubstituted: a 401 retry re-injects a fresh token
	if macroTok != "" && macroMode == "placeholder" && macroName != "" {
		r.Body = []byte(strings.ReplaceAll(string(r.Body), macroName, macroTok))
		r.Headers = substituteHeaders(r.Headers, macroName, macroTok)
	}

	req, err := http.NewRequest(method, r.URL, bytes.NewReader(r.Body))
	if err != nil {
		return nil, err
	}
	if r.Context != nil {
		req = req.WithContext(r.Context) // lets a caller abort an in-flight send
	}
	// Host is deliberately kept off req.Header. In net/http, req.Host controls
	// the wire-level Host header while req.URL remains the connection target.
	// Keep accepting a Host entry in Headers for existing callers, but prefer the
	// explicit field so callers cannot accidentally conflate the two values.
	host := r.Host
	for k, vs := range r.Headers {
		if http.CanonicalHeaderKey(k) == "Host" {
			if host == "" && len(vs) > 0 {
				host = vs[0]
			}
			continue
		}
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if host != "" {
		req.Host = host
	}
	if rawWire(r.Options) {
		req.Header = http.Header{}
		for _, h := range r.Options.RawHeaders {
			if http.CanonicalHeaderKey(h.Name) == "Host" {
				req.Host = h.Value
				continue
			}
			req.Header.Add(h.Name, h.Value)
		}
		scopeOK = false // caller owns the exact wire request: no session/macro/reauth
	}
	if scopeOK {
		s.applySession(req) // force session/auth headers (recorded on the flow below)
	}
	if macroTok != "" && macroMode == "header" && macroName != "" {
		req.Header.Set(macroName, macroTok) // inject the fresh macro token as a header
	}

	start := time.Now()
	flow := &store.Flow{
		TS:          start,
		Method:      method,
		Scheme:      u.Scheme,
		Host:        u.Hostname(),
		Port:        port,
		Path:        u.RequestURI(),
		HTTPVersion: "HTTP/1.1",
		ReqHeaders:  reqHeaders(req),
		Flags:       r.Flags,
	}
	reqHash, reqLen, reqErr := s.storeBody(r.Body)
	flow.ReqBodyHash, flow.ReqLen = reqHash, reqLen
	if reqErr != nil {
		flow.Flags |= store.FlagCaptureError
	}

	// Without a User-Agent in the request the Go transport writes its own, and
	// it always frames the body itself, so the flow would not be what the
	// target received. Watch what is written.
	var wire sentHeaders
	_, uaSet := req.Header["User-Agent"]
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), wire.trace(!uaSet)))

	resp, err := s.do(r, req)
	wire.recordOn(flow)
	if err != nil {
		flow.Status = http.StatusBadGateway
		flow.Error = err.Error()
		flow.DurationMs = time.Since(start).Milliseconds()
		s.persistFor(r, flow)
		return flow, nil
	}
	defer resp.Body.Close()

	if tee, finalize, abort, terr := s.cap.TeeBodyWithAbort(resp.Body); terr == nil && tee != nil {
		if _, copyErr := io.Copy(io.Discard, tee); copyErr != nil {
			abort()
			flow.Flags |= store.FlagCaptureError
		} else {
			h, n, ferr := finalize()
			if ferr != nil {
				flow.Flags |= store.FlagCaptureError
			}
			flow.ResBodyHash, flow.ResLen = h, n
		}
	} else if terr != nil {
		flow.Flags |= store.FlagCaptureError
	}

	flow.Status = resp.StatusCode
	if resp.Proto != "" {
		flow.HTTPVersion = resp.Proto // e.g. HTTP/1.1, or HTTP/2.0 when the SendOptions HTTP2 path negotiated h2
	}
	flow.ResHeaders = resp.Header.Clone()
	flow.Mime = resp.Header.Get("Content-Type")
	flow.DurationMs = time.Since(start).Milliseconds()
	s.persistFor(r, flow)

	// 401 re-auth: run the login macro once and retry the original request.
	if scopeOK && !r.retried401 && flow.Status == http.StatusUnauthorized && s.shouldReauth401() {
		if err := s.reauth401(r.Context, loginGen); err == nil {
			r2 := template
			r2.retried401 = true
			return s.sendOne(r2)
		}
	}
	return flow, nil
}

// substituteHeaders returns a copy of headers with every occurrence of name in
// a value replaced by tok, leaving the caller's map untouched.
func substituteHeaders(headers map[string][]string, name, tok string) map[string][]string {
	out := make(map[string][]string, len(headers))
	for k, vs := range headers {
		nv := make([]string, len(vs))
		for i, v := range vs {
			nv[i] = strings.ReplaceAll(v, name, tok)
		}
		out[k] = nv
	}
	return out
}

// SetOnPersist registers a callback invoked after each flow is stored. The
// control plane wires this to SSE flow.new so Repeater/Intruder/MCP sends
// refresh Proxy History the same way proxied traffic does.
func (s *Sender) SetOnPersist(fn func(*store.Flow)) {
	s.persistMu.Lock()
	s.onPersist = fn
	s.persistMu.Unlock()
}

func (s *Sender) persist(flow *store.Flow) {
	if _, err := s.st.InsertFlow(flow); err != nil {
		log.Printf("sender: persist flow %s %s%s: %v", flow.Method, flow.Host, flow.Path, err)
		return
	}
	// Best-effort: tag flows whose path looks like an auth endpoint so the
	// operator/AI can instantly filter auth surface with tag:auth.
	s.cap.TagIfAuth(flow.ID, flow.Path)
	s.persistMu.Lock()
	fn := s.onPersist
	s.persistMu.Unlock()
	if fn != nil {
		fn(flow)
	}
}

func (s *Sender) storeBody(b []byte) (string, int64, error) {
	if len(b) == 0 {
		return "", 0, nil
	}
	tee, finalize, abort, err := s.cap.TeeBodyWithAbort(bytes.NewReader(b))
	if err != nil || tee == nil {
		return "", 0, err
	}
	if _, copyErr := io.Copy(io.Discard, tee); copyErr != nil {
		abort()
		return "", 0, copyErr
	}
	h, n, ferr := finalize()
	if ferr != nil {
		return "", 0, ferr
	}
	return h, n, nil
}

// sentHeaders captures the request headers that are decided at write time
// rather than by the template: the User-Agent the transport adds to a request
// that carried none ("Go-http-client/1.1", or "/2.0" over HTTP/2) and the
// framing header it chose (Content-Length, or Transfer-Encoding for a body of
// unknown length). It reads them from the write hook rather than assuming
// them, so a request that was never written (dial refused) records nothing.
// The hand-written raw wire path reports the Content-Length it adds through
// the same hook and nothing else.
type sentHeaders struct {
	mu     sync.Mutex
	wrote  bool // at least one header field was written
	ua     string
	uaSent bool
	length []string // Content-Length as written
	coding []string // Transfer-Encoding as written
}

// trace returns the hook to attach to the request. watchUA is false when the
// request sets its own User-Agent (what is written is then the template's).
func (w *sentHeaders) trace(watchUA bool) *httptrace.ClientTrace {
	return &httptrace.ClientTrace{WroteHeaderField: func(key string, value []string) {
		// HTTP/2 reports the lower-case field name. The hook runs on the
		// transport's write goroutine, which can outlive a cancelled send; a
		// request retried on a fresh connection reports its fields again.
		w.mu.Lock()
		defer w.mu.Unlock()
		w.wrote = true
		switch {
		case strings.EqualFold(key, "User-Agent"):
			if watchUA && len(value) > 0 {
				w.ua, w.uaSent = value[0], true
			}
		case strings.EqualFold(key, "Content-Length"):
			w.length = append([]string(nil), value...)
		case strings.EqualFold(key, "Transfer-Encoding"):
			w.coding = append([]string(nil), value...)
		}
	}}
}

// recordOn makes the flow's recorded request headers match what was written:
// the transport ignores a Content-Length or Transfer-Encoding in the template
// and frames the body itself, so those two are replaced by the written values
// (or removed when none was written).
func (w *sentHeaders) recordOn(flow *store.Flow) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.wrote {
		return
	}
	if flow.ReqHeaders == nil {
		flow.ReqHeaders = map[string][]string{}
	}
	if w.uaSent {
		flow.ReqHeaders["User-Agent"] = []string{w.ua}
	}
	setOrDrop(flow.ReqHeaders, "Content-Length", w.length)
	setOrDrop(flow.ReqHeaders, "Transfer-Encoding", w.coding)
}

func setOrDrop(h map[string][]string, name string, values []string) {
	if len(values) == 0 {
		delete(h, name)
		return
	}
	h[name] = append([]string(nil), values...)
}

func reqHeaders(req *http.Request) map[string][]string {
	h := req.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	if req.Host != "" {
		h.Set("Host", req.Host)
	} else if req.URL != nil {
		h.Set("Host", req.URL.Host)
	}
	return h
}

func defaultPort(scheme string) int {
	if scheme == "https" {
		return 443
	}
	return 80
}
