// Package proxy implements an intercepting HTTP/HTTPS forward proxy that
// captures every flow. Plain HTTP is forwarded directly; HTTPS is intercepted
// via CONNECT + a locally-minted leaf certificate (TLS MITM).
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Veyal/interseptor/internal/capture"
	"github.com/Veyal/interseptor/internal/dnsroute"
	"github.com/Veyal/interseptor/internal/intercept"
	"github.com/Veyal/interseptor/internal/plugin"
	"github.com/Veyal/interseptor/internal/store"
	"github.com/Veyal/interseptor/internal/strutil"
	"github.com/Veyal/interseptor/internal/tlsca"
	"golang.org/x/net/proxy"
)

// Events is an optional sink notified when a flow is captured (used by the
// control plane to push live updates to the UI).
type Events interface {
	FlowCaptured(*store.Flow) // a new flow (request seen / sent upstream)
	FlowUpdated(*store.Flow)  // an existing flow filled in (response, error, …)
}

// ScopeChecker reports whether a flow is in the engagement's target scope.
// When set, only in-scope requests are held by the intercept gate.
type ScopeChecker interface {
	InScope(*store.Flow) bool
}

type proxyFlow struct {
	*store.Flow
	suppressCapture bool
	suppressedBy    string // which suppression dropped it, empty when none
	budgetHeld      int64  // transform-buffer bytes reserved for this exchange
	suppressNoted   bool   // already counted in the suppressed ring
}

// Server is the intercepting forward-proxy HTTP handler.
type Server struct {
	st                       *store.Store
	cap                      *capture.Capturer
	ca                       *tlsca.CA         // nil → HTTPS CONNECT returns 501
	eng                      *intercept.Engine // nil → no intercept/rules
	events                   Events            // nil → no live notifications
	Scope                    ScopeChecker      // nil → everything in scope
	tr                       *http.Transport
	upstream                 atomic.Pointer[url.URL] // optional chained upstream proxy
	upstreamProxyRoots       atomic.Pointer[x509.CertPool]
	dns                      atomic.Pointer[dnsroute.Config] // nil → system resolver, zero behavior change
	routeMu                  sync.Mutex
	stateMu                  sync.RWMutex                 // makes dns+upstream+roots change and read as one unit
	routeTr                  map[routeKey]*http.Transport // one transport per immutable route, so pooled/h2 connections never cross routes
	scopeOnly                atomic.Bool                  // when set, only in-scope flows are persisted
	budget                   *byteBudget                  // nil → sharedTransformBudget
	clientHandshake          time.Duration                // 0 → clientHandshakeTimeout
	upgradeResponse          time.Duration                // 0 → upgradeResponseTimeout
	halfCloseIdle            time.Duration                // 0 → rawHalfCloseIdleTimeout
	suppressTelemetry        atomic.Bool                  // browser background traffic bypasses capture processing when set
	suppressed               suppressedLog                // recent drops, so a filtered capture is not silent
	suppressAndroidTelemetry atomic.Bool                  // Android background traffic bypasses capture processing when set
	invisible                atomic.Bool                  // when set, origin-form requests (no absolute URI) are forwarded from the Host header
	maxMITMHeader            atomic.Int64                 // cap on an intercepted HTTPS/1.1 request head; 0 → defaultMITMHeaderBytes

	// TLS-bypass: CONNECTs to a matching host are tunneled raw (no MITM) so the
	// client's pinning/handshake reaches the real origin and the app keeps working.
	bypassHosts                atomic.Pointer[[]string] // host patterns to pass through untouched
	originTLSVerify            atomic.Bool              // verify origin certificates when enabled
	originTLSVerifyBypassHosts atomic.Pointer[[]string] // origin patterns permitted to skip certificate verification
	bypassVersion              atomic.Uint64            // detects a newer list while a callback is running
	bypassMu                   sync.Mutex               // serializes bypass-list read-modify-write
	autoBypass                 atomic.Bool              // add a host to bypassHosts when its MITM handshake fails (pinning)
	bypassSeen                 sync.Map                 // host → struct{}: hosts already logged as bypassed (dedupe the info flow)
	// OnBypassAdded is fired (outside locks) after autoBypass appends a host, with
	// the full updated list, so the control plane can persist it and refresh the UI.
	OnBypassAdded func([]string)

	// selfPorts are this tool's own ports (control plane + proxy), set by cmd via
	// SetSelfPorts and replaced at runtime when a listener is rebound. The proxy
	// refuses to forward to them: the control plane trusts loopback requests as
	// the local user, so forwarding would hand any proxy client (a LAN device in
	// Wi-Fi mode, an emulator app under test) full control-API access.
	selfPorts atomic.Pointer[[]int]
}

// errSelfTarget refuses a forward that would reach one of our own listeners.
var errSelfTarget = errors.New("refusing to forward to Interseptor's own listener")

// SetSelfPorts replaces the set of this tool's own listener ports.
func (s *Server) SetSelfPorts(ports []int) {
	cp := append([]int(nil), ports...)
	s.selfPorts.Store(&cp)
}

func (s *Server) isSelfPort(port int) bool {
	if p := s.selfPorts.Load(); p != nil {
		for _, sp := range *p {
			if sp == port {
				return true
			}
		}
	}
	return false
}

// SetMaxMITMHeaderBytes caps the request head parsed on an intercepted
// HTTPS/1.1 tunnel. n <= 0 restores the default (1 MiB, the same cap net/http
// applies to the plain-HTTP listener).
func (s *Server) SetMaxMITMHeaderBytes(n int) { s.maxMITMHeader.Store(int64(n)) }

// mitmHeaderLimit is the cap in force, defaulting when nothing was set.
func (s *Server) mitmHeaderLimit() int64 {
	if n := s.maxMITMHeader.Load(); n > 0 {
		return n
	}
	return defaultMITMHeaderBytes
}

// refuseSelfDial is a net.Dialer Control hook. It sees the resolved address, so
// a hostname that resolves to loopback or to one of this machine's addresses
// (invisible mode with Host naming the proxy) cannot reach our listeners.
func (s *Server) refuseSelfDial(_, address string, _ syscall.RawConn) error {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || !s.isSelfPort(port) {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || isLocalInterfaceIP(ip) {
		return errSelfTarget
	}
	return nil
}

// isLocalInterfaceIP reports whether ip is assigned to one of this machine's interfaces.
func isLocalInterfaceIP(ip net.IP) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// selfDialer returns a dialer that refuses our own listeners after DNS resolution.
func (s *Server) selfDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: s.refuseSelfDial}
}

// New builds a proxy Server. ca, eng, and events may each be nil.
func New(st *store.Store, cap *capture.Capturer, ca *tlsca.CA, eng *intercept.Engine, events Events) *Server {
	s := &Server{st: st, cap: cap, ca: ca, eng: eng, events: events}
	if st != nil {
		st.SetWSFlushNotify(func(ids []int64) { s.notifyWSFrames(ids) })
	}
	s.tr = &http.Transport{
		// Honor an optionally-configured chained upstream proxy (race-safe).
		Proxy: s.transportProxy,
		// Go's default MaxIdleConnsPerHost is 2, so ten parallel requests to one
		// API host kept two connections and tore the rest down, paying a TCP and
		// TLS handshake again on the next request. The proxy fans out across far
		// more hosts than the sender, so the totals are larger.
		MaxIdleConns:        512,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
		// No ResponseHeaderTimeout: slow/long-polling upstreams must not be cut
		// off by the proxy. Dial still has its own connect bound.
		// Prefer HTTP/2 to the origin when ALPN negotiates it. The MITM leg to
		// the client stays HTTP/1.1 (see writeResponseConn ProtoMajor downgrade)
		// so forwarding never hangs; History records the upstream proto.
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			NextProtos: []string{"h2", "http/1.1"},
		},
		DialTLSContext: s.dialTLSContext,
		DialContext:    s.dialContext,
	}
	return s
}

// SetUpstreamProxyCA adds PEM-encoded certificates to roots used only for an
// HTTPS chained upstream proxy. Empty input restores system roots.
func (s *Server) SetUpstreamProxyCA(pemBytes []byte) error {
	roots, err := parseUpstreamCA(pemBytes)
	if err != nil {
		return err
	}
	s.stateMu.Lock()
	s.upstreamProxyRoots.Store(roots)
	s.stateMu.Unlock()
	s.closeIdleAll()
	return nil
}

// parseUpstreamCA builds the root pool for an HTTPS upstream proxy; empty
// input yields nil (system roots). It has no side effects.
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

// route is an immutable snapshot of everything that decides how a target is
// reached. One snapshot is taken per request or dial and used for every
// decision in it, so a concurrent SetDNS/SetUpstreamProxy cannot mix routes.
type route struct {
	cfg   dnsroute.Config
	up    *url.URL
	roots *x509.CertPool
}

type routeKey struct {
	cfg   dnsroute.Config
	up    *url.URL
	roots *x509.CertPool
}

func (r route) key() routeKey { return routeKey(r) }

func (r route) zero() bool { return r.cfg == (dnsroute.Config{}) && r.up == nil && r.roots == nil }

// snapshot reads the live route.
func (s *Server) snapshot() route {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return route{cfg: s.dnsConfig(), up: s.upstream.Load(), roots: s.upstreamProxyRoots.Load()}
}

type routeCtxKey struct{}

// routeFor returns the snapshot bound to ctx by roundTrip, or a live one.
func (s *Server) routeFor(ctx context.Context) route {
	if ctx != nil {
		if r, ok := ctx.Value(routeCtxKey{}).(route); ok {
			return r
		}
	}
	return s.snapshot()
}

// transportFor returns the transport bound to r. The zero route uses s.tr;
// any other route gets its own clone so connections opened under another route
// (including active HTTP/2 ones, which CloseIdleConnections cannot evict)
// are never reused.
func (s *Server) transportFor(r route) *http.Transport {
	if r.zero() {
		return s.tr
	}
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	if t, ok := s.routeTr[r.key()]; ok {
		return t
	}
	if s.routeTr == nil {
		s.routeTr = make(map[routeKey]*http.Transport)
	}
	t := s.tr.Clone()
	s.routeTr[r.key()] = t
	return t
}

// closeIdleAll drops idle connections of every route transport and forgets the
// per-route transports (active requests keep theirs until they finish).
func (s *Server) closeIdleAll() {
	s.tr.CloseIdleConnections()
	s.routeMu.Lock()
	old := s.routeTr
	s.routeTr = nil
	s.routeMu.Unlock()
	for _, t := range old {
		t.CloseIdleConnections()
	}
}

// transportProxy is the Transport's Proxy hook. Plain-HTTP requests go to an
// HTTP(S) upstream as absolute-form requests. HTTPS requests return nil so the
// Transport calls dialTLSContext, which CONNECT-tunnels through the upstream
// itself and applies the origin TLS policy; Go's own CONNECT path would
// handshake with TLSClientConfig and ignore it. SOCKS is handled in dialContext.
func (s *Server) transportProxy(r *http.Request) (*url.URL, error) {
	var rt route
	if r != nil {
		rt = s.routeFor(r.Context())
	} else {
		rt = s.snapshot()
	}
	up := rt.up
	if up == nil || isSOCKSUpstream(up) || rt.cfg.Server != "" {
		// With a custom DNS server every target is resolved here and dialled by
		// IP (dialTarget), so even plain HTTP is tunnelled with CONNECT.
		return nil, nil
	}
	if r != nil && r.URL != nil && strings.EqualFold(r.URL.Scheme, "https") {
		return nil, nil
	}
	return up, nil
}

// dialOriginRaw opens the TCP leg to an HTTPS origin, CONNECT-tunnelling
// through an HTTP(S) upstream when one is configured.
func (s *Server) dialOriginRaw(ctx context.Context, network, addr string) (net.Conn, error) {
	rt := s.routeFor(ctx)
	cfg, up := rt.cfg, rt.up
	if cfg.Server != "" {
		return s.dialTarget(ctx, rt, addr)
	}
	if up == nil || !isHTTPUpstream(up) {
		return s.dialContextWith(ctx, rt, network, addr)
	}
	if err := s.guardDelegatedSelf(rt, addr); err != nil {
		return nil, err
	}
	d := s.selfDialer(30 * time.Second)
	if deadline, ok := ctx.Deadline(); ok {
		d.Deadline = deadline
	}
	return dialViaUpstream(d, up, addr, s.upstreamProxyTLSConfigRoots(up.Hostname(), rt.roots))
}

// upstreamConnectTimeout bounds how long a TCP connect to an origin may take.
// The request context carries no deadline (http.Server gives none, and the MITM
// loop only cancels on client disconnect), so without this a SYN-filtered host
// parks the request for the OS retry window (~75s macOS, ~130s Linux) instead of
// failing fast. Same bound as the stdlib default transport and the raw paths.
const upstreamConnectTimeout = 30 * time.Second

// originTLSHandshakeTimeout bounds the TLS handshake with an origin (and with an
// HTTPS chained upstream proxy) once TCP is established. dialContext's bound only
// covers the connect: a peer that accepts the connection and then never speaks TLS
// — a SYN-accepting firewall, a hung load balancer, a half-open middlebox — would
// otherwise park the request, and its client, forever with nothing recorded. Same
// bound as the stdlib default transport's TLSHandshakeTimeout. A var so tests can
// exercise it quickly.
var originTLSHandshakeTimeout = 30 * time.Second

func (s *Server) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return s.dialContextWith(ctx, s.routeFor(ctx), network, addr)
}

// dialContextWith is dialContext over an already-snapshotted route.
func (s *Server) dialContextWith(ctx context.Context, rt route, network, addr string) (net.Conn, error) {
	cfg, up := rt.cfg, rt.up
	if cfg.Server != "" {
		return s.dialTarget(ctx, rt, addr)
	}
	if err := s.guardDelegatedSelf(rt, addr); err != nil {
		return nil, err
	}
	if up != nil && isSOCKSUpstream(up) {
		return dialSOCKSDNS(ctx, cfg, up, network, addr)
	}
	if err := delegateFailClosed(cfg, up, addr); err != nil {
		return nil, err
	}
	return s.selfDialer(upstreamConnectTimeout).DialContext(ctx, network, addr)
}

type originDialContextKey struct{}

type originDialTarget struct{ addr string }

func originDialTargetAddress(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func withOriginDialTarget(r *http.Request, addr string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), originDialContextKey{}, originDialTarget{addr: addr}))
}

func originDialAddress(ctx context.Context, addr string) string {
	target, ok := ctx.Value(originDialContextKey{}).(originDialTarget)
	if !ok || target.addr == "" {
		return addr
	}
	return target.addr
}

func (s *Server) dialTLSContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	cfg := s.originTLSConfig(host)
	dialAddr := originDialAddress(ctx, addr)
	isUpstreamProxyTLS := false
	rt := s.routeFor(ctx)
	if up := rt.up; up != nil && rt.cfg.Server == "" && strings.EqualFold(up.Scheme, "https") && addr == upstreamProxyAddress(up) {
		cfg = s.upstreamProxyTLSConfigRoots(host, rt.roots)
		dialAddr = addr
		isUpstreamProxyTLS = true
	}
	var raw net.Conn
	if isUpstreamProxyTLS {
		raw, err = s.dialContext(ctx, network, dialAddr)
	} else {
		raw, err = s.dialOriginRaw(ctx, network, dialAddr)
	}
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, cfg)
	hsCtx := ctx
	if originTLSHandshakeTimeout > 0 {
		var cancel context.CancelFunc
		hsCtx, cancel = context.WithTimeout(ctx, originTLSHandshakeTimeout)
		defer cancel()
	}
	if err := tc.HandshakeContext(hsCtx); err != nil {
		raw.Close()
		if !isUpstreamProxyTLS && s.OriginTLSVerify() {
			return nil, originTLSVerificationError(host, err)
		}
		return nil, err
	}
	return tc, nil
}

// originTLSVerificationError preserves the verifier's exact failure while
// adding the Settings path needed to recover from the common IP-SAN mismatch.
// Other TLS failures remain unchanged so transport and upstream-proxy errors
// are never mislabeled as safe origin exceptions.
func originTLSVerificationError(host string, err error) error {
	var mismatch x509.HostnameError
	if !errors.As(err, &mismatch) {
		return err
	}
	return fmt.Errorf("%w\n\nInterseptor: strict origin TLS verification rejected %s. Use the certificate hostname, or for an authorized test target add %s in Settings → TLS / CA → Origin TLS verification exceptions", err, host, host)
}

func (s *Server) baseTLSConfig(host string) *tls.Config {
	cfg := &tls.Config{ServerName: host, NextProtos: []string{"h2", "http/1.1"}}
	if s.tr.TLSClientConfig != nil {
		cfg = s.tr.TLSClientConfig.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
	}
	return cfg
}
func (s *Server) originTLSConfig(host string) *tls.Config {
	cfg := s.baseTLSConfig(host)
	cfg.InsecureSkipVerify = !s.originTLSVerify.Load() || s.shouldBypassOriginTLSVerify(host)
	return cfg
}

func (s *Server) tlsConfigForHost(host string) *tls.Config {
	return s.originTLSConfig(host)
}

func (s *Server) upstreamProxyTLSConfig(host string) *tls.Config {
	return s.upstreamProxyTLSConfigRoots(host, s.upstreamProxyRoots.Load())
}

func (s *Server) upstreamProxyTLSConfigRoots(host string, roots *x509.CertPool) *tls.Config {
	cfg := s.baseTLSConfig(host)
	cfg.InsecureSkipVerify = false
	cfg.RootCAs = roots
	return forceHTTP11TLSConfig(cfg)
}

// SetDNS selects how target hostnames are resolved. The config is already
// validated (dnsroute.Parse). The zero Config restores the system resolver.
// Idle pooled connections are dropped so the next request resolves afresh.
func (s *Server) SetDNS(c dnsroute.Config) {
	s.stateMu.Lock()
	s.storeDNS(c)
	s.stateMu.Unlock()
	s.closeIdleAll()
}

// dnsConfig snapshots the live DNS config (zero value when unset). Callers
// take one snapshot per dial so a concurrent SetDNS cannot mix routes.
func (s *Server) dnsConfig() dnsroute.Config {
	if c := s.dns.Load(); c != nil {
		return *c
	}
	return dnsroute.Config{}
}

// storeDNS publishes c; the caller holds stateMu for writing.
func (s *Server) storeDNS(c dnsroute.Config) {
	if c.Server == "" && !c.ViaProxy {
		s.dns.Store(nil)
		return
	}
	cp := c
	s.dns.Store(&cp)
}

// customDNS reports whether a custom DNS server resolves target names.
func (s *Server) customDNS() bool { return s.dnsConfig().Server != "" }

// guardDelegatedSelf is the fail-closed self-listener rule for explicitly
// delegated DNS (no custom server, ViaProxy): the proxy, not us, would resolve
// the name, so a hostname aimed at one of our own ports cannot be verified and
// is refused; IP literals are vetted with refuseSelfDial. Other routes and
// ports are unaffected.
func (s *Server) guardDelegatedSelf(rt route, addr string) error {
	if rt.cfg.Server != "" || !rt.cfg.ViaProxy {
		return nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || !s.isSelfPort(port) {
		return nil
	}
	if net.ParseIP(host) == nil {
		return errSelfTarget
	}
	return s.refuseSelfDial("tcp", addr, nil)
}

// delegateFailClosed refuses a hostname dial that would otherwise resolve
// locally while proxy-side DNS is requested but no upstream is configured.
func delegateFailClosed(cfg dnsroute.Config, up *url.URL, addr string) error {
	if cfg.Server != "" || !cfg.ViaProxy || up != nil {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil {
		return nil
	}
	return errDNSNeedsUpstream
}

var errDNSNeedsUpstream = errors.New("DNS via proxy requires an upstream proxy")

// dialSOCKS dials through a SOCKS upstream. When proxy-side DNS is requested
// a socks5 upstream is used as socks5h so the name never resolves locally.
func dialSOCKSDNS(ctx context.Context, cfg dnsroute.Config, up *url.URL, network, addr string) (net.Conn, error) {
	if cfg.Server == "" && cfg.ViaProxy && up.Scheme == "socks5" {
		cp := *up
		cp.Scheme = "socks5h"
		up = &cp
	}
	return dialViaSOCKS(ctx, up, network, addr)
}

// dialTarget dials addr after resolving its host through the custom DNS
// server (no local fallback) and pinning each returned IP: directly, or
// through the upstream proxy by CONNECT/SOCKS when one is configured. The
// self-listener guard is applied to every resolved address.
func (s *Server) dialTarget(ctx context.Context, rt route, addr string) (net.Conn, error) {
	cfg, up, roots := rt.cfg, rt.up, rt.roots
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, upstreamConnectTimeout)
	defer cancel()
	d := s.selfDialer(upstreamConnectTimeout)
	ips, err := cfg.LookupIPAddr(ctx, host, up, roots, d)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve %q: no addresses", host)
	}
	sort.SliceStable(ips, func(i, j int) bool { return ips[i].IP.To4() != nil && ips[j].IP.To4() == nil })
	var errs []error
	for _, ip := range ips {
		pinned := net.JoinHostPort(ip.String(), port)
		if err := s.refuseSelfDial("tcp", pinned, nil); err != nil {
			return nil, err
		}
		var conn net.Conn
		if up != nil {
			conn, err = dnsroute.Tunnel(ctx, up, roots, d, pinned)
		} else {
			conn, err = d.DialContext(ctx, "tcp", pinned)
		}
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// SetUpstreamProxy routes outbound traffic through a chained proxy (e.g. a
// corporate proxy). An empty string means connect directly.
func (s *Server) SetUpstreamProxy(raw string) error {
	u, err := parseUpstreamURL(raw)
	if err != nil {
		return err
	}
	s.stateMu.Lock()
	s.upstream.Store(u)
	s.stateMu.Unlock()
	s.closeIdleAll()
	return nil
}

// parseUpstreamURL validates a chained-proxy URL without side effects. Empty
// input means "no upstream" (nil). Errors never echo the raw URL, which may
// carry credentials.
func parseUpstreamURL(raw string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream proxy URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if !isSupportedUpstreamScheme(u.Scheme) {
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q", u.Scheme)
	}
	return u, nil
}

// PrepareRoute validates an upstream URL and CA PEM with no side effects and
// returns a func that publishes upstream, CA roots and the (already validated)
// DNS config as one atomic step. Nothing changes until it is called, and no
// reader ever sees a mix of old and new components.
func (s *Server) PrepareRoute(raw string, ca []byte, cfg dnsroute.Config) (func(), error) {
	u, err := parseUpstreamURL(raw)
	if err != nil {
		return nil, err
	}
	roots, err := parseUpstreamCA(ca)
	if err != nil {
		return nil, err
	}
	return func() {
		s.stateMu.Lock()
		s.upstream.Store(u)
		s.upstreamProxyRoots.Store(roots)
		s.storeDNS(cfg)
		s.stateMu.Unlock()
		s.closeIdleAll()
	}, nil
}

// Serve accepts connections on ln until it is closed.
func (s *Server) Serve(ln net.Listener) error {
	return newListenerServer(s).Serve(ln)
}

// clientHeaderTimeout bounds how long a client may take to send a request head.
const clientHeaderTimeout = 30 * time.Second

// newListenerServer returns the http.Server Serve runs. It bounds the request
// head and the wait between keep-alive requests, so a slowloris-style or
// abandoned client cannot pin a goroutine and a descriptor forever. Neither
// bound applies to request bodies, responses, or hijacked CONNECT/upgrade
// connections. (cmd/interseptor builds its own server with the same bounds.)
func newListenerServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: clientHeaderTimeout,
		IdleTimeout:       tunnelIdleTimeout,
	}
}

// hopHeaders are stripped when forwarding (RFC 7230 §6.1).
var hopHeaders = []string{
	"Proxy-Connection", "Keep-Alive", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// hopRequestHeaders are stripped only from outbound requests (not from
// responses relayed to the client). Some hop-by-hop headers — notably
// Connection — must be preserved in MITM responses so Flutter's
// dart:io HttpClient (and similar strict clients) don't treat every
// response as connection-close and time out waiting for data that never
// arrives on a reused connection.
var hopRequestHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authorization",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func removeHopHeaders(h http.Header) {
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

func removeHeaders(h http.Header, blacklist []string) {
	for _, k := range blacklist {
		h.Del(k)
	}
}

func copyHeader(dst, src http.Header) {
	for k, vs := range src {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// stripClientOnlyHeaders removes response headers that must not reach the
// client but are kept in the recorded flow. Alt-Svc advertises HTTP/3, which
// this proxy does not intercept (it is UDP): a client that follows it leaves the
// proxy and its traffic silently stops appearing in History.
func stripClientOnlyHeaders(h http.Header) {
	h.Del("Alt-Svc")
}

// ServeHTTP dispatches: CONNECT → TLS MITM; absolute-URI → HTTP forward proxy.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	if !r.URL.IsAbs() {
		// Invisible (transparent) proxy mode: a client that isn't configured to
		// use a proxy — e.g. traffic redirected via iptables/pf, DNS spoofing, or
		// port forwarding — sends an origin-form request: "GET /path" with a Host
		// header naming the real target. Reconstruct the absolute URL from the
		// Host header and fall through to normal forwarding. Disabled by default,
		// matching Burp's "Support invisible proxying" option.
		if !s.invisible.Load() {
			http.Error(w, "this is a forward proxy; use an absolute-URI request", http.StatusBadRequest)
			return
		}
		host := r.Host
		if host == "" {
			http.Error(w, "invisible proxy: request has no Host header", http.StatusBadRequest)
			return
		}
		r.URL.Scheme = "http"
		r.URL.Host = host
	}

	scheme := r.URL.Scheme
	host := r.URL.Hostname()
	port := strutil.AtoiOr(r.URL.Port(), defaultPort(scheme))

	if s.isOwnListenerTarget(host, port) {
		http.Error(w, errSelfTarget.Error(), http.StatusForbidden)
		return
	}
	flow := s.newFlow(buildFlow(r, scheme, host, port, time.Now()))
	if isUpgradeRequest(r.Header) {
		s.handleUpgradeHTTP(w, r, flow)
		return
	}
	resp, dropped, err := s.gateAndForward(flow, r)
	switch {
	case dropped:
		http.Error(w, "request dropped by interseptor", http.StatusBadGateway)
	case err != nil && clientAborted(r.Context(), err):
		s.recordClientAbort(flow)
	case err != nil:
		s.fail(w, flow, "upstream: "+err.Error())
	default:
		s.writeResponseHTTP(w, resp, flow)
	}
}

// handleConnect terminates client TLS with a minted leaf, then serves the
// plaintext requests carried over the tunnel, capturing each as an HTTPS flow.
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if s.ca == nil {
		http.Error(w, "TLS interception unavailable", http.StatusNotImplemented)
		return
	}
	dialHost, port := splitHostPort(r.Host, 443)
	if s.isOwnListenerTarget(dialHost, port) {
		http.Error(w, errSelfTarget.Error(), http.StatusForbidden)
		return
	}
	logicalHost := dialHost
	connectStarted := time.Now()
	suppression := s.snapshotSuppression()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, hjrw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	// Replay bytes the client pipelined after CONNECT (e.g. its ClientHello).
	clientConn = withBufferedPrefix(clientConn, hjrw)
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	// TLS-bypass: tunnel this host straight through without MITM, so the client
	// negotiates TLS (and its pinning) with the real origin. Lets a pinned-but-
	// unimportant domain keep working while other domains are still intercepted.
	if s.shouldBypassTLS(dialHost) {
		s.tunnelRaw(clientConn, dialHost, dialHost, port, r, suppression)
		return
	}
	// A client that resolves DNS itself sends "CONNECT <IP>" and names the host
	// only in its ClientHello SNI. Passthrough rules, and the entries auto-bypass
	// adds after a pinning failure, are hostnames, so for an IP target the
	// decision must also look at the SNI: peek it without consuming the
	// handshake, then replay the bytes into whichever leg takes the tunnel.
	if net.ParseIP(dialHost) != nil && s.hasBypassHosts() {
		_ = clientConn.SetReadDeadline(time.Now().Add(s.clientHandshakeBound()))
		sni, replay, perr := peekClientHelloSNI(clientConn)
		_ = clientConn.SetReadDeadline(time.Time{})
		clientConn = replay
		if isTimeout(perr) {
			return // silent client: reaped like a silent MITM handshake below
		}
		if sni != "" && s.shouldBypassTLS(sni) {
			s.tunnelRaw(clientConn, dialHost, sni, port, r, suppression)
			return
		}
	}

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Offer HTTP/2 on the forged leaf; clients that don't select it fall
		// back to HTTP/1.1 and take the ReadRequest loop below (#19).
		NextProtos: h2ALPN,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			logicalHost = connectUpstreamHost(dialHost, chi.ServerName)
			return s.ca.LeafForHost(logicalHost)
		},
	}
	tlsConn := tls.Server(clientConn, cfg)
	_ = clientConn.SetDeadline(time.Now().Add(s.clientHandshakeBound()))
	err = tlsConn.Handshake()
	_ = clientConn.SetDeadline(time.Time{})
	if err != nil {
		if isTimeout(err) {
			// A silent client is not a pinning signal: reap the connection
			// without recording a TLS failure or auto-bypassing the host.
			return
		}
		// A client that speaks something other than TLS inside the tunnel (plain
		// HTTP, SSH) gets a bad-record-header error, not a certificate rejection.
		// Treating that as pinning would auto-bypass a host that never pinned
		// anything, losing interception of its later, real HTTPS traffic.
		var recordErr tls.RecordHeaderError
		if errors.As(err, &recordErr) {
			s.recordNonTLSConnect(logicalHost, port, clientConn.RemoteAddr().String(), r, connectStarted, suppression)
			return
		}
		s.recordTLSFailure(logicalHost, port, clientConn.RemoteAddr().String(), r, connectStarted, err, suppression)
		// The client rejected our leaf (pinning or untrusted CA). If auto-bypass is
		// on, add this host so the app's next attempt tunnels through and works.
		if s.autoBypass.Load() {
			s.addBypassHost(logicalHost)
		}
		return
	}
	defer tlsConn.Close()

	// Client selected HTTP/2 on the MITM leg — serve it with an http2.Server
	// that bridges each stream into the same forwarding pipeline (#19). When
	// h2 wasn't negotiated, fall through to the HTTP/1.1 request loop.
	if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		s.serveH2MITM(tlsConn, dialHost, logicalHost, port)
		return
	}

	// The cap sits under bufio so it counts every byte the head parser pulls in,
	// then is disarmed for the body: a large upload must still stream.
	hl := &headLimitReader{r: tlsConn}
	br := bufio.NewReader(hl)
	for {
		// Reap tunnels left idle between requests. The deadline is cleared once a
		// request arrives, so in-flight requests, slow bodies, and long-lived
		// WebSocket splices (which are legitimately idle) are never affected.
		tlsConn.SetReadDeadline(time.Now().Add(tunnelIdleTimeout))
		hl.arm(s.mitmHeaderLimit() + headReadAheadSlack)
		req, err := http.ReadRequest(br)
		if err != nil {
			// Only the cap produces this error; everything else (EOF, idle
			// timeout, malformed head) closes the tunnel without a reply.
			if errors.Is(err, errHeaderTooLarge) || hl.hit {
				writeHeadTooLarge(tlsConn)
			}
			return
		}
		hl.disarm()
		tlsConn.SetReadDeadline(time.Time{})
		if !s.mitmExchange(tlsConn, br, req, dialHost, logicalHost, port) {
			return
		}
	}
}

// connectUpstreamHost picks which hostname to use for the upstream connection.
//
// Some hardened clients defeat SNI-based interception by resolving the target
// domain themselves and issuing "CONNECT <IP>:443" instead of
// "CONNECT host:443" — the CONNECT target is then a bare IP (a fresh one on
// every DNS lookup for anycast hosts like Cloudflare). Forwarding upstream
// using that IP as the TLS ServerName either sends no SNI at all (crypto/tls
// never sends SNI for IP literals) or the wrong one, so SNI-routed upstreams
// (Cloudflare, most CDNs) reject or misroute the handshake. The client's
// ClientHello SNI is the actual intended hostname, so prefer it for the
// upstream connection whenever the CONNECT target itself was an IP literal —
// this matches how mitmproxy and other transparent MITM proxies behave by
// default. When the CONNECT target is already a domain, it's left untouched.
func connectUpstreamHost(connectHost, sni string) string {
	if sni != "" && net.ParseIP(connectHost) != nil {
		return sni
	}
	return connectHost
}

// clientHandshakeTimeout bounds the client's TLS handshake on a MITM tunnel. A
// client that opens a CONNECT and then never sends a ClientHello (a port
// scanner, a health probe, an abandoned connection) would otherwise pin a
// goroutine and a file descriptor until the process exits. Server.clientHandshake
// overrides it per Server (tests shorten it).
const clientHandshakeTimeout = 30 * time.Second

func (s *Server) clientHandshakeBound() time.Duration {
	if s.clientHandshake > 0 {
		return s.clientHandshake
	}
	return clientHandshakeTimeout
}

// upgradeResponseTimeout bounds how long an upstream may take to answer an
// upgrade (WebSocket) handshake. Generous on purpose: some origins authenticate
// before sending 101. Server.upgradeResponse overrides it (tests shorten it).
const upgradeResponseTimeout = 60 * time.Second

func (s *Server) upgradeResponseBound() time.Duration {
	if s.upgradeResponse > 0 {
		return s.upgradeResponse
	}
	return upgradeResponseTimeout
}

// isTimeout reports whether err is a deadline/timeout error.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// tunnelIdleTimeout bounds how long a CONNECT tunnel may sit between requests.
const tunnelIdleTimeout = 3 * time.Minute

// mitmExchange forwards one tunnelled request and writes the response back over
// conn. It returns false when the tunnel should be closed.
func (s *Server) mitmExchange(conn net.Conn, br *bufio.Reader, req *http.Request, dialHost, logicalHost string, port int) bool {
	req.URL.Scheme = "https"
	req.URL.Host = hostPort(logicalHost, port, "https")
	req = withOriginDialTarget(req, originDialTargetAddress(dialHost, port))
	flow := s.newFlow(buildFlow(req, "https", logicalHost, port, time.Now()))
	flow.ClientAddr = conn.RemoteAddr().String()

	if isUpgradeRequest(req.Header) {
		s.tunnelUpgrade(conn, br, req, flow)
		return false // the connection is now an opaque upgraded stream
	}

	// This raw loop owns the connection, so net/http's server machinery — which
	// answers "Expect: 100-continue" when a handler first reads the body — is not
	// in play. A client that sends Expect waits for the interim response before
	// transmitting its body, so without this answer it stalls (and an intercept
	// hold, whose editor must read the body, can never complete). Answer it here
	// and drop the header so the origin does not send a second interim response.
	if wantsContinue(req) {
		if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return false
		}
		req.Header.Del("Expect")
	}

	// Unlike net/http's server, this loop owns the raw conn, so nothing cancels
	// the request context when the client hangs up. Watch the read side while
	// the exchange is in flight so an early disconnect aborts the upstream leg
	// and is recorded as a client abort instead of a normal full-length 200.
	w := watchClientGone(conn, br, req)
	defer w.stop()
	req = req.WithContext(w.ctx)

	resp, dropped, err := s.gateAndForward(flow, req)
	if dropped {
		writeSimpleResponse(conn, http.StatusBadGateway, "request dropped by interseptor")
		return false
	}
	if err != nil {
		if clientAborted(req.Context(), err) {
			s.recordClientAbort(flow)
			return false
		}
		flow.Status = http.StatusBadGateway
		flow.Error = "upstream: " + err.Error()
		flow.DurationMs = time.Since(flow.TS).Milliseconds()
		s.record(flow)
		writeSimpleResponse(conn, http.StatusBadGateway, err.Error())
		return false
	}

	keepAlive := respKeepAlive(resp)
	if err := s.writeResponseConn(conn, resp, flow); err != nil {
		return false
	}
	// Stop watching before the drain below reads from br; a pending pipelined
	// byte is left buffered for the next ReadRequest.
	w.stop()
	if req.Body != nil {
		io.Copy(io.Discard, req.Body) // drain to resync the stream for keep-alive
		req.Body.Close()
	}
	return keepAlive
}

// clientGoneWatcher cancels a request context when the tunnelled client's read
// side fails (EOF/reset) while the exchange is in flight. It only reads once the
// request body has been fully consumed, so it never steals body bytes from br,
// and a pipelined next request (data, not EOF) just parks the watcher without
// cancelling anything.
type clientGoneWatcher struct {
	ctx     context.Context
	cancel  context.CancelFunc
	conn    net.Conn
	br      *bufio.Reader
	mu      sync.Mutex
	started bool
	stopped bool
	done    chan struct{}
}

func watchClientGone(conn net.Conn, br *bufio.Reader, req *http.Request) *clientGoneWatcher {
	ctx, cancel := context.WithCancel(req.Context())
	w := &clientGoneWatcher{ctx: ctx, cancel: cancel, conn: conn, br: br, done: make(chan struct{})}
	if req.Body == nil || req.Body == http.NoBody {
		w.start()
	} else {
		req.Body = &eofNotifyBody{ReadCloser: req.Body, onEOF: w.start}
	}
	return w
}

func (w *clientGoneWatcher) start() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.started || w.stopped {
		return
	}
	w.started = true
	go func() {
		defer close(w.done)
		if _, err := w.br.Peek(1); err != nil {
			w.mu.Lock()
			stopped := w.stopped
			w.mu.Unlock()
			if !stopped {
				w.cancel()
			}
		}
	}()
}

// stop ends the watcher (waking its blocked read) and restores the conn's read
// state so the caller can read the next request. Safe to call more than once.
func (w *clientGoneWatcher) stop() {
	w.mu.Lock()
	already := w.stopped
	w.stopped = true
	started := w.started
	w.mu.Unlock()
	if already {
		return
	}
	if started {
		w.conn.SetReadDeadline(time.Unix(1, 0)) // unblock the pending Peek
		<-w.done
		w.conn.SetReadDeadline(time.Time{})
	}
	w.cancel()
}

// eofNotifyBody calls onEOF once the wrapped body has been read to its end.
type eofNotifyBody struct {
	io.ReadCloser
	onEOF func()
	once  sync.Once
}

func (b *eofNotifyBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.once.Do(b.onEOF)
	}
	return n, err
}

// respKeepAlive reports whether the MITM tunnel can be reused after this response.
// A chunked HTTP/1.1 response has ContentLength −1 but is self-delimiting, so it
// can keep-alive too (the old `ContentLength >= 0` test tore the tunnel down after
// every chunked response, forcing a TLS re-handshake per request).
func respKeepAlive(resp *http.Response) bool {
	if resp.Close {
		return false
	}
	if resp.ContentLength >= 0 {
		return true
	}
	for _, te := range resp.TransferEncoding {
		if strings.EqualFold(te, "chunked") {
			return true
		}
	}
	return false
}

// isUpgradeRequest reports whether r is a protocol-upgrade handshake (e.g.
// WebSocket): a non-empty Upgrade header plus "upgrade" in Connection.
func isUpgradeRequest(h http.Header) bool {
	if h.Get("Upgrade") == "" {
		return false
	}
	for _, v := range h["Connection"] {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

// handleUpgradeHTTP hijacks a plain-HTTP client connection and tunnels the
// upgrade through to the upstream.
func (s *Server) handleUpgradeHTTP(w http.ResponseWriter, r *http.Request, flow *proxyFlow) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		s.fail(w, flow, "upgrade: hijacking unsupported")
		return
	}
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	s.tunnelUpgrade(clientConn, buf.Reader, r, flow)
}

// tunnelUpgrade forwards an upgrade handshake to the upstream verbatim (upgrade
// headers intact, never stripped) and, on a 101, splices bytes bidirectionally
// until either side closes. Frame-level capture (WebSocket messages) is a later
// slice — here we keep the connection working and record the handshake flow.
func (s *Server) tunnelUpgrade(clientConn net.Conn, clientReader *bufio.Reader, r *http.Request, flow *proxyFlow) {
	flow.Flags |= store.FlagWebSocket

	// Dial what an ordinary request on this tunnel would: for "CONNECT <IP>"
	// with the real hostname only in SNI, that is the CONNECT IP, not a fresh
	// lookup of the SNI name (which may not resolve, or resolve elsewhere).
	dialAddr := originDialAddress(r.Context(), net.JoinHostPort(flow.Host, strconv.Itoa(flow.Port)))
	up, err := s.dialUpstreamTo(flow.Scheme, flow.Host, flow.Port, dialAddr)
	if err != nil {
		s.recordUpgradeError(clientConn, flow, "upgrade dial: "+err.Error())
		return
	}
	defer up.Close()

	r.RequestURI = "" // required to write a server-received request as a client request
	// Proxy credentials are for us, never the origin (Connection/Upgrade stay:
	// they are the handshake).
	r.Header.Del("Proxy-Authorization")
	r.Header.Del("Proxy-Connection")
	if err := r.Write(up); err != nil {
		s.recordUpgradeError(clientConn, flow, "upgrade write: "+err.Error())
		return
	}

	// Bound the wait for the handshake response only: an origin that accepts
	// the connection and never answers the upgrade would otherwise hold the
	// client (and both sockets) until TCP keepalive gives up. The deadline is
	// cleared before the upgraded stream is spliced, so an idle WebSocket is
	// never cut off.
	_ = up.SetReadDeadline(time.Now().Add(s.upgradeResponseBound()))
	// The bound alone would keep the upstream connection and this goroutine
	// for its whole length after the client has gone: watch the client too.
	clientGone := watchUpgradeClient(clientConn, clientReader, up)
	upReader := bufio.NewReader(up)
	resp, err := http.ReadResponse(upReader, r)
	gone := clientGone()
	_ = up.SetReadDeadline(time.Time{})
	if gone {
		if err == nil {
			resp.Body.Close()
		}
		s.recordClientAbort(flow)
		return
	}
	if err != nil {
		s.recordUpgradeError(clientConn, flow, "upgrade response: "+err.Error())
		return
	}
	flow.Status = resp.StatusCode
	flow.ResHeaders = resp.Header.Clone()
	flow.Mime = resp.Header.Get("Content-Type")
	flow.DurationMs = time.Since(flow.TS).Milliseconds()
	stripClientOnlyHeaders(resp.Header)

	// Relay the handshake head verbatim (do NOT strip hop headers — Connection
	// and Upgrade are the handshake) without consuming the upgraded stream.
	if err := writeResponseHead(clientConn, resp); err != nil {
		resp.Body.Close()
		s.record(flow)
		return
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_, _ = io.Copy(clientConn, resp.Body)
		resp.Body.Close()
		s.record(flow)
		return
	}
	s.record(flow)

	s.relayUpgrade(flow, clientReader, upReader, clientConn, up)
}

// watchUpgradeClient watches the client while the upstream is deciding on an
// upgrade. When the client disconnects it expires up's read deadline, which
// ends the pending read of the handshake response. The returned func stops the
// watch, restores the client conn for reading and reports whether the client
// went away; the caller clears up's read deadline afterwards. Bytes the client
// sends early are left in clientReader for the upgraded stream.
func watchUpgradeClient(clientConn net.Conn, clientReader *bufio.Reader, up net.Conn) func() bool {
	ctx, cancel := context.WithCancel(context.Background())
	w := &clientGoneWatcher{ctx: ctx, cancel: cancel, conn: clientConn, br: clientReader, done: make(chan struct{})}
	unhook := context.AfterFunc(ctx, func() { _ = up.SetReadDeadline(time.Unix(1, 0)) })
	w.start()
	return func() bool {
		unhook() // before stop, which cancels ctx itself
		gone := ctx.Err() != nil
		w.stop()
		return gone
	}
}

// relayUpgrade splices an upgraded stream in both directions until both are
// done. A direction that ends cleanly (EOF; for a WebSocket, EOF between two
// frames) shuts down only the write side of its destination, so the other
// direction keeps flowing: a client that sends its input and half-closes (an
// exec/attach stream, a WebSocket Close followed by FIN) still receives the
// rest of the output. From then on the remaining direction must make progress
// within the half-close idle bound. An error, a stream cut inside a frame, a
// panic or a conn that cannot half-close tears the whole tunnel down at once.
func (s *Server) relayUpgrade(flow *proxyFlow, clientReader, upstreamReader *bufio.Reader, clientConn, upstreamConn net.Conn) {
	done := make(chan struct{}, 2)
	ends := make(chan *relayEnd, 2)
	var lingering atomic.Bool
	idle := s.halfCloseIdleBound()
	toUpstream := &relayEnd{Conn: upstreamConn, src: clientConn, lingering: &lingering, idle: idle, ends: ends}
	toClient := &relayEnd{Conn: clientConn, src: upstreamConn, lingering: &lingering, idle: idle, ends: ends}
	// Only WebSocket streams are frame-parsed; other upgrades (h2c, SPDY,
	// tcp exec/attach) would be stalled or corrupted by it, so splice raw.
	upg := http.Header(flow.ResHeaders).Get("Upgrade")
	if upg == "" { // non-conforming 101 without Upgrade: fall back to what was requested
		upg = http.Header(flow.ReqHeaders).Get("Upgrade")
	}
	isWS := strings.EqualFold(strings.TrimSpace(upg), "websocket")
	if flow.suppressCapture || !isWS {
		go relayRaw(clientReader, toUpstream, toUpstream, done)
		go relayRaw(upstreamReader, toClient, toClient, done)
	} else {
		go s.relayWS(flow.ID, "send", clientReader, toUpstream, toUpstream, done)
		go s.relayWS(flow.ID, "recv", upstreamReader, toClient, toClient, done)
	}
	if first := <-ends; first.err == nil && closeWrite(first.Conn) {
		// first.Conn is what the remaining direction reads from, first.src
		// what it writes to.
		lingering.Store(true)
		_ = first.Conn.SetReadDeadline(time.Now().Add(idle))
		_ = first.src.SetWriteDeadline(time.Now().Add(idle))
		<-ends
	}
	clientConn.Close() // unblocks a direction that is still relaying
	upstreamConn.Close()
	<-done
	<-done
}

// relayEnd is the destination of one relay direction. Its writes keep the
// remaining direction's idle bound fresh once the other one has half-closed,
// and it reports how its direction ended instead of closing the conn itself
// (relayUpgrade decides between a half-close and a teardown).
type relayEnd struct {
	net.Conn           // destination of this direction
	src       net.Conn // conn this direction reads from
	lingering *atomic.Bool
	idle      time.Duration
	ends      chan<- *relayEnd
	err       error // set before the end is reported
}

func (e *relayEnd) Write(p []byte) (int, error) {
	if !e.lingering.Load() {
		return e.Conn.Write(p)
	}
	_ = e.Conn.SetWriteDeadline(time.Now().Add(e.idle))
	n, err := e.Conn.Write(p)
	_ = e.src.SetReadDeadline(time.Now().Add(e.idle))
	return n, err
}

// CloseWithError reports the direction as finished: nil for a clean end.
func (e *relayEnd) CloseWithError(err error) error {
	e.err = err
	e.ends <- e
	return nil
}

// closeRelay ends one relay direction: a destination that can tell a clean
// end from a failure is told which it was, anything else is closed.
func closeRelay(closer net.Conn, err error) {
	if c, ok := closer.(interface{ CloseWithError(error) error }); ok {
		_ = c.CloseWithError(err)
		return
	}
	closer.Close()
}

func relayRaw(src io.Reader, dst, closer net.Conn, done chan<- struct{}) {
	err := errors.New("raw relay panic")
	defer func() {
		if r := recover(); r != nil {
			log.Printf("proxy: raw relay panic: %v", r)
		}
		closeRelay(closer, err)
		done <- struct{}{}
	}()
	_, err = io.Copy(dst, src)
}

// relayWS runs one direction of the WebSocket splice. It always ends closer
// and sends on done, even if the relay panics — recovering here keeps a capture
// bug from crashing the whole proxy or hanging tunnelUpgrade.
func (s *Server) relayWS(flowID int64, dir string, src *bufio.Reader, dst net.Conn, closer net.Conn, done chan<- struct{}) {
	err := errors.New("ws relay panic")
	defer func() {
		if r := recover(); r != nil {
			log.Printf("proxy: ws relay %s panic: %v", dir, r)
		}
		closeRelay(closer, err)
		done <- struct{}{}
	}()
	if err = s.relayWSFrames(flowID, dir, src, dst); err == io.EOF {
		err = nil // the stream ended between two frames
	}
}

func (s *Server) recordUpgradeError(clientConn net.Conn, flow *proxyFlow, msg string) {
	flow.Status = http.StatusBadGateway
	flow.Error = msg
	flow.DurationMs = time.Since(flow.TS).Milliseconds()
	s.record(flow)
	writeSimpleResponse(clientConn, http.StatusBadGateway, msg)
}

// dialUpstream opens a raw connection to the target, using TLS for https so the
// upgraded stream is end-to-end encrypted to the origin.
// dialUpstream opens a raw connection to host:port (see dialUpstreamTo).
func (s *Server) dialUpstream(scheme, host string, port int) (net.Conn, error) {
	return s.dialUpstreamTo(scheme, host, port, net.JoinHostPort(host, strconv.Itoa(port)))
}

// dialUpstreamTo opens a raw connection to the target, using TLS for https so
// the upgraded stream is end-to-end encrypted to the origin. dialAddr is the
// address actually dialled, so a CONNECT-tunnelled origin is reached at its
// CONNECT IP while the TLS handshake still uses the logical hostname.
func (s *Server) dialUpstreamTo(scheme, host string, port int, dialAddr string) (net.Conn, error) {
	if s.isOwnListenerTarget(host, port) {
		return nil, errSelfTarget
	}
	addr := dialAddr
	// KeepAlive lets the OS detect a half-open upstream (peer vanished without
	// FIN/RST) so an idle-but-dead WebSocket tunnel is eventually torn down,
	// without an application-level timeout that would kill a legitimately idle one.
	d := s.selfDialer(30 * time.Second)
	tlsCfg := func() *tls.Config {
		return s.tlsConfigForHost(host)
	}
	// If a chained upstream proxy is configured, CONNECT-tunnel through it.
	// (Plain HTTP/HTTPS requests already honor it via s.tr.Proxy; a WebSocket
	// upgrade dials here and would otherwise bypass the upstream.)
	rt := s.snapshot()
	cfg, up := rt.cfg, rt.up
	if err := s.guardDelegatedSelf(rt, addr); err != nil {
		return nil, err
	}
	if up != nil || cfg.Server != "" {
		var (
			raw net.Conn
			err error
		)
		switch {
		case cfg.Server != "":
			raw, err = s.dialTarget(context.Background(), rt, addr)
		case isHTTPUpstream(up):
			raw, err = dialViaUpstream(d, up, addr, s.upstreamProxyTLSConfigRoots(up.Hostname(), rt.roots))
		case isSOCKSUpstream(up):
			raw, err = dialSOCKSDNS(context.Background(), cfg, up, "tcp", addr)
		default:
			return nil, fmt.Errorf("unsupported upstream proxy scheme %q", up.Scheme)
		}
		if err != nil {
			return nil, err
		}
		if scheme == "https" {
			tc := tls.Client(raw, forceHTTP11TLSConfig(tlsCfg()))
			_ = raw.SetDeadline(time.Now().Add(d.Timeout))
			if err := tc.Handshake(); err != nil {
				raw.Close()
				return nil, err
			}
			_ = raw.SetDeadline(time.Time{})
			return tc, nil
		}
		return raw, nil
	}
	// Direct (no upstream) — unchanged.
	if err := delegateFailClosed(cfg, up, addr); err != nil {
		return nil, err
	}
	if scheme == "https" {
		return tls.DialWithDialer(d, "tcp", addr, forceHTTP11TLSConfig(tlsCfg()))
	}
	return d.Dial("tcp", addr)
}

func forceHTTP11TLSConfig(cfg *tls.Config) *tls.Config {
	if cfg == nil {
		return &tls.Config{NextProtos: []string{"http/1.1"}}
	}
	c := cfg.Clone()
	c.NextProtos = []string{"http/1.1"}
	return c
}

// dialViaUpstream opens a TCP tunnel to addr through an HTTP CONNECT proxy.
func dialViaUpstream(d *net.Dialer, up *url.URL, addr string, tlsConfig *tls.Config) (net.Conn, error) {
	deadline := dialerDeadline(d)
	conn, err := d.Dial("tcp", upstreamProxyAddress(up))
	if err != nil {
		return nil, err
	}
	if !deadline.IsZero() {
		if err := conn.SetDeadline(deadline); err != nil {
			conn.Close()
			return nil, err
		}
	}
	if strings.EqualFold(up.Scheme, "https") {
		cfg := &tls.Config{ServerName: up.Hostname()}
		if tlsConfig != nil {
			cfg = tlsConfig.Clone()
			cfg.ServerName = up.Hostname()
		}
		cfg = forceHTTP11TLSConfig(cfg)
		tc := tls.Client(conn, cfg)
		if err := tc.Handshake(); err != nil {
			conn.Close()
			return nil, err
		}
		conn = tc
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: make(http.Header)}
	if auth := upstreamProxyAuthorization(up); auth != "" {
		req.Header.Set("Proxy-Authorization", auth)
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("upstream CONNECT %s: %s", addr, resp.Status)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// upstreamProxyAuthorization returns the Basic Proxy-Authorization value for
// the upstream URL's userinfo, matching net/http: a token-only "user@" URL
// sends "user:" rather than nothing.
func upstreamProxyAuthorization(up *url.URL) string {
	if up.User == nil {
		return ""
	}
	user := up.User.Username()
	pw, hasPW := up.User.Password()
	if user == "" && !hasPW {
		return ""
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pw))
}

func dialerDeadline(d *net.Dialer) time.Time {
	deadline := d.Deadline
	if d.Timeout > 0 {
		timeoutDeadline := time.Now().Add(d.Timeout)
		if deadline.IsZero() || timeoutDeadline.Before(deadline) {
			deadline = timeoutDeadline
		}
	}
	return deadline
}

func upstreamProxyAddress(up *url.URL) string {
	port := up.Port()
	if port == "" {
		port = strconv.Itoa(defaultPort(strings.ToLower(up.Scheme)))
	}
	return net.JoinHostPort(up.Hostname(), port)
}

func isHTTPUpstream(up *url.URL) bool {
	return up.Scheme == "http" || up.Scheme == "https"
}

func isSOCKSUpstream(up *url.URL) bool {
	return up.Scheme == "socks5" || up.Scheme == "socks5h"
}

func isSupportedUpstreamScheme(scheme string) bool {
	return scheme == "http" || scheme == "https" || scheme == "socks5" || scheme == "socks5h"
}

// socksSetupTimeout bounds the whole SOCKS setup: local DNS for socks5, the
// TCP connect to the SOCKS server and its handshake. The callers' contexts
// carry no deadline (a request context, or context.Background() on the upgrade
// and TLS-passthrough paths), so a SOCKS server that accepts and then stays
// silent would otherwise hang the request forever. The returned conn has no
// deadline. A var so tests can exercise every caller quickly.
var socksSetupTimeout = upstreamConnectTimeout

func dialViaSOCKS(ctx context.Context, up *url.URL, network, addr string) (net.Conn, error) {
	return dialViaSOCKSWithin(ctx, up, network, addr, socksSetupTimeout)
}

// dialViaSOCKSWithin is dialViaSOCKS with an explicit setup bound.
func dialViaSOCKSWithin(ctx context.Context, up *url.URL, network, addr string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if up.Scheme == "socks5" {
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
	var auth *proxy.Auth
	if up.User != nil {
		password, _ := up.User.Password()
		auth = &proxy.Auth{User: up.User.Username(), Password: password}
	}
	// Keepalive probes match the direct dialer, so a tunnel through a SOCKS
	// upstream that goes silent is noticed instead of held open indefinitely.
	dialer, err := proxy.SOCKS5(network, upstreamProxyAddress(up), auth, &net.Dialer{KeepAlive: 30 * time.Second})
	if err != nil {
		return nil, err
	}
	contextDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		return nil, fmt.Errorf("SOCKS dialer does not support context")
	}
	return contextDialer.DialContext(ctx, network, addr)
}

// writeResponseHead writes a response's status line and headers (no body) so an
// upgrade handshake can be relayed without reading the upgraded stream.
func writeResponseHead(w io.Writer, resp *http.Response) error {
	status := resp.Status
	if status == "" {
		status = strconv.Itoa(resp.StatusCode) + " " + http.StatusText(resp.StatusCode)
	}
	if _, err := fmt.Fprintf(w, "HTTP/1.1 %s\r\n", status); err != nil {
		return err
	}
	if err := resp.Header.Write(w); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\r\n")
	return err
}

// Terminal errors recorded on held flows that never complete, so History shows
// them as dropped instead of in flight (a dropped flow has no status).
const (
	errDroppedByUser         = "request dropped by interseptor"
	errResponseDroppedByUser = "response dropped by interseptor"
	errClientCanceledHeld    = "client disconnected while held"
	// errClientAborted marks a non-held request whose client hung up while it
	// was in flight. No response exists, so the flow keeps status 0.
	errClientAborted = "client disconnected"
)

// clientAborted reports whether err is the upstream leg failing only because
// the client's own request context ended (the client closed the connection),
// as opposed to a genuine upstream failure.
func clientAborted(ctx context.Context, err error) bool {
	return err != nil && ctx != nil && ctx.Err() != nil && errors.Is(err, context.Canceled)
}

// recordClientAbort persists a flow whose client disconnected mid-flight as a
// terminal aborted flow (no status), not a 502 the proxy never sent upstream.
func (s *Server) recordClientAbort(flow *proxyFlow) {
	flow.Error = errClientAborted
	flow.DurationMs = time.Since(flow.TS).Milliseconds()
	s.record(flow)
}

// wantsContinue reports whether r asks for an interim 100 Continue response
// before the client transmits the request body. Like net/http's server, only
// HTTP/1.1+ requests get an answer: an HTTP/1.0 client would misread the
// interim head as its final response.
func wantsContinue(r *http.Request) bool {
	if r == nil || r.ContentLength == 0 || !r.ProtoAtLeast(1, 1) {
		return false
	}
	for _, v := range r.Header.Values("Expect") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "100-continue") {
				return true
			}
		}
	}
	return false
}

// trailerSyncBody copies an inbound request's trailer values into the outbound
// clone when the body reaches its end. Request.Clone snapshots the trailer map
// before http.ReadRequest has read any trailing fields, so the clone otherwise
// keeps empty placeholders and the transport writes "X-Foo:" with no value.
type trailerSyncBody struct {
	io.ReadCloser
	src, dst http.Header
	synced   bool
}

func (b *trailerSyncBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && !b.synced {
		b.synced = true
		for k, vv := range b.src {
			if len(vv) > 0 {
				b.dst[k] = append([]string(nil), vv...)
			}
		}
	}
	return n, err
}

// gateAndForward runs the intercept gate + match-&-replace, tees the request
// body, forwards upstream, and finalizes the request side of flow. It returns
// (resp, false, nil) on success, (nil, true, nil) if the request was dropped,
// or (nil, false, err) on an upstream error.
func (s *Server) gateAndForward(flow *proxyFlow, r *http.Request) (*http.Response, bool, error) {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Scheme = flow.Scheme
	out.URL.Host = hostPort(flow.Host, flow.Port, flow.Scheme)
	removeHeaders(out.Header, hopRequestHeaders)
	// Request trailer values are only filled in once the inbound body reaches
	// EOF, which happens after Clone snapshotted the (still empty) trailer map.
	// Sync them across at that point so the transport writes the client's real
	// trailer values instead of bare "X-Foo:" placeholders.
	if out.Body != nil && len(out.Trailer) > 0 {
		out.Body = &trailerSyncBody{ReadCloser: out.Body, src: r.Trailer, dst: out.Trailer}
	}

	// Intercept gate (Burp-style hold) — only for in-scope, non-self requests
	// that are not covered by an enabled background-traffic suppression policy.
	if s.eng != nil && s.eng.Enabled() && s.shouldCapture(flow.Flow) && !flow.suppressCapture &&
		(s.Scope == nil || s.Scope.InScope(flow.Flow)) {
		raw, truncated, held := dumpRequestWithin(out, s.transformBudget())
		if held > 0 {
			defer s.transformBudget().release(held)
		}
		if truncated {
			// The body is too large or could not be read completely, so a round-tripped
			// edit could forward a truncated body. Skip the hold and preserve the stream.
			log.Printf("proxy: intercept bypassed for %s %s%s — body unavailable for safe editing (limit %d bytes)",
				out.Method, flow.Host, flow.Path, maxTransformBody)
		} else {
			d := s.eng.HoldContext(out.Context(), flow.Flow, out, raw)
			// Only flag as intercepted when the request was actually held; the
			// conditional filter forwards non-matching requests without holding.
			if d.Held {
				flow.Flags |= store.FlagIntercepted
			}
			if d.Drop {
				flow.Flags |= store.FlagDropped
				flow.Error = errDroppedByUser
				if d.Canceled {
					flow.Error = errClientCanceledHeld
				}
				// A drop returns before the request body tee below, so the body
				// buffered for the hold is finalized here, while it is still live
				// under the transform budget. completeDroppedFlow also queues the
				// History row under the same persistence decision that stores the
				// body; each dropped call site only answers the client.
				s.completeDroppedFlow(flow, raw)
				return nil, true, nil
			}
			out = d.Request
			out.RequestURI = ""
			out.URL.Scheme = flow.Scheme
			// The edited request was re-parsed verbatim from the operator's raw
			// bytes, so it can carry the hop-by-hop and proxy-only headers the
			// clone above stripped — most importantly Proxy-Authorization, which
			// authenticates this proxy and must never reach an origin (the upgrade
			// path enforces the same rule).
			removeHeaders(out.Header, hopRequestHeaders)
			if d.Edited {
				if flow.OriginalMethod == "" && out.Method != flow.Method {
					flow.OriginalMethod = flow.Method
				}
				if flow.OriginalPath == "" && out.URL.RequestURI() != flow.Path {
					flow.OriginalPath = flow.Path
				}
				if flow.OriginalReqHeaders == nil {
					flow.OriginalReqHeaders = cloneHeaders(flow.ReqHeaders)
				}
				if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
					flow.OriginalReqBodyHash, _ = s.storeBytes(raw[i+4:])
				}
				flow.Flags |= store.FlagEdited

				// An edited Host header must actually retarget the connection —
				// not just the wire header — or the operator gets a confused-deputy
				// primitive: connect to the original host while claiming (on the
				// wire) to be talking to the edited one. parseEditedRequest already
				// derives out.URL.Host from the edited Host text (falling back to
				// the original when Host wasn't touched), so trust it here and
				// bring flow.Host/Port along so dialing, the wire header, and the
				// recorded history all agree on where the request actually went.
				if h, p, ok := splitHostPortOK(out.URL.Host); ok {
					if p == 0 {
						p = defaultPort(flow.Scheme) // edited Host had no explicit port
					}
					flow.Host, flow.Port = h, p
				}
			}
			out.URL.Host = hostPort(flow.Host, flow.Port, flow.Scheme)
			out.Host = out.URL.Host

			// Refuse to dial Interseptor's own loopback listeners (control plane or
			// proxy) once the edit is resolved to its FINAL target — this must run
			// after the Host retarget above, not before, or an edited Host would slip
			// past it entirely. Without this, an MCP-driving AI agent (or
			// prompt-injected content reaching one) could hold a request, edit its
			// Host to 127.0.0.1:<control-port>, and forward a crafted control-API
			// request (e.g. GET /api/keys); the resulting connection is genuinely
			// loopback-sourced with a loopback Host header, so the control API's
			// unauthenticated-loopback trust path (internal/control/guard.go) would
			// grant it full access. Repeater/Intruder/WS-repeater/the AI agent tool
			// already refuse this exact class of self-targeting via
			// targetsOwnListener/isOwnListener; this mirrors that guard using the
			// same SelfPorts loopback-port set the proxy already keeps in sync.
			if s.isOwnListenerTarget(flow.Host, flow.Port) {
				return nil, false, fmt.Errorf("refusing to forward to Interseptor's own listener")
			}
		}
	}

	// Match & replace (request-side) — skip our own and suppressed background
	// traffic. Suppressed requests must be forwarded untouched as well as kept
	// out of History and Intercept.
	if s.eng != nil && s.shouldCapture(flow.Flow) && !flow.suppressCapture {
		if err := s.eng.ApplyRules(out); err != nil {
			return nil, false, fmt.Errorf("apply rules: %w", err)
		}
	}

	// Record what is actually being sent (post edit/rules) and surface the
	// in-flight request in history now, before we know the response. record()
	// later updates this same row once the response (or error) is known.
	flow.Method = out.Method
	flow.Path = out.URL.RequestURI()
	flow.ReqHeaders = headerWithHost(out)
	s.recordRequest(flow)

	// Tee the request body to the store; capture failure must not break forwarding.
	var reqFinalize func() (string, int64, error)
	if reqTee, fin, err := s.teeBody(flow, out.Body); err != nil {
		flow.Flags |= store.FlagCaptureError
	} else if reqTee != nil {
		out.Body = io.NopCloser(reqTee)
		reqFinalize = fin
	}

	if s.isOwnListenerTarget(out.URL.Hostname(), strutil.AtoiOr(out.URL.Port(), defaultPort(out.URL.Scheme))) {
		return nil, false, errSelfTarget
	}
	resp, rtErr := s.roundTrip(out)

	if reqFinalize != nil {
		h, n, ferr := reqFinalize()
		flow.ReqBodyHash, flow.ReqLen = h, n
		if ferr != nil {
			flow.Flags |= store.FlagCaptureError
		}
	}

	if rtErr != nil {
		return nil, false, rtErr
	}
	if resp.StatusCode == http.StatusProxyAuthRequired && routeUp(resp.Request, s) != nil {
		// Go's Transport does not expose whether a 407 came from chained proxy or
		// origin. Treat every 407 with chaining enabled as proxy auth failure: HTTP
		// origins should use 401, and forwarding Proxy-Authenticate triggers prompts.
		const maxProxyErrorBody = 1 << 20
		_, _ = io.CopyN(io.Discard, resp.Body, maxProxyErrorBody)
		_ = resp.Body.Close()
		return nil, false, fmt.Errorf("upstream proxy authentication required")
	}
	return resp, false, nil
}

// bodylessStatus reports whether an HTTP status code must not carry a message
// body according to RFC 9112 Section 6.3 (1xx, 204, or 304).
func bodylessStatus(code int) bool {
	if code >= 100 && code < 200 {
		return true
	}
	return code == http.StatusNoContent || code == http.StatusNotModified
}

// isHeadRequest reports whether resp answers a HEAD request (its body is empty
// on the wire while the headers describe the representation).
func isHeadRequest(resp *http.Response) bool {
	return resp != nil && resp.Request != nil && strings.EqualFold(resp.Request.Method, http.MethodHead)
}

// isBodylessResponse reports whether the HTTP response must not contain a message body
// according to RFC 9112 Section 6.3 (1xx, 204, 304, or any response to a HEAD request).
func isBodylessResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	return bodylessStatus(resp.StatusCode) || isHeadRequest(resp)
}

// writeResponseHTTP streams the upstream response to an http.ResponseWriter
// while tee'ing the body to the store, then records the flow.
func (s *Server) writeResponseHTTP(w http.ResponseWriter, resp *http.Response, flow *proxyFlow) {
	defer resp.Body.Close()
	// The transform buffer is reserved by maybeInterceptResponse and is only
	// free again once the buffered body has been written (or dropped).
	defer s.releaseBuffered(flow)
	if st, hdr, body, transformed, dropped := s.maybeInterceptResponse(flow, resp); dropped {
		flow.DurationMs = time.Since(flow.TS).Milliseconds()
		s.record(flow)
		http.Error(w, "response dropped by interseptor", http.StatusBadGateway)
		return
	} else if transformed {
		copyHeader(w.Header(), hdr)
		stripClientOnlyHeaders(w.Header())
		w.WriteHeader(st)
		_, werr := w.Write(body)
		if werr == nil {
			// A small body sits in the server's write buffer; push it out so a
			// client that is already gone is noticed here, not silently later.
			if ferr := http.NewResponseController(w).Flush(); ferr != nil && !errors.Is(ferr, http.ErrNotSupported) {
				werr = ferr
			}
		}
		flow.Status, flow.ResHeaders, flow.Mime = st, hdr.Clone(), hdr.Get("Content-Type")
		flow.ResBodyHash, flow.ResLen = s.storeBytes(body)
		if werr != nil {
			// The client went away before the rewritten response was delivered.
			// Flag it like the streaming path does, or History shows a response
			// the client never received as a normal completed exchange.
			flow.Flags |= store.FlagCaptureError
			flow.Error = "stream resp: " + werr.Error()
		}
		flow.DurationMs = time.Since(flow.TS).Milliseconds()
		s.record(flow)
		return
	}
	flow.Status = resp.StatusCode
	flow.ResHeaders = resp.Header.Clone()
	flow.Mime = resp.Header.Get("Content-Type")
	removeHopHeaders(resp.Header)
	if !isBodylessResponse(resp) && resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 {
		resp.TransferEncoding = []string{"chunked"}
	}
	copyHeader(w.Header(), resp.Header)
	// After the flow snapshot above: the capture keeps the origin's Alt-Svc.
	stripClientOnlyHeaders(w.Header())
	if len(resp.Trailer) > 0 {
		// Declare announced trailer keys before the body so the server emits them.
		tk := make([]string, 0, len(resp.Trailer))
		for k := range resp.Trailer {
			tk = append(tk, k)
		}
		w.Header().Set("Trailer", strings.Join(tk, ", "))
	}
	w.WriteHeader(resp.StatusCode)
	// Flush the head now and after every body write so SSE / long-poll bodies
	// reach the client incrementally (plain HTTP and the h2 MITM leg).
	fw := newFlushWriter(w)
	fw.flush()

	resTee, resFinalize, err := s.teeBody(flow, resp.Body)
	if err != nil {
		// Capture is best-effort: when the body cannot even be recorded (unwritable
		// bodies dir, ENOSPC, EMFILE) the response must still reach the client.
		// Skipping the copy here would send the origin's Content-Length header with
		// zero bytes of body — the client hangs or reports a truncation. Same
		// degradation as writeResponseConn: forward, flag, record nothing.
		flow.Flags |= store.FlagCaptureError
		flow.Error = "capture resp: " + err.Error()
		resTee = resp.Body
		resFinalize = func() (string, int64, error) { return "", 0, nil }
	}
	if resTee != nil {
		_, cerr := io.Copy(fw, resTee)
		h, n, ferr := resFinalize()
		flow.ResBodyHash, flow.ResLen = h, n
		if ferr != nil {
			// The client already has its response; the capture did not commit.
			// Flag it instead of recording an empty body as the whole thing.
			flow.Flags |= store.FlagCaptureError
			flow.Error = "capture resp: " + ferr.Error()
		}
		if cerr != nil {
			// Client aborted mid-stream: the stored body is whatever was
			// tee'd before the write failed. Flag it so history/replay don't
			// treat a truncated body + its length/hash as the full response.
			flow.Flags |= store.FlagCaptureError
			flow.Error = "stream resp: " + cerr.Error()
		}
	}
	// Now that the body is fully read, resp.Trailer holds the trailer values —
	// forward them using http.TrailerPrefix so net/http writes them on the wire.
	for k, vv := range resp.Trailer {
		for _, v := range vv {
			w.Header().Add(http.TrailerPrefix+k, v)
		}
	}

	flow.DurationMs = time.Since(flow.TS).Milliseconds()
	s.record(flow)
}

// writeResponseConn serializes the upstream response onto a raw conn (the MITM
// path) while tee'ing the body to the store, then records the flow.
func (s *Server) writeResponseConn(conn net.Conn, resp *http.Response, flow *proxyFlow) error {
	upstream := resp.Body
	defer upstream.Close()
	// See writeResponseHTTP: release the transform buffer on every path.
	defer s.releaseBuffered(flow)
	if st, hdr, body, transformed, dropped := s.maybeInterceptResponse(flow, resp); dropped {
		flow.DurationMs = time.Since(flow.TS).Milliseconds()
		s.record(flow)
		writeSimpleResponse(conn, http.StatusBadGateway, "response dropped by interseptor")
		return nil
	} else if transformed {
		flow.Status, flow.ResHeaders, flow.Mime = st, hdr.Clone(), hdr.Get("Content-Type")
		flow.ResBodyHash, flow.ResLen = s.storeBytes(body)
		flow.DurationMs = time.Since(flow.TS).Milliseconds()
		// The flow keeps its own clone above, so the copy going out is stripped.
		stripClientOnlyHeaders(hdr)
		werr := writeRawResponse(conn, st, hdr, body)
		if werr != nil {
			flow.Flags |= store.FlagCaptureError
			flow.Error = "stream resp: " + werr.Error()
		}
		s.record(flow)
		return werr
	}
	flow.Status = resp.StatusCode
	flow.ResHeaders = resp.Header.Clone()
	flow.Mime = resp.Header.Get("Content-Type")
	// resp.Header is what resp.Write puts on the wire below; strip after the
	// snapshot so the captured flow keeps the origin's Alt-Svc.
	stripClientOnlyHeaders(resp.Header)

	removeHopHeaders(resp.Header)

	// Record the origin protocol before any framing rewrite so History shows
	// whether upstream spoke HTTP/2 even though we speak HTTP/1.1 to the client.
	if resp.Proto != "" {
		flow.HTTPVersion = resp.Proto
	}

	// Go's http.Transport may produce an HTTP/2 response. When written
	// back over an HTTP/1.1 MITM connection, resp.Write sends
	// "HTTP/2.0 ..." as the status line, ContentLength=-1, and empty
	// TransferEncoding — so the client gets no framing at all and
	// hangs until timeout.  Fix: downgrade to HTTP/1.1 with chunked
	// framing when necessary. Full client↔proxy h2 MITM is tracked in #19.
	if resp.ProtoMajor >= 2 {
		resp.ProtoMajor, resp.ProtoMinor = 1, 1
		resp.Proto = "HTTP/1.1"
	}
	if !isBodylessResponse(resp) && resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 {
		resp.TransferEncoding = []string{"chunked"}
	}

	// Tee resp.Body, not the upstream body captured before the intercept probe:
	// when a response is too large to buffer for rules/hold, maybeInterceptResponse
	// has already read a prefix and restored the whole stream into resp.Body. Teeing
	// the stale reader would drop that prefix (the client gets the tail of a body
	// whose Content-Length still announces the whole response).
	resTee, resFinalize, err := s.teeBody(flow, resp.Body)
	if err == nil && resTee != nil {
		resp.Body = io.NopCloser(resTee)
	} else if err != nil {
		flow.Flags |= store.FlagCaptureError
		flow.Error = "capture resp: " + err.Error()
		resFinalize = func() (string, int64, error) { return "", 0, nil }
	}

	// Response.Write emits the head as many tiny writes (four per header line)
	// and each chunk as three; on a TLS tunnel every write is its own record and
	// syscall. Buffer them, and flush whenever the body is about to wait on
	// upstream, so each chunk still reaches the client immediately.
	bw := tunnelWriterPool.Get().(*bufio.Writer)
	bw.Reset(conn)
	body := resp.Body
	resp.Body = struct {
		io.Reader
		io.Closer
	}{flushBeforeRead{r: body, w: bw}, body}
	werr := resp.Write(writerOnly{bw}) // writerOnly hides ReadFrom (see flushBeforeRead)
	if ferr := bw.Flush(); werr == nil {
		werr = ferr
	}
	bw.Reset(nil)
	tunnelWriterPool.Put(bw)
	h, n, ferr := resFinalize()
	flow.ResBodyHash, flow.ResLen = h, n
	if ferr != nil {
		flow.Flags |= store.FlagCaptureError
		flow.Error = "capture resp: " + ferr.Error()
	}
	if werr != nil {
		// The write stopped early, so the tee only saw part of the origin's body:
		// the stored bytes are a fragment, not the response. Flag it the same way
		// writeResponseHTTP does, or History/replay present a truncated body as the
		// whole thing (same status, no error, short length).
		flow.Flags |= store.FlagCaptureError
		flow.Error = "stream resp: " + werr.Error()
	}
	flow.DurationMs = time.Since(flow.TS).Milliseconds()
	s.record(flow)
	return werr
}

var tunnelWriterPool = sync.Pool{New: func() any { return bufio.NewWriterSize(nil, 16<<10) }}

// flushBeforeRead flushes w before every read of r, so buffered output goes
// out exactly when the copy would otherwise block waiting for more input.
// The writer must not be read into directly (bufio.Writer.ReadFrom would be
// re-entered by the flush), hence writerOnly.
type flushBeforeRead struct {
	r io.Reader
	w *bufio.Writer
}

func (f flushBeforeRead) Read(p []byte) (int, error) {
	if f.w.Buffered() > 0 {
		if err := f.w.Flush(); err != nil {
			return 0, err
		}
	}
	return f.r.Read(p)
}

// writerOnly exposes only Write, hiding optional interfaces such as ReaderFrom.
type writerOnly struct{ io.Writer }

// maxTransformBody bounds how much of a request/response body is buffered in
// memory to transform (match-&-replace) or hold for interception. Bodies over the
// cap are forwarded untransformed/streamed rather than buffered unbounded.
const maxTransformBody = 64 << 20

// restoreBody re-wraps a partially-read body so the unread remainder still streams
// (prefix already read + the rest) and Close still closes the original reader.
func restoreBody(prefix []byte, rest io.ReadCloser) io.ReadCloser {
	return struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(prefix), rest), rest}
}

// maybeInterceptResponse applies response-side match-&-replace and the response
// hold gate when active. It returns the final status/header/body to send. When
// neither rules nor response-interception apply, transformed is false and the
// caller streams the original response untouched (no buffering).
func (s *Server) maybeInterceptResponse(flow *proxyFlow, resp *http.Response) (status int, header http.Header, body []byte, transformed, dropped bool) {
	if s.eng == nil || !s.shouldCapture(flow.Flow) || flow.suppressCapture {
		return 0, nil, nil, false, false // own/suppressed traffic is forwarded untouched
	}
	hasRules := s.eng.HasResponseRules()
	hold := s.eng.ResponseEnabled() && (s.Scope == nil || s.Scope.InScope(flow.Flow))
	if !hasRules && !hold {
		return 0, nil, nil, false, false
	}
	// Never buffer an open-ended stream (SSE etc.): holding or body-rewriting
	// it would stall delivery forever. Header-only rules don't need the body
	// either. In both cases apply header rules in place and stream the body.
	streaming := isStreamingResponse(resp)
	if streaming {
		if _, hasBody, _ := s.eng.ResponseBodyScanLimit(); hold || hasBody {
			noteEndlessStreamSkipped(flow)
		}
		hold = false
	}
	if !hold {
		if _, hasBody, _ := s.eng.ResponseBodyScanLimit(); !hasBody || streaming {
			s.applyResponseHeaderRulesInPlace(flow, resp)
			return 0, nil, nil, false, false
		}
	}

	readLimit := int64(maxTransformBody)
	skipLargeBody := false
	if hasRules {
		scanLimit, hasBody, allowBig := s.eng.ResponseBodyScanLimit()
		if hasBody && !allowBig {
			if hold {
				// Hold still needs the 64 MB editor buffer. Body rules that did
				// not opt in are skipped once the captured body exceeds 2 MB.
				skipLargeBody = true
			} else {
				readLimit = scanLimit
			}
		}
	}

	budget := s.transformBudget()
	b, held, rerr := readBodyWithinBudget(resp.Body, readLimit, resp.ContentLength, budget)
	// The caller releases this once the body has been written to the client.
	flow.budgetHeld += held
	if rerr != nil || int64(len(b)) > readLimit {
		budget.release(held)
		flow.budgetHeld -= held
		held = 0
		// Too large to buffer/transform (or a mid-body read error) — restore the
		// stream and forward it untransformed, rather than buffering unbounded or
		// forwarding a silently-truncated body. Rules/hold don't apply over the cap.
		// An exhausted budget is reported as such, not as a body over a rule's
		// scan limit (which would point the operator at the wrong setting).
		if errors.Is(rerr, errTransformBudget) {
			noteOverBudget(budget, "response", flow.Host, flow.Path)
		} else if hasRules {
			s.eng.NoteSkippedResponseBodyRules()
		}
		resp.Body = restoreBody(b, resp.Body)
		return 0, nil, nil, false, false
	}
	h := resp.Header.Clone()
	removeHopHeaders(h)
	st := resp.StatusCode
	// Rules never edit their input (a rewrite returns a new slice), so the read
	// buffer itself is the original: no second copy of the body is needed.
	originalBody := b
	originalHeaders := h.Clone()
	if hasRules {
		skipBody := skipLargeBody && int64(len(b)) > intercept.RuleScanLimit
		h, b = s.eng.ApplyResponseRules(h, b, skipBody)
		bodyChanged := !sameBytes(originalBody, b) && !bytes.Equal(originalBody, b)
		if !bodyChanged {
			b = originalBody // nothing was rewritten: keep the one buffer
		} else {
			// The rewrite is a second body next to the one that was read.
			// Charge it for as long as both are held.
			s.rechargeBuffered(flow, held+int64(len(b)))
		}
		// Record the origin's head whenever a rule changed the response, not
		// only when the body changed: a header rule that fires next to a body
		// rule that does not match must still show up as "original vs modified".
		if bodyChanged || !reflect.DeepEqual(originalHeaders, h) {
			flow.OriginalResHeaders = cloneHeaders(originalHeaders)
		}
		if bodyChanged {
			if flow.OriginalResBodyHash, _ = s.storeBytes(originalBody); flow.OriginalResBodyHash != "" {
				// The original now lives in the body store: drop the in-memory
				// copy, leaving only the rewritten body charged.
				originalBody = nil
				s.rechargeBuffered(flow, int64(len(b)))
			}
		}
	}
	if hold {
		flow.Flags |= store.FlagIntercepted
		ctx := context.Background()
		if resp.Request != nil {
			ctx = resp.Request.Context()
		}
		// The held snapshot is the only long-lived copy: the body (and the
		// original, when rules left it alone) alias its tail instead of keeping
		// a second buffer alive for as long as the operator holds the response.
		raw := buildRawResponse(st, h, b)
		body := raw[len(raw)-len(b):]
		holding := int64(len(raw))
		if sameBytes(originalBody, b) {
			originalBody = body
		} else {
			holding += int64(len(originalBody)) // a rewrite whose original could not be stored
		}
		b = body
		s.rechargeBuffered(flow, holding)
		d := s.eng.HoldResponseContext(ctx, flow.Flow, raw)
		if d.Drop {
			flow.Flags |= store.FlagDropped
			flow.Error = errResponseDroppedByUser
			if d.Canceled {
				flow.Error = errClientCanceledHeld
			}
			return 0, nil, nil, false, true
		}
		if d.Edited {
			if nst, nh, nb, err := parseRawResponse(d.Raw); err == nil {
				// Keep the origin's pre-edit headers and body as evidence, the same
				// way an edited held request keeps OriginalReqHeaders/BodyHash. The
				// caller sets flow.ResHeaders only after this returns, so it is nil
				// here: use the snapshots taken above, or History's "original"
				// response view silently falls back to the edited bytes.
				if flow.OriginalResHeaders == nil {
					flow.OriginalResHeaders = cloneHeaders(originalHeaders)
				}
				if flow.OriginalResBodyHash == "" {
					flow.OriginalResBodyHash, _ = s.storeBytes(originalBody)
				}
				if flow.OriginalStatus == 0 && nst != st {
					flow.OriginalStatus = st
				}
				st, h, b = nst, nh, nb
				flow.Flags |= store.FlagResponseEdited
				// The edited bytes replace the held snapshot.
				s.rechargeBuffered(flow, int64(len(d.Raw)))
			}
		}
	}
	// Keep framing consistent with the status and body that will actually be
	// sent — the operator may have edited the status line, so the origin's
	// status is not the last word. A bodyless final status (1xx, 204, 304) must
	// not put body bytes on the wire: on the raw MITM tunnel the client would
	// read them as the head of the next response. Conversely a status edited
	// from bodyless to body-carrying needs explicit framing, or the client waits
	// for a terminator that never comes. HEAD keeps the origin's
	// Content-Length, which describes the representation (no body on the wire).
	bodyless := bodylessStatus(st) || isHeadRequest(resp)
	if bodyless {
		b = nil
	}
	switch {
	case st >= 100 && st < 200 || st == http.StatusNoContent:
		// RFC 9110 §8.6: never send Content-Length on 1xx or 204.
		h.Del("Content-Length")
	case bodyless:
		// 304/HEAD: an existing Content-Length describes the representation.
	default:
		h.Set("Content-Length", strconv.Itoa(len(b)))
	}
	h.Del("Transfer-Encoding")
	return st, h, b, true, false
}

func cloneHeaders(src http.Header) http.Header {
	if src == nil {
		return nil
	}
	return src.Clone()
}

// storeBytes captures an in-memory body into the content-addressed store.
func (s *Server) storeBytes(b []byte) (string, int64) {
	if len(b) == 0 {
		return "", 0
	}
	tee, finalize, err := s.cap.TeeBody(bytes.NewReader(b))
	if err != nil || tee == nil {
		return "", 0
	}
	io.Copy(io.Discard, tee)
	h, n, _ := finalize()
	return h, n
}

func buildRawResponse(status int, h http.Header, body []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes()
}

// coalesceBodyLimit is the largest body sent in the same write as its head.
const coalesceBodyLimit = 16 << 10

// writeRawResponse sends a buffered response. A small body rides in the same
// write as the head (one TLS record, one syscall); a large one is written from
// the caller's buffer directly instead of being copied behind the head first.
func writeRawResponse(w io.Writer, status int, h http.Header, body []byte) error {
	if len(body) <= coalesceBodyLimit {
		_, err := w.Write(buildRawResponse(status, h, body))
		return err
	}
	if _, err := w.Write(buildRawResponse(status, h, nil)); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

// parseRawResponse parses an (edited) raw response: status line + headers via
// http.ReadResponse, body taken as everything after the blank line.
// Line-ending normalization applies to the head only — the body is kept
// verbatim, so bare-LF text and binary payloads survive an edit round-trip.
func parseRawResponse(raw []byte) (int, http.Header, []byte, error) {
	head, body := splitRawResponseHead(raw)
	norm := strings.ReplaceAll(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n", "\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(norm+"\r\n\r\n")), nil)
	if err != nil {
		return 0, nil, nil, err
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header, body, nil
}

// splitRawResponseHead splits a raw response at the head/body boundary — the
// first blank line, accepting CRLF or LF line endings (and a mixed boundary,
// which an edited head can produce). The head is returned without its final
// line ending; the body is returned verbatim.
func splitRawResponseHead(raw []byte) (head, body []byte) {
	best, bodyOff := -1, 0
	for _, sep := range []string{"\r\n\r\n", "\r\n\n", "\n\r\n", "\n\n"} {
		if i := strings.Index(string(raw), sep); i >= 0 && (best < 0 || i < best) {
			best, bodyOff = i, i+len(sep)
		}
	}
	if best < 0 {
		return raw, nil
	}
	return raw[:best], raw[bodyOff:]
}

// fail records an errored flow and writes a 502 to the client. Used only before
// any response header has been written.
func (s *Server) fail(w http.ResponseWriter, flow *proxyFlow, msg string) {
	flow.Status = http.StatusBadGateway
	flow.Error = msg
	flow.DurationMs = time.Since(flow.TS).Milliseconds()
	s.record(flow)
	http.Error(w, msg, http.StatusBadGateway)
}

// record persists a flow and notifies the events sink.
// shouldCapture reports whether a flow should be persisted. Traffic to our own
// loopback listeners (control plane, proxy) is forwarded but never recorded.
func (s *Server) shouldCapture(flow *store.Flow) bool {
	return flow == nil || !isLoopbackName(flow.Host) || !s.isSelfPort(flow.Port)
}

// isOwnListenerTarget reports whether host:port names one of Interseptor's own
// loopback listeners (control plane or proxy) — the same SelfPorts set
// shouldCapture uses to keep our own UI/API traffic out of history. Mirrors
// internal/control's targetsOwnListener/isOwnListener (loopback-normalized:
// 127.x / ::1 / localhost, not a literal string match), which Repeater,
// Intruder, WS-repeater, and the AI agent tool already use to refuse being
// coerced into attacking Interseptor's own control API. Used by
// gateAndForward after Host-retargeting is resolved, so an edited Host can't
// slip a forward past this check.
func (s *Server) isOwnListenerTarget(host string, port int) bool {
	return isLoopbackName(host) && s.isSelfPort(port)
}

// SetCaptureScopeOnly switches between persisting all traffic (false) and only
// in-scope traffic (true) — a space optimization for long engagements. With no
// scope rules defined everything is in scope, so this becomes a no-op until the
// operator sets a target scope.
func (s *Server) SetCaptureScopeOnly(v bool) { s.scopeOnly.Store(v) }

// SetSuppressBrowserTelemetry controls whether known Chrome and Firefox
// background-service hosts are forwarded untouched without being captured or
// held by either intercept gate. Enabled by default; users may turn it off to
// inspect browser-managed traffic.
func (s *Server) SetSuppressBrowserTelemetry(v bool) { s.suppressTelemetry.Store(v) }

// SetSuppressAndroidTelemetry controls whether known Android OS, Google Play
// Services, Crashlytics, and Analytics phone-home hosts are silently forwarded
// without rules, capture, or either intercept gate. Enabled by default; users
// may turn it off to inspect GMS / SDK background traffic.
func (s *Server) SetSuppressAndroidTelemetry(v bool) { s.suppressAndroidTelemetry.Store(v) }

// SetInvisibleProxy toggles transparent/invisible proxy mode (Burp's "Support
// invisible proxying"). When enabled, origin-form requests from clients that
// aren't proxy-configured (traffic redirected via iptables/pf/DNS/port
// forwarding) are forwarded to the host named in their Host header, instead of
// being rejected as malformed proxy requests. Absolute-URI and CONNECT requests
// keep working unchanged.
func (s *Server) SetInvisibleProxy(v bool) { s.invisible.Store(v) }

// persistable reports whether a flow should be written to history: never our own
// loopback traffic; never enabled browser/Android background suppression
// categories; and — when scope-only capture is on and a scope is set — only
// when it is in scope.
func (s *Server) persistable(flow *proxyFlow) bool {
	if !s.shouldCapture(flow.Flow) {
		return false
	}
	if flow.suppressCapture {
		reason := flow.suppressedBy
		if reason == "" {
			reason = SuppressedBrowserTelemetry
		}
		s.noteSuppressed(flow, reason)
		return false
	}
	if s.scopeOnly.Load() && s.Scope != nil && !s.Scope.InScope(flow.Flow) {
		s.noteSuppressed(flow, SuppressedOutOfScope)
		return false
	}
	return true
}

// noteSuppressed counts a filtered exchange once. persistable is consulted
// several times per exchange (the request row, both body tees, the final
// record), and each of those used to add its own entry, so one filtered request
// showed up as up to four and pushed real entries out of the bounded ring.
func (s *Server) noteSuppressed(flow *proxyFlow, reason string) {
	if flow.suppressNoted {
		return
	}
	flow.suppressNoted = true
	s.recordSuppressed(SuppressedRequest{
		Host: flow.Flow.Host, Method: flow.Flow.Method, Path: flow.Flow.Path, Reason: reason,
	})
}

// teeBody captures a body to the content-addressed store and returns a reader to
// forward plus a finalize() yielding (hash, len) — mirroring capture.TeeBody. When
// the flow is not persistable (self traffic, enabled suppression, or scope-only
// mode with an out-of-scope flow), it skips storage and streams the body through.
func (s *Server) teeBody(flow *proxyFlow, body io.Reader) (io.Reader, func() (string, int64, error), error) {
	if s.persistable(flow) {
		return s.cap.TeeBody(body)
	}
	return body, func() (string, int64, error) { return "", 0, nil }, nil
}

// isLoopbackName reports whether host names this machine: "localhost" (with a
// trailing dot and any "*.localhost" subdomain), a loopback literal, or the
// unspecified address (connecting to 0.0.0.0 / :: reaches a local listener on
// most stacks). Brackets are tolerated so an edited request that writes "[::1]"
// is still recognised.
func isLoopbackName(host string) bool {
	host = strings.TrimSuffix(host, ".")
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// recordRequest queues a flow the moment its request is sent upstream — before
// the response is known — so history can show it immediately. The SQLite write
// is asynchronous; this returns without waiting on the database. Idempotent:
// it is a no-op once the flow has an ID. record() later queues the response.
// Live flow.new is emitted from this in-memory flow, not from the flusher.
func (s *Server) recordRequest(flow *proxyFlow) {
	if flow.ID != 0 || !s.persistable(flow) {
		return
	}
	ok, err := s.st.EnqueueInsertFlow(flow.Flow)
	if err != nil || !ok {
		log.Printf("proxy: insert flow %s %s%s: %v", flow.Method, flow.Host, flow.Path, err)
		return
	}
	s.cap.TagIfAuth(flow.ID, flow.Path) // best-effort auth surface tagging
	if s.events != nil {
		s.events.FlowCaptured(flow.Flow)
	}
}

// record queues a flow's final state. If it was already queued at request
// time (recordRequest), this queues an update of that row and emits flow.update
// from the in-memory flow; otherwise — e.g. a request dropped before it was
// ever sent — it queues an insert and emits flow.new. Neither path waits on
// SQLite. The queue keeps the insert ahead of the update.
func (s *Server) record(flow *proxyFlow) {
	if flow.ID != 0 {
		// Already queued at request time — always finish it (the scope decision
		// was made then) so an in-flight scope change can't strand a half-flow.
		ok, err := s.st.EnqueueUpdateFlow(flow.Flow)
		if err != nil || !ok {
			log.Printf("proxy: update flow %d (%s %s%s): %v", flow.ID, flow.Method, flow.Host, flow.Path, err)
			return
		}
		if s.events != nil {
			s.events.FlowUpdated(flow.Flow)
		}
		plugin.EmitFlowCaptured(flow.ID) // extension hooks (best-effort, off the wire)
		return
	}
	if !s.persistable(flow) {
		return
	}
	s.insertFlowRow(flow)
}

// insertFlowRow queues a new flow row. It does not consult persistence policy:
// the caller already took that decision, and a second check could split it from
// work done under the first — e.g. a body capture whose pending-publication
// claim only the flow write carrying its hash releases (completeDroppedFlow).
func (s *Server) insertFlowRow(flow *proxyFlow) {
	ok, err := s.st.EnqueueInsertFlow(flow.Flow)
	if err != nil || !ok {
		log.Printf("proxy: persist flow %s %s%s: %v", flow.Method, flow.Host, flow.Path, err)
		return
	}
	s.cap.TagIfAuth(flow.ID, flow.Path) // best-effort auth surface tagging
	if s.events != nil {
		s.events.FlowCaptured(flow.Flow)
	}
	plugin.EmitFlowCaptured(flow.ID) // extension hooks (best-effort, off the wire)
}

// completeDroppedFlow finalizes one request dropped at the intercept gate: it
// stamps the duration, stores the body buffered for the hold, and queues the
// History row. Persistence is decided exactly once here, and that one decision
// gates both the body capture and the row write. Deciding twice — capture under
// one persistable() check, record() under another — let a scope or suppression
// change during the hold finalize a body and then skip the row that publishes
// its hash; a content-addressed body's pending-publication claim is released
// only by the flow write carrying that hash, so the skipped write left
// retention treating the orphan as live forever.
func (s *Server) completeDroppedFlow(flow *proxyFlow, raw []byte) {
	flow.DurationMs = time.Since(flow.TS).Milliseconds()
	if !s.persistable(flow) {
		return
	}
	// A drop never carries an edit, so the body buffered for the hold is the
	// request body exactly as received.
	if s.cap != nil {
		if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
			if body := raw[i+4:]; len(body) > 0 {
				h, n, err := s.captureBufferedBody(body)
				flow.ReqBodyHash, flow.ReqLen = h, n
				if err != nil {
					flow.Flags |= store.FlagCaptureError
					log.Printf("proxy: capture dropped request body %s %s%s: %v",
						flow.Method, flow.Host, flow.Path, err)
				}
			}
		}
	}
	if s.st != nil { // gate-level tests construct a Server without a store
		s.insertFlowRow(flow)
	}
}

// captureBufferedBody stores an in-memory body and reports a capture failure
// instead of swallowing it, so the caller can flag the flow the same way the
// streaming tee does. storeBytes keeps its best-effort signature for callers
// that only need a hash.
func (s *Server) captureBufferedBody(b []byte) (string, int64, error) {
	tee, finalize, abort, err := s.cap.TeeBodyWithAbort(bytes.NewReader(b))
	if err != nil || tee == nil {
		return "", 0, err
	}
	if _, err := io.Copy(io.Discard, tee); err != nil {
		abort()
		return "", 0, err
	}
	return finalize()
}

// buildFlow constructs the request-side flow metadata from an inbound request.
func buildFlow(r *http.Request, scheme, host string, port int, start time.Time) *store.Flow {
	return &store.Flow{
		TS:          start,
		Method:      r.Method,
		Scheme:      scheme,
		Host:        host,
		Port:        port,
		Path:        r.URL.RequestURI(),
		HTTPVersion: r.Proto,
		ClientAddr:  r.RemoteAddr,
		ReqHeaders:  headerWithHost(r),
	}
}

// headerWithHost clones a request's headers, folding in the Host (which Go
// keeps off the Header map).
func headerWithHost(r *http.Request) map[string][]string {
	h := r.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	if r.Host != "" {
		h.Set("Host", r.Host)
	}
	return h
}

// dumpRequest renders an origin-form raw request (request line + headers + body)
// for the intercept UI to edit. It reads and restores the body. truncated is true
// when the body exceeded the editor buffer or could not be read completely, in
// which case the partial stream is restored to r.Body and interception is bypassed.
func dumpRequest(r *http.Request) (raw []byte, truncated bool) {
	raw, truncated, held := dumpRequestWithin(r, sharedTransformBudget)
	sharedTransformBudget.release(held)
	return raw, truncated
}

// dumpRequestWithin is dumpRequest with the body buffered against budget. held
// is the reservation the caller must release once the request is forwarded; an
// exhausted budget is reported as truncated, so the hold is bypassed and the
// body streams untouched.
func dumpRequestWithin(r *http.Request, budget *byteBudget) (raw []byte, truncated bool, held int64) {
	var body []byte
	if r.Body != nil {
		var readErr error
		body, held, readErr = readBodyWithinBudget(r.Body, maxTransformBody, r.ContentLength, budget)
		if readErr != nil || int64(len(body)) > maxTransformBody {
			budget.release(held)
			held = 0
			// Body too large to buffer for the intercept editor — restore the full
			// or unread portion so forwarding isn't replaced by an editable partial dump.
			r.Body = restoreBody(body, r.Body)
			truncated = true
		} else {
			r.Body.Close()
			r.Body = bufferedBody(body)
			r.ContentLength = int64(len(body))
			if isChunked(r.TransferEncoding, r.Header) {
				r.TransferEncoding = nil
				r.Header.Del("Transfer-Encoding")
				r.Header.Set("Content-Length", strconv.Itoa(len(body)))
			}
		}
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s %s\r\n", r.Method, r.URL.RequestURI(), r.Proto)
	if r.Host != "" {
		fmt.Fprintf(&b, "Host: %s\r\n", r.Host)
	}
	keys := make([]string, 0, len(r.Header))
	for k := range r.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range r.Header[k] {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes(), truncated, held
}

// bufferedBody wraps a fully-buffered request body. An empty one must be
// http.NoBody: net/http's transport treats any other non-nil body with
// ContentLength 0 as "length unknown" and sends a body-less POST/PUT with
// "Transfer-Encoding: chunked" instead of the client's "Content-Length: 0".
func bufferedBody(body []byte) io.ReadCloser {
	if len(body) == 0 {
		return http.NoBody
	}
	return io.NopCloser(bytes.NewReader(body))
}

// releaseBuffered returns the exchange's transform-buffer reservation.
func (s *Server) releaseBuffered(flow *proxyFlow) {
	if flow.budgetHeld > 0 {
		s.transformBudget().release(flow.budgetHeld)
		flow.budgetHeld = 0
	}
}

// rechargeBuffered sets the exchange's reservation to n bytes: what it holds
// now. Shrinking returns the difference. Growing is charged unconditionally,
// because the memory is already in use; an over-full budget then makes later
// bodies stream through instead of being buffered.
func (s *Server) rechargeBuffered(flow *proxyFlow, n int64) {
	if n < 0 {
		n = 0
	}
	s.transformBudget().used.Add(n - flow.budgetHeld)
	flow.budgetHeld = n
}

// sameBytes reports whether a and b are the same slice (same backing array and
// length), which is how an untouched body is told from a rewritten one without
// comparing it byte by byte.
func sameBytes(a, b []byte) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

func isChunked(te []string, h http.Header) bool {
	for _, v := range te {
		if strings.EqualFold(v, "chunked") {
			return true
		}
	}
	if h != nil {
		for _, v := range h["Transfer-Encoding"] {
			for _, part := range strings.Split(v, ",") {
				if strings.EqualFold(strings.TrimSpace(part), "chunked") {
					return true
				}
			}
		}
	}
	return false
}

func writeSimpleResponse(conn net.Conn, code int, msg string) {
	body := msg + "\n"
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
}

func defaultPort(scheme string) int {
	switch scheme {
	case "https":
		return 443
	case "socks5", "socks5h":
		return 1080
	default:
		return 80
	}
}

func hostPort(host string, port int, scheme string) string {
	if port == defaultPort(scheme) {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func splitHostPort(hostport string, def int) (string, int) {
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport, def
	}
	return h, strutil.AtoiOr(p, def)
}

// splitHostPortOK parses a URL host[:port] string (as produced by
// parseEditedRequest from an edited Host header) into a bare host and port.
// ok is false only when hostport is empty. A bare host with no ":port" suffix
// is a valid result (it just means "use the request's scheme default port"):
// port comes back 0 and the caller is responsible for supplying that default,
// since only the caller knows the scheme.
func splitHostPortOK(hostport string) (host string, port int, ok bool) {
	if hostport == "" {
		return "", 0, false
	}
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		return h, strutil.AtoiOr(p, 0), true
	}
	// No ":port" suffix — bare host, port left for the caller to default.
	return hostport, 0, true
}

// roundTrip sends one request upstream.
func (s *Server) roundTrip(req *http.Request) (*http.Response, error) {
	rt := s.snapshot()
	if req.URL != nil {
		port := strutil.AtoiOr(req.URL.Port(), defaultPort(req.URL.Scheme))
		if err := s.guardDelegatedSelf(rt, net.JoinHostPort(req.URL.Hostname(), strconv.Itoa(port))); err != nil {
			if req.Body != nil {
				req.Body.Close()
			}
			return nil, err
		}
	}
	if err := delegatedAuthorityGuard(rt, req); err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	req = req.WithContext(context.WithValue(req.Context(), routeCtxKey{}, rt))
	return s.transportFor(rt).RoundTrip(req)
}

// routeUp returns the upstream of the route a response was fetched under.
func routeUp(req *http.Request, s *Server) *url.URL {
	if req != nil {
		return s.routeFor(req.Context()).up
	}
	return s.upstream.Load()
}

// delegatedAuthorityGuard refuses a plain-HTTP request whose Host override
// names a different authority than the URL. Under delegated DNS through an
// HTTP(S) upstream net/http writes the absolute-form request line from
// req.Host, so a mismatch would send the proxy to a target the guards never
// checked. Default routes are unaffected.
func delegatedAuthorityGuard(rt route, req *http.Request) error {
	if rt.cfg.Server != "" || !rt.cfg.ViaProxy || rt.up == nil || !isHTTPUpstream(rt.up) {
		return nil
	}
	if req.URL == nil || req.Host == "" || !strings.EqualFold(req.URL.Scheme, "http") {
		return nil
	}
	if err := dnsroute.SameAuthority(req.Host, req.URL.Host); err != nil {
		return errors.New("request Host does not match target authority")
	}
	return nil
}
