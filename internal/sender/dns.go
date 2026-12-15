package sender

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"

	"github.com/Veyal/interseptor/internal/dnsroute"
)

// route is an immutable snapshot of everything that decides how a send reaches
// its origin: the upstream proxy, the roots that verify an HTTPS proxy, and the
// DNS config. Every transport is built for exactly one route and never reads
// the live settings, so a change made mid-send cannot mix the old proxy choice
// with the new DNS config (or drop proxy verification between connect and TLS).
type route struct {
	id    uint64
	up    *url.URL
	roots *x509.CertPool
	dns   dnsroute.Config
}

func (r *route) pinned() bool    { return r.dns.Server != "" }
func (r *route) delegated() bool { return r.dns.Server == "" && r.dns.ViaProxy }

// withUpstream returns a copy of the route with a per-send upstream.
func (r *route) withUpstream(up *url.URL) *route {
	n := *r
	n.up = up
	return &n
}

// routed reports whether dials must go through dialRouted.
func (r *route) routed() bool { return r.pinned() || (r.delegated() && r.up == nil) }

// curRoute returns the current route snapshot.
func (s *Sender) curRoute() *route {
	if r := s.route.Load(); r != nil {
		return r
	}
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	if r := s.route.Load(); r != nil {
		return r
	}
	r := &route{}
	s.route.Store(r)
	return r
}

// updateRoute publishes a modified copy of the route and drops the pooled
// transports bound to the old one. Requests already in flight finish on the
// route they started with.
func (s *Sender) updateRoute(mut func(*route)) {
	s.routeMu.Lock()
	cur := s.route.Load()
	if cur == nil {
		cur = &route{}
	}
	n := *cur
	n.id++
	mut(&n)
	s.route.Store(&n)
	s.routeMu.Unlock()
	s.dropTransports()
}

// SetDNS selects how target names are resolved (already validated by
// dnsroute.Parse). The change is atomic and applies to sends that start after
// it; pooled connections and cached per-options clients are dropped.
func (s *Sender) SetDNS(c dnsroute.Config) {
	s.updateRoute(func(r *route) { r.dns = c })
}

var errDNSNeedsProxy = errors.New("DNS via proxy requires an upstream proxy")

// routedTransport sends each request through the transport bound to the route
// current when the request starts.
type routedTransport struct{ s *Sender }

func (t routedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.s.transportFor(t.s.curRoute()).RoundTrip(req)
}

type defaultTransport struct {
	rt *route
	tr *http.Transport
}

type transportCache struct {
	mu  sync.Mutex
	cur *defaultTransport
}

func (s *Sender) transportFor(rt *route) *http.Transport {
	s.trc.mu.Lock()
	defer s.trc.mu.Unlock()
	if c := s.trc.cur; c != nil && c.rt == rt {
		return c.tr
	}
	if c := s.trc.cur; c != nil {
		c.tr.CloseIdleConnections()
	}
	tr := s.newDefaultTransport(rt)
	s.trc.cur = &defaultTransport{rt: rt, tr: tr}
	return tr
}

// dropTransports closes idle connections of every cached transport.
func (s *Sender) dropTransports() {
	s.trc.mu.Lock()
	if c := s.trc.cur; c != nil {
		c.tr.CloseIdleConnections()
		s.trc.cur = nil
	}
	s.trc.mu.Unlock()
	s.optCl.mu.Lock()
	s.closeOptionClientsLocked()
	s.optCl.m = nil
	s.optCl.mu.Unlock()
}

// dialRouted resolves addr according to rt's DNS config, vets the result with g
// and the dns overrides, and connects, pinned to the vetted IP.
func (s *Sender) dialRouted(ctx context.Context, rt *route, g *IPGuard, dns map[string]string, network, addr string) (net.Conn, error) {
	cfg, up, roots := rt.dns, rt.up, rt.roots
	var lookup lookupFunc
	switch {
	case cfg.Server != "":
		lookup = func(ctx context.Context, host string) ([]net.IPAddr, bool, error) {
			ips, err := cfg.LookupIPAddr(ctx, host, up, roots, senderNetDialer())
			return ips, false, err
		}
	case cfg.ViaProxy:
		lookup = func(context.Context, string) ([]net.IPAddr, bool, error) {
			if up == nil {
				return nil, false, errDNSNeedsProxy
			}
			return nil, true, nil
		}
	default:
		lookup = systemLookup(resolvesRemotely(up))
	}
	dial := func(ctx context.Context, n, a string) (net.Conn, error) {
		if cfg.Server == "" || up == nil {
			return s.dialViaRoute(rt, ctx, n, a)
		}
		host, portStr, err := net.SplitHostPort(a)
		if err != nil {
			return nil, err
		}
		port, _ := strconv.Atoi(portStr)
		// The proxy connects to the pinned IP: vet it against our own listeners.
		if err := checkProxiedOwnPort(ctx, s.ownPortList(), nil, host, port); err != nil {
			return nil, err
		}
		return dnsroute.Tunnel(ctx, up, roots, senderNetDialer(), a)
	}
	return guardedDialWith(ctx, g, dns, lookup, network, addr, dial)
}

// checkDelegatedAuthority refuses a plain-HTTP request that an HTTP(S) proxy
// will receive in absolute form while the proxy, not us, resolves names: Go
// sends req.Host as the target there, so it must be the very destination that
// was vetted (same host, same effective port). Anything else, or a malformed
// authority, is refused.
func checkDelegatedAuthority(rt *route, up *url.URL, req *http.Request) error {
	if !rt.delegated() || up == nil || senderSOCKSUpstream(up) || req.URL.Scheme != "http" || req.Host == "" {
		return nil
	}
	if err := dnsroute.SameAuthority(req.Host, req.URL.Host); err != nil {
		return fmt.Errorf("%w: Host %q differs from the vetted destination %s when the proxy resolves names", ErrGuardBlocked, req.Host, req.URL.Host)
	}
	return nil
}
