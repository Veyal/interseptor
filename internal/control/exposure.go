package control

import (
	"log"
	"net"
	"strings"
	"sync"
)

// proxyExposure is the network-exposure verdict for one proxy listener set.
//
// The proxy accepts unauthenticated clients by default, and a listener bound
// beyond loopback (0.0.0.0, a LAN address, a bare ":port") accepts them from the
// network: anyone who can reach that port can send requests through the
// operator's machine, including to services on its own localhost, because the
// proxy only refuses Interseptor's own listeners (refuseSelfDial). This type is
// the single place that decides whether that is happening, and it carries the
// words the readiness report, the log and the UI show, so they cannot drift.
type proxyExposure struct {
	Open   bool
	Addrs  []string // listeners reachable without authentication; empty when closed
	Detail string   // one sentence, shared by readiness and the log line
	Fix    string   // how to close it; only set when Open
}

const (
	proxyExposureFixText  = "turn on proxy authentication in Settings → Proxy authentication, or bind the listener to 127.0.0.1"
	proxyExposureOpenTail = " without authentication: anyone who can reach it can send requests through this machine, including to services on its localhost"
)

// proxyAuthEffective reports whether the listener actually authenticates
// clients: the switch is on AND a password is saved. Auth on without a password
// (a restored backup never carries it) answers 407 to everyone, so it is not a
// working credential either — proxy_auth reports that state on its own.
func proxyAuthEffective(enabled bool, password string) bool {
	return enabled && password != ""
}

// assessProxyExposure decides whether any listener in force is reachable from
// the network without a proxy credential.
func assessProxyExposure(addrs []string, authEffective bool) proxyExposure {
	var listeners, open []string
	for _, addr := range addrs {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		listeners = append(listeners, addr)
		if !isLoopbackListenAddr(addr) {
			open = append(open, addr)
		}
	}
	if len(listeners) == 0 {
		return proxyExposure{Detail: "proxy is not listening"}
	}
	if authEffective {
		return proxyExposure{Detail: "proxy listens on " + strings.Join(listeners, ", ") + " with authentication"}
	}
	if len(open) == 0 {
		return proxyExposure{Detail: "proxy listens on " + strings.Join(listeners, ", ")}
	}
	return proxyExposure{
		Open:   true,
		Addrs:  open,
		Detail: "proxy listens on " + strings.Join(open, ", ") + proxyExposureOpenTail,
		Fix:    proxyExposureFixText,
	}
}

// isLoopbackListenAddr reports whether net.Listen on addr binds only the
// loopback interface. An empty host is NOT loopback: net.Listen("tcp", ":8080")
// binds every interface, and the control plane keeps a bare port exactly as
// typed (validateListenAddr documents an empty host as "all interfaces").
func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false // unparseable: never claim it is loopback-only
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// readinessRow renders the verdict as the advisory proxy_exposure check. It is
// advisory on purpose (phone testing on a LAN is a legitimate setup): the caller
// appends it to Checks and never to Blockers.
func (x proxyExposure) readinessRow() readinessCheck {
	return readinessCheck{ID: "proxy_exposure", OK: !x.Open, Detail: x.Detail, Fix: x.Fix, Addrs: x.Addrs}
}

// proxyExposureLogLine is the one-line warning an open proxy earns, or "" when
// there is nothing to say.
func proxyExposureLogLine(x proxyExposure) string {
	if !x.Open {
		return ""
	}
	return "WARNING: " + x.Detail
}

// exposureLog remembers the last warning so a settings save that leaves the
// listeners and the credential unchanged does not repeat it.
type exposureLog struct {
	mu   sync.Mutex
	last string
}

// LogProxyExposure writes the open-proxy warning once per exposure state: at
// start-up and whenever a listener rebind or a proxy-auth change moves the
// proxy to (or away from) an unauthenticated network bind.
func (h *Hub) LogProxyExposure() {
	line := h.proxyExposureLine()
	h.exposureLog.mu.Lock()
	changed := line != h.exposureLog.last
	h.exposureLog.last = line
	h.exposureLog.mu.Unlock()
	if changed && line != "" {
		log.Print(line)
	}
}

// proxyExposureLine reads the live state — listeners from the rebinder, the
// credential from the store — so a caller cannot pass a stale snapshot.
func (h *Hub) proxyExposureLine() string {
	enabled, _, _ := h.st.GetSetting(proxyAuthEnabledKey)
	password, _, _ := h.st.GetSetting(proxyAuthPasswordKey)
	return proxyExposureLogLine(assessProxyExposure(h.currentProxyAddrs(), proxyAuthEffective(enabled == "1", password)))
}
