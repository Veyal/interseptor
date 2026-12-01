package control

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/Veyal/interseptor/internal/store"
)

// securityGuard protects the control plane. It has two trust modes:
//
//   - Loopback trust (unchanged, the local default): a request that arrives on a
//     loopback connection with a loopback Host and no API key is allowed, exactly
//     as before. The embedded UI, curl, and the in-process MCP tool bus all reach
//     us this way. DNS-rebinding is defeated by the loopback-Host requirement and
//     classic CSRF by the loopback-Origin check.
//   - Key trust (remote access): a request carrying a VALID API key is authorized
//     regardless of Host/Origin/connection — this is what lets an AI agent on a VPS
//     or a collaborator's browser reach Interseptor over a Cloudflare tunnel. A
//     read-only key may only read (GET/HEAD + SSE); a full key may also mutate. The
//     cookie path (browser login) additionally requires an anti-CSRF header and a
//     same-origin Origin on mutations, since a cookie is an ambient credential.
//
// A non-loopback request WITHOUT a valid key is closed (401, or a redirect to the
// login page for a browser navigation) — so accidentally exposing the port never
// leaks the captured pentest data.
//
// maxRequestBody bounds every control request body as a DoS backstop (see below).
var maxRequestBody int64 = 128 << 20

const maxAbilityUploadBytes int64 = (32 << 20) + (1 << 20) // 32 MiB archive + multipart framing

func controlRequestBodyLimit(path string) int64 {
	switch path {
	case "/api/import/full", "/api/merge/file", "/api/packs/install":
		return maxArchiveBytes
	case "/api/abilities/install":
		return maxAbilityUploadBytes
	default:
		return maxRequestBody
	}
}

type requestScopeKey struct{}

// sessionCookie is the name of the httpOnly cookie holding a browser session's
// API token (set by the login endpoint, cleared by logout).
const sessionCookie = "ick_session"

func (h *Hub) securityGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The OOB interaction catcher is deliberately public: blind callbacks from a
		// target arrive with a foreign Host/Origin and no auth. It only records
		// request metadata (no control actions), so it bypasses all checks.
		if strings.HasPrefix(r.URL.Path, "/oob/") {
			next.ServeHTTP(w, r)
			return
		}
		// Browsers omit Origin on a plain GET subresource (an <img> or <script>
		// tag), so the Origin checks below never see a cross-site read. Fetch
		// Metadata does. This runs before both the pre-auth session endpoints
		// (so another site cannot forge a logout/login POST) and the trust
		// branches (so a valid key, loopback socket or allowlisted IP all still
		// refuse another site). Paths outside /api/ stay reachable: /login, the
		// UI and replay links are opened from other sites on purpose.
		if strings.HasPrefix(r.URL.Path, "/api/") && crossSiteFetch(r) && !fetchMetadataExempt(r) {
			httpErr(w, http.StatusForbidden, "cross-site request rejected")
			return
		}
		// Pre-auth surface: the login page and the session endpoints must be
		// reachable before a remote browser has a session. They mint/clear the
		// cookie themselves and are rate-limited; they perform no privileged action.
		if r.URL.Path == "/login" || r.URL.Path == "/api/session/auth" || r.URL.Path == "/api/session/logout" {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			next.ServeHTTP(w, r)
			return
		}

		tok, via := authToken(r)
		keyOK, scope := false, ""
		if tok != "" && h.st != nil {
			keyOK, scope, _ = h.st.VerifyAPIKeyScope(tok)
		}

		loopbackConn := true
		if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && !isLoopbackAddr(la) {
			loopbackConn = false
		}
		loopbackHost := isLoopbackHost(r.Host)

		switch {
		case keyOK:
			// Authenticated remote (or local) client. Bypass the loopback Host/Origin
			// checks; enforce scope, MCP tier, and CSRF for the ambient-cookie path.
			if requiresFullScope(r) && scope != store.ScopeFull {
				httpErr(w, http.StatusForbidden, "this operation requires a full-access key")
				return
			}
			if isMutatingMethod(r.Method) {
				if scope == store.ScopeRead {
					httpErr(w, http.StatusForbidden, "this key is read-only — it may view but not modify")
					return
				}
				if via == authViaCookie {
					// Accept both spellings: the rename Interceptor→Interseptor left
					// some clients briefly sending the old header name.
					if !csrfHeaderOK(r) {
						httpErr(w, http.StatusForbidden, "missing X-Interseptor-CSRF header")
						return
					}
					if o := r.Header.Get("Origin"); o != "" && !sameHostOrigin(o, r.Host) {
						httpErr(w, http.StatusForbidden, "cross-origin request rejected")
						return
					}
				}
			}
			// The MCP tool surface requires a FULL-scope key: a read-only watcher
			// gets no tool access (they observe via the UI + SSE). This also sidesteps
			// MCP's loopback re-entrancy — MCP tool calls re-enter as unauthenticated
			// loopback POSTs, so scope can't be re-checked there.
			if r.URL.Path == "/mcp" && scope != store.ScopeFull {
				w.Header().Set("WWW-Authenticate", `Bearer realm="interseptor"`)
				httpErr(w, http.StatusForbidden, "the MCP endpoint requires a full-access key")
				return
			}
			// A URL query token (?token=) is only honored for the SSE stream, whose
			// EventSource client cannot set an Authorization header; everywhere else a
			// query token is refused so tokens don't leak through general URL logging.
			if via == authViaQuery && r.URL.Path != "/api/events" {
				httpErr(w, http.StatusForbidden, "a URL token is only valid for the event stream")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, controlRequestBodyLimit(r.URL.Path))
			r = r.WithContext(context.WithValue(r.Context(), requestScopeKey{}, scope))
			next.ServeHTTP(w, r)
			return

		case loopbackConn && loopbackHost && !relayedByForwarder(r):
			// Unauthenticated loopback: the legacy local-trust path, so local
			// development keeps working with no login. A request a forwarder
			// relayed is excluded (see relayedByForwarder).
			if o := r.Header.Get("Origin"); o != "" && !isLoopbackOrigin(o, r.Host) {
				httpErr(w, http.StatusForbidden, "cross-origin request rejected")
				return
			}
			if r.URL.Path == "/mcp" && !h.mcpAuthorized(r) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="interseptor"`)
				httpErr(w, http.StatusUnauthorized, "the MCP endpoint requires Authorization: Bearer <api key> — create a replacement key in the local API tab")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, controlRequestBodyLimit(r.URL.Path))
			r = r.WithContext(context.WithValue(r.Context(), requestScopeKey{}, store.ScopeFull))
			next.ServeHTTP(w, r)
			return

		case h.st != nil && h.st.AllowlistMatch(h.clientIP(r)):
			// Machine-global IP/CIDR allowlist (Settings → API → Allowlist). Full
			// UI/REST trust without a key. /mcp still requires a full API key.
			if r.URL.Path == "/mcp" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="interseptor"`)
				httpErr(w, http.StatusUnauthorized, "the MCP endpoint requires Authorization: Bearer <api key> — IP allowlist does not cover /mcp")
				return
			}
			if !h.forwardedTrusted(r) && !directHostNameOK(r.Host) {
				// DNS rebinding: a page under an attacker's public name that
				// resolves to this listener (directly or via loopback) must not
				// inherit keyless trust.
				httpErr(w, http.StatusForbidden, "unrecognised Host for keyless allowlist access — use the IP address or machine name, or an API key")
				return
			}
			if isMutatingMethod(r.Method) {
				if o := r.Header.Get("Origin"); o != "" && !sameHostOrigin(o, r.Host) {
					httpErr(w, http.StatusForbidden, "cross-origin request rejected")
					return
				}
			}
			r.Body = http.MaxBytesReader(w, r.Body, controlRequestBodyLimit(r.URL.Path))
			r = r.WithContext(context.WithValue(r.Context(), requestScopeKey{}, store.ScopeFull))
			next.ServeHTTP(w, r)
			return

		default:
			// Non-loopback connection (or spoofed Host) without a valid key: closed.
			// A browser navigation is redirected to the login page; anything else
			// (fetch/curl/MCP) gets a 401 so the client can present a key.
			w.Header().Set("WWW-Authenticate", `Bearer realm="interseptor"`)
			if tok == "" && wantsHTML(r) {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			httpErr(w, http.StatusUnauthorized, "remote access to Interseptor requires an API key — open /login or send Authorization: Bearer <key>")
			return
		}
	})
}

// crossSiteFetch reports whether a browser declared this request as coming from
// another site or origin (Fetch Metadata). "same-site" is rejected too: a page on
// another port of the same host is same-site but not same-origin. An absent
// header means a non-browser client or an old browser and proves nothing.
func crossSiteFetch(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))) {
	case "", "same-origin", "none":
		return false
	default:
		return true
	}
}

// fetchMetadataExempt reports whether a GET path is one another site is expected
// to reach: install and download artefacts, and the OAuth redirect target. Every
// other /api/ path is driven only by the embedded UI, which is same-origin.
func fetchMetadataExempt(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	switch r.URL.Path {
	// An identity provider redirects the browser here after the operator
	// approved the grant; the one-time state parameter authorises it.
	case "/api/collections/oauth/callback":
		return true
	// Public CA certificate, linked from the docs and every device setup page.
	case "/api/ca.crt":
		return true
	// The iOS configuration profile: the device fetches it by URL.
	case "/api/ios/profile.mobileconfig":
		return true
	default:
		return false
	}
}

func requestScope(r *http.Request) string {
	scope, ok := r.Context().Value(requestScopeKey{}).(string)
	if !ok {
		return store.ScopeFull
	}
	return scope
}

// forwarderHeaders are set by reverse proxies and tunnels on the requests they
// relay (Tailscale Serve/Funnel, cloudflared, nginx, Caddy, ...). Nothing that
// talks to the control plane directly sends them: not the embedded UI, not
// curl, not the in-process MCP tool bus.
var forwarderHeaders = []string{
	"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Server",
	"Forwarded", "X-Real-IP", "CF-Connecting-IP", "CF-Ray", "True-Client-IP",
}

// relayedByForwarder reports whether a request carries a forwarder's headers.
// Loopback trust rests on "a loopback socket with a loopback Host is the local
// operator", which assumes a local forwarder never relays a Host the remote
// client chose. That does not hold for one that routes by TLS SNI (Tailscale
// Serve and Funnel over HTTPS pass the client's Host header through) or that
// has a catch-all virtual host: a remote client sending "Host: localhost:9966"
// would arrive here as loopback socket + loopback Host and be trusted without
// a key. The forwarder's own headers are what tell that request from a local
// one, so a request carrying any of them must authenticate like a remote one.
// A client cannot use this to gain trust, only to lose it.
func relayedByForwarder(r *http.Request) bool {
	for _, name := range forwarderHeaders {
		if len(r.Header.Values(name)) > 0 {
			return true
		}
	}
	for name := range r.Header {
		if strings.HasPrefix(name, "Tailscale-") {
			return true
		}
	}
	return false
}

// auth token sources, in precedence order.
const (
	authViaBearer = "bearer"
	authViaCookie = "cookie"
	authViaQuery  = "query"
)

// authToken extracts the presented API token and how it arrived. Precedence:
// Authorization: Bearer header (curl / MCP / pull-push), then the session cookie
// (browser login), then a ?token= query param (only meaningful for SSE).
func authToken(r *http.Request) (token, via string) {
	if t := bearerToken(r); t != "" {
		return t, authViaBearer
	}
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		return c.Value, authViaCookie
	}
	if t := r.URL.Query().Get("token"); t != "" {
		return t, authViaQuery
	}
	return "", ""
}

// csrfHeaderOK reports whether the request carries the anti-CSRF marker used by
// cookie-authenticated browser sessions. Accepts both Interseptor (current) and
// Interceptor (pre-rename) spellings so a mismatched UI/binary pair still works.
func csrfHeaderOK(r *http.Request) bool {
	return r.Header.Get("X-Interseptor-CSRF") == "1" || r.Header.Get("X-Interceptor-CSRF") == "1"
}

// isMutatingMethod reports whether an HTTP method can change server state.
func isMutatingMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func requiresFullScope(r *http.Request) bool {
	return r.Method == http.MethodGet && r.URL.Path == "/api/ios/ssh/status" && strings.TrimSpace(r.URL.Query().Get("host")) != ""
}

// wantsHTML reports whether a request looks like a browser navigation (so an
// unauthenticated one should be redirected to the login page rather than 401'd).
func wantsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// sameHostOrigin reports whether an Origin header's host matches the request Host
// (scheme/port aside for the host comparison — the tunnel terminates TLS upstream
// so the proxied Host and Origin host agree).
func sameHostOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	oh := u.Hostname()
	rh := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		rh = h
	}
	return strings.EqualFold(oh, rh)
}

// mcpAuthorized reports whether a request to /mcp may proceed. Auth is opt-in
// only for a fresh store; after first key creation, durable auth remains armed.
// Store errors fall back to last-known state so armed auth fails closed.
func (h *Hub) mcpAuthorized(r *http.Request) bool {
	required, err := h.st.APIKeyAuthRequired()
	if err != nil {
		required = h.mcpKeysSeen.Load()
	} else {
		h.mcpKeysSeen.Store(required)
	}
	if !required {
		return true
	}
	tok := bearerToken(r)
	if tok == "" {
		return false
	}
	ok, _ := h.st.VerifyAPIKey(tok)
	return ok
}

// bearerToken extracts the token from an "Authorization: Bearer <token>" header.
func bearerToken(r *http.Request) string {
	const pfx = "Bearer "
	v := r.Header.Get("Authorization")
	if len(v) >= len(pfx) && strings.EqualFold(v[:len(pfx)], pfx) {
		return strings.TrimSpace(v[len(pfx):])
	}
	return ""
}

// isLoopbackHost reports whether a Host header (host or host:port) names the
// loopback interface: 127.0.0.0/8, ::1, or "localhost". An empty host (e.g. a
// bare ":8080", meaning all interfaces) is not loopback.
func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	h := host
	if hostOnly, _, err := net.SplitHostPort(host); err == nil {
		h = hostOnly
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// isLoopbackAddr reports whether a net.Addr (the connection's server-side local
// address) names the loopback interface. Unlike the Host header this is set by
// the kernel from the accepting socket, so a remote client cannot spoof it.
func isLoopbackAddr(a net.Addr) bool {
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		host = a.String()
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isLoopbackOrigin reports whether an Origin header value points at loopback on
// the same port as host (the request's Host), so another local web app (a dev
// server, a notebook, the launcher) cannot drive the control API. A malformed
// or opaque origin (e.g. "null") is treated as non-loopback.
func isLoopbackOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || !isLoopbackHost(u.Host) {
		return false
	}
	return originPort(u) == hostPort(host, u.Scheme)
}

func originPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// hostPort returns the port of a Host header, defaulting by scheme.
func hostPort(host, scheme string) string {
	if _, p, err := net.SplitHostPort(host); err == nil && p != "" {
		return p
	}
	return originPort(&url.URL{Scheme: scheme})
}
