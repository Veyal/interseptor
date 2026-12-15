// Package control serves the Interseptor UI and the REST + SSE control API on
// the fixed localhost control port. It bridges the browser UI to the store and
// the intercept engine and pushes live events (captured flows, hold-queue
// changes) over Server-Sent Events.
package control

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Veyal/interseptor/internal/abilities"
	"github.com/Veyal/interseptor/internal/bind"
	"github.com/Veyal/interseptor/internal/capture"
	"github.com/Veyal/interseptor/internal/dnsroute"
	"github.com/Veyal/interseptor/internal/intercept"
	"github.com/Veyal/interseptor/internal/intruder"
	"github.com/Veyal/interseptor/internal/mcp"
	"github.com/Veyal/interseptor/internal/oob"
	"github.com/Veyal/interseptor/internal/proc"
	"github.com/Veyal/interseptor/internal/proxy"
	"github.com/Veyal/interseptor/internal/renderbrowser"
	"github.com/Veyal/interseptor/internal/scope"
	"github.com/Veyal/interseptor/internal/scriptworker"
	"github.com/Veyal/interseptor/internal/sender"
	"github.com/Veyal/interseptor/internal/store"
	"github.com/Veyal/interseptor/internal/strutil"
	"github.com/Veyal/interseptor/internal/sysproxy"
	"github.com/Veyal/interseptor/internal/testbrowser"
	"github.com/Veyal/interseptor/internal/tlsca"
	"github.com/Veyal/interseptor/internal/tunnel"
	"github.com/Veyal/interseptor/internal/version"
)

//go:embed ui
var uiFS embed.FS

// Rebinder lets the control plane move a listener at runtime.
type Rebinder interface {
	Rebind(addr string) error // open the new listener first; keep the old one on failure
	Addr() string             // the current listen address (comma-joined when multiple)
}

// MultiProxyRebinder supports multiple proxy listeners sharing one handler.
type MultiProxyRebinder interface {
	RebindAddrs(addrs []string) error
	Addrs() []string
}

// Hub is the control-plane HTTP handler and live-event broadcaster. It also
// implements the proxy's Events sink (FlowCaptured).
type Hub struct {
	st         *store.Store
	eng        *intercept.Engine
	ca         *tlsca.CA
	rebind     Rebinder // proxy listener
	ctrlRebind Rebinder // control UI/API listener
	// SyncSelfPorts updates proxy SelfPorts and hub control address after a listener rebind.
	SyncSelfPorts func()
	snd           *sender.Sender
	intr          *intruder.Engine
	sc            *scope.Engine
	oob           *oob.Catcher
	mux           *http.ServeMux
	authzMu       sync.Mutex // serializes read-modify-write of saved authz identities
	authzEventsMu sync.Mutex // serializes read-modify-write of the per-identity event log

	// Upstream applies a chained upstream-proxy URL ("" = direct). Set by cmd.
	Upstream func(string) error
	// SetUpstreamProxyCA applies PEM trust roots for the chained upstream proxy. Set by cmd.
	SetUpstreamProxyCA func([]byte) error
	// DNS applies the custom DNS route to the proxy. Set by cmd; the Sender is
	// updated by the settings API itself.
	DNS func(dnsroute.Config)
	// PrepareRoute validates an upstream proxy, its CA and the DNS route as one
	// unit on the proxy and returns a publish func that cannot fail. Set by cmd.
	// The settings API publishes it (and the Sender's) only after persistence.
	// When nil, the standalone Upstream/SetUpstreamProxyCA/DNS hooks are used
	// (tests only; cmd always wires PrepareRoute).
	PrepareRoute func(raw string, ca []byte, cfg dnsroute.Config) (func(), error)
	// settingsMu serializes PUT /api/settings plan+commit so the combined
	// upstream/DNS validation reads and writes one consistent snapshot.
	settingsMu sync.Mutex
	// protMu guards prot: listener addresses that are treated as this tool's own
	// during a live rebind (old and new), so a listener that is already serving
	// is never missing from the self-guard sets. selfDrainGrace is how long a
	// protection outlives the rebind (the old listener drains for 5s).
	protMu             sync.Mutex
	prot               map[uint64][]string
	protSeq            uint64
	selfDrainGrace     time.Duration
	setSetting         func(string, string) error
	setSettings        func(map[string]string) error
	sysProxyEnable     func(string, int) error
	sysProxyDisable    func() error
	sysProxyStatus     func() (bool, error)
	sysProxySupported  func() bool
	sysProxyOwnerAlive func(int) bool // is the instance that enabled the OS proxy still running?
	// launchTestBrowser starts an isolated Chrome/Chromium pointed at the proxy;
	// testBrowserAvailable reports whether a browser could be found. Seams so the
	// handler is testable without launching a real browser.
	launchTestBrowser    func(proxy string) (testbrowser.LaunchResult, error)
	testBrowserAvailable func() bool
	// renderBrowserFunc renders a captured response in a real headless Chrome
	// (internal/renderbrowser). Nil means renderbrowser.Render; tests override it
	// so the handler runs without a browser and launch/discovery failures can be
	// produced deliberately.
	renderBrowserFunc func(context.Context, renderbrowser.Options) (renderbrowser.Evidence, error)
	// SetCaptureScopeOnly toggles persisting only in-scope traffic. Set by cmd.
	SetCaptureScopeOnly func(bool)
	// SetSuppressBrowserTelemetry toggles suppression of known Chrome/Firefox
	// background-service traffic. The name is retained for API compatibility.
	SetSuppressBrowserTelemetry func(bool)
	// SetSuppressAndroidTelemetry toggles suppression of Android/GMS/Crashlytics telemetry. Set by cmd.
	SetSuppressAndroidTelemetry func(bool)
	// SetInvisibleProxy toggles transparent/invisible proxy mode. Set by cmd.
	SetInvisibleProxy func(bool)
	// SetProxyBasicAuth replaces the optional proxy-listener username and
	// password. enabled false is the default and accepts every client. Set by cmd.
	SetProxyBasicAuth             func(enabled bool, user, password string)
	SetTLSBypassHosts             func([]string)
	SetOriginTLSVerify            func(bool)
	SetOriginTLSVerifyBypassHosts func([]string)
	// SetAutoBypassOnPinFailure toggles auto-adding a host to the bypass list on
	// an MITM handshake failure (SSL pinning). Set by cmd.
	SetAutoBypassOnPinFailure func(bool)

	// ScriptRouter picks the engine for collection scripts: the out-of-process
	// worker, or in-process for trusted scripts when InProcessTrusted is set.
	// The zero value runs everything in-process (tests); cmd wires the
	// worker. Set before serving.
	ScriptRouter scriptworker.Router
	// SearchScripts evaluates saved-search predicates. cmd wires the
	// out-of-process worker: the routes take scripts from callers that are not
	// trusted, and in-process nothing bounds a predicate's memory. The zero
	// value evaluates in-process (tests). Set before serving.
	SearchScripts SearchScriptRunner
	collAPI       *collectionsAPI
	abilitiesMu   sync.Mutex
	abilities     *abilities.Manager

	// selfAddr is this control plane's own host:port (e.g. 127.0.0.1:9966). Set by
	// cmd; request-generating tools refuse to target it.
	selfAddr atomic.Pointer[string]

	// ProjectName/ProjectDir identify the active project (Burp-style). Set by cmd;
	// surfaced at GET /api/version so the UI can show which project is loaded.
	ProjectName string
	ProjectDir  string
	// StartupNotice explains a start that did not open what the operator last
	// had open (the remembered external project folder was unavailable and a
	// fallback project was opened instead). Empty on a normal start. It is
	// returned by GET /api/project so the UI can say why the project changed.
	StartupNotice string
	// GlobalDir is ~/.interseptor (named projects live in GlobalDir/projects).
	// SwitchProject re-launches Interseptor into another project; nil if unsupported.
	GlobalDir     string
	SwitchProject func(target string) error

	switchMu         sync.Mutex  // guards the delayed project-switch lifecycle
	switchTimer      *time.Timer // pending delayed project switch; reset per request so only the latest fires
	projectOpenNoted atomic.Bool // first project listing in this process records last opened
	switchClosed     bool
	switchWG         sync.WaitGroup

	mcpMu            sync.Mutex
	mcpSrv           *mcp.Server // lazily built streamable-HTTP MCP front end (POST /mcp)
	beforeScanCommit func()      // test seam fired in the scan's commit window; nil in production, set before serving
	mcpKeysSeen      atomic.Bool // last-known durable auth mode — mcpAuthorized fails closed on a store error once true

	tun             tunnelManager // Cloudflare quick-tunnel manager (remote sharing)
	tunnelHost      atomic.Value  // string: running tunnel's public hostname (trusted forwarder)
	tunnelCloseOnce sync.Once

	updMu     sync.Mutex // update-check result (set by cmd's background check)
	updLatest string
	updAvail  bool

	// Updater drives the web UI's one-click self-update; nil disables it.
	// RestartForUpdate relaunches the staged binary on the same project and
	// ports (re-exec on Unix, spawn-and-exit on Windows). Both set by cmd.
	Updater          SelfUpdater
	RestartForUpdate func(version.StagedUpdate) error
	upd              updateJob

	mu      sync.Mutex
	clients map[chan string]struct{}
	// clientLag holds, per /api/events subscriber, the one-slot signal broadcast
	// raises when it drops a message for that subscriber (guarded by mu).
	clientLag map[chan string]chan struct{}
	// inScopeMemo caches the hasInScopeTraffic scan (flows_inscope.go).
	inScopeMemo inScopeMemo
	// streamStop ends every long-lived event stream (CloseStreams) so a
	// graceful server shutdown is not held open by the UI's /api/events.
	streamStop     chan struct{}
	streamStopOnce sync.Once

	epsCache endpointsCache

	wsMu     sync.Mutex
	wsTimers map[int64]*time.Timer // debounce ws.frame SSE per flow

	activitySocket      net.Listener
	activitySocketPath  string
	activitySocketToken string
	activitySocketWG    sync.WaitGroup

	maintenanceMu     sync.Mutex
	maintenanceClosed bool
	maintenanceWG     sync.WaitGroup
	gcBodiesFn        func() (int64, int64, error)
	suppressedFn      func(time.Duration) proxy.SuppressedReport

	// exposureLog holds the last open-proxy warning so it is logged once per
	// exposure state (see LogProxyExposure).
	exposureLog exposureLog
}

// New builds a Hub. eng, ca, and rebind may be nil. If eng is non-nil, the
// hub registers itself as the intercept change notifier.
func New(st *store.Store, eng *intercept.Engine, ca *tlsca.CA, rebind Rebinder, sc *scope.Engine) *Hub {
	if sc == nil {
		sc = scope.New()
	}
	h := &Hub{
		st:                   st,
		eng:                  eng,
		ca:                   ca,
		rebind:               rebind,
		sc:                   sc,
		snd:                  sender.New(st, capture.New(st)),
		mux:                  http.NewServeMux(),
		clients:              map[chan string]struct{}{},
		streamStop:           make(chan struct{}),
		setSetting:           st.SetSetting,
		setSettings:          st.SetSettings,
		sysProxyEnable:       sysproxy.Enable,
		sysProxyDisable:      sysproxy.Disable,
		sysProxyStatus:       sysproxy.Status,
		sysProxySupported:    sysproxy.Supported,
		sysProxyOwnerAlive:   proc.AliveInterseptor,
		launchTestBrowser:    testbrowser.Launch,
		testBrowserAvailable: testbrowser.Available,
		gcBodiesFn:           st.GCBodies,
	}
	h.snd.SetOwnListenerCheck(h.isOwnDialTarget)
	h.snd.SetOwnPorts(h.ownListenerPorts)
	h.intr = intruder.New(h.snd)
	h.intr.SetBodyReaderResult(h.bodyBytesResult) // lets Intruder grep response bodies
	// Grep inspects a bounded prefix of each body; read no more than that, or a
	// run against large responses holds every whole body in memory at once.
	h.intr.SetBodyPrefixReader(h.bodyPrefix)
	h.intr.SetNotifier(func() { h.broadcast(map[string]any{"type": "intruder.update"}) })
	h.oob = oob.New()
	h.oob.SetNotifier(func() { h.broadcast(map[string]any{"type": "oob.update"}) })
	h.tun = tunnel.New(func() string {
		addr := h.currentControlAddr()
		if _, p, err := net.SplitHostPort(addr); err == nil && p != "" {
			return p
		}
		return "9966"
	})
	h.tun.SetOnURL(func(url string) {
		h.setTunnelHost(url)
		h.broadcast(map[string]any{"type": "tunnel.update", "url": url})
	})
	h.wireSessionRefresh()
	h.wireSessionScope()
	h.refreshScope()
	h.applySessionFromStore()
	h.routes()
	if eng != nil {
		// Per-item delta notifier: a hold/release becomes a small intercept.held /
		// intercept.released SSE event instead of re-broadcasting the whole queue on
		// every change (the O(N^2) fix). A bulk reset still re-sends the snapshot.
		eng.SetChangeNotifier(h.onInterceptChange)
		if rules, err := st.ListRules(); err == nil {
			_ = eng.SetRules(rules)
		}
	}
	h.snd.SetOnPersist(h.FlowCaptured)
	return h
}

// SetControlRebinder attaches the control-plane listener manager (set by cmd).
func (h *Hub) SetControlRebinder(r Rebinder) { h.ctrlRebind = r }

// Handler returns the control-plane HTTP handler, wrapped in the loopback/CSRF
// security guard (see securityGuard).
// securityHeaders owns framing protection (frame-ancestors 'none'), so it
// replaces the older noFraming wrapper and also covers guard refusals.
func (h *Hub) Handler() http.Handler {
	return securityHeaders(h.securityGuard(h.withProjectHeaders(h.mux)))
}

// withProjectHeaders names the active project on every API response. MCP tools
// are HTTP clients of this API, and a tool result that does not say which
// project it touched lets an agent act on the wrong engagement after a switch.
// The value rides on the response the tool already made: no extra round trip.
func (h *Hub) withProjectHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name := h.ProjectName; name != "" {
			w.Header().Set("X-Interseptor-Project", name)
			if dir := h.ProjectDir; dir != "" {
				w.Header().Set("X-Interseptor-Project-Dir", dir)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// handleMCP serves Streamable-HTTP MCP with a per-request tool client. Internal
// calls stay on loopback while retaining the authenticated caller's credential.
// ?profile= scopes the tool surface (see mcpProfileForRequest); the transport is
// stateless, so a client that wants a profile must send it on every request.
func (h *Hub) handleMCP(w http.ResponseWriter, r *http.Request) {
	profile, err := mcpProfileForRequest(r)
	if err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	srv := mcp.NewProfile(h.loopbackControlBase(), profile)
	srv.SetAuthorization(r.Header.Get("Authorization"))
	srv.SetActivityReporter(h.recordMCPActivity)
	srv.ServeHTTP(w, r)
}

func (h *Hub) recordMCPActivity(a mcp.Activity) {
	if err := h.recordMCPActivityChecked(a); err != nil {
		log.Printf("control: persist MCP activity: %v", err)
	}
}

func (h *Hub) recordMCPActivityChecked(a mcp.Activity) error {
	it, err := (&metaAPI{h}).recordActivity(store.Activity{
		Tool: a.Tool, Summary: a.Summary, OK: a.OK, Result: a.Result, Ms: a.Ms, Intent: a.Intent,
	})
	if err != nil {
		return err
	}
	h.broadcast(map[string]any{"type": "activity", "item": it})
	return nil
}

// loopbackControlBase returns an http://127.0.0.1:<port> base URL for the control
// plane, derived from its current listen address (which may be 0.0.0.0). Used to
// keep the in-process MCP tool bus on loopback regardless of external exposure.
func (h *Hub) loopbackControlBase() string {
	addr := h.currentControlAddr()
	port := "9966"
	if _, p, err := net.SplitHostPort(addr); err == nil && p != "" {
		port = p
	}
	return "http://127.0.0.1:" + port
}

// ---- DTOs ----

type flowJSON struct {
	ID                  int64               `json:"id"`
	TS                  int64               `json:"ts"`
	Method              string              `json:"method"`
	OriginalMethod      string              `json:"originalMethod,omitempty"`
	Scheme              string              `json:"scheme"`
	Host                string              `json:"host"`
	Port                int                 `json:"port"`
	Path                string              `json:"path"`
	OriginalPath        string              `json:"originalPath,omitempty"`
	Status              int                 `json:"status"`
	OriginalStatus      int                 `json:"originalStatus,omitempty"`
	Mime                string              `json:"mime"`
	ReqLen              int64               `json:"reqLen"`
	ResLen              int64               `json:"resLen"`
	DurationMs          int64               `json:"durationMs"`
	ClientAddr          string              `json:"clientAddr"`
	Error               string              `json:"error"`
	Flags               int64               `json:"flags"`
	Note                string              `json:"note"`
	Color               string              `json:"color,omitempty"`
	OriginalReqBodyHash string              `json:"originalReqBodyHash,omitempty"`
	OriginalResBodyHash string              `json:"originalResBodyHash,omitempty"`
	OriginalReqHeaders  map[string][]string `json:"originalReqHeaders,omitempty"`
	OriginalResHeaders  map[string][]string `json:"originalResHeaders,omitempty"`
	Tags                []string            `json:"tags,omitempty"`
}

type flowDetailJSON struct {
	flowJSON
	HTTPVersion    string              `json:"httpVersion"`
	ReqHeaders     map[string][]string `json:"reqHeaders"`
	ResHeaders     map[string][]string `json:"resHeaders"`
	ReqBodyHash    string              `json:"reqBodyHash"`
	ResBodyHash    string              `json:"resBodyHash"`
	OriginalReqLen *int64              `json:"originalReqLen,omitempty"`
	OriginalResLen *int64              `json:"originalResLen,omitempty"`
	// InterceptionProvenance states how this flow's traffic was obtained: the
	// interception setup version in force at capture time. Omitted when no
	// setup was recorded or it did not cover the flow's host.
	InterceptionProvenance *store.InterceptionProvenance `json:"interceptionProvenance,omitempty"`
}

type ruleJSON struct {
	ID      int64  `json:"id"`
	Ord     int    `json:"ord"`
	Enabled bool   `json:"enabled"`
	Type    string `json:"type"`
	Match   string `json:"match"`
	Replace string `json:"replace"`
	BigBody bool   `json:"bigBody,omitempty"`
}

type heldJSON struct {
	ID     int64  `json:"id"`
	Method string `json:"method"`
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Path   string `json:"path"`
	Raw    string `json:"raw,omitempty"`
	Len    int    `json:"len,omitempty"`
	// Binary: Raw carries the head only; the body stays on the server (see
	// intercept_binary.go). BodyLen is that body's size.
	Binary  bool `json:"binary,omitempty"`
	BodyLen int  `json:"bodyLen,omitempty"`
	// DropPending: an operator scheduled a drop (Undo window); it cannot be
	// forwarded and turning intercept off drops it.
	DropPending bool `json:"dropPending,omitempty"`
}

type interceptJSON struct {
	// Seq is the intercept engine's generation for this snapshot. The UI stores
	// it and applies a later intercept.held/intercept.released delta only when the
	// delta's seq is exactly one greater; a gap triggers a fresh snapshot. It makes
	// the lossy SSE delta stream self-correcting.
	Seq             int64      `json:"seq"`
	Enabled         bool       `json:"enabled"`
	Queue           []heldJSON `json:"queue"`
	ResponseEnabled bool       `json:"responseEnabled"`
	ResponseQueue   []heldJSON `json:"responseQueue"`
	FilterEnabled   bool       `json:"filterEnabled"`
	FilterTarget    string     `json:"filterTarget"`
	FilterPattern   string     `json:"filterPattern"`
}

type settingsJSON struct {
	ProxyAddr                  string   `json:"proxyAddr"`
	ProxyAddrs                 []string `json:"proxyAddrs,omitempty"`
	ControlAddr                string   `json:"controlAddr"`
	InterceptEnabled           bool     `json:"interceptEnabled"`
	UpstreamProxy              string   `json:"upstreamProxy"` // password removed; see UpstreamProxyPasswordSet
	UpstreamProxyPasswordSet   bool     `json:"upstreamProxyPasswordSet"`
	UpstreamProxyCA            string   `json:"upstreamProxyCA"`
	DNSServer                  string   `json:"dnsServer"`
	DNSViaProxy                bool     `json:"dnsViaProxy"`
	OobEnabled                 bool     `json:"oobEnabled"`
	CaptureScopeOnly           bool     `json:"captureScopeOnly"`
	SuppressBrowserTelemetry   bool     `json:"suppressBrowserTelemetry"`
	SuppressAndroidTelemetry   bool     `json:"suppressAndroidTelemetry"`
	InvisibleProxy             bool     `json:"invisibleProxy"`
	FindingsUIEditing          bool     `json:"findingsUIEditing"`
	OriginTLSVerify            bool     `json:"originTLSVerify"`
	TLSBypassHosts             []string `json:"tlsBypassHosts"`
	OriginTLSVerifyBypassHosts []string `json:"originTLSVerifyBypassHosts"`
	AutoBypassOnPinFailure     bool     `json:"autoBypassOnPinFailure"`
	ProxyAuthEnabled           bool     `json:"proxyAuthEnabled"`
	ProxyAuthUser              string   `json:"proxyAuthUser"`
	ProxyAuthPassword          string   `json:"proxyAuthPassword"` // always "": write-only
	ProxyAuthPasswordSet       bool     `json:"proxyAuthPasswordSet"`
	// ProxyAuthPasswordMissing: auth is on but no password is saved (a restored
	// backup never carries it), so the listener answers every client with 407.
	ProxyAuthPasswordMissing bool `json:"proxyAuthPasswordMissing"`
	// UpstreamProxyPasswordMissing: the upstream proxy came from a backup that
	// dropped its saved password; it must be re-entered.
	UpstreamProxyPasswordMissing bool   `json:"upstreamProxyPasswordMissing"`
	DeviceProxy                  string `json:"deviceProxy,omitempty"`
	DeviceProxyMode              string `json:"deviceProxyMode,omitempty"`
	CACertPath                   string `json:"caCertPath"`
}

// tlsBypassSettingKey stores the newline-separated host patterns that bypass MITM.
const tlsBypassSettingKey = "proxy.tlsBypassHosts"

const originTLSVerifySettingKey = "proxy.originTLSVerify"

const originTLSVerifyBypassSettingKey = "proxy.originTLSVerifyBypassHosts"

const (
	proxyAuthEnabledKey  = "proxy.authEnabled"
	proxyAuthUserKey     = "proxy.authUser"
	proxyAuthPasswordKey = "proxy.authPassword"

	upstreamPasswordRemovedKey = store.UpstreamPasswordRemovedKey
)

// parseHostList splits a stored/edited host-list blob (newline- or comma-
// separated) into trimmed, non-empty, lower-cased, de-duplicated patterns.
func parseHostList(s string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		h := strings.ToLower(strings.TrimSpace(part))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

func toFlowJSON(f *store.Flow) flowJSON {
	return flowJSON{
		ID: f.ID, TS: f.TS.UnixMilli(), Method: f.Method, OriginalMethod: f.OriginalMethod,
		Scheme: f.Scheme, Host: f.Host, Port: f.Port, Path: f.Path, OriginalPath: f.OriginalPath,
		Status: f.Status, OriginalStatus: f.OriginalStatus, Mime: f.Mime, ReqLen: f.ReqLen,
		ResLen: f.ResLen, DurationMs: f.DurationMs, ClientAddr: f.ClientAddr, Error: f.Error, Flags: f.Flags,

		Note: f.Note, Color: f.Color, Tags: f.Tags,
		OriginalReqBodyHash: f.OriginalReqBodyHash, OriginalResBodyHash: f.OriginalResBodyHash,
		OriginalReqHeaders: f.OriginalReqHeaders, OriginalResHeaders: f.OriginalResHeaders,
	}
}

func (h *Hub) toFlowDetailJSON(f *store.Flow, prov *store.InterceptionProvenance) flowDetailJSON {
	d := flowDetailJSON{
		InterceptionProvenance: prov,
		flowJSON:               toFlowJSON(f),
		HTTPVersion:            f.HTTPVersion,
		ReqHeaders:             f.ReqHeaders,
		ResHeaders:             f.ResHeaders,
		ReqBodyHash:            f.ReqBodyHash,
		ResBodyHash:            f.ResBodyHash,
	}
	if f.OriginalReqHeaders != nil || f.OriginalReqBodyHash != "" || f.OriginalMethod != "" || f.OriginalPath != "" {
		d.OriginalReqLen = h.variantBodySize(f, false)
	}
	if f.OriginalResHeaders != nil || f.OriginalResBodyHash != "" || f.OriginalStatus != 0 {
		d.OriginalResLen = h.variantBodySize(f, true)
	}
	return d
}

// flowVariantSide resolves the start-line fields, headers, body hash, and MIME
// type for either the current (modified) message or its pre-interception original.
func flowVariantSide(f *store.Flow, res, original bool) (method, path string, status int, headers map[string][]string, hash, mimeType string) {
	if res {
		status = f.Status
		headers, hash, mimeType = f.ResHeaders, f.ResBodyHash, f.Mime
		if original {
			if f.OriginalStatus != 0 {
				status = f.OriginalStatus
			}
			if f.OriginalResHeaders != nil {
				headers = f.OriginalResHeaders
			}
			// Intercept-edited responses snapshot OriginalResBodyHash explicitly, so ""
			// with FlagResponseEdited means an empty original body; header-only rules leave
			// OriginalResBodyHash empty and share the unchanged ResBodyHash.
			if f.OriginalResBodyHash != "" || (f.OriginalResHeaders != nil && f.Flags&store.FlagResponseEdited != 0) {
				hash = f.OriginalResBodyHash
			}
			if ct := headerContentType(headers); ct != "" {
				mimeType = ct
			}
		}
		return "", "", status, headers, hash, mimeType
	}
	method, path = f.Method, orVal(f.Path, "/")
	headers, hash = f.ReqHeaders, f.ReqBodyHash
	if original {
		if f.OriginalMethod != "" {
			method = f.OriginalMethod
		}
		if f.OriginalPath != "" {
			path = f.OriginalPath
		}
		if f.OriginalReqHeaders != nil {
			headers = f.OriginalReqHeaders
		}
		if f.OriginalReqBodyHash != "" || (f.OriginalReqHeaders != nil && f.Flags&store.FlagEdited != 0) {
			hash = f.OriginalReqBodyHash
		}
	}
	return method, path, 0, headers, hash, headerContentType(headers)
}

func (h *Hub) variantBodySize(f *store.Flow, res bool) *int64 {
	_, _, _, _, origHash, _ := flowVariantSide(f, res, true)
	if origHash == "" {
		zero := int64(0)
		return &zero
	}
	if !res && origHash == f.ReqBodyHash {
		n := f.ReqLen
		return &n
	}
	if res && origHash == f.ResBodyHash {
		n := f.ResLen
		return &n
	}
	rc, err := h.st.OpenBody(origHash)
	if err != nil {
		return nil
	}
	defer rc.Close()
	if st, ok := rc.(interface{ Stat() (fs.FileInfo, error) }); ok {
		if info, err := st.Stat(); err == nil {
			n := info.Size()
			return &n
		}
	}
	return nil
}

// setFlowNote attaches (or clears, with an empty string) a free-text note on a
// flow — used by the inspector's Notes field and the MCP set_note tool. The
// change is broadcast so every connected client updates the row and open detail.
func (h *flowAPI) setFlowNote(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var in struct {
		Note string `json:"note"`
	}
	if !decodeLimitedJSON(w, r, maxFlowMetadataRequestBytes, &in) {
		return
	}
	if err := h.st.SetFlowNote(id, in.Note); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			httpErr(w, http.StatusNotFound, "flow not found")
			return
		}
		httpInternalErr(w, err)
		return
	}
	if f, err := h.st.GetFlow(id); err == nil {
		h.FlowUpdated(f)
	}
	w.WriteHeader(http.StatusNoContent)
}

// reTagColor restricts tag colors to a hex value (safe to interpolate into CSS).
var reTagColor = regexp.MustCompile(`^#[0-9a-fA-F]{3,8}$`)

const maxFlowMetadataRequestBytes int64 = 64 << 10

// broadcastFlowTags reloads a flow (with tags) and pushes it to clients so the row
// chips update live.
func (h *flowAPI) broadcastFlowTags(id int64) {
	if f, err := h.st.GetFlow(id); err == nil {
		_ = h.st.AttachTags([]*store.Flow{f})
		h.FlowUpdated(f)
	}
}

// setFlowTags replaces a flow's tag set ({"tags":[...]}). Used by the inspector and
// the right-click "Tag…" action.
func (h *flowAPI) setFlowTags(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var in struct {
		Tags []string `json:"tags"`
	}
	if !decodeLimitedJSON(w, r, maxFlowMetadataRequestBytes, &in) {
		return
	}
	tags, err := h.st.SetFlowTags(id, in.Tags)
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	h.broadcastFlowTags(id)
	h.broadcast(map[string]any{"type": "tags.update"})
	writeJSON(w, http.StatusOK, map[string]any{"tags": tags})
}

// addFlowTagsBulk adds or removes tags on many flows at once
// ({"flowIds":[...],"add":[...],"remove":[...]}) — for tagging a multi-selection from History.
func (h *flowAPI) addFlowTagsBulk(w http.ResponseWriter, r *http.Request) {
	var in struct {
		FlowIDs []int64  `json:"flowIds"`
		Add     []string `json:"add"`
		Remove  []string `json:"remove"`
	}
	if !decodeLimitedJSON(w, r, maxBulkRequestBytes, &in) {
		return
	}
	if len(in.FlowIDs) == 0 {
		httpErr(w, http.StatusBadRequest, "flowIds required")
		return
	}
	if len(in.Add) == 0 && len(in.Remove) == 0 {
		httpErr(w, http.StatusBadRequest, "add or remove required")
		return
	}
	if len(in.FlowIDs) > maxBulkItems {
		httpErr(w, http.StatusBadRequest, "too many flows")
		return
	}
	// One set-based transaction; changed lists the flows whose tags differ
	// afterwards, so a repeat of the same command repaints and reloads nothing.
	changed, err := h.st.MutateFlowTagsBulk(in.FlowIDs, in.Add, in.Remove)
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	if len(changed) > 0 {
		h.broadcastFlowTagsBulk(changed)
		h.broadcast(map[string]any{"type": "tags.update"})
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(in.FlowIDs), "changed": len(changed)})
}

// bulkTagRowEvents is the most flows a bulk tag change announces row by row. It
// stays under the 64-message subscriber queue (events.go): a larger burst is
// dropped for the very clients it is meant for.
const bulkTagRowEvents = 32

// broadcastFlowTagsBulk announces a bulk tag change. A small selection gets one
// flow.update per row (two queries in total, not two per flow) so open lists
// repaint in place; a large one gets a single payload-less flow.update, which
// every client already answers with one debounced list reload.
func (h *flowAPI) broadcastFlowTagsBulk(ids []int64) {
	if len(ids) > bulkTagRowEvents {
		h.epsCache.invalidateDebounced()
		h.broadcast(map[string]any{"type": "flow.update", "count": len(ids)})
		return
	}
	flows, err := h.st.QueryFlowsFilter(store.FlowFilter{FlowIDs: ids, Limit: len(ids)})
	if err != nil {
		h.broadcast(map[string]any{"type": "flow.update", "count": len(ids)})
		return
	}
	_ = h.st.AttachTags(flows)
	for _, f := range flows {
		h.FlowUpdated(f)
	}
}

// listTags returns every tag in use with flow counts and colors.
func (h *flowAPI) listTags(w http.ResponseWriter, r *http.Request) {
	tags, err := h.st.DistinctTags()
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tags": tags})
}

// setTagColor sets (or clears) a tag's display color ({"color":"#rrggbb"}).
func (h *flowAPI) setTagColor(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	var in struct {
		Color string `json:"color"`
	}
	if !decodeLimitedJSON(w, r, maxFlowMetadataRequestBytes, &in) {
		return
	}
	if in.Color != "" && !reTagColor.MatchString(in.Color) {
		httpErr(w, http.StatusBadRequest, "color must be a hex like #4aa8ff")
		return
	}
	if err := h.st.SetTagColor(tag, in.Color); err != nil {
		httpInternalErr(w, err)
		return
	}
	h.broadcast(map[string]any{"type": "tags.update"})
	w.WriteHeader(http.StatusNoContent)
}

// deleteFlows removes the listed flows from History. Bodies are content-addressed
// and shared, so only the metadata rows are dropped. Clients are told to reload.
// maxBulkItems bounds the id/host array on bulk delete/purge. Even within the
// 128 MiB body cap, a giant array amplifies ~10× via make([]any, len) and the
// SQL placeholder string; no legitimate UI action targets this many at once.
const maxBulkItems = 100000
const maxBulkRequestBytes int64 = 8 << 20

func (h *flowAPI) deleteFlows(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs []int64 `json:"ids"`
	}
	if !decodeLimitedJSON(w, r, maxBulkRequestBytes, &in) {
		return
	}
	if len(in.IDs) > maxBulkItems {
		httpErr(w, http.StatusBadRequest, "too many ids")
		return
	}
	n, err := h.st.DeleteFlows(in.IDs)
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	if n > 0 {
		h.epsCache.invalidate()
		h.broadcast(map[string]any{"type": "flow.new"}) // reuse the reload signal
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": n})
}

// maxEndpointList caps the attack-surface map payload so the UI stays responsive
// on large projects (tens of thousands of unique paths).
const maxEndpointList = 12000

// listEndpoints returns the unique-endpoint map for the attack-surface view —
// proxied/manual traffic aggregated by (host, method, path); bulk attack traffic
// (Intruder) is excluded as noise.
func (h *flowAPI) listEndpoints(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.EndpointFilter{
		Host:          q.Get("host"),
		Search:        q.Get("search"),
		SearchScope:   q.Get("searchScope"),
		ExcludeFlags:  store.FlagIntruder,
		Tag:           q.Get("tag"),
		HideNoiseOnly: q.Get("hideNoise") != "0", // on by default — ferox/discovery 403/404-only paths
	}
	key := endpointsCacheKey(f)
	if eps, note, total, truncated, ok := h.epsCache.get(key); ok {
		out := map[string]any{"endpoints": eps, "total": total}
		if truncated {
			out["truncated"] = true
		}
		if note != "" {
			out["searchNote"] = note
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	gen := h.epsCache.generation() // before the query: see endpointsCache.setAt
	eps, note, err := h.st.Endpoints(f)
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	if h.epsCache.afterQuery != nil {
		h.epsCache.afterQuery()
	}
	if eps == nil {
		eps = []store.Endpoint{}
	}
	total := len(eps)
	truncated := false
	if total > maxEndpointList {
		eps = eps[:maxEndpointList]
		truncated = true
	}
	h.epsCache.setAt(gen, key, eps, note, total, truncated)
	out := map[string]any{"endpoints": eps, "total": total}
	if truncated {
		out["truncated"] = true
	}
	if note != "" {
		out["searchNote"] = note
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- Flows ----

// flowSourceFilters parses History source toggles. Default: both manual (proxy) and
// AI sends. Legacy: ?ai=0 hides AI; ?onlyAi=1 is AI-only.
func flowSourceFilters(q url.Values) (manual, ai bool) {
	manual, ai = true, true
	if q.Get("onlyAi") == "1" {
		return false, true
	}
	if v := q.Get("manual"); v != "" {
		manual = v != "0"
	}
	if v := q.Get("ai"); v != "" {
		ai = v != "0"
	}
	return manual, ai
}

// parseFlowSortQuery reads ?sort=&dir= for History list ordering (server-side).
func parseFlowSortQuery(q url.Values) (key string, dir int) {
	key = store.NormalizeFlowSortKey(q.Get("sort"))
	switch strings.ToLower(q.Get("dir")) {
	case "asc":
		dir = 1
	case "desc":
		dir = -1
	default:
		dir = 0 // store picks a default per key
	}
	return key, dir
}

func (h *flowAPI) listFlows(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := atoiOr(q.Get("limit"), 200)
	if limit < 1 || limit > 5000 {
		// Guard against a non-positive limit (which would make the truncation
		// reslice `flows[:limit]` panic) and absurd upper bounds.
		limit = 200
	}
	f := store.FlowFilter{
		Limit:  limit + 1, // fetch one extra to detect truncation
		Method: q.Get("method"),
		Host:   q.Get("host"),
		Search: q.Get("search"),
		Scheme: q.Get("scheme"),
	}
	// History hides Repeater/Intruder by default (they have their own
	// views). includeTools=1 is the escape hatch for MCP agents / triage that
	// need to see tool-generated traffic alongside proxy captures.
	if q.Get("includeTools") != "1" {
		f.ExcludeFlags = store.FlagRepeater | store.FlagIntruder
	}
	f.SortKey, f.SortDir = parseFlowSortQuery(q)
	if curID := int64(atoiOr(q.Get("curId"), 0)); curID > 0 {
		f.CursorID = curID
		f.CursorVal = q.Get("curVal")
		if !q.Has("curVal") && f.SortKey != "id" {
			// A bare curId (the scan cursor a stopped in-scope scan hands out) names
			// a row; its sort value is read here so the keyset is complete.
			cur, cerr := h.st.GetFlow(curID)
			if cerr != nil {
				httpErr(w, http.StatusBadRequest, "cursor flow no longer exists; reload the list")
				return
			}
			f.CursorVal = store.FlowSortValue(cur, f.SortKey)
		}
	} else {
		f.BeforeID = int64(atoiOr(q.Get("before"), 0)) // legacy id-DESC cursor
	}
	showManual, showAI := flowSourceFilters(q)
	if !showManual && !showAI {
		writeJSON(w, http.StatusOK, map[string]any{"flows": []flowJSON{}, "truncated": false})
		return
	}
	if q.Get("tlsFailed") == "1" {
		f.RequireFlags |= store.FlagTLSFailed
	} else if q.Get("hideTlsFailed") == "1" {
		f.WithoutFlags |= store.FlagTLSFailed
	}
	switch {
	case showManual && showAI:
		f.IncludeFlags = store.FlagAI
	case showAI && !showManual:
		f.RequireFlags |= store.FlagAI
		f.IncludeFlags = store.FlagAI
	case showManual && !showAI:
		// OR, not assign: the hideTlsFailed bit above must survive. Assigning
		// dropped it, so unticking the AI source resurrected the TLS-failure rows
		// the user had explicitly hidden.
		f.WithoutFlags |= store.FlagAI
	}
	// Collection-sent flows are History traffic by default (FlagCollection, a
	// COLL chip in the UI). collection=0 hides them, collection=only shows
	// nothing else; both compose with the source filters above.
	switch q.Get("collection") {
	case "0":
		f.WithoutFlags |= store.FlagCollection
	case "only":
		f.RequireFlags |= store.FlagCollection
	}
	if sc := q.Get("status"); sc != "" {
		f.StatusClass = atoiOr(sc, 0)
	}
	f.SearchScope = normalizeFlowSearchScope(q.Get("searchScope"))
	w.Header().Set("X-Interseptor-Search-Scope", f.SearchScope)
	if q.Get("hasNote") == "1" {
		f.HasNote = true
	}
	f.HideBrowserNoise = q.Get("hideBrowserNoise") == "1"
	f.Tag = q.Get("tag")
	colors, colorErr := parseFlowColorFilter(q["color"])
	if colorErr != nil {
		httpErr(w, http.StatusBadRequest, colorErr.Error())
		return
	}
	f.Colors = colors
	// Negative filters (repeatable): notMethod, notHost, notPath, notStatus.
	f.NotMethods, f.NotHosts, f.NotPaths = q["notMethod"], q["notHost"], q["notPath"]
	for _, s := range q["notStatus"] {
		if n := atoiOr(s, 0); n > 0 {
			f.NotStatuses = append(f.NotStatuses, n)
		}
	}
	searchScope := f.SearchScope
	searchNote, emptySearch, err := h.applyFlowSearch(r, &f)
	if err != nil {
		writeFlowSearchError(w, err)
		return
	}
	if emptySearch {
		writeJSON(w, http.StatusOK, map[string]any{"flows": []flowJSON{}, "truncated": false, "searchNote": searchNote})
		return
	}
	if searchScope == "body" && strings.TrimSpace(f.Search) != "" {
		ids, note, bound, err := h.st.FlowIDsBodySearch(f, 8000)
		if err != nil {
			httpInternalErr(w, err)
			return
		}
		searchNote = note
		f.Search = ""
		f.FlowIDs = ids
		f.ScanBoundID = bound
		if len(ids) == 0 {
			writeJSON(w, http.StatusOK, withSearchMore(map[string]any{"flows": []flowJSON{}, "truncated": false, "searchNote": note}, false, bound))
			return
		}
	}
	inScopeOnly := q.Get("inScope") == "1"
	if inScopeOnly {
		want := limit + 1
		matched, scan, qerr := h.queryInScopeFlows(f, want)
		if qerr != nil {
			httpInternalErr(w, qerr)
			return
		}
		truncated := len(matched) > limit
		if truncated {
			matched = matched[:limit]
		}
		_ = h.st.AttachTags(matched)
		out := make([]flowJSON, 0, len(matched))
		for _, fl := range matched {
			out = append(out, toFlowJSON(fl))
		}
		resp := map[string]any{"flows": out, "truncated": truncated || scan.Stopped}
		if scan.Stopped {
			withScanStopped(resp, scan, f.SortKey)
		} else {
			withSearchMore(resp, truncated, f.ScanBoundID)
		}
		if searchNote != "" {
			resp["searchNote"] = searchNote
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	flows, err := h.st.QueryFlowsListFilter(f)
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	truncated := len(flows) > limit
	if truncated {
		flows = flows[:limit]
	}
	_ = h.st.AttachTags(flows)
	out := make([]flowJSON, 0, len(flows))
	for _, fl := range flows {
		out = append(out, toFlowJSON(fl))
	}
	resp := withSearchMore(map[string]any{"flows": out, "truncated": truncated}, truncated, f.ScanBoundID)
	if searchNote != "" {
		resp["searchNote"] = searchNote
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Hub) loadFlow(w http.ResponseWriter, r *http.Request) (*store.Flow, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return nil, false
	}
	f, err := h.st.GetFlow(id)
	if err != nil {
		httpNotFoundOrInternal(w, err, "flow not found")
		return nil, false
	}
	return f, true
}

func (h *flowAPI) getFlow(w http.ResponseWriter, r *http.Request) {
	f, ok := h.loadFlow(w, r)
	if !ok {
		return
	}
	_ = h.st.AttachTags([]*store.Flow{f})
	prov, _ := h.st.InterceptionProvenance(f.TS, f.Host) // best-effort metadata
	writeJSON(w, http.StatusOK, h.toFlowDetailJSON(f, prov))
}

func (h *flowAPI) getFlowRaw(w http.ResponseWriter, r *http.Request) {
	f, ok := h.loadFlow(w, r)
	if !ok {
		return
	}
	original := r.URL.Query().Get("variant") == "original"
	var raw []byte
	var err error
	// An unknown side must not fall through to the request: side=response used
	// to answer 200 with the request, which a caller cannot tell from the truth.
	side := r.URL.Query().Get("side")
	switch side {
	case "res", "", "req":
	default:
		httpErr(w, http.StatusBadRequest, "side must be req or res")
		return
	}
	if done := h.streamRawMessage(w, f, side == "res", original); done {
		return
	}
	if side == "res" {
		raw, err = h.rawResponseVariantResult(f, original)
	} else {
		raw, err = h.rawRequestVariantResult(f, original)
	}
	if err != nil {
		httpFileNotFoundOrInternal(w, err, "flow body not found")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(raw)
}

// streamRawMessage writes one side of a flow as head + body straight from the
// body store when the body needs no display decoding (no Content-Encoding the
// inspector unpacks), which is every large upload and download. Building the
// message in memory took two body-sized buffers per request. It reports false,
// having written nothing, when the body must be decoded first (a compressed
// body small enough to decode within the display cap).
func (h *Hub) streamRawMessage(w http.ResponseWriter, f *store.Flow, res, original bool) bool {
	method, path, status, hdrs, hash, _ := flowVariantSide(f, res, original)
	body, err := h.st.OpenBody(hash)
	if err != nil {
		httpFileNotFoundOrInternal(w, err, "flow body not found")
		return true
	}
	defer body.Close()
	enc := strings.ToLower(strings.TrimSpace(firstHeader(hdrs, "Content-Encoding")))
	if enc != "" && enc != "identity" && supportsDisplayEncoding(enc) {
		// A compressed body is decoded for display, up to decodeMax of output;
		// past that the stored bytes are shown as they are. A stored body
		// already larger than the cap cannot decode within it, so it is
		// streamed as stored instead of being loaded only to be given up on.
		st, ok := body.(interface{ Stat() (fs.FileInfo, error) })
		if !ok {
			return false
		}
		if info, err := st.Stat(); err != nil || info.Size() <= decodeMax {
			return false
		}
	}
	var b bytes.Buffer
	if res {
		fmt.Fprintf(&b, "%s %d %s\r\n", orVal(f.HTTPVersion, "HTTP/1.1"), status, http.StatusText(status))
		writeHeaders(&b, hdrs, "")
	} else {
		fmt.Fprintf(&b, "%s %s %s\r\n", method, orVal(path, "/"), orVal(f.HTTPVersion, "HTTP/1.1"))
		writeHeaders(&b, hdrs, f.Host)
	}
	b.WriteString("\r\n")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if _, err := w.Write(b.Bytes()); err != nil {
		return true
	}
	if _, err := io.Copy(w, body); err != nil {
		log.Printf("control: stream raw flow %d: %v", f.ID, err)
	}
	return true
}

// getFlowBody streams just the (decoded) body bytes with Content-Type and a
// filename extension derived from the MIME type — for downloads when the UI
// won't render the payload inline.
func (h *flowAPI) getFlowBody(w http.ResponseWriter, r *http.Request) {
	f, ok := h.loadFlow(w, r)
	if !ok {
		return
	}
	side := r.URL.Query().Get("side")
	original := r.URL.Query().Get("variant") == "original"
	_, _, _, headers, hash, mimeType := flowVariantSide(f, side == "res", original)
	enc := strings.ToLower(strings.TrimSpace(firstHeader(headers, "Content-Encoding")))
	var stream io.ReadCloser
	var body []byte
	var err error
	if !supportsDisplayEncoding(enc) {
		stream, err = h.st.OpenBody(hash)
	} else {
		var overflow bool
		body, overflow, err = h.bodyBytesUpTo(hash, decodeMax)
		if err == nil && overflow {
			stream, err = h.st.OpenBody(hash)
		} else if err == nil {
			_, body = decodeForDisplay(headers, body)
		}
	}
	if err != nil {
		httpFileNotFoundOrInternal(w, err, "body not found")
		return
	}
	if mimeType == "" {
		w.Header().Set("Content-Type", "application/octet-stream")
	} else {
		w.Header().Set("Content-Type", mimeType)
	}
	sideLabel := "req"
	if side == "res" {
		sideLabel = "res"
	}
	fn := flowBodyFilename(f.ID, sideLabel, mimeType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+fn+`"`)
	sandboxDownload(w) // the target's own Content-Type: never let it script our origin
	if stream != nil {
		defer stream.Close()
		if _, err := io.Copy(w, stream); err != nil {
			log.Printf("control: stream flow body: %v", err)
		}
		return
	}
	_, _ = w.Write(body)
}

func headerContentType(hdr map[string][]string) string {
	for k, v := range hdr {
		if strings.EqualFold(k, "content-type") && len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
	}
	return ""
}

func flowBodyFilename(id int64, side, mimeType string) string {
	ext := "bin"
	if mimeType != "" {
		base := strings.TrimSpace(strings.Split(mimeType, ";")[0])
		if exts, _ := mime.ExtensionsByType(base); len(exts) > 0 {
			ext = strings.TrimPrefix(exts[0], ".")
		} else if strings.HasPrefix(base, "text/") {
			sub := strings.TrimPrefix(base, "text/")
			if sub != "" && sub != "plain" {
				ext = sub
			} else {
				ext = "txt"
			}
		}
	}
	return fmt.Sprintf("flow-%d-%s.%s", id, side, ext)
}

func (h *Hub) rawRequest(f *store.Flow) []byte {
	return h.rawRequestVariant(f, false)
}

func (h *Hub) rawRequestVariant(f *store.Flow, original bool) []byte {
	raw, _ := h.rawRequestVariantResult(f, original)
	return raw
}

func (h *Hub) rawRequestVariantResult(f *store.Flow, original bool) ([]byte, error) {
	method, path, _, hdrs, hash, _ := flowVariantSide(f, false, original)
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s %s\r\n", method, orVal(path, "/"), orVal(f.HTTPVersion, "HTTP/1.1"))
	body, err := h.bodyBytesResult(hash)
	if err != nil {
		return nil, err
	}
	hdr, body := decodeForDisplay(hdrs, body)
	writeHeaders(&b, hdr, f.Host)
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes(), nil
}

func (h *Hub) rawResponseVariant(f *store.Flow, original bool) []byte {
	raw, _ := h.rawResponseVariantResult(f, original)
	return raw
}

func (h *Hub) rawResponseVariantResult(f *store.Flow, original bool) ([]byte, error) {
	_, _, status, hdrs, hash, _ := flowVariantSide(f, true, original)
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %d %s\r\n", orVal(f.HTTPVersion, "HTTP/1.1"), status, http.StatusText(status))
	body, err := h.bodyBytesResult(hash)
	if err != nil {
		return nil, err
	}
	hdr, body := decodeForDisplay(hdrs, body)
	writeHeaders(&b, hdr, "")
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes(), nil
}
func (h *Hub) rawResponse(f *store.Flow) []byte {
	return h.rawResponseVariant(f, false)
}

func (h *flowAPI) flowWS(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	frames, err := h.st.QueryWSFrames(id, 2000)
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	if frames == nil {
		frames = []*store.WSFrame{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"frames": frames})
}

func (h *Hub) bodyBytes(hash string) []byte {
	b, _ := h.bodyBytesResult(hash)
	return b
}

func (h *Hub) bodyBytesResult(hash string) ([]byte, error) {
	if hash == "" {
		return nil, nil
	}
	rc, err := h.st.OpenBody(hash)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// bodyPrefix returns at most max bytes of a stored body and whether the body is
// longer. Unlike bodyBytesUpTo, which returns nothing for an oversized body,
// this is for callers that work on a prefix (Intruder grep).
func (h *Hub) bodyPrefix(hash string, max int64) ([]byte, bool, error) {
	if hash == "" || max <= 0 {
		return nil, false, nil
	}
	rc, err := h.st.OpenBody(hash)
	if err != nil {
		return nil, false, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(b)) > max {
		return b[:max], true, nil
	}
	return b, false, nil
}

func (h *Hub) bodyBytesUpTo(hash string, limit int64) ([]byte, bool, error) {
	if hash == "" {
		return nil, false, nil
	}
	rc, err := h.st.OpenBody(hash)
	if err != nil {
		return nil, false, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(b)) > limit {
		return nil, true, nil
	}
	return b, false, nil
}

// ---- Rules ----

func (h *flowAPI) listRules(w http.ResponseWriter, r *http.Request) {
	rules, err := h.st.ListRules()
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	out := make([]ruleJSON, 0, len(rules))
	for _, ru := range rules {
		out = append(out, ruleJSON(ru))
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out})
}

func (h *flowAPI) createRule(w http.ResponseWriter, r *http.Request) {
	var in ruleJSON
	if !decodeLimitedJSON(w, r, maxRuleRequestBytes, &in) {
		return
	}
	if !validRule(w, in) {
		return
	}
	rule := store.Rule{Ord: in.Ord, Enabled: in.Enabled, Type: in.Type, Match: in.Match, Replace: in.Replace, BigBody: in.BigBody}
	id, err := h.st.CreateRule(&rule)
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	in.ID = id
	h.refreshRules()
	writeJSON(w, http.StatusCreated, in)
}

func (h *flowAPI) updateRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var in ruleJSON
	if !decodeLimitedJSON(w, r, maxRuleRequestBytes, &in) {
		return
	}
	in.ID = id
	if !validRule(w, in) {
		return
	}
	if err := h.st.UpdateRule(&store.Rule{ID: id, Ord: in.Ord, Enabled: in.Enabled, Type: in.Type, Match: in.Match, Replace: in.Replace, BigBody: in.BigBody}); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			httpErr(w, http.StatusNotFound, "rule not found")
			return
		}
		httpInternalErr(w, err)
		return
	}
	h.refreshRules()
	writeJSON(w, http.StatusOK, in)
}

func (h *flowAPI) deleteRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	if err := h.st.DeleteRule(id); err != nil {
		httpInternalErr(w, err)
		return
	}
	h.refreshRules()
	w.WriteHeader(http.StatusNoContent)
}

// validRule rejects unknown types and uncompilable regexes (writing the error).
// maxRulePattern bounds a user-supplied match/intercept regex. Go's RE2 is linear
// (no catastrophic ReDoS), but a very long pattern run against large bodies on
// every proxied request is still costly; real patterns are short.
const (
	maxRulePattern          = 4096
	maxRuleRequestBytes     = 16 << 10
	maxInterceptConfigBytes = 16 << 10
)

func validRule(w http.ResponseWriter, in ruleJSON) bool {
	if msg := ruleProblem(in); msg != "" {
		httpErr(w, http.StatusBadRequest, msg)
		return false
	}
	return true
}

// ruleProblem returns why a match-and-replace rule cannot be saved ("" when it
// can). The portable import uses it too: a rule the engine cannot compile makes
// SetRules fail for the whole rule set.
func ruleProblem(in ruleJSON) string {
	switch in.Type {
	case "req-header", "req-body", "res-header", "res-body":
	default:
		return "type must be req-header, req-body, res-header, or res-body"
	}
	if len(in.Match) > maxRulePattern {
		return "match pattern too long"
	}
	// Compile-check the regex the way the engine does (regexp.Compile). The
	// engine's own error names a rule id, which is still 0 here.
	if _, err := regexp.Compile(in.Match); err != nil {
		return "invalid match regex: " + err.Error()
	}
	return ""
}

// refreshRules recompiles the live engine rule set and broadcasts the change.
func (h *Hub) refreshRules() {
	if h.eng != nil {
		if rules, err := h.st.ListRules(); err == nil {
			_ = h.eng.SetRules(rules)
		}
	}
	h.broadcast(map[string]any{"type": "rules.update"})
}

// ---- Intercept ----

func heldFromRequest(held intercept.Held, includeRaw bool) heldJSON {
	hj := heldJSON{ID: held.ID, Len: len(held.Raw), DropPending: held.DropPending}
	if held.Flow != nil {
		hj.Method, hj.Scheme, hj.Host, hj.Path = held.Flow.Method, held.Flow.Scheme, held.Flow.Host, held.Flow.Path
	}
	if includeRaw {
		v := heldViewOf(held.Raw)
		hj.Raw, hj.Binary, hj.BodyLen = v.Raw, v.Binary, v.BodyLen
	}
	return hj
}

func heldFromResponse(held intercept.HeldResponse, includeRaw bool) heldJSON {
	hj := heldJSON{ID: held.ID, Len: len(held.Raw), DropPending: held.DropPending}
	if held.Flow != nil {
		hj.Method, hj.Scheme, hj.Host, hj.Path = held.Flow.Method, held.Flow.Scheme, held.Flow.Host, held.Flow.Path
	}
	if includeRaw {
		v := heldViewOf(held.Raw)
		hj.Raw, hj.Binary, hj.BodyLen = v.Raw, v.Binary, v.BodyLen
	}
	return hj
}

func (h *Hub) interceptState() interceptJSON {
	return h.interceptStateWithRaw(true)
}

func (h *Hub) interceptStateSummary() interceptJSON {
	return h.interceptStateWithRaw(false)
}

func (h *Hub) interceptStateWithRaw(includeRaw bool) interceptJSON {
	out := interceptJSON{}
	if h.eng == nil {
		return out
	}
	// One atomic snapshot so the queue contents and Seq cannot drift apart under a
	// concurrent hold/forward (what a delta client reconciles against).
	s := h.eng.Snapshot()
	out.Seq = s.Seq
	out.Enabled = s.Enabled
	for _, held := range s.Queue {
		out.Queue = append(out.Queue, heldFromRequest(held, includeRaw))
	}
	out.ResponseEnabled = s.ResponseEnabled
	for _, held := range s.ResponseQueue {
		out.ResponseQueue = append(out.ResponseQueue, heldFromResponse(held, includeRaw))
	}
	out.FilterEnabled, out.FilterTarget, out.FilterPattern = s.FilterEnabled, s.FilterTarget, s.FilterPattern
	return out
}

func (h *interceptAPI) getInterceptHeldRaw(w http.ResponseWriter, r *http.Request) {
	if h.eng == nil {
		httpErr(w, http.StatusNotImplemented, "intercept unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	raw, ok := h.heldRawByID(id, r.URL.Query().Get("side") == "resp")
	if !ok {
		httpErr(w, http.StatusNotFound, "not held")
		return
	}
	writeJSON(w, http.StatusOK, heldViewOf(raw))
}

// interceptSnapshot is the queue snapshot a read or a toggle answer returns. The
// default carries every held message's raw bytes, which older clients and MCP
// reconcile from. ?summary=1 asks for the bounded shape the SSE stream already
// uses (seq, ids, lengths, labels): the UI loads a raw body on demand from
// /held/{id}/raw, so a resync or a toggle never retransmits the whole hold queue.
func (h *interceptAPI) interceptSnapshot(r *http.Request) interceptJSON {
	if summary, err := strconv.ParseBool(r.URL.Query().Get("summary")); err == nil && summary {
		return h.interceptStateSummary()
	}
	return h.interceptState()
}

func (h *interceptAPI) getIntercept(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.interceptSnapshot(r))
}

func (h *interceptAPI) toggleIntercept(w http.ResponseWriter, r *http.Request) {
	if h.eng == nil {
		httpErr(w, http.StatusNotImplemented, "intercept unavailable")
		return
	}
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeLimitedJSON(w, r, maxInterceptConfigBytes, &in) {
		return
	}
	h.eng.SetEnabled(in.Enabled)
	writeJSON(w, http.StatusOK, h.interceptSnapshot(r))
}

// setInterceptFilter configures the conditional-intercept regex filter and
// persists it so the choice survives restarts.
func (h *interceptAPI) setInterceptFilter(w http.ResponseWriter, r *http.Request) {
	if h.eng == nil {
		httpErr(w, http.StatusNotImplemented, "intercept unavailable")
		return
	}
	var in struct {
		Enabled bool   `json:"enabled"`
		Target  string `json:"target"`
		Pattern string `json:"pattern"`
	}
	if !decodeLimitedJSON(w, r, maxInterceptConfigBytes, &in) {
		return
	}
	if len(in.Pattern) > maxRulePattern {
		httpErr(w, http.StatusBadRequest, "pattern too long")
		return
	}
	target := in.Target
	if target == "" {
		target = "any"
	}
	enabled := in.Enabled && in.Pattern != ""
	if enabled {
		if _, err := regexp.Compile(in.Pattern); err != nil {
			httpErr(w, http.StatusBadRequest, "invalid regex: "+err.Error())
			return
		}
	}
	if err := h.st.SetSettings(map[string]string{
		"intercept.filter.enabled": boolToFlag(enabled),
		"intercept.filter.target":  target,
		"intercept.filter.pattern": in.Pattern,
	}); err != nil {
		httpInternalErr(w, err)
		return
	}
	if err := h.eng.SetInterceptFilter(enabled, target, in.Pattern); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid regex: "+err.Error())
		return
	}
	// The UI saves the filter as the operator types: answer with the summary
	// (no held raw bytes), as the SSE stream does; raw loads on demand.
	writeJSON(w, http.StatusOK, h.interceptStateSummary())
}

func (h *interceptAPI) forwardIntercept(w http.ResponseWriter, r *http.Request) {
	if h.eng == nil {
		httpErr(w, http.StatusNotImplemented, "intercept unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var in struct {
		Raw      string `json:"raw"`
		KeepBody bool   `json:"keepBody"`
	}
	if !decodeOptionalLimitedJSON(w, r, maxRequestBody, &in) {
		return
	}
	if err := h.eng.Forward(id, h.forwardRaw(id, false, in.Raw, in.KeepBody)); err != nil {
		httpErr(w, forwardErrStatus(err), err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *interceptAPI) dropIntercept(w http.ResponseWriter, r *http.Request) {
	if h.eng == nil {
		httpErr(w, http.StatusNotImplemented, "intercept unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	if err := h.eng.Drop(id); err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// forwardErrStatus maps a Forward failure to its HTTP status: a drop-pending
// item is a 409 (undo the drop first), anything else stays a 400.
func forwardErrStatus(err error) int {
	if errors.Is(err, intercept.ErrDropPending) {
		return http.StatusConflict
	}
	// An unparseable edit leaves the item held, so the operator can correct it.
	if errors.Is(err, intercept.ErrBadEdit) {
		return http.StatusUnprocessableEntity
	}
	return http.StatusBadRequest
}

// setDropPending marks or clears a scheduled drop on a held request
// Body: {pending}. The UI marks an item when
// its Drop Undo window opens and clears it on Undo, so a bulk release from any
// client drops the item instead of sending it.
func (h *interceptAPI) setDropPending(w http.ResponseWriter, r *http.Request) {
	h.markDropPending(w, r, h.eng.SetDropPending)
}

func (h *interceptAPI) setResponseDropPending(w http.ResponseWriter, r *http.Request) {
	h.markDropPending(w, r, h.eng.SetResponseDropPending)
}

func (h *interceptAPI) markDropPending(w http.ResponseWriter, r *http.Request, mark func(int64, bool) error) {
	if h.eng == nil {
		httpErr(w, http.StatusNotImplemented, "intercept unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var in struct {
		Pending bool `json:"pending"`
	}
	if !decodeLimitedJSON(w, r, maxInterceptConfigBytes, &in) {
		return
	}
	if err := mark(id, in.Pending); err != nil {
		httpErr(w, http.StatusNotFound, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *interceptAPI) toggleResponseIntercept(w http.ResponseWriter, r *http.Request) {
	if h.eng == nil {
		httpErr(w, http.StatusNotImplemented, "intercept unavailable")
		return
	}
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeLimitedJSON(w, r, maxInterceptConfigBytes, &in) {
		return
	}
	h.eng.SetResponseEnabled(in.Enabled)
	writeJSON(w, http.StatusOK, h.interceptSnapshot(r))
}

func (h *interceptAPI) forwardResponse(w http.ResponseWriter, r *http.Request) {
	if h.eng == nil {
		httpErr(w, http.StatusNotImplemented, "intercept unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var in struct {
		Raw      string `json:"raw"`
		KeepBody bool   `json:"keepBody"`
	}
	if !decodeOptionalLimitedJSON(w, r, maxRequestBody, &in) {
		return
	}
	if err := h.eng.ForwardResponse(id, h.forwardRaw(id, true, in.Raw, in.KeepBody)); err != nil {
		httpErr(w, forwardErrStatus(err), err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *interceptAPI) dropResponse(w http.ResponseWriter, r *http.Request) {
	if h.eng == nil {
		httpErr(w, http.StatusNotImplemented, "intercept unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	if err := h.eng.DropResponse(id); err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- Settings / CA ----

func (h *Hub) currentProxyAddrs() []string {
	if mr, ok := h.rebind.(MultiProxyRebinder); ok {
		if addrs := mr.Addrs(); len(addrs) > 0 {
			return addrs
		}
	}
	if h.rebind != nil {
		if a := h.rebind.Addr(); a != "" {
			if strings.Contains(a, ", ") {
				return parseProxyAddrsRaw(strings.ReplaceAll(a, ", ", "\n"))
			}
			return []string{a}
		}
	}
	return loadProxyAddrs(h.st)
}

func (h *Hub) currentProxyAddr() string {
	return displayProxyAddrs(h.currentProxyAddrs())
}

func (h *Hub) hasExternalProxyOnPort(port int) bool {
	for _, addr := range h.currentProxyAddrs() {
		_, p := proxyHostPort(addr)
		if p == port && isExternalProxyBind(addr) {
			return true
		}
	}
	return false
}

func (h *Hub) SetSelfAddr(addr string) {
	h.selfAddr.Store(&addr)
}

// protectSelfAddrs marks addrs as own listeners until the returned release is
// called. SyncSelfPorts, when set, is invoked so the proxy's set widens first.
func (h *Hub) protectSelfAddrs(addrs []string) (release func(after time.Duration)) {
	h.protMu.Lock()
	if h.prot == nil {
		h.prot = map[uint64][]string{}
	}
	h.protSeq++
	id := h.protSeq
	h.prot[id] = append([]string(nil), addrs...)
	h.protMu.Unlock()
	if h.SyncSelfPorts != nil {
		h.SyncSelfPorts()
	}
	return func(after time.Duration) {
		drop := func() {
			h.protMu.Lock()
			delete(h.prot, id)
			h.protMu.Unlock()
			if h.SyncSelfPorts != nil {
				h.SyncSelfPorts()
			}
		}
		if after <= 0 {
			drop()
			return
		}
		time.AfterFunc(after, drop)
	}
}

// ProtectedSelfAddrs lists listener addresses currently protected by a live
// rebind. cmd folds them into the proxy's own-port set.
func (h *Hub) ProtectedSelfAddrs() []string { return h.protectedSelfAddrs() }

func (h *Hub) protectedSelfAddrs() []string {
	h.protMu.Lock()
	defer h.protMu.Unlock()
	var out []string
	for _, a := range h.prot {
		out = append(out, a...)
	}
	return out
}

func (h *Hub) isOwnListenerPort(port int) bool {
	return slices.Contains(h.ownListenerPorts(), port)
}

func (h *Hub) drainGrace() time.Duration {
	if h.selfDrainGrace > 0 {
		return h.selfDrainGrace
	}
	return 6 * time.Second
}

func (h *Hub) GetSelfAddr() string {
	if p := h.selfAddr.Load(); p != nil {
		return *p
	}
	return ""
}

func (h *Hub) currentControlAddr() string {
	if h.ctrlRebind != nil {
		return h.ctrlRebind.Addr()
	}
	if addr := h.GetSelfAddr(); addr != "" {
		return addr
	}
	if v, ok, _ := h.st.GetSetting("control.addr"); ok && v != "" {
		return v
	}
	return "127.0.0.1:9966"
}

// ResolveCaptureScopeOnly decides whether out-of-scope response/request bodies
// are dropped from capture. An explicit stored choice always wins. With no
// stored choice the default is to drop them exactly when the operator has set an
// allow-list (active include rules): defining a target scope signals they do not
// want full out-of-scope bodies written to disk by surprise (issue #108). With
// no include rules the default stays off, preserving capture-everything. Both
// cmd startup and GET /api/settings use this so the behaviour, the proxy, and the
// UI toggle agree.
func ResolveCaptureScopeOnly(stored string, ok bool, hasIncludes bool) bool {
	if ok {
		return stored == "1"
	}
	return hasIncludes
}

// verifiedCACertPath returns <GlobalDir>/ca/ca.crt only when the file on disk
// exists and byte-equals the active CA certificate. An unverified or mismatched
// path would make `curl --cacert` fail and look like broken interception.
func (h *Hub) verifiedCACertPath() string {
	if h.GlobalDir == "" || h.ca == nil {
		return ""
	}
	p := filepath.Join(h.GlobalDir, "ca", "ca.crt")
	diskPEM, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(diskPEM, h.ca.CertPEM()) {
		return ""
	}
	return p
}

func (h *settingsAPI) getSettings(w http.ResponseWriter, r *http.Request) {
	up, _, _ := h.st.GetSetting("upstream.proxy")
	upCA, _, _ := h.st.GetSetting("upstream.proxyCA")
	scopeOnly, scopeOnlySet, _ := h.st.GetSetting("capture.scopeOnly")
	suppressTelemetry, stOK, _ := h.st.GetSetting("capture.suppressBrowserTelemetry")
	suppressTelemetryOn := !stOK || suppressTelemetry == "1"
	suppressAndroid, andOK, _ := h.st.GetSetting("capture.suppressAndroidTelemetry")
	suppressAndroidOn := !andOK || suppressAndroid == "1"
	invisibleProxy, _, _ := h.st.GetSetting("proxy.invisibleProxy")
	findingsUIEditing, _, _ := h.st.GetSetting("findings.uiEditing")
	originTLSVerify, _, _ := h.st.GetSetting(originTLSVerifySettingKey)
	tlsBypassRaw, _, _ := h.st.GetSetting(tlsBypassSettingKey)
	originTLSVerifyBypassRaw, _, _ := h.st.GetSetting(originTLSVerifyBypassSettingKey)
	autoBypass, _, _ := h.st.GetSetting("proxy.autoBypassOnPinFailure")
	proxyAuthEnabled, _, _ := h.st.GetSetting(proxyAuthEnabledKey)
	proxyAuthUser, _, _ := h.st.GetSetting(proxyAuthUserKey)
	proxyAuthPassword, _, _ := h.st.GetSetting(proxyAuthPasswordKey)
	upPasswordRemoved, _, _ := h.st.GetSetting(upstreamPasswordRemovedKey)
	up, upPasswordSet := redactUpstreamPassword(up)
	dnsServer, _, _ := h.st.GetSetting(dnsServerKey)
	dnsVia, _, _ := h.st.GetSetting(dnsViaProxyKey)
	proxyAddrs := h.currentProxyAddrs()
	deviceEP := h.resolveDeviceEndpoint()
	passwordSet := proxyAuthPassword != ""
	writeJSON(w, http.StatusOK, settingsJSON{
		ProxyAddr: displayProxyAddrs(proxyAddrs), ProxyAddrs: proxyAddrs,
		DeviceProxy: deviceEP.Endpoint, DeviceProxyMode: loadDeviceProxyMode(h.st),
		ControlAddr: h.currentControlAddr(), InterceptEnabled: h.eng != nil && h.eng.Enabled(),
		UpstreamProxy: up, UpstreamProxyPasswordSet: upPasswordSet, UpstreamProxyCA: upCA, DNSServer: dnsServer, DNSViaProxy: dnsVia == "1", OobEnabled: h.oobEnabled(),
		CaptureScopeOnly: ResolveCaptureScopeOnly(scopeOnly, scopeOnlySet, h.sc.HasIncludes()), SuppressBrowserTelemetry: suppressTelemetryOn,
		SuppressAndroidTelemetry: suppressAndroidOn, InvisibleProxy: invisibleProxy == "1",
		FindingsUIEditing: findingsUIEditing != "0",
		OriginTLSVerify:   originTLSVerify == "1", TLSBypassHosts: parseHostList(tlsBypassRaw),
		OriginTLSVerifyBypassHosts: parseHostList(originTLSVerifyBypassRaw), AutoBypassOnPinFailure: autoBypass == "1",
		ProxyAuthEnabled: proxyAuthEnabled == "1", ProxyAuthUser: proxyAuthUser, ProxyAuthPasswordSet: passwordSet,
		ProxyAuthPasswordMissing:     proxyAuthEnabled == "1" && proxyAuthPassword == "",
		UpstreamProxyPasswordMissing: upPasswordRemoved == "1" && up != "" && !upPasswordSet,
		CACertPath:                   h.verifiedCACertPath(),
	})
}

// NotifyBypassAdded persists an updated TLS-bypass host list (produced when the
// proxy auto-bypasses a pinned host) and pushes a settings refresh to the UI.
// Wired as the proxy's OnBypassAdded callback; safe to call from proxy goroutines.
func (h *Hub) NotifyBypassAdded(hosts []string) {
	if err := h.st.SetSetting(tlsBypassSettingKey, strings.Join(hosts, "\n")); err != nil {
		log.Printf("control: persist auto-bypass host list: %v", err)
	}
	h.broadcast(map[string]any{"type": "settings.update"})
}

// ConfigureSenderUpstreamProxy applies a saved route to Repeater, Intruder,
// and scanner traffic during startup. Runtime Settings updates call the same
// Sender methods inside settingsAPI.
func (h *Hub) ConfigureSenderUpstreamProxy(value string) error {
	return h.snd.SetUpstreamProxy(value)
}

// ConfigureSenderUpstreamProxyCA applies saved HTTPS-proxy trust to Sender
// consumers during startup.
func (h *Hub) ConfigureSenderUpstreamProxyCA(value []byte) error {
	return h.snd.SetUpstreamProxyCA(value)
}

const (
	dnsServerKey   = "upstream.dnsServer"
	dnsViaProxyKey = "upstream.dnsViaProxy"
)

// SavedRoute is the persisted second-hop route: upstream proxy, its CA, and
// the DNS route. It is always read as one snapshot and validated together.
type SavedRoute struct {
	Upstream string
	CA       []byte
	DNS      dnsroute.Config
}

var savedRouteKeys = []string{"upstream.proxy", "upstream.proxyCA", dnsServerKey, dnsViaProxyKey}

// LoadSavedRoute reads the four related settings in one query and validates
// them. Read and validation errors are returned: callers must not fall back to
// direct routing or system DNS.
func LoadSavedRoute(st *store.Store) (SavedRoute, error) {
	m, err := st.GetSettings(savedRouteKeys...)
	if err != nil {
		return SavedRoute{}, fmt.Errorf("read saved route settings: %w", err)
	}
	via, err := parseStoredFlag(m[dnsViaProxyKey], hasKey(m, dnsViaProxyKey))
	if err != nil {
		return SavedRoute{}, fmt.Errorf("saved %s: %w", dnsViaProxyKey, err)
	}
	cfg, err := validateDNSRoute(m[dnsServerKey], via, m["upstream.proxy"])
	if err != nil {
		return SavedRoute{}, err
	}
	return SavedRoute{Upstream: m["upstream.proxy"], CA: []byte(strings.TrimSpace(m["upstream.proxyCA"])), DNS: cfg}, nil
}

func hasKey(m map[string]string, k string) bool { _, ok := m[k]; return ok }

// LoadDNSRoute is LoadSavedRoute's DNS part for callers with a plain getter.
func LoadDNSRoute(get func(string) (string, bool, error)) (dnsroute.Config, error) {
	m := map[string]string{}
	for _, k := range savedRouteKeys {
		v, ok, err := get(k)
		if err != nil {
			return dnsroute.Config{}, err
		}
		if ok {
			m[k] = v
		}
	}
	via, err := parseStoredFlag(m[dnsViaProxyKey], hasKey(m, dnsViaProxyKey))
	if err != nil {
		return dnsroute.Config{}, fmt.Errorf("saved %s: %w", dnsViaProxyKey, err)
	}
	return validateDNSRoute(m[dnsServerKey], via, m["upstream.proxy"])
}

// parseStoredFlag accepts only the values settingFlag writes. A missing key is
// off; a present key must be exactly "0" or "1". A malformed or empty value is
// an error, never "off", so a corrupt dnsViaProxy cannot silently send lookups
// around the upstream proxy.
func parseStoredFlag(v string, present bool) (bool, error) {
	if !present {
		return false, nil
	}
	switch v {
	case "0":
		return false, nil
	case "1":
		return true, nil
	}
	return false, fmt.Errorf("malformed value %q", v)
}

func validateDNSRoute(server string, via bool, upstream string) (dnsroute.Config, error) {
	cfg, err := dnsroute.Parse(server, via)
	if err != nil {
		return dnsroute.Config{}, fmt.Errorf("dns: %w", err)
	}
	if cfg.ViaProxy && strings.TrimSpace(upstream) == "" {
		return dnsroute.Config{}, errors.New("dnsViaProxy requires an upstream proxy; clear dnsViaProxy before removing the upstream proxy")
	}
	return cfg, nil
}

// PrepareSenderRoute validates a route for the Sender without publishing it.
func (h *Hub) PrepareSenderRoute(raw string, ca []byte, c dnsroute.Config) (func(), error) {
	return h.snd.PrepareRoute(raw, ca, c)
}

func validateProxyBasicAuth(enabled bool, user, password string) error {
	if strings.ContainsAny(user, "\r\n\x00:") || strings.ContainsAny(password, "\r\n\x00") {
		return errors.New("proxy authentication rejects newlines and a colon in the username")
	}
	if len(user) > 128 || len(password) > 256 {
		return errors.New("proxy authentication username or password is too long")
	}
	if enabled && (user == "" || password == "") {
		return errors.New("proxy authentication requires a username and password")
	}
	return nil
}

// settingsPut is the PUT /api/settings body. Pointer fields distinguish "absent"
// from the zero value so a partial body changes only what it names.
type settingsPut struct {
	ProxyAddr     string   `json:"proxyAddr"`
	ProxyAddrs    []string `json:"proxyAddrs"`
	ControlAddr   string   `json:"controlAddr"`
	UpstreamProxy *string  `json:"upstreamProxy"` // pointer so "" can clear it
	// UpstreamProxyKeepPassword re-uses the saved password when upstreamProxy
	// names a user without a password on the same proxy host (the masked URL
	// GET returned, possibly with the username edited).
	UpstreamProxyKeepPassword  bool      `json:"upstreamProxyKeepPassword"`
	UpstreamProxyCA            *string   `json:"upstreamProxyCA"`
	DNSServer                  *string   `json:"dnsServer"`
	DNSViaProxy                *bool     `json:"dnsViaProxy"`
	OobEnabled                 *bool     `json:"oobEnabled"`
	CaptureScopeOnly           *bool     `json:"captureScopeOnly"`
	SuppressBrowserTelemetry   *bool     `json:"suppressBrowserTelemetry"`
	SuppressAndroidTelemetry   *bool     `json:"suppressAndroidTelemetry"`
	InvisibleProxy             *bool     `json:"invisibleProxy"`
	FindingsUIEditing          *bool     `json:"findingsUIEditing"`
	OriginTLSVerify            *bool     `json:"originTLSVerify"`
	TLSBypassHosts             *[]string `json:"tlsBypassHosts"`
	OriginTLSVerifyBypassHosts *[]string `json:"originTLSVerifyBypassHosts"`
	AutoBypassOnPinFailure     *bool     `json:"autoBypassOnPinFailure"`
	ProxyAuthEnabled           *bool     `json:"proxyAuthEnabled"`
	ProxyAuthUser              *string   `json:"proxyAuthUser"`
	ProxyAuthPassword          *string   `json:"proxyAuthPassword"`
}

// settingsUpdate is a fully validated settings change. It is committed in three
// phases so a rejected or failed request leaves nothing half-applied:
//  1. runtime steps that can fail (listener rebinds, upstream route and trust),
//     each paired with an undo;
//  2. one atomic store.SetSettings batch for every key;
//  3. infallible in-memory setters, then a single settings.update broadcast.
type settingsUpdate struct {
	values  map[string]string
	runtime []settingsRuntimeStep
	apply   []func()
}

type settingsRuntimeStep struct {
	do   func() error // a returned error rejects the request with 400
	undo func()
}

// settingsUpdateError carries the HTTP status for a rejected settings update.
type settingsUpdateError struct {
	status int
	err    error
}

func (e *settingsUpdateError) Error() string { return e.err.Error() }

func settingsBadRequest(err error) error {
	return &settingsUpdateError{status: http.StatusBadRequest, err: err}
}

func settingFlag(on bool) string {
	if on {
		return "1"
	}
	return "0"
}

func (u *settingsUpdate) toggle(p *bool, key string, set func(bool)) {
	if p == nil {
		return
	}
	on := *p
	u.values[key] = settingFlag(on)
	if set != nil {
		u.apply = append(u.apply, func() { set(on) })
	}
}

func (u *settingsUpdate) hostList(p *[]string, key string, set func([]string)) {
	if p == nil {
		return
	}
	hosts := parseHostList(strings.Join(*p, "\n"))
	u.values[key] = strings.Join(hosts, "\n")
	if set != nil {
		u.apply = append(u.apply, func() { set(hosts) })
	}
}

func (h *settingsAPI) planSettingsUpdate(in *settingsPut, agentCaller bool) (*settingsUpdate, error) {
	u := &settingsUpdate{values: map[string]string{}}
	u.toggle(in.OobEnabled, "oob.enabled", nil)
	u.toggle(in.CaptureScopeOnly, "capture.scopeOnly", h.SetCaptureScopeOnly)
	u.toggle(in.SuppressBrowserTelemetry, "capture.suppressBrowserTelemetry", h.SetSuppressBrowserTelemetry)
	u.toggle(in.SuppressAndroidTelemetry, "capture.suppressAndroidTelemetry", h.SetSuppressAndroidTelemetry)
	u.toggle(in.InvisibleProxy, "proxy.invisibleProxy", h.SetInvisibleProxy)
	u.toggle(in.FindingsUIEditing, "findings.uiEditing", nil)
	u.hostList(in.TLSBypassHosts, tlsBypassSettingKey, h.SetTLSBypassHosts)
	u.hostList(in.OriginTLSVerifyBypassHosts, originTLSVerifyBypassSettingKey, h.SetOriginTLSVerifyBypassHosts)
	u.toggle(in.AutoBypassOnPinFailure, "proxy.autoBypassOnPinFailure", h.SetAutoBypassOnPinFailure)
	u.toggle(in.OriginTLSVerify, originTLSVerifySettingKey, h.SetOriginTLSVerify)
	if err := h.planProxyBasicAuth(u, in.ProxyAuthEnabled, in.ProxyAuthUser, in.ProxyAuthPassword); err != nil {
		return nil, err
	}
	if h.PrepareRoute != nil {
		if err := h.planRoute(u, in, agentCaller); err != nil {
			return nil, err
		}
	} else if err := h.planLegacyRoute(u, in, agentCaller); err != nil {
		return nil, err
	}
	if err := h.planProxyAddrs(u, in.ProxyAddrs, in.ProxyAddr); err != nil {
		return nil, err
	}
	if err := h.planControlAddr(u, in.ControlAddr); err != nil {
		return nil, err
	}
	return u, nil
}

// planLegacyRoute is the hook-based path used when Hub.PrepareRoute is unset.
func (h *settingsAPI) planLegacyRoute(u *settingsUpdate, in *settingsPut, agentCaller bool) error {
	if err := h.planUpstreamProxyCA(u, in.UpstreamProxyCA); err != nil {
		return err
	}
	// The agent channel gets the masked upstream URL back and may replay it
	// verbatim; that must never erase the stored password. The UI states its
	// intent explicitly through upstreamProxyKeepPassword.
	if err := h.planUpstreamProxy(u, in.UpstreamProxy, in.UpstreamProxyKeepPassword, agentCaller); err != nil {
		return err
	}
	return h.planDNS(u, in.DNSServer, in.DNSViaProxy, in.UpstreamProxy != nil)
}

func (h *settingsAPI) planProxyBasicAuth(u *settingsUpdate, enabled *bool, user, password *string) error {
	if enabled == nil && user == nil && password == nil {
		return nil
	}
	currentEnabled, _, err := h.st.GetSetting(proxyAuthEnabledKey)
	if err != nil {
		return err
	}
	currentUser, _, err := h.st.GetSetting(proxyAuthUserKey)
	if err != nil {
		return err
	}
	currentPassword, _, err := h.st.GetSetting(proxyAuthPasswordKey)
	if err != nil {
		return err
	}
	on := currentEnabled == "1"
	if enabled != nil {
		on = *enabled
	}
	if user != nil {
		currentUser = strings.TrimSpace(*user)
	}
	if password != nil {
		currentPassword = *password
	}
	if err := validateProxyBasicAuth(on, currentUser, currentPassword); err != nil {
		return settingsBadRequest(err)
	}
	u.values[proxyAuthEnabledKey] = settingFlag(on)
	u.values[proxyAuthUserKey] = currentUser
	u.values[proxyAuthPasswordKey] = currentPassword
	if h.SetProxyBasicAuth != nil {
		u.apply = append(u.apply, func() { h.SetProxyBasicAuth(on, currentUser, currentPassword) })
	}
	return nil
}

func (h *settingsAPI) planUpstreamProxyCA(u *settingsUpdate, raw *string) error {
	if raw == nil {
		return nil
	}
	value := strings.TrimSpace(*raw)
	previous, _, err := h.st.GetSetting("upstream.proxyCA")
	if err != nil {
		return err
	}
	u.values["upstream.proxyCA"] = value
	u.runtime = append(u.runtime, settingsRuntimeStep{
		do: func() error {
			if err := h.snd.SetUpstreamProxyCA([]byte(value)); err != nil {
				return err
			}
			if h.SetUpstreamProxyCA != nil {
				if err := h.SetUpstreamProxyCA([]byte(value)); err != nil {
					_ = h.snd.SetUpstreamProxyCA([]byte(previous))
					return err
				}
			}
			return nil
		},
		undo: func() {
			if h.SetUpstreamProxyCA != nil {
				_ = h.SetUpstreamProxyCA([]byte(previous))
			}
			_ = h.snd.SetUpstreamProxyCA([]byte(previous))
		},
	})
	return nil
}

// resolveUpstream returns the upstream URL a request would store, plus the
// stored one.
func (h *settingsAPI) resolveUpstream(raw string, keepPassword, preserveMasked bool) (value, previous string, err error) {
	value = raw
	previous, _, err = h.st.GetSetting("upstream.proxy")
	if err != nil {
		return "", "", err
	}
	if keepPassword {
		value = keepUpstreamPassword(value, previous)
	}
	// A masked read echoed straight back means "keep the stored credentials" —
	// otherwise an agent replaying the settings it just read would erase the
	// password. Only the exact emitted mask is treated this way.
	if preserveMasked && value != previous && value == maskUpstreamUserInfo(previous) {
		value = previous
	}
	return value, previous, nil
}

func (h *settingsAPI) planUpstreamProxy(u *settingsUpdate, raw *string, keepPassword, preserveMasked bool) error {
	if raw == nil {
		return nil
	}
	value, previous, err := h.resolveUpstream(*raw, keepPassword, preserveMasked)
	if err != nil {
		return err
	}
	u.values["upstream.proxy"] = value
	u.values[upstreamPasswordRemovedKey] = "" // an explicit save settles the backup gap
	u.runtime = append(u.runtime, settingsRuntimeStep{
		do: func() error {
			if err := h.snd.SetUpstreamProxy(value); err != nil {
				return err
			}
			if h.Upstream != nil {
				if err := h.Upstream(value); err != nil {
					_ = h.snd.SetUpstreamProxy(previous)
					return err
				}
			}
			return nil
		},
		undo: func() {
			_ = h.snd.SetUpstreamProxy(previous)
			if h.Upstream != nil {
				_ = h.Upstream(previous)
			}
		},
	})
	return nil
}

// planDNS validates the DNS route against the effective upstream proxy (the
// value in this request, else the stored one) and applies it to the Sender and
// proxy. It runs when either DNS field or the upstream proxy changes, so
// removing the proxy while dnsViaProxy stays on is rejected.
func (h *settingsAPI) planDNS(u *settingsUpdate, server *string, via *bool, upstreamChanged bool) error {
	if server == nil && via == nil && !upstreamChanged {
		return nil
	}
	prevServer, _, err := h.st.GetSetting(dnsServerKey)
	if err != nil {
		return err
	}
	prevVia, prevViaOK, err := h.st.GetSetting(dnsViaProxyKey)
	if err != nil {
		return err
	}
	upstream, hasUp := u.values["upstream.proxy"]
	if !hasUp {
		if upstream, _, err = h.st.GetSetting("upstream.proxy"); err != nil {
			return err
		}
	}
	curVia := false
	if via == nil { // an explicit value in the request replaces a bad stored one
		if curVia, err = parseStoredFlag(prevVia, prevViaOK); err != nil {
			return settingsBadRequest(fmt.Errorf("saved %s: %w", dnsViaProxyKey, err))
		}
	}
	curServer := prevServer
	if server != nil {
		curServer = *server
	}
	if via != nil {
		curVia = *via
	}
	cfg, err := validateDNSRoute(curServer, curVia, upstream)
	if err != nil {
		return settingsBadRequest(err)
	}
	if server == nil && via == nil {
		return nil // upstream-only change that keeps the stored route valid
	}
	u.values[dnsServerKey] = cfg.Server
	u.values[dnsViaProxyKey] = settingFlag(cfg.ViaProxy)
	// Applied only after the batch is persisted (SetDNS cannot fail), so a
	// rejected request never exposes a half-applied route.
	u.apply = append(u.apply, func() {
		h.snd.SetDNS(cfg)
		if h.DNS != nil {
			h.DNS(cfg)
		}
	})
	return nil
}

// planRoute validates the merged upstream proxy, CA and DNS route without
// publishing anything, then queues one publish step that runs only after the
// settings batch is persisted. A rejected or failed request therefore never
// changes live routing, and traffic never sees a mixed upstream/DNS state.
func (h *settingsAPI) planRoute(u *settingsUpdate, in *settingsPut, agentCaller bool) error {
	if in.UpstreamProxy == nil && in.UpstreamProxyCA == nil && in.DNSServer == nil && in.DNSViaProxy == nil {
		return nil
	}
	upstream, _, err := h.st.GetSetting("upstream.proxy")
	if err != nil {
		return err
	}
	if in.UpstreamProxy != nil {
		if upstream, _, err = h.resolveUpstream(*in.UpstreamProxy, in.UpstreamProxyKeepPassword, agentCaller); err != nil {
			return err
		}
		u.values["upstream.proxy"] = upstream
		u.values[upstreamPasswordRemovedKey] = "" // an explicit save settles the backup gap
	}
	ca, _, err := h.st.GetSetting("upstream.proxyCA")
	if err != nil {
		return err
	}
	if in.UpstreamProxyCA != nil {
		ca = strings.TrimSpace(*in.UpstreamProxyCA)
		u.values["upstream.proxyCA"] = ca
	}
	cfg, err := h.mergedDNS(u, in.DNSServer, in.DNSViaProxy, upstream)
	if err != nil {
		return err
	}
	redact := func(err error) error {
		msg := err.Error()
		if u, perr := url.Parse(upstream); perr == nil && u.User != nil {
			if pw, ok := u.User.Password(); ok && pw != "" {
				msg = strings.ReplaceAll(msg, pw, "***")
			}
		}
		return settingsBadRequest(errors.New(msg))
	}
	sndApply, err := h.snd.PrepareRoute(upstream, []byte(ca), cfg)
	if err != nil {
		return redact(err)
	}
	proxyApply, err := h.PrepareRoute(upstream, []byte(ca), cfg)
	if err != nil {
		return redact(err)
	}
	u.apply = append(u.apply, func() { proxyApply(); sndApply() })
	return nil
}

// mergedDNS merges the request's DNS fields over the stored ones (strictly
// parsed), validates them against the effective upstream, and records the
// values to persist.
func (h *settingsAPI) mergedDNS(u *settingsUpdate, server *string, via *bool, upstream string) (dnsroute.Config, error) {
	m, err := h.st.GetSettings(dnsServerKey, dnsViaProxyKey)
	if err != nil {
		return dnsroute.Config{}, err
	}
	curServer := m[dnsServerKey]
	curVia := false
	if via == nil { // an explicit value replaces a bad stored one
		if curVia, err = parseStoredFlag(m[dnsViaProxyKey], hasKey(m, dnsViaProxyKey)); err != nil {
			return dnsroute.Config{}, settingsBadRequest(fmt.Errorf("saved %s: %w", dnsViaProxyKey, err))
		}
	} else {
		curVia = *via
	}
	if server != nil {
		curServer = *server
	}
	cfg, err := validateDNSRoute(curServer, curVia, upstream)
	if err != nil {
		return dnsroute.Config{}, settingsBadRequest(err)
	}
	if server != nil || via != nil {
		u.values[dnsServerKey] = cfg.Server
		u.values[dnsViaProxyKey] = settingFlag(cfg.ViaProxy)
	}
	return cfg, nil
}

func (h *settingsAPI) rebindProxyAddrs(addrs []string) error {
	if mr, ok := h.rebind.(MultiProxyRebinder); ok {
		return mr.RebindAddrs(addrs)
	}
	if h.rebind != nil && len(addrs) == 1 {
		return h.rebind.Rebind(addrs[0])
	}
	return nil
}

func (h *settingsAPI) planProxyAddrs(u *settingsUpdate, addrs []string, addr string) error {
	if len(addrs) == 0 && addr != "" {
		addrs = []string{addr}
	}
	previous := h.currentProxyAddrs()
	if len(addrs) == 0 || proxyAddrsEqual(addrs, previous) {
		return nil
	}
	addrs = normalizeProxyAddrs(addrs)
	if err := validateProxyAddrs(addrs); err != nil {
		return settingsBadRequest(err)
	}
	if _, multi := h.rebind.(MultiProxyRebinder); !multi && len(addrs) > 1 {
		return settingsBadRequest(errors.New("multiple proxy listeners are not supported by this build"))
	}
	u.values["proxy.addrs"] = formatProxyAddrs(addrs)
	u.values["proxy.addr"] = addrs[0]
	var release func(time.Duration)
	u.runtime = append(u.runtime, settingsRuntimeStep{
		do: func() error {
			// Old and new addresses are own listeners before the new one serves.
			release = h.protectSelfAddrs(append(append([]string(nil), previous...), addrs...))
			if err := h.rebindProxyAddrs(addrs); err != nil {
				release(0)
				release = nil
				return fmt.Errorf("rebind failed: %w", err)
			}
			return nil
		},
		undo: func() {
			_ = h.rebindProxyAddrs(previous)
			if release != nil {
				release(h.drainGrace()) // the new listener drains after rollback
			}
		},
	})
	u.apply = append(u.apply, func() {
		if h.SyncSelfPorts != nil {
			h.SyncSelfPorts()
		}
		if release != nil {
			release(h.drainGrace()) // the old listener drains
		}
	})
	return nil
}

func (h *settingsAPI) planControlAddr(u *settingsUpdate, addr string) error {
	previous := h.currentControlAddr()
	if addr == "" || addr == previous {
		return nil
	}
	if err := validateListenAddr(addr); err != nil {
		return settingsBadRequest(err)
	}
	if !isLoopbackHost(addr) && !bind.ExternalBindAllowed() {
		return settingsBadRequest(errors.New("control bind address must be loopback (127.0.0.1/localhost/::1); external bind is disabled (INTERSEPTOR_ALLOW_EXTERNAL_BIND=0)"))
	}
	u.values["control.addr"] = addr
	var release func(time.Duration)
	if h.ctrlRebind != nil {
		u.runtime = append(u.runtime, settingsRuntimeStep{
			do: func() error {
				release = h.protectSelfAddrs([]string{previous, addr})
				if err := h.ctrlRebind.Rebind(addr); err != nil {
					release(0)
					release = nil
					return fmt.Errorf("control rebind failed: %w", err)
				}
				return nil
			},
			undo: func() {
				_ = h.ctrlRebind.Rebind(previous)
				if release != nil {
					release(h.drainGrace())
				}
			},
		})
	}
	u.apply = append(u.apply, func() {
		h.SetSelfAddr(addr)
		if h.SyncSelfPorts != nil {
			h.SyncSelfPorts()
		}
		if release != nil {
			release(h.drainGrace())
		}
	})
	return nil
}

// commitSettingsUpdate runs the runtime steps, persists every key in one
// transaction, and only then applies the in-memory setters. Any failure undoes
// the runtime steps already taken, so the store and the live proxy never
// diverge and a rejected request changes nothing.
func (h *settingsAPI) commitSettingsUpdate(u *settingsUpdate) error {
	done := 0
	rollback := func() {
		for i := done - 1; i >= 0; i-- {
			u.runtime[i].undo()
		}
	}
	for _, step := range u.runtime {
		if err := step.do(); err != nil {
			rollback()
			return settingsBadRequest(err)
		}
		done++
	}
	if len(u.values) > 0 {
		if err := h.setSettings(u.values); err != nil {
			rollback()
			return err
		}
	}
	for _, apply := range u.apply {
		apply()
	}
	if len(u.values) > 0 {
		h.broadcast(map[string]any{"type": "settings.update"})
		// A listener rebind or a proxy-auth change moves the exposure state;
		// say so once, and say nothing while the state stays the same.
		h.LogProxyExposure()
	}
	return nil
}

func writeSettingsUpdateErr(w http.ResponseWriter, err error) {
	var bad *settingsUpdateError
	if errors.As(err, &bad) {
		httpErr(w, bad.status, bad.Error())
		return
	}
	httpInternalErr(w, err)
}

func (h *settingsAPI) putSettings(w http.ResponseWriter, r *http.Request) {
	var in settingsPut
	if !decodeLimitedJSON(w, r, maxRequestBody, &in) {
		return
	}
	h.settingsMu.Lock()
	u, err := h.planSettingsUpdate(&in, isAISource(r) || bearerToken(r) != "")
	if err == nil {
		err = h.commitSettingsUpdate(u)
	}
	h.settingsMu.Unlock()
	if err != nil {
		writeSettingsUpdateErr(w, err)
		return
	}
	h.getSettings(w, r)
}

func (h *settingsAPI) getCA(w http.ResponseWriter, r *http.Request) {
	if h.ca == nil {
		httpErr(w, http.StatusNotFound, "no CA")
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="interseptor-ca.crt"`)
	w.Write(h.ca.CertPEM())
}

// ---- UI ----

// serveUI serves the embedded UI: "/" returns the index shell and any other
// path resolves to a static asset under ui/ (app.css, js/*.js). Content types
// are set explicitly — relying on the OS mime registry is unsafe on Windows,
// where ".js" can resolve to text/plain and browsers then refuse to execute the
// ES modules.
//
// The shell links its stylesheets and modules under /_v/<build id>/ (see
// uiVersionPrefix). Those are immutable; the shell itself and every unversioned
// path are revalidated (no-cache + ETag, 304 when unchanged), so an upgrade is
// seen on the next load. Text is gzipped when accepted.
func (h *Hub) serveUI(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	cache := uiCacheRevalidate
	if rest, ok := strings.CutPrefix(name, uiVersionPrefix); ok {
		id, asset, _ := strings.Cut(rest, "/")
		if asset == "" || asset == "index.html" { // the shell lives at "/" only
			http.NotFound(w, r)
			return
		}
		name = asset
		// A tab opened before an upgrade still asks for the previous build's
		// URLs. It gets the current file, but not as the immutable content of a
		// URL that named something else.
		if id == uiBuildID() {
			cache = uiCacheImmutable
		}
	}
	if name == "" {
		name = "index.html"
	}
	if !fs.ValidPath(name) { // rejects "..", absolute, and other unclean paths
		http.NotFound(w, r)
		return
	}
	if name == "index.html" {
		shell := uiShell()
		if shell == nil {
			httpErr(w, http.StatusInternalServerError, "ui missing")
			return
		}
		issueUISessionCookie(w, r) // human-only gate for trust/secret actions
		writeUIAsset(w, r, name, shell, uiCacheRevalidate)
		return
	}
	asset, ok := loadUIAsset(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeUIAsset(w, r, name, asset, cache)
}

// uiContentType maps a UI asset's extension to a Content-Type, independent of any
// OS mime registry (see serveUI).
func uiContentType(name string) string {
	switch {
	case strings.HasSuffix(name, ".html"):
		return "text/html; charset=utf-8"
	case strings.HasSuffix(name, ".js"):
		return "text/javascript; charset=utf-8"
	case strings.HasSuffix(name, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(name, ".svg"):
		return "image/svg+xml"
	case strings.HasSuffix(name, ".webmanifest"):
		return "application/manifest+json"
	default:
		return "application/octet-stream"
	}
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// httpInternalErr logs the real error server-side and returns a scrubbed 500 so
// Go/SQLite internals (e.g. "database is locked") aren't leaked to clients. Use
// for unexpected 5xx; keep httpErr for caller-authored, client-safe messages.
func httpInternalErr(w http.ResponseWriter, err error) {
	log.Printf("control: 500: %v", err)
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
}

// httpNotFoundOrInternal reserves 404 for an absent SQLite row. Operational
// failures are logged and scrubbed instead of masquerading as missing data.
func httpNotFoundOrInternal(w http.ResponseWriter, err error, notFound string) {
	if errors.Is(err, sql.ErrNoRows) {
		httpErr(w, http.StatusNotFound, notFound)
		return
	}
	httpInternalErr(w, err)
}

func httpTextNotFoundOrInternal(w http.ResponseWriter, err error, notFound string) {
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, notFound, http.StatusNotFound)
		return
	}
	log.Printf("control: 500: %v", err)
	http.Error(w, "internal server error", http.StatusInternalServerError)
}

func httpFileNotFoundOrInternal(w http.ResponseWriter, err error, notFound string) {
	if errors.Is(err, fs.ErrNotExist) {
		httpErr(w, http.StatusNotFound, notFound)
		return
	}
	httpInternalErr(w, err)
}

func writeHeaders(b *bytes.Buffer, h map[string][]string, host string) {
	if host != "" && len(h["Host"]) == 0 {
		fmt.Fprintf(b, "Host: %s\r\n", host)
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			fmt.Fprintf(b, "%s: %s\r\n", k, v)
		}
	}
}

func atoiOr(s string, def int) int { return strutil.AtoiOr(s, def) }

func orVal(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func boolToFlag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}
