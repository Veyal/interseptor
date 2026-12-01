// Command interseptor runs the Interseptor intercepting proxy: an HTTP/HTTPS
// forward proxy plus a localhost control plane that serves the web UI.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Veyal/interseptor/internal/capture"
	"github.com/Veyal/interseptor/internal/control"
	"github.com/Veyal/interseptor/internal/intercept"
	"github.com/Veyal/interseptor/internal/mcp"
	"github.com/Veyal/interseptor/internal/plugin/annotator"
	"github.com/Veyal/interseptor/internal/proxy"
	"github.com/Veyal/interseptor/internal/scope"
	"github.com/Veyal/interseptor/internal/store"
	"github.com/Veyal/interseptor/internal/tlsca"
	"github.com/Veyal/interseptor/internal/version"
)

const defaultControlAddr = "127.0.0.1:9966"

// isLoopbackBind reports whether an address (host or host:port) names the
// loopback interface: 127.0.0.0/8, ::1 or "localhost". A bare ":port" is NOT
// loopback: net.Listen binds every interface for it. A wholly empty address is
// treated as loopback because every caller replaces it with a loopback default.
func isLoopbackBind(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		if h == "" {
			return false
		}
		host = h
	}
	if host == "" || host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func knownTopLevelCommand(arg string) bool {
	switch arg {
	case "version", "-v", "--version", "update", "stop", "launcher", "vault", "install-chrome", "chrome", "install-desktop", "ability", "abilities", "help", "-h", "--help", "mcp":
		return true
	}
	return false
}

func main() {
	// One-shot migration: if this process is still the pre-rename `interceptor`
	// binary on disk, install as `interseptor` and leave a compatibility shim.
	if _, err := version.MaybeRebrandExecutable(os.Stderr); err != nil {
		// Non-fatal — continue with the current path; update can retry later.
		fmt.Fprintf(os.Stderr, "rebrand note: %v\n", err)
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-v", "--version":
			fmt.Println("interseptor v" + version.String())
			return
		case "update":
			if err := runUpdate(os.Args[2:]); err != nil {
				if errors.Is(err, version.ErrRestartRequired) {
					os.Exit(0)
				}
				fmt.Fprintf(os.Stderr, "update failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "stop":
			if err := runStop(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "stop failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "launcher":
			if err := runLauncher(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "launcher failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "vault":
			if err := runVault(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "vault failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "install-chrome", "chrome":
			subArgs := os.Args[2:]
			if os.Args[1] == "chrome" && len(subArgs) > 0 && subArgs[0] == "install" {
				subArgs = subArgs[1:]
			}
			if err := runInstallChrome(subArgs); err != nil {
				fmt.Fprintf(os.Stderr, "install-chrome failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "install-desktop":
			if err := runInstallDesktop(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "install-desktop failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "ability", "abilities":
			if err := runAbilityCmd(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "ability failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "help", "-h", "--help":
			printUsage()
			return
		case "mcp":
		default:
			if !knownTopLevelCommand(os.Args[1]) && !strings.HasPrefix(os.Args[1], "-") {
				fmt.Fprintf(os.Stderr, "unknown command %q (see `interseptor help`)\n", os.Args[1])
				os.Exit(1)
			}
		}
	}
	// `interseptor mcp` runs a Model Context Protocol server on stdio that drives
	// a separately-running interseptor via its control API. All protocol traffic
	// is on stdout; logs go to stderr so they can't corrupt the JSON-RPC stream.
	if len(os.Args) > 1 && os.Args[1] == "mcp" {
		base := os.Getenv("INTERSEPTOR_CONTROL_URL")
		if base == "" {
			base = "http://" + resolveControlAddr(nil, "")
		}
		srv := mcp.NewProfile(base, mcp.ProfileFromEnv())
		if socket := mcp.ActivitySocketPath(base); socket != "" {
			srv.SetActivityReporter(mcp.ActivitySocketReporter(socket))
		}
		if err := srv.Serve(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	// --project <name|path> (or INTERSEPTOR_PROJECT) skips the startup prompt.
	fs := flag.NewFlagSet("interseptor", flag.ContinueOnError)
	projectFlag := fs.String("project", "", "project name or directory (skips the startup picker)")
	openFlag := fs.Bool("open", false, "open the UI window even when started over SSH")
	headlessFlag := fs.Bool("headless", false, "don't open the UI window on start (also INTERSEPTOR_HEADLESS)")
	controlPortFlag := fs.Int("control-port", 0, "control UI/API TCP port on loopback (default 9966)")
	controlAddrFlag := fs.String("control-addr", "", "control UI/API listen address host:port (overrides --control-port)")
	dataDirFlag := fs.String("data-dir", "", "global data directory (default ~/.interseptor; also INTERSEPTOR_DATA_DIR)")
	proxyPortFlag := fs.Int("proxy-port", 0, "proxy listen TCP port on loopback (default 8080)")
	installChromeFlag := fs.Bool("install-chrome", false, "install Chrome for Testing before starting if missing")
	resumeFallbackFlag := fs.String("resume-fallback", "", "with no --project: open this project when the remembered external folder is unavailable (only \"default\"; also INTERSEPTOR_RESUME_FALLBACK)")
	if err := fs.Parse(normalizeCLIArgs(os.Args[1:])); err != nil {
		return err
	}

	// --data-dir / INTERSEPTOR_DATA_DIR overrides the home-relative default; the
	// legacy ~/.interceptor → ~/.interseptor typo migration only applies to the
	// default location, so it's skipped for a custom data dir.
	globalDir := strings.TrimSpace(*dataDirFlag)
	if globalDir != "" {
		// Lookups that resolve the data dir on their own (managed Chrome for the
		// UI window, PDF export and /api/chrome) must agree with --data-dir.
		_ = os.Setenv("INTERSEPTOR_DATA_DIR", globalDir)
	}
	if globalDir == "" {
		globalDir = strings.TrimSpace(os.Getenv("INTERSEPTOR_DATA_DIR"))
	}
	if globalDir == "" {
		if err := migrateDataDir(home); err != nil {
			return fmt.Errorf("migrate data dir: %w", err)
		}
		globalDir = filepath.Join(home, newDataDirName)
	}

	if *installChromeFlag {
		if err := runInstallChrome([]string{"--data-dir", globalDir}); err != nil {
			log.Printf("install-chrome: %v", err)
		}
	}

	projectArg := *projectFlag
	if projectArg == "" {
		projectArg = os.Getenv("INTERSEPTOR_PROJECT")
	}
	// No terminal prompt: selecting/creating/switching projects all happen in the
	// web UI (top-bar project badge). A plain launch resumes the last project the
	// UI switched to; --project still forces a specific one for scripts/CI.
	resumeFallback, err := resolveResumeFallback(*resumeFallbackFlag, os.Getenv(envResumeFallback))
	if err != nil {
		return err
	}
	sel, err := selectStartupProject(globalDir, projectArg, home, resumeFallback)
	if err != nil {
		return fmt.Errorf("select project: %w", err)
	}
	sel = carryResumeFallback(sel, globalDir, os.Getenv(envResumeFellBack) != "")
	projectName, dir := sel.name, sel.dir
	if sel.notice != "" {
		// The desktop supervisor relays this line to the app; see startupNoticePrefix.
		log.Print(startupNoticePrefix + sel.notice)
		_ = os.Setenv(envResumeFellBack, "1")
	} else {
		_ = os.Unsetenv(envResumeFellBack)
	}

	st, err := store.Open(dir)
	if err != nil {
		return err
	}
	defer st.Close()
	// API keys are global (like the CA) so a remote/Tailscale login survives
	// project switches — each project DB used to have its own empty key table.
	if err := st.AttachGlobalKeys(globalDir); err != nil {
		return fmt.Errorf("global API keys: %w", err)
	}
	// Save only after the project and global keys have opened successfully.
	sel.remember(globalDir, projectArg)

	// Control-plane listen address: CLI → env → persisted setting → default.
	controlCLI := strings.TrimSpace(*controlAddrFlag)
	if controlCLI == "" && *controlPortFlag != 0 {
		var err error
		controlCLI, err = controlAddrFromPort(*controlPortFlag)
		if err != nil {
			return err
		}
	}
	controlAddr := resolveControlAddr(st, controlCLI)

	// The CA is global (lives outside any project) so trusting it once covers
	// every project — switching projects never means re-installing a cert.
	ca, err := tlsca.LoadOrCreate(filepath.Join(globalDir, "ca"))
	if err != nil {
		return fmt.Errorf("certificate authority: %w", err)
	}

	eng := intercept.New()
	if v, ok, _ := st.GetSetting("intercept.filter.enabled"); ok && v == "1" {
		target, _, _ := st.GetSetting("intercept.filter.target")
		pattern, _, _ := st.GetSetting("intercept.filter.pattern")
		if err := eng.SetInterceptFilter(true, target, pattern); err != nil {
			log.Printf("intercept filter (saved) ignored: %v", err)
		}
	}

	// Wiring cycle: the proxy needs the hub (events), the hub needs the proxy
	// manager (rebind), the manager needs the proxy handler. Create the manager
	// first, then the hub, then the proxy handler, then attach it to the manager.
	sc := scope.New() // one shared target-scope matcher: control owns CRUD, the proxy gate reads it
	pm := &proxyManager{}
	cm := &controlManager{}
	hub := control.New(st, eng, ca, pm, sc)
	defer hub.Close()
	hub.ScriptRouter = newScriptRouter() // collection scripts run in the isolated worker
	// Saved-search scripts come from callers that are not trusted: each runs in its own worker.
	hub.SearchScripts = newSearchScripts()
	hub.SetControlRebinder(cm)
	hub.WireIntruderRunSink() // persist finished Intruder runs for evidence renders
	hub.ProjectName = projectName
	hub.ProjectDir = dir
	hub.StartupNotice = sel.notice
	ensureProjectCodecsDir(dir)
	hub.GlobalDir = globalDir
	if err := hub.ConfigureAbilities(globalDir, dir); err != nil {
		log.Printf("abilities init: %v", err)
	}
	recoverSystemProxy(hub) // undo an OS proxy left on by a crashed previous run
	// Switching projects re-execs this binary with --project <target>: a clean
	// fresh start on the new project's store/CA, no mid-session store swapping.
	// The mechanism is platform-specific (syscall.Exec on Unix, spawn-and-exit on
	// Windows, which has no syscall.Exec) — see reexec_unix.go / reexec_windows.go.
	if projectSwitchAllowed() {
		hub.SwitchProject = func(target string) error {
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			return reexecProject(exe, target)
		}
	}
	wireSelfUpdate(hub, restartProjectTarget(globalDir, projectName, dir))
	prx := proxy.New(st, capture.New(st), ca, eng, hub)
	prx.Scope = sc
	// Official example extension (issue #25): opt-in via env, off by default.
	// INTERSEPTOR_EXT_ANNOTATE_HOSTS is a comma list of host substrings; matching
	// flows get tagged (INTERSEPTOR_EXT_ANNOTATE_TAG, default "annotated").
	if hosts := strings.TrimSpace(os.Getenv("INTERSEPTOR_EXT_ANNOTATE_HOSTS")); hosts != "" {
		annotator.Enable(st, annotator.Config{
			HostContains: strings.Split(hosts, ","),
			Tag:          os.Getenv("INTERSEPTOR_EXT_ANNOTATE_TAG"),
		})
	}
	hub.Upstream = prx.SetUpstreamProxy
	hub.SetUpstreamProxyCA = prx.SetUpstreamProxyCA
	if v, ok, _ := st.GetSetting("upstream.proxyCA"); ok {
		value := []byte(strings.TrimSpace(v))
		if err := prx.SetUpstreamProxyCA(value); err != nil {
			log.Printf("upstream proxy CA (saved) ignored: %v", err)
		} else if err := hub.ConfigureSenderUpstreamProxyCA(value); err != nil {
			log.Printf("sender upstream proxy CA (saved) ignored: %v", err)
		}
	}
	if v, ok, _ := st.GetSetting("upstream.proxy"); ok && v != "" {
		if err := prx.SetUpstreamProxy(v); err == nil {
			_ = hub.ConfigureSenderUpstreamProxy(v)
		}
	}
	// Capture policy: persist all traffic, or only in-scope (saves DB space).
	// With no explicit choice, default to dropping out-of-scope bodies whenever an
	// allow-list (include rules) is set — defining a target scope implies the
	// operator does not want full out-of-scope traffic on disk (issue #108). The
	// scope engine already has its persisted rules loaded via control.New.
	hub.SetCaptureScopeOnly = prx.SetCaptureScopeOnly
	hub.SetSuppressedProvider(prx.RecentSuppressed)
	scopeOnlyRaw, scopeOnlySet, _ := st.GetSetting("capture.scopeOnly")
	if control.ResolveCaptureScopeOnly(scopeOnlyRaw, scopeOnlySet, sc.HasIncludes()) {
		prx.SetCaptureScopeOnly(true)
	}
	// Browser background-traffic suppression: on by default; the persisted/API
	// key keeps its original telemetry name for compatibility.
	hub.SetSuppressBrowserTelemetry = prx.SetSuppressBrowserTelemetry
	if v, ok, _ := st.GetSetting("capture.suppressBrowserTelemetry"); !ok || v == "1" {
		prx.SetSuppressBrowserTelemetry(true)
	}
	// Android / GMS / Crashlytics telemetry suppression: on by default.
	hub.SetSuppressAndroidTelemetry = prx.SetSuppressAndroidTelemetry
	if v, ok, _ := st.GetSetting("capture.suppressAndroidTelemetry"); !ok || v == "1" {
		prx.SetSuppressAndroidTelemetry(true)
	}
	// Invisible (transparent) proxy mode: off by default; accept origin-form
	// requests from non-proxy-configured clients (e.g. iptables/pf/DNS redirect).
	hub.SetInvisibleProxy = prx.SetInvisibleProxy
	if v, ok, _ := st.GetSetting("proxy.invisibleProxy"); ok && v == "1" {
		prx.SetInvisibleProxy(true)
	}
	// TLS-bypass list: CONNECTs to these hosts are tunneled raw (no MITM) so a
	// pinned-but-unimportant domain keeps working while others stay intercepted.
	hub.SetTLSBypassHosts = prx.SetTLSBypassHosts
	hub.SetOriginTLSVerify = prx.SetOriginTLSVerify
	hub.SetOriginTLSVerifyBypassHosts = prx.SetOriginTLSVerifyBypassHosts
	hub.SetAutoBypassOnPinFailure = prx.SetAutoBypassOnPinFailure
	prx.OnBypassAdded = hub.NotifyBypassAdded // persist + refresh UI on auto-bypass
	if v, ok, _ := st.GetSetting("proxy.tlsBypassHosts"); ok && v != "" {
		prx.SetTLSBypassHosts(strings.FieldsFunc(v, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }))
	}
	if v, ok, _ := st.GetSetting("proxy.originTLSVerifyBypassHosts"); ok && v != "" {
		prx.SetOriginTLSVerifyBypassHosts(strings.FieldsFunc(v, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }))
	}
	prx.SetOriginTLSVerify(loadOriginTLSVerify(st))
	if v, ok, _ := st.GetSetting("proxy.autoBypassOnPinFailure"); ok && v == "1" {
		prx.SetAutoBypassOnPinFailure(true)
	}
	proxyAuth := &proxy.BasicAuth{}
	hub.SetProxyBasicAuth = proxyAuth.Set
	proxyAuthOn, _, _ := st.GetSetting("proxy.authEnabled")
	proxyAuthUser, _, _ := st.GetSetting("proxy.authUser")
	proxyAuthPassword, _, _ := st.GetSetting("proxy.authPassword")
	proxyAuth.Set(proxyAuthOn == "1", strings.TrimSpace(proxyAuthUser), proxyAuthPassword)
	proxyAuth.SetExempt(st.AllowlistMatch)
	pm.handler = proxyAuth.Handler(prx)
	cm.handler = hub.Handler()
	hub.SyncSelfPorts = func() {
		addrs := pm.Addrs()
		all := append([]string{cm.Addr()}, addrs...)
		prx.SetSelfPorts(selfPorts(all...))
		hub.SetSelfAddr(cm.Addr())
	}

	proxyAddrs := control.LoadProxyAddrs(st)
	if v := os.Getenv("INTERSEPTOR_PROXY_ADDR"); v != "" {
		proxyAddrs = []string{v} // env wins (lets you run a second instance / custom port without the UI)
	}
	if *proxyPortFlag != 0 { // explicit CLI flag wins over env + persisted setting
		addr, err := proxyAddrFromPort(*proxyPortFlag)
		if err != nil {
			return err
		}
		proxyAddrs = []string{addr}
	}
	// Never record traffic aimed at our own listeners, so proxying localhost
	// doesn't fill history with — or feedback-loop on — our own UI/API.
	prx.SetSelfPorts(selfPorts(append([]string{controlAddr}, proxyAddrs...)...))
	if err := startRuntimeListeners(pm, cm, controlAddr, proxyAddrs); err != nil {
		return err
	}
	prx.SetSelfPorts(selfPorts(append([]string{cm.Addr()}, pm.Addrs()...)...))
	hub.SetSelfAddr(cm.Addr())
	// One line when the listeners just started open to the network without a proxy
	// credential (rebinds and credential changes log from the settings commit).
	hub.LogProxyExposure()
	if socket := mcp.ActivitySocketPath("http://" + cm.Addr()); socket != "" {
		if err := hub.StartActivitySocket(socket); err != nil {
			log.Printf("activity socket unavailable: %v", err)
		}
	}
	// Background retention ticker; off by default (no policy set). Start only
	// after both listeners succeed, and join it before closing the store.
	retentionStop := make(chan struct{})
	retentionDone := hub.StartRetentionLoop(retentionStop)

	uiURL := "http://" + cm.Addr()
	log.Printf("Interseptor v%s · project %q: proxy on %s · UI on %s · data %s", version.String(), projectName, pm.Addr(), uiURL, dir)
	// Open the UI as its own app window unless running headless; when no window
	// can be shown, the URL is logged to open in any browser.
	openUIWindow(uiURL, *headlessFlag, *openFlag)

	// Best-effort update check (every run). Non-blocking; silent on failure;
	// opt out with INTERSEPTOR_NO_UPDATE_CHECK. Result is also served at /api/version.
	if os.Getenv("INTERSEPTOR_NO_UPDATE_CHECK") == "" {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			latest, newer, err := version.CheckLatest(ctx)
			if err != nil || latest == "" {
				return
			}
			hub.SetUpdate(latest, newer)
			if newer {
				log.Printf("↑ A new version is available: v%s (you have v%s) — run `interseptor update` or see https://github.com/%s/releases", latest, version.String(), version.Repo)
			}
		}()
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, shutdownSignals(signal.Ignored)...)
	select {
	case sig := <-stop:
		log.Printf("received %v", sig)
	case <-stdinLifeline(os.Getenv, os.Stdin):
		log.Println("supervisor gone (stdin closed)")
	}

	log.Println("shutting down…")
	releaseSystemProxy(hub)
	close(retentionStop)
	<-retentionDone
	shutdownRuntime(5*time.Second, cm, hub, pm)
	return nil
}

// shutdownSignals lists the signals that start a graceful shutdown. SIGHUP is
// what a closed terminal (or a dropped SSH session) sends: left to its default
// action it killed the process without releasing the system proxy, which then
// pointed every app on the machine at a dead port until the next start. It is
// left alone when the process was started with it ignored (nohup, setsid -f):
// Notify would re-enable it and defeat that. On Windows SIGHUP is never
// delivered; a closed console arrives as SIGTERM.
func shutdownSignals(ignored func(os.Signal) bool) []os.Signal {
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !ignored(syscall.SIGHUP) {
		sigs = append(sigs, syscall.SIGHUP)
	}
	return sigs
}

// settingStore is the settings surface loadOriginTLSVerify needs.
type settingStore interface {
	GetSetting(key string) (string, bool, error)
	SetSetting(key, value string) error
}

// loadOriginTLSVerify reads the saved origin-TLS-verification choice and
// persists the explicit "off" default the first time. A failed read is not a
// missing setting: writing the default then would permanently overwrite an
// operator's saved "on" with "off" because of one transient database error.
func loadOriginTLSVerify(st settingStore) bool {
	v, ok, err := st.GetSetting("proxy.originTLSVerify")
	if err != nil {
		log.Printf("origin TLS verification setting unreadable, leaving it untouched (off for this run): %v", err)
		return false
	}
	if !ok || (v != "0" && v != "1") {
		if err := st.SetSetting("proxy.originTLSVerify", "0"); err != nil {
			log.Printf("origin TLS verification default persist failed: %v", err)
		}
		return false
	}
	return v == "1"
}

type runtimeShutdowner interface {
	Shutdown(context.Context)
}

type runtimeCloser interface {
	Close()
}

// streamCloser ends the hub's long-lived streams (the UI's /api/events). An
// open stream is an active connection that http.Server.Shutdown would wait on
// for the whole timeout, which kept a quitting process alive for 5 s.
type streamCloser interface {
	CloseStreams()
}

func shutdownRuntime(timeout time.Duration, control runtimeShutdowner, hub runtimeCloser, proxy runtimeShutdowner) {
	if s, ok := hub.(streamCloser); ok {
		s.CloseStreams()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	for _, shutdowner := range []runtimeShutdowner{control, proxy} {
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			shutdowner.Shutdown(ctx)
		}()
	}
	wg.Wait()
	hub.Close()
}

// controlManager owns the control-plane listener and supports runtime rebinding.
// It implements control.Rebinder.
type controlManager struct {
	handler http.Handler

	mu   sync.Mutex
	addr string
	srv  *http.Server
}

// Listener limits. The control plane serves the public /oob/ catcher, so a
// slow client must not hold a connection open by trickling headers. There is
// deliberately no WriteTimeout/ReadTimeout: SSE streams and large uploads run
// as long as they need.
const (
	controlReadHeaderTimeout = 10 * time.Second
	controlIdleTimeout       = 120 * time.Second
	controlMaxHeaderBytes    = 1 << 20
	proxyReadHeaderTimeout   = 30 * time.Second
	proxyIdleTimeout         = 3 * time.Minute
)

func newControlServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: controlReadHeaderTimeout,
		IdleTimeout:       controlIdleTimeout,
		MaxHeaderBytes:    controlMaxHeaderBytes,
	}
}

// newProxyServer bounds the request-head read and the wait between requests on
// a keep-alive connection. The head deadline is cleared once headers arrive and
// the idle limit applies only while no request is in flight, so bodies, CONNECT
// tunnels (hijacked) and long polls are unaffected. Without IdleTimeout the
// server falls back to ReadTimeout, which is unset: an idle client would hold
// its goroutine and descriptor for the life of the process.
func newProxyServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: proxyReadHeaderTimeout,
		IdleTimeout:       proxyIdleTimeout,
	}
}

func (m *controlManager) serve(ln net.Listener) *http.Server {
	srv := newControlServer(m.handler)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("control serve: %v", err)
		}
	}()
	return srv
}

func (m *controlManager) Start(addr string) error {
	ln, err := listenRetry(addr)
	if err != nil {
		return err
	}
	return m.StartListener(addr, ln)
}

// StartListener brings up the initial control server on an already-owned
// listener. Managed browser audits use this to eliminate free-port races.
func (m *controlManager) StartListener(addr string, ln net.Listener) error {
	if ln == nil {
		return fmt.Errorf("control listener is nil")
	}
	m.mu.Lock()
	m.addr, m.srv = addr, m.serve(ln)
	m.mu.Unlock()
	return nil
}

func (m *controlManager) Rebind(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	newSrv := m.serve(ln)
	m.mu.Lock()
	old := m.srv
	m.addr, m.srv = addr, newSrv
	m.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = old.Shutdown(ctx)
	}()
	log.Printf("control UI rebound to %s", addr)
	return nil
}

func (m *controlManager) Addr() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.addr
}

func (m *controlManager) Shutdown(ctx context.Context) {
	m.mu.Lock()
	srv := m.srv
	m.mu.Unlock()
	if srv != nil {
		_ = srv.Shutdown(ctx)
	}
}

// proxyManager owns one or more proxy listeners and supports runtime rebinding: it opens
// new listeners before tearing down old ones, so a failed rebind leaves the running
// proxy untouched. It implements control.Rebinder and control.MultiProxyRebinder.
type proxyManager struct {
	handler  http.Handler
	listenFn func(string) (net.Listener, error)

	mu    sync.Mutex
	addrs []string
	srvs  []*http.Server
}

func (m *proxyManager) serve(ln net.Listener) *http.Server {
	srv := newProxyServer(m.handler)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("proxy serve: %v", err)
		}
	}()
	return srv
}

func (m *proxyManager) listenAll(addrs []string) ([]net.Listener, error) {
	lns := make([]net.Listener, 0, len(addrs))
	listen := listenRetry
	if m.listenFn != nil {
		listen = m.listenFn
	}
	for _, addr := range addrs {
		ln, err := listen(addr)
		if err != nil {
			for _, open := range lns {
				_ = open.Close()
			}
			return nil, err
		}
		lns = append(lns, ln)
	}
	return lns, nil
}

// StartAddrs brings up the initial proxy listeners.
func (m *proxyManager) StartAddrs(addrs []string) error {
	if len(addrs) == 0 {
		addrs = []string{"127.0.0.1:8080"}
	}
	lns, err := m.listenAll(addrs)
	if err != nil {
		return err
	}
	if err := m.StartListeners(addrs, lns); err != nil {
		for _, listener := range lns {
			_ = listener.Close()
		}
		return err
	}
	return nil
}

// StartListeners brings up the initial proxy servers on already-owned
// listeners. Managed browser audits keep duplicate descriptors open in their
// parent process so these ports cannot be replaced if the child exits.
func (m *proxyManager) StartListeners(addrs []string, lns []net.Listener) error {
	if len(addrs) == 0 || len(addrs) != len(lns) {
		return fmt.Errorf("proxy listener/address count mismatch")
	}
	for _, listener := range lns {
		if listener == nil {
			return fmt.Errorf("proxy listener is nil")
		}
	}
	srvs := make([]*http.Server, len(lns))
	for i, ln := range lns {
		srvs[i] = m.serve(ln)
	}
	m.mu.Lock()
	m.addrs, m.srvs = append([]string(nil), addrs...), srvs
	m.mu.Unlock()
	return nil
}

// Start brings up a single proxy listener (backward compatible).
func (m *proxyManager) Start(addr string) error {
	return m.StartAddrs([]string{addr})
}

// Rebind opens a listener on addr and, only if that succeeds, swaps it in and
// gracefully drains the old one. Returns the bind error otherwise (old kept).
func (m *proxyManager) Rebind(addr string) error {
	return m.RebindAddrs([]string{addr})
}

// RebindAddrs reconciles the live proxy listeners to the desired address set:
// listeners already bound to a still-desired address are kept as-is, only newly
// added addresses are bound, and dropped addresses are drained. This is what lets
// a user add a second listener (e.g. :8083 alongside :8080) without the rebind
// re-binding — and failing on — the port the running listener still holds.
func (m *proxyManager) RebindAddrs(addrs []string) error {
	desired := dedupeAddrs(addrs)
	if len(desired) == 0 {
		return fmt.Errorf("at least one proxy listen address required")
	}

	m.mu.Lock()
	cur := make(map[string]*http.Server, len(m.addrs))
	for i, a := range m.addrs {
		cur[a] = m.srvs[i]
	}
	m.mu.Unlock()

	// Only bind addresses not already served (open-before-close). listenAll closes
	// anything it opened if one fails, so a bad new address leaves the live set intact.
	var toAdd []string
	for _, a := range desired {
		if _, ok := cur[a]; !ok {
			toAdd = append(toAdd, a)
		}
	}
	lns, err := m.listenAll(toAdd)
	if err != nil {
		return err
	}
	added := make(map[string]*http.Server, len(lns))
	for i, ln := range lns {
		added[toAdd[i]] = m.serve(ln)
	}

	// Build the new ordered listener set: keep existing servers for retained
	// addresses, slot in the freshly bound ones.
	newSrvs := make([]*http.Server, len(desired))
	for i, a := range desired {
		if s, ok := cur[a]; ok {
			newSrvs[i] = s
		} else {
			newSrvs[i] = added[a]
		}
	}
	// Anything currently bound but no longer desired gets drained.
	var toClose []*http.Server
	keep := make(map[string]struct{}, len(desired))
	for _, a := range desired {
		keep[a] = struct{}{}
	}
	for a, s := range cur {
		if _, ok := keep[a]; !ok {
			toClose = append(toClose, s)
		}
	}

	m.mu.Lock()
	m.addrs, m.srvs = desired, newSrvs
	m.mu.Unlock()

	if len(toClose) > 0 {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for _, srv := range toClose {
				if srv != nil {
					_ = srv.Shutdown(ctx)
				}
			}
		}()
	}
	log.Printf("proxy listeners: %s", strings.Join(desired, ", "))
	return nil
}

// dedupeAddrs trims blanks and removes duplicate addresses, preserving order.
func dedupeAddrs(addrs []string) []string {
	seen := make(map[string]struct{}, len(addrs))
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	return out
}

// Addr reports the current proxy bind address(es), comma-joined when multiple.
func (m *proxyManager) Addr() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.addrs) == 0 {
		return ""
	}
	if len(m.addrs) == 1 {
		return m.addrs[0]
	}
	return strings.Join(m.addrs, ", ")
}

// Addrs reports all active proxy listen addresses.
func (m *proxyManager) Addrs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.addrs))
	copy(out, m.addrs)
	return out
}

// Shutdown gracefully stops all proxy listeners.
func (m *proxyManager) Shutdown(ctx context.Context) {
	m.mu.Lock()
	srvs := m.srvs
	m.mu.Unlock()
	for _, srv := range srvs {
		if srv != nil {
			_ = srv.Shutdown(ctx)
		}
	}
}

// listenRetry binds addr, retrying briefly when the port is still held by a
// just-exited predecessor. On a Windows project switch the new process is
// spawned by the old one and must wait for it to release the listeners; the old
// process sets INTERSEPTOR_REEXEC so only that handoff pays the retry cost — a
// normal start still fails fast when the port is genuinely taken by something
// else (so the operator gets an immediate, clear "address in use").
func listenRetry(addr string) (net.Listener, error) {
	attempts := 1
	if os.Getenv("INTERSEPTOR_REEXEC") != "" {
		attempts = 60 // ~9s at 150ms — covers the predecessor's shutdown
	}
	var err error
	for i := 0; i < attempts; i++ {
		var ln net.Listener
		if ln, err = net.Listen("tcp", addr); err == nil {
			return ln, nil
		}
		if i < attempts-1 {
			time.Sleep(150 * time.Millisecond)
		}
	}
	return nil, err
}

// selfPorts extracts the TCP ports from host:port listener addresses, skipping
// any that don't parse. Used to keep our own traffic out of captured history.
func selfPorts(addrs ...string) []int {
	var ports []int
	for _, a := range addrs {
		if _, p, err := net.SplitHostPort(a); err == nil {
			if n, e := strconv.Atoi(p); e == nil {
				ports = append(ports, n)
			}
		}
	}
	return ports
}

// ensureProjectCodecsDir creates the per-project Starlark codecs directory
// readable only by the owner.
func ensureProjectCodecsDir(dir string) {
	_ = os.MkdirAll(filepath.Join(dir, "codecs"), 0o700)
}
