package renderbrowser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Veyal/interseptor/internal/pdfexport"
)

const (
	// maxBrowserLog bounds how much of the browser's own log is quoted in an
	// error. A browser's stderr is chatty and may mention the profile path; a
	// bounded tail is enough to explain a failed launch.
	maxBrowserLog = 2 << 10
	// stopGrace bounds how long teardown waits for the browser to die after the
	// process group is signalled.
	stopGrace = 2 * time.Second
)

// browserProcess is one launched browser. stop terminates the browser and every
// process it started, is safe to call more than once, and closes the log file.
// done is closed once the browser's own process has ended; waitErr is whatever
// cmd.Wait returned.
type browserProcess struct {
	done    chan struct{}
	stop    func()
	mu      sync.Mutex
	waitErr error
}

// Exited reports that the browser's own process ended.
func (p *browserProcess) Exited() <-chan struct{} { return p.done }

// ExitError is the error from the browser process, or nil if it exited cleanly.
func (p *browserProcess) ExitError() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.waitErr
}

// Stop terminates the browser tree. Safe to call more than once.
func (p *browserProcess) Stop() {
	if p == nil || p.stop == nil {
		return
	}
	p.stop()
}

// launchFunc starts a browser with its stdout and stderr appended to logPath.
type launchFunc func(ctx context.Context, bin string, args []string, logPath string) (*browserProcess, error)

// launchBrowser starts the browser for real.
//
// The browser's output goes to a FILE, never a pipe: Chrome's auto-updater and
// crash reporter inherit the parent's pipes and outlive the browser, so a pipe
// would keep a reader waiting forever (pdfexport documents the same trap). The
// process is put in its own group so the whole tree — renderer, GPU, network
// service — can be killed together, because Chrome does not exit on its own
// after a headless render.
func launchBrowser(ctx context.Context, bin string, args []string, logPath string) (*browserProcess, error) {
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = log
	cmd.Stderr = log
	isolateProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		log.Close()
		return nil, err
	}
	proc := &browserProcess{done: make(chan struct{})}
	go func() {
		waitErr := cmd.Wait()
		proc.mu.Lock()
		proc.waitErr = waitErr
		proc.mu.Unlock()
		close(proc.done)
	}()
	var once sync.Once
	proc.stop = func() {
		once.Do(func() {
			terminateProcessGroup(cmd)
			select {
			case <-proc.done:
			case <-time.After(stopGrace):
				// The browser is wedged and the process group signal already
				// went out; do not hold the caller hostage.
			}
			_ = log.Close()
		})
	}
	return proc, nil
}

// chromeArgs builds the command line for one render.
//
// The debugging port is bound on loopback only (Chrome's default when the flag
// names a port) and the profile lives inside the same temp dir, so a render
// never touches the operator's own browser profile, open tabs or bookmarks.
// Background services are switched off: rendering captured evidence must not
// phone home, check for updates or file a crash report.
//
// # Network containment
//
// Fetch.enable only pauses HTTP requests. A page can also open a WebSocket,
// preconnect a socket, resolve a hostname or send WebRTC STUN traffic, and none
// of those are Fetch requests: a browser launched without the flags below and the
// seeded WebRTC preference lets them go out. The dead-proxy policy is what makes
// the containment claim true.
//
//   - --proxy-server points at a dead loopback port. The URL loader, WebSockets
//     and preconnects all resolve through the HTTP proxy and nothing listens
//     there. Requests answered by Fetch.fulfillRequest never reach the network
//     stack, so serving the stored response still works.
//   - --proxy-bypass-list=<-loopback> removes Chrome's implicit loopback bypass,
//     so ws://127.0.0.1:port and loopback fetches also go to the dead proxy
//     instead of connecting to local services (a flow served from a loopback
//     origin is same-network for the Local Network Access check, so without the
//     negation a captured loopback flow could still reach local services).
//   - WebRTC is contained by the profile preference webrtc.ip_handling_policy
//     (writeWebRTCPreference), not only by the switch: Chrome 152+ removed
//     --force-webrtc-ip-handling-policy from the binary, so current builds ignore
//     it and still send STUN (verified on Chrome 158 with a local UDP trap). The
//     preference is the same setting the chrome://settings/webrtc control
//     writes; the switch is kept for builds old enough to honor it.
//   - --host-resolver-rules=MAP * ~NOTFOUND kills hostname DNS.
//   - --disable-breakpad and --disable-crash-reporter stop crash reporting.
//
// The DevTools connection is unaffected: it is a direct socket from this Go
// process to 127.0.0.1:<port>, not browser traffic.
func chromeArgs(o Options, dir string, port int) []string {
	args := []string{
		"--headless=new",
		fmt.Sprintf("--remote-debugging-port=%d", port),
		"--user-data-dir=" + filepath.Join(dir, "profile"),
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-gpu",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
		"--disable-breakpad",
		"--disable-crash-reporter",
		"--mute-audio",
		"--hide-scrollbars",
		"--proxy-server=http://127.0.0.1:1",
		"--proxy-bypass-list=<-loopback>",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--host-resolver-rules=MAP * ~NOTFOUND",
		fmt.Sprintf("--window-size=%d,%d", o.ViewportWidth, o.ViewportHeight),
	}
	// The sandbox is a real boundary around a process that renders captured
	// evidence, so it stays on unless an operator opts out for an environment
	// where it cannot start (a root container, typically) — same env var as
	// pdfexport.
	if boolEnv(os.Getenv(pdfexport.EnvNoSandbox)) {
		args = append(args, "--no-sandbox")
	}
	return append(args, "about:blank")
}

// webRTCIPHandlingPolicyPref is the profile preference Chrome reads for the
// "Protect your IP address during WebRTC connections" setting. Seeding it before
// the first launch is the only route that works on current Chrome: the
// --force-webrtc-ip-handling-policy switch it used to honor was removed from the
// binary (Chrome 158 has neither the switch string nor any effect from it).
const webRTCIPHandlingPolicyPref = `{
  "webrtc": {
    "ip_handling_policy": "disable_non_proxied_udp"
  }
}
`

// prepareProfile seeds the throwaway profile with the preferences a contained
// render needs. Chrome merges them with its own defaults on first run.
func prepareProfile(dir string) error {
	profileDefault := filepath.Join(dir, "profile", "Default")
	if err := os.MkdirAll(profileDefault, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(profileDefault, "Preferences"), []byte(webRTCIPHandlingPolicyPref), 0o600)
}

// freeLoopbackPort reserves a port for Chrome's DevTools endpoint. The listener
// is closed again because Chrome has to bind the port itself; the gap is a
// loopback port reservation on a machine that runs one render at a time.
func freeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("find a loopback port: %w", err)
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("find a loopback port: unexpected address type")
	}
	return addr.Port, nil
}

// devtoolsHTTPClient talks to the browser's HTTP endpoint. It never uses a
// proxy: the endpoint is on loopback and an operator's HTTP proxy must not be
// asked to reach it.
var devtoolsHTTPClient = &http.Client{
	Timeout: 3 * time.Second,
	Transport: &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
	},
}

// devtoolsRequest is the subset of GET /json/version this package needs.
type devtoolsRequest struct {
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

// awaitDevtools polls the browser's /json/version until it answers, the browser
// exits, or the deadline passes.
func awaitDevtools(ctx context.Context, port int, proc *browserProcess) (string, error) {
	pollCtx, cancel := context.WithTimeout(ctx, devtoolsDeadline)
	defer cancel()

	endpoint := fmt.Sprintf("http://127.0.0.1:%d/json/version", port)
	var lastErr error
	for {
		wsURL, err := fetchWebSocketURL(pollCtx, endpoint)
		if err == nil {
			return wsURL, nil
		}
		lastErr = err
		select {
		case <-pollCtx.Done():
			if ctx.Err() != nil {
				return "", fmt.Errorf("browser did not expose its DevTools endpoint on 127.0.0.1:%d: %w", port, ctx.Err())
			}
			return "", fmt.Errorf("browser did not expose its DevTools endpoint on 127.0.0.1:%d within %s: %w",
				port, devtoolsDeadline, lastErr)
		case <-proc.Exited():
			if exitErr := proc.ExitError(); exitErr != nil {
				return "", fmt.Errorf("browser exited before its DevTools endpoint came up: %w", exitErr)
			}
			return "", errors.New("browser exited before its DevTools endpoint came up")
		case <-time.After(devtoolsPoll):
		}
	}
}

// fetchWebSocketURL asks the browser for its browser-level WebSocket URL.
func fetchWebSocketURL(ctx context.Context, endpoint string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	resp, err := devtoolsHTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: HTTP %d", endpoint, resp.StatusCode)
	}
	var v devtoolsRequest
	if err := json.Unmarshal(body, &v); err != nil {
		return "", fmt.Errorf("GET %s: decode version: %w", endpoint, err)
	}
	if v.WebSocketDebuggerURL == "" {
		return "", fmt.Errorf("GET %s: no webSocketDebuggerUrl", endpoint)
	}
	return v.WebSocketDebuggerURL, nil
}

// logTail returns the bounded tail of the browser log, formatted for appending
// to an error message.
func logTail(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return ""
	}
	if len(s) > maxBrowserLog {
		s = s[len(s)-maxBrowserLog:]
	}
	return ": " + s
}

// boolEnv reads a boolean-ish environment value.
func boolEnv(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
