package control

import (
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Veyal/interseptor/internal/intercept"
	"github.com/Veyal/interseptor/internal/store"
)

// The decision table. Every listener set is described by the addresses in force
// (as persisted/served by /api/settings) and whether proxy authentication is
// actually on. The expected Open/Addrs pairs are the security contract: a
// loopback-only listener, or any listener with proxy authentication switched
// on, never counts as open; a wildcard, bare-port, LAN IP or hostname bind always does.
func TestAssessProxyExposureDecisionTable(t *testing.T) {
	cases := []struct {
		name      string
		addrs     []string
		authOn    bool
		wantOpen  bool
		wantAddrs []string
	}{
		{name: "ipv4 loopback", addrs: []string{"127.0.0.1:8080"}},
		{name: "ipv6 loopback", addrs: []string{"[::1]:8080"}},
		{name: "localhost name", addrs: []string{"localhost:8080"}},
		{name: "127/8 is loopback too", addrs: []string{"127.10.0.2:8080"}},
		{name: "any interface ipv4", addrs: []string{"0.0.0.0:8080"}, wantOpen: true, wantAddrs: []string{"0.0.0.0:8080"}},
		{name: "any interface ipv6", addrs: []string{"[::]:8080"}, wantOpen: true, wantAddrs: []string{"[::]:8080"}},
		// net.Listen("tcp", ":8080") binds every interface: an empty host is not
		// loopback, however the CLI's isLoopbackBind comments it.
		{name: "bare port", addrs: []string{":8080"}, wantOpen: true, wantAddrs: []string{":8080"}},
		{name: "lan ip", addrs: []string{"192.168.1.10:8080"}, wantOpen: true, wantAddrs: []string{"192.168.1.10:8080"}},
		{name: "hostname", addrs: []string{"workstation.local:8080"}, wantOpen: true, wantAddrs: []string{"workstation.local:8080"}},
		{
			name:      "mixed keeps only the open listeners",
			addrs:     []string{"127.0.0.1:8080", "0.0.0.0:8080", "[::1]:9090"},
			wantOpen:  true,
			wantAddrs: []string{"0.0.0.0:8080"},
		},
		{name: "several open listeners are all named", addrs: []string{"0.0.0.0:8080", "192.168.1.10:9090"}, wantOpen: true, wantAddrs: []string{"0.0.0.0:8080", "192.168.1.10:9090"}},
		{name: "auth on closes a wildcard bind", addrs: []string{"0.0.0.0:8080"}, authOn: true},
		{name: "auth on closes a lan bind", addrs: []string{"192.168.1.10:8080"}, authOn: true},
		{name: "no listener", addrs: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := assessProxyExposure(tc.addrs, tc.authOn)
			if got.Open != tc.wantOpen {
				t.Fatalf("Open(%v, auth=%v) = %v, want %v (detail %q)", tc.addrs, tc.authOn, got.Open, tc.wantOpen, got.Detail)
			}
			if !slices.Equal(got.Addrs, tc.wantAddrs) {
				t.Fatalf("Addrs(%v) = %v, want %v", tc.addrs, got.Addrs, tc.wantAddrs)
			}
		})
	}
}

func TestProxyExposureTexts(t *testing.T) {
	open := assessProxyExposure([]string{"0.0.0.0:8080"}, false)
	wantDetail := "proxy listens on 0.0.0.0:8080 without authentication: anyone who can reach it can send requests through this machine, including to services on its localhost"
	if open.Detail != wantDetail {
		t.Errorf("Detail = %q, want %q", open.Detail, wantDetail)
	}
	wantFix := "turn on proxy authentication in Settings → Proxy authentication, or bind the listener to 127.0.0.1"
	if open.Fix != wantFix {
		t.Errorf("Fix = %q, want %q", open.Fix, wantFix)
	}

	multi := assessProxyExposure([]string{"0.0.0.0:8080", "127.0.0.1:9090", "192.168.1.10:9090"}, false)
	if !strings.Contains(multi.Detail, "0.0.0.0:8080, 192.168.1.10:9090 without authentication") {
		t.Errorf("multiple listeners must be named in the detail, got %q", multi.Detail)
	}

	// A closed listener still says why it is closed, so the readiness row is
	// readable instead of blank.
	loopback := assessProxyExposure([]string{"127.0.0.1:8080"}, false)
	if loopback.Open || loopback.Fix != "" {
		t.Fatalf("loopback verdict = %+v", loopback)
	}
	if loopback.Detail != "proxy listens on 127.0.0.1:8080" {
		t.Errorf("loopback detail = %q", loopback.Detail)
	}
	authed := assessProxyExposure([]string{"0.0.0.0:8080"}, true)
	if authed.Open || !strings.Contains(authed.Detail, "with authentication") {
		t.Errorf("authenticated wildcard verdict = %+v", authed)
	}
	if none := assessProxyExposure(nil, false); none.Open || none.Detail != "proxy is not listening" {
		t.Errorf("empty listener verdict = %+v", none)
	}
}

// The exposure verdict follows the authentication switch, not the saved
// password. With the switch on and no password (a restored backup never carries
// it) the listener answers 407 to every client (proxy.BasicAuth fails closed),
// so nobody can relay through it: saying "anyone can send requests through this
// machine" would be false. That state is reported by the proxy_auth check.
func TestProxyExposureFollowsTheAuthSwitch(t *testing.T) {
	if x := assessProxyExposure([]string{"0.0.0.0:8080"}, true); x.Open {
		t.Errorf("auth switched on must close the verdict, got %+v", x)
	}
	if x := assessProxyExposure([]string{"0.0.0.0:8080"}, false); !x.Open {
		t.Errorf("auth switched off on a wildcard bind must be open, got %+v", x)
	}
}

// The log line is the readiness detail sentence, prefixed once, and empty when
// there is nothing to warn about.
func TestProxyExposureLogLine(t *testing.T) {
	open := assessProxyExposure([]string{"0.0.0.0:8080"}, false)
	line := proxyExposureLogLine(open)
	if line != "WARNING: "+open.Detail {
		t.Fatalf("log line = %q", line)
	}
	if strings.Contains(line, "\n") {
		t.Error("the log line must stay on one line")
	}
	if got := proxyExposureLogLine(assessProxyExposure([]string{"127.0.0.1:8080"}, false)); got != "" {
		t.Errorf("loopback log line = %q, want empty", got)
	}
	if got := proxyExposureLogLine(assessProxyExposure([]string{"0.0.0.0:8080"}, true)); got != "" {
		t.Errorf("authenticated log line = %q, want empty", got)
	}
}

// readinessCheck carries the open listeners so the UI can name the address that
// is reachable; an OK check carries none.
func TestProxyExposureReadinessCheck(t *testing.T) {
	open := assessProxyExposure([]string{"0.0.0.0:8080"}, false).readinessRow()
	if open.ID != "proxy_exposure" || open.OK {
		t.Fatalf("check = %+v", open)
	}
	if !slices.Equal(open.Addrs, []string{"0.0.0.0:8080"}) {
		t.Errorf("check addrs = %v", open.Addrs)
	}
	closed := assessProxyExposure([]string{"127.0.0.1:8080"}, false).readinessRow()
	if !closed.OK || len(closed.Addrs) != 0 || closed.Fix != "" {
		t.Errorf("closed check = %+v", closed)
	}
}

// proxyExposureLine reads the live hub state: listeners from the rebinder and
// the credential from the store, never from a caller-supplied snapshot.
func TestHubProxyExposureLineFollowsLiveState(t *testing.T) {
	h, st, _ := newHub(t)
	h.rebind = &exposureRebinder{addrs: []string{"0.0.0.0:8080"}}
	if got := h.proxyExposureLine(); got == "" {
		t.Fatal("a wildcard listener without auth must produce a warning line")
	}
	if err := st.SetSetting(proxyAuthEnabledKey, "1"); err != nil {
		t.Fatal(err)
	}
	if got := h.proxyExposureLine(); got != "" {
		t.Fatalf("auth on without a password challenges every client, so nothing is relayed; still warns: %q", got)
	}
	if err := st.SetSetting(proxyAuthPasswordKey, "pw"); err != nil {
		t.Fatal(err)
	}
	if got := h.proxyExposureLine(); got != "" {
		t.Fatalf("authenticated listener still warns: %q", got)
	}
	h.rebind = &exposureRebinder{addrs: []string{"127.0.0.1:8080"}}
	if err := st.SetSetting(proxyAuthEnabledKey, "0"); err != nil {
		t.Fatal(err)
	}
	if got := h.proxyExposureLine(); got != "" {
		t.Fatalf("loopback listener warns: %q", got)
	}
}

// exposureRebinder stands in for the live proxyManager: it reports addresses
// without binding anything, so no test opens a non-loopback socket.
type exposureRebinder struct{ addrs []string }

func (r *exposureRebinder) Rebind(addr string) error { r.addrs = []string{addr}; return nil }

func (r *exposureRebinder) RebindAddrs(addrs []string) error {
	r.addrs = append([]string(nil), addrs...)
	return nil
}

func (r *exposureRebinder) Addr() string { return strings.Join(r.addrs, ", ") }

func (r *exposureRebinder) Addrs() []string { return append([]string(nil), r.addrs...) }

// readinessFor fetches /api/readiness through the real handler and decodes it.
func readinessFor(t *testing.T, url string) readinessReport {
	t.Helper()
	resp, err := http.Get(url + "/api/readiness")
	if err != nil {
		t.Fatalf("GET /api/readiness: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/readiness: status %d", resp.StatusCode)
	}
	var rep readinessReport
	if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
		t.Fatalf("decode readiness: %v", err)
	}
	return rep
}

func readinessCheckByID(t *testing.T, rep readinessReport, id string) readinessCheck {
	t.Helper()
	for _, c := range rep.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("readiness is missing the %q check: %+v", id, rep.Checks)
	return readinessCheck{}
}

// readyHub builds a hub whose report is Ready: a proxy listener, in-scope HTTPS
// traffic and no TLS rejection. Only the listener address changes per case, so a
// change in Ready can only come from the exposure check.
func readyHub(t *testing.T) *Hub {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	h := New(st, intercept.New(), nil, nil, nil)
	t.Cleanup(h.Close)
	if _, err := st.CreateScopeRule(&store.ScopeRule{Enabled: true, Action: "include", Host: "example.com"}); err != nil {
		t.Fatalf("CreateScopeRule: %v", err)
	}
	h.refreshScope()
	if _, err := st.InsertFlow(&store.Flow{Method: "GET", Scheme: "https", Host: "example.com", Port: 443, Path: "/", Status: 200}); err != nil {
		t.Fatalf("InsertFlow: %v", err)
	}
	return h
}

// The open-proxy row is advisory: it reports the exposure but never decides
// readiness and never fills the blocker list, because LAN phone testing is a
// legitimate setup.
func TestReadinessProxyExposureIsAdvisory(t *testing.T) {
	h := readyHub(t)
	h.rebind = &exposureRebinder{addrs: []string{"127.0.0.1:8080"}}
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()

	loopback := readinessFor(t, ts.URL)
	if !loopback.Ready {
		t.Fatalf("test setup: report is not ready on loopback: %+v", loopback)
	}
	if c := readinessCheckByID(t, loopback, "proxy_exposure"); !c.OK || c.Detail != "proxy listens on 127.0.0.1:8080" || len(c.Addrs) != 0 {
		t.Fatalf("loopback proxy_exposure = %+v", c)
	}

	h.rebind = &exposureRebinder{addrs: []string{"0.0.0.0:8080"}}
	open := readinessFor(t, ts.URL)
	c := readinessCheckByID(t, open, "proxy_exposure")
	if c.OK {
		t.Fatal("0.0.0.0 without auth reported as ok")
	}
	wantDetail := "proxy listens on 0.0.0.0:8080 without authentication: anyone who can reach it can send requests through this machine, including to services on its localhost"
	if c.Detail != wantDetail {
		t.Errorf("detail = %q, want %q", c.Detail, wantDetail)
	}
	if c.Fix != "turn on proxy authentication in Settings → Proxy authentication, or bind the listener to 127.0.0.1" {
		t.Errorf("fix = %q", c.Fix)
	}
	if !slices.Equal(c.Addrs, []string{"0.0.0.0:8080"}) {
		t.Errorf("addrs = %v", c.Addrs)
	}
	if !open.Ready {
		t.Error("an advisory exposure check must not clear Ready")
	}
	if slices.Contains(open.Blockers, "proxy_exposure") {
		t.Fatalf("proxy_exposure must not be a blocker: %v", open.Blockers)
	}

	// Proxy authentication protects every listener, so the same wildcard bind is
	// no longer a finding. Before the password is saved the listener refuses
	// every client: proxy_auth reports that, and proxy_exposure must not claim
	// that anyone can relay.
	if err := h.st.SetSetting(proxyAuthEnabledKey, "1"); err != nil {
		t.Fatal(err)
	}
	noPassword := readinessFor(t, ts.URL)
	if c := readinessCheckByID(t, noPassword, "proxy_exposure"); !c.OK || len(c.Addrs) != 0 {
		t.Fatalf("auth on without a password: proxy_exposure = %+v, want ok (the listener answers 407 to everyone)", c)
	}
	if c := readinessCheckByID(t, noPassword, "proxy_auth"); c.OK {
		t.Fatalf("auth on without a password: proxy_auth = %+v, want failed", c)
	}
	if err := h.st.SetSetting(proxyAuthPasswordKey, "pw"); err != nil {
		t.Fatal(err)
	}
	authed := readinessFor(t, ts.URL)
	if c := readinessCheckByID(t, authed, "proxy_exposure"); !c.OK || len(c.Addrs) != 0 {
		t.Fatalf("authenticated wildcard proxy_exposure = %+v", c)
	}
	if !authed.Ready {
		t.Error("added authentication must not clear Ready by itself")
	}
}

// The readiness JSON carries the open listeners, which is how the UI names the
// address without repeating the decision in JavaScript.
func TestReadinessProxyExposureCarriesAddrsInJSON(t *testing.T) {
	h := readyHub(t)
	h.rebind = &exposureRebinder{addrs: []string{"127.0.0.1:8080", "192.168.1.10:8080"}}
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/api/readiness")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	raw := readAll(resp.Body)
	if !strings.Contains(raw, `"id": "proxy_exposure"`) && !strings.Contains(raw, `"id":"proxy_exposure"`) {
		t.Fatalf("readiness JSON is missing proxy_exposure: %s", raw)
	}
	if !strings.Contains(raw, `"addrs"`) || !strings.Contains(raw, `192.168.1.10:8080`) {
		t.Fatalf("readiness JSON is missing the open listener: %s", raw)
	}
	var rep readinessReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if slices.Contains(rep.Blockers, "proxy_exposure") {
		t.Fatalf("proxy_exposure leaked into blockers: %v", rep.Blockers)
	}
}

// A listener rebind through PUT /api/settings logs the warning once; a save that
// leaves the exposure state alone does not repeat it, and closing then reopening
// it logs again.
func TestSettingsCommitLogsOpenProxyOnce(t *testing.T) {
	h, _, _ := newHub(t)
	h.rebind = &exposureRebinder{addrs: []string{"127.0.0.1:8080"}}
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()

	var buf strings.Builder
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	warnings := func() int { return strings.Count(buf.String(), "WARNING: proxy listens on") }

	put := func(body string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, ts.URL+"/api/settings", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("PUT %s: %v", body, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PUT %s: status %d, body %s", body, resp.StatusCode, readAll(resp.Body))
		}
	}

	put(`{"proxyAddr":"0.0.0.0:8080"}`)
	if warnings() != 1 {
		t.Fatalf("rebinding to a wildcard logged %d warnings, want 1: %q", warnings(), buf.String())
	}
	if !strings.Contains(buf.String(), "WARNING: proxy listens on 0.0.0.0:8080 without authentication: anyone who can reach it can send requests through this machine") {
		t.Fatalf("warning line = %q", buf.String())
	}
	put(`{"oobEnabled":true}`) // unrelated save, same exposure
	if warnings() != 1 {
		t.Fatalf("an unrelated save repeated the warning: %q", buf.String())
	}
	put(`{"proxyAuthEnabled":true,"proxyAuthUser":"qa","proxyAuthPassword":"pw"}`)
	if warnings() != 1 {
		t.Fatalf("closing the proxy logged a warning: %q", buf.String())
	}
	put(`{"proxyAuthEnabled":false,"proxyAuthUser":"","proxyAuthPassword":""}`)
	if warnings() != 2 {
		t.Fatalf("reopening the proxy logged %d warnings, want 2: %q", warnings(), buf.String())
	}
}
