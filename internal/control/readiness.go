package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Veyal/interseptor/internal/playbooks"
	"github.com/Veyal/interseptor/internal/store"
)

// readinessCheck is one row in the agent setup checklist.
type readinessCheck struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
	// Addrs names the listeners a check is about (today only proxy_exposure uses
	// it), so the UI can say which address is reachable instead of guessing.
	Addrs []string `json:"addrs,omitempty"`
}

// readinessReport is the structured pre-flight result for MCP and UI.
type readinessReport struct {
	Ready    bool             `json:"ready"`
	Checks   []readinessCheck `json:"checks"`
	Blockers []string         `json:"blockers"`
}

// buildReadiness stays on authzAPI (not metaAPI, despite /api/readiness being a
// general pre-flight endpoint): it calls h.authzIdentities() to populate the
// "auth_identities" checklist row, and authzIdentities is core authz-domain logic
// (also used by getAuthz/authzRun/authzPromoteFromFlow in authz.go) — pulling it
// out onto a neutral receiver would mean either duplicating that logic or adding a
// cross-group call, which is more invasive than the cosmetic grouping fix is worth.
// The route itself is still registered in registerAuthzRoutes for the same reason.
func (h *authzAPI) buildReadiness() readinessReport {
	var rep readinessReport
	add := func(id string, ok bool, detail, fix string) {
		rep.Checks = append(rep.Checks, readinessCheck{ID: id, OK: ok, Detail: detail, Fix: fix})
		if !ok {
			rep.Blockers = append(rep.Blockers, id)
		}
	}

	proxyAddr := h.currentProxyAddr()
	deviceEP := h.resolveDeviceEndpoint()
	proxyDetail := "listening " + proxyAddr
	if deviceEP.Endpoint != "" && deviceEP.Endpoint != proxyAddr {
		proxyDetail += " · device proxy " + deviceEP.Endpoint
	}
	add("proxy", proxyAddr != "", proxyDetail, "start Interseptor or check bind address in Settings")
	// Auth on without a password (a restored backup never carries it) fails
	// closed: every client gets 407 until the password is entered again.
	authOn, _, _ := h.st.GetSetting(proxyAuthEnabledKey)
	authPassword, _, _ := h.st.GetSetting(proxyAuthPasswordKey)
	if authOn == "1" {
		if authPassword == "" {
			add("proxy_auth", false, "proxy authentication is on but has no password (not included in the backup): every client gets 407",
				"re-enter the password in Settings → Proxy authentication")
		}
	}
	// Advisory, not a blocker: a listener beyond loopback with no proxy
	// credential lets anyone who can reach it relay through this machine, but
	// phone testing on a LAN is a legitimate setup, so Ready stays untouched.
	// Appended directly to Checks because add() would also fill Blockers.
	rep.Checks = append(rep.Checks, assessProxyExposure(h.currentProxyAddrs(), proxyAuthEffective(authOn == "1", authPassword)).readinessRow())

	includes := 0
	if rules, err := h.st.ListScopeRules(); err == nil {
		for _, r := range rules {
			if r.Enabled && r.Action == "include" {
				includes++
			}
		}
	}
	if includes > 0 {
		add("scope", true, itoa64(int64(includes))+" include rule(s)", "")
	} else {
		add("scope", false, "no enabled include rules", "scope_from_url to focus on the target")
	}

	flowN, _ := h.st.FlowCount()
	trafficOK := flowN > 0
	add("traffic", trafficOK, h.trafficDetail(flowN), "route the target through the proxy and browse the app")

	capOK, capDetail, capFix := captureCheck(h.st.CaptureStats())
	add("capture", capOK, capDetail, capFix)

	inScopeOK := true
	if includes > 0 {
		inScopeOK = h.hasInScopeTraffic()
		add("in_scope_traffic", inScopeOK, inScopeDetail(inScopeOK), "browse in-scope hosts or relax scope rules")
	}

	// Playbooks nudge: an agent that polls readiness learns the corpus has
	// something for the traffic it already captured, without a second call.
	if segue := h.playbookNudge(); segue != "" {
		add("playbooks", true, segue, "")
	}

	oobOK := h.oobEnabled()
	oobDetail := "enabled"
	oobFix := ""
	if !oobOK {
		oobDetail = "disabled"
		oobFix = "oob_enable or Settings → enable OOB"
	}
	add("oob", oobOK, oobDetail, oobFix)

	ids := h.authzIdentities()
	authN := 0
	for _, id := range ids {
		if identityHasAuth(id) && !id.Broken {
			authN++
		}
	}
	add("auth_identities", authN > 0, itoa64(int64(authN))+" identities", "promote_flow_to_authz or set_authz")

	lm := h.loadLoginMacro()
	loginOK := lm.Enabled && lm.Request != ""
	loginDetail := "not configured"
	if loginOK {
		loginDetail = "configured for " + lm.Target
	}
	add("login_macro", loginOK, loginDetail, "set_login_macro_from_flow or set_login_macro")

	tlsDiag := h.buildTLSDiagnosis("")
	// Only an intercepted HTTPS flow proves the CA/MITM path. HTTP-only traffic
	// is useful evidence that the proxy is reachable, but TLS remains unverified.
	tlsOK := tlsDiag.Verdict == "ok"
	tlsDetail := tlsDiag.Detail
	tlsFix := tlsDiag.Fix
	if tlsDiag.Verdict == "tls_blocked" {
		tlsDetail = fmt.Sprintf("%d TLS rejection(s) — pinning or untrusted CA", tlsDiag.TLSFailureCount)
		if tlsDiag.NewestFailureAge != "" {
			tlsDetail += fmt.Sprintf(" (newest %s ago)", tlsDiag.NewestFailureAge)
		}
	}
	add("tls_intercept", tlsOK, tlsDetail, tlsFix)

	rep.Ready = proxyAddr != "" && trafficOK && inScopeOK && tlsOK
	return rep
}

func (h *authzAPI) getReadiness(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.buildReadiness())
}

func flowCountDetail(n int64) string {
	if n == 0 {
		return "no flows captured"
	}
	return itoa64(n) + " flows captured"
}

// playbookNudge names the playbooks that apply to the newest captured flow.
func (h *Hub) playbookNudge() string {
	flows, err := h.st.QueryFlows(1)
	if err != nil || len(flows) == 0 {
		return ""
	}
	book, err := playbooks.Load(h.ProjectDir)
	if err != nil {
		return ""
	}
	obs := h.observedForFlow(flows[0])
	var ids []string
	for _, p := range book {
		if p.Match(obs) != "" {
			ids = append(ids, p.ID)
		}
	}
	return playbookNudgeText(ids)
}

// playbookNudgeText words the nudge for the matching playbook ids: the count is
// of every match, and the list names at most three of them.
func playbookNudgeText(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	shown := ids
	if len(ids) > 3 {
		shown = append(append([]string(nil), ids[:3]...), "…")
	}
	return itoa64(int64(len(ids))) + " playbook(s) apply to the newest flow (" + strings.Join(shown, ", ") + ") — list_playbooks or match_playbooks"
}

// trafficDetail says when History is empty *because a filter dropped the
// traffic*, not because the app sent nothing: without this, "0 flows" and "the
// proxy forwarded 12 requests your scope filtered" look identical.
func (h *Hub) trafficDetail(n int64) string {
	rep := h.suppressedReport(15 * time.Minute)
	if rep.Total == 0 {
		return flowCountDetail(n)
	}
	top := ""
	if len(rep.Hosts) > 0 {
		top = " — top: " + rep.Hosts[0].Host + " (" + rep.Hosts[0].Reason + ")"
	}
	return flowCountDetail(n) + " · " + itoa64(rep.Total) + " suppressed by filters" + top
}

// captureCheck turns the store's capture counters into the "capture" readiness
// row. Any drop means History is missing traffic that went through the proxy,
// so it is never reported as healthy.
func captureCheck(c store.CaptureStats) (ok bool, detail, fix string) {
	if !c.Lossy() {
		return true, "no captured traffic dropped", ""
	}
	var parts []string
	if c.FlowWritesDropped > 0 {
		parts = append(parts, fmt.Sprintf("%d flow write(s)", c.FlowWritesDropped))
	}
	if c.WSFramesDropped > 0 {
		parts = append(parts, fmt.Sprintf("%d WebSocket frame(s)", c.WSFramesDropped))
	}
	return false, strings.Join(parts, " and ") + " dropped since start: History is incomplete",
		"capture fell behind under load; slow the client or narrow scope, then re-capture what you need as evidence"
}

func inScopeDetail(ok bool) string {
	if ok {
		return "in-scope traffic present"
	}
	return "no in-scope traffic yet"
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func readinessText(rep readinessReport) string {
	summary := "ready"
	if !rep.Ready {
		summary = "not ready"
	}
	raw, _ := json.MarshalIndent(rep, "", "  ")
	return summary + " — structured checklist:\n" + string(raw)
}
