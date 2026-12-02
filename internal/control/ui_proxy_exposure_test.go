package control

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// The open-proxy warning: the verdict model runs under node, the DOM-shaped
// wrapper and the three places that show it are pinned against the embedded
// assets the browser actually gets.

func TestUIProxyExposureModelUnderNode(t *testing.T) {
	node := requireNode(t)
	cmd := exec.Command(node, "--test", "_js-tests/proxy-exposure-model.test.mjs")
	cmd.Dir = "ui"
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("_js-tests/proxy-exposure-model.test.mjs failed: %v\n%s", err, out)
	}
}

func TestUIProxyExposureMarkupPlaces(t *testing.T) {
	index := readUIAsset(t, "index.html")

	// Inline note under the listener list: empty on purpose, filled from the
	// server verdict, and announced politely rather than as an alert.
	at := strings.Index(index, `<div id="proxyListenersList"></div>`)
	if at < 0 {
		t.Fatal("index.html lost #proxyListenersList")
	}
	after := index[at:]
	warnAt := strings.Index(after, `id="proxyExposureWarning"`)
	if warnAt < 0 || warnAt > 400 {
		t.Fatalf("#proxyExposureWarning must follow the listener list, got %q", after[:min(400, len(after))])
	}
	if !regexp.MustCompile(`<p class="hint u-mt-2" id="proxyExposureWarning" role="status" hidden></p>`).MatchString(after) {
		t.Error("#proxyExposureWarning must be an empty polite status paragraph so it holds no stale text and is announced when it appears")
	}

	// The Connection popover names the state in words beside the listener
	// address, with the readiness detail exposed as text (not only as a title).
	pop := index[strings.Index(index, `id="connPop"`):strings.Index(index, `id="themeToggle"`)]
	row := pop[strings.Index(pop, `id="proxyAddr"`):]
	if end := strings.Index(row, "\n"); end > 0 {
		row = row[:end]
	}
	requireUIContains(t, row, `id="proxyExposureRow"`, `>open to the network<`, `id="proxyExposureRowDetail"`, `href="#i-alert"`)
}

func TestUIProxyExposureWiring(t *testing.T) {
	settings := executableJS(readUIAsset(t, "js/settings.js"))
	requireUIContains(t, settings,
		"import { refreshProxyExposure } from './proxy-exposure.js'",
		"import { refreshSectionHealth } from './settings-health.js'",
		"void refreshProxyExposure();",
		"void refreshSectionHealth({force:true});",
	)
	// The refresh sits in the applied-settings path, after the listener list and
	// the popover address are repainted from the server's answer.
	load := settings[strings.Index(settings, "export async function loadSettings("):]
	load = load[:strings.Index(load, "export function applyOobDisabledUI(")]
	if strings.Index(load, "$('#proxyAddr').textContent=s.proxyAddr;") > strings.Index(load, "void refreshProxyExposure();") {
		t.Error("settings refreshed before the listener address was repainted")
	}

	health := executableJS(readUIAsset(t, "js/settings-health.js"))
	requireUIContains(t, health, "export async function refreshSectionHealth({ force = false } = {})", "if (force) lastFetch = 0;")

	conn := executableJS(readUIAsset(t, "js/connection.js"))
	requireUIContains(t, conn, "export function setProxyExposure(model)", "row.hidden = !open", "row.title = detail", "detailText.textContent = detail")

	view := executableJS(readUIAsset(t, "js/proxy-exposure.js"))
	requireUIContains(t, view,
		"import { api } from './core.js'",
		"export function paintProxyExposure(model)",
		"export async function refreshProxyExposure()",
		"'/api/readiness'",
		"proxyExposureWarningText(model.addrs)",
		"'Set up proxy authentication'",
		"'proxyAuthToggle'",
		"scrollIntoView({ block: 'center' })",
		"focus({ preventScroll: true })",
		"'#i-alert'",
	)
	// The note is text and a button, never a colour-only or blocking surface.
	for _, forbidden := range []string{"innerHTML", "style.", "alert(", "confirm(", "openModal"} {
		if strings.Contains(view, forbidden) {
			t.Errorf("proxy-exposure.js uses %q; the warning must stay inline, text-first and non-blocking", forbidden)
		}
	}
}
