package control

import (
	"io/fs"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// WP12 (UI overhaul): Settings, the engagement sheet, the setup wizard and the
// first-run checklist. Pure logic runs under node (ui/_js-tests); everything
// DOM-shaped is asserted statically against the embedded assets.

var wp12Modules = []string{
	"js/settings-model.js", "js/checklist-model.js", "js/settings-appearance.js", "js/settings-health.js",
	"js/settings-confirm.js", "js/checklist.js", "js/engagement.js",
}

var settingsSections = []string{"proxy", "tls", "devices", "scope", "oob", "session", "payloads", "project", "api", "appearance"}

func TestUISettingsPureLogicUnderNode(t *testing.T) {
	node := requireNode(t)
	cmd := exec.Command(node, "--test", "_js-tests/settings-model.test.mjs", "_js-tests/checklist-model.test.mjs")
	cmd.Dir = "ui"
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node --test failed: %v\n%s", err, out)
	}
}

func TestUISettingsPureModulesStayDOMFree(t *testing.T) {
	for _, name := range []string{"js/settings-model.js", "js/checklist-model.js"} {
		src := executableJS(readUIAsset(t, name))
		if regexp.MustCompile(`(?m)^import `).MatchString(src) {
			t.Errorf("%s imports a module; keep it loadable under node", name)
		}
		if regexp.MustCompile(`\b(document|window)\.`).MatchString(src) {
			t.Errorf("%s touches the DOM", name)
		}
	}
}

func TestUISettingsModulesResolveTheirImports(t *testing.T) {
	imp := regexp.MustCompile(`(?:import|from)\s*\(?\s*'\./([a-z-]+\.js)'`)
	for _, name := range append([]string{"js/settings.js", "js/setup.js", "js/apipanel.js"}, wp12Modules...) {
		for _, m := range imp.FindAllStringSubmatch(readUIAsset(t, name), -1) {
			if _, err := fs.Stat(uiFS, "ui/js/"+m[1]); err != nil {
				t.Errorf("%s imports ./%s which is not embedded", name, m[1])
			}
		}
	}
}

func TestUISettingsNewModulesWriteNoInlineStyleOrHTMLStrings(t *testing.T) {
	for _, name := range wp12Modules {
		src := executableJS(readUIAsset(t, name))
		if strings.Contains(src, `style="`) || strings.Contains(src, "style='") || strings.Contains(src, "cssText") || regexp.MustCompile(`\.style\.[a-zA-Z]+\s*=`).MatchString(src) {
			t.Errorf("%s writes inline styles; use classes and the hidden attribute", name)
		}
		if regexp.MustCompile(`\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML`).MatchString(src) {
			t.Errorf("%s assigns HTML strings; build nodes with textContent", name)
		}
	}
}

func TestUISettingsKeepsSectionIdsAndNavLinks(t *testing.T) {
	index := readUIAsset(t, "index.html")
	requireUIContains(t, index, `id="setNav"`, `id="setSearch"`, `id="setNavEmpty"`)
	for _, sec := range settingsSections {
		if !regexp.MustCompile(`<section class="set-sec" data-sec="` + sec + `"`).MatchString(index) {
			t.Errorf("Settings section %q is missing", sec)
		}
		if !regexp.MustCompile(`<button[^>]*data-sec="` + sec + `"`).MatchString(index) {
			t.Errorf("#setNav has no button for %q", sec)
		}
	}
}

func TestUISettingsAppearanceSection(t *testing.T) {
	index := readUIAsset(t, "index.html")
	for _, id := range []string{"themeSeg", "densitySeg", "singleKeySwitch", "hintsSwitch", "hexViewSwitch", "jsonViewSwitch", "paramsViewSwitch", "quickDecodeSwitch"} {
		if !strings.Contains(index, `id="`+id+`"`) {
			t.Errorf("Appearance control #%s missing", id)
		}
	}
	for _, c := range []string{"system", "dark", "light", "hc"} {
		if !strings.Contains(index, `data-theme-choice="`+c+`"`) {
			t.Errorf("theme choice %s missing", c)
		}
	}
	for _, c := range []string{"compact", "default", "comfortable"} {
		if !strings.Contains(index, `data-density-choice="`+c+`"`) {
			t.Errorf("density choice %s missing", c)
		}
	}
	src := executableJS(readUIAsset(t, "js/settings-appearance.js"))
	requireUIContains(t, src, "setDensity(", "setSingleKeyShortcuts(", "SINGLE_KEY_EVENT", "readSingleKeyPref(", "themeStoragePlan(", "writeHintsPref(",
		"INSPECTOR_VIEW_SWITCHES", "readHexViewPref", "writeHexViewPref", "'hexviewchange'",
		"readJsonViewPref", "writeJsonViewPref", "readParamsViewPref", "writeParamsViewPref", "'inspectorviewchange'",
		"readQuickDecodePref", "writeQuickDecodePref", "'quickdecodechange'",
		"prefers-color-scheme", "aria-pressed", "data-hints", "'densitychange'")
}

// The Settings switch "Single-key shortcuts" must gate the legacy plain-letter
// handlers in app.js too (g-chords, r, i, c, a, x, /, ?, j/k), not only the
// keys.js registry, or turning it off changes nothing (WCAG 2.1.4).
func TestUISettingsSingleKeySwitchGatesLegacyShortcuts(t *testing.T) {
	app := executableJS(readUIAsset(t, "js/app.js"))
	requireUIContains(t, app, "import { readSingleKeyPref, isShortcutTypingTarget } from './keys.js'")
	requireUIRegex(t, app, `function isPlainShortcut\([^\n]*readSingleKeyPref\(\)`)
	requireUIRegex(t, app, `function isHelpShortcut\(e\)\{[^}]*readSingleKeyPref\(\)`)
	requireUIRegex(t, app, `e\.key==='j'\|\|e\.key==='k'\)&&!readSingleKeyPref\(\)`)
	appearance := executableJS(readUIAsset(t, "js/settings-appearance.js"))
	if strings.Contains(appearance, "writeSingleKeyPref(") {
		t.Error("settings-appearance.js must toggle through setSingleKeyShortcuts so keyboard.js state and the sheet checkbox stay in sync")
	}
}

func TestUISettingsEngagementUsesOneRenderer(t *testing.T) {
	index := readUIAsset(t, "index.html")
	if !strings.Contains(index, `id="briefFormMount"`) {
		t.Fatal("Settings must mount the engagement brief through #briefFormMount")
	}
	if strings.Contains(index, `<textarea id="brief-`) {
		t.Error("the brief textareas must come from the single renderer, not static markup")
	}
	src := executableJS(readUIAsset(t, "js/engagement.js"))
	requireUIContains(t, src, "renderBriefForm(", "createAutosave(", "openSheet(", "'engagementSheet'", "registerHook('openEngagementSheet'",
		"aria-describedby", "'briefSaveBtn'", "'briefVersion'", "validateTargetLines(", "saveStatusText(", "'ctxScope'", "openAuthz")
	if n := strings.Count(src, "function renderBriefForm("); n != 1 {
		t.Errorf("renderBriefForm defined %d times, want one shared renderer", n)
	}
	for _, f := range []string{"scope", "authorisation", "conductRules", "rateLimits", "doNotTouch", "credentialPolicy"} {
		if !strings.Contains(src, "'"+f+"'") {
			t.Errorf("brief field %s missing from the renderer", f)
		}
	}
	css := readUIAsset(t, "settings.css")
	requireUIContains(t, css, ".brief-form", ".field-error")
}

func TestUISettingsHealthChipsPairIconAndText(t *testing.T) {
	src := executableJS(readUIAsset(t, "js/settings-health.js"))
	requireUIContains(t, src, "sectionHealth(", "'/api/readiness'", "status-done", "alert", "status-todo", "projectState.subscribe(", "settings-health")
	css := readUIAsset(t, "settings.css")
	requireUIContains(t, css, ".settings-health", `[data-state="warn"]`)
}

func TestUISettingsSearchHighlightsAndAnnouncesCount(t *testing.T) {
	src := executableJS(readUIAsset(t, "js/settings.js"))
	requireUIContains(t, src, "matchSections(", "searchSummary(", "highlightRanges(")
	index := readUIAsset(t, "index.html")
	if !regexp.MustCompile(`id="setNavEmpty"[^>]*role="status"`).MatchString(index) && !regexp.MustCompile(`role="status"[^>]*id="setNavEmpty"`).MatchString(index) {
		t.Error("#setNavEmpty must be a polite status region so the match count is announced")
	}
}

func TestUISettingsPhoneUsesPushedPages(t *testing.T) {
	src := executableJS(readUIAsset(t, "js/settings.js"))
	requireUIContains(t, src, "createSplitPane(", "stackBelow:720", "showDetail(", "scopeKey:projectStorageKey")
	css := readUIAsset(t, "settings.css")
	requireUIContains(t, css, "@media (max-width:720px)", ".settings-wrap.split")
	// The grouped list is the only phone section navigation (no picker).
	requireUIContains(t, css, ".settings-wrap.split .settings-nav-group:not([hidden]){display:flex}")
}

func TestUISettingsDestructiveActionsNeedTypedConfirm(t *testing.T) {
	settings := executableJS(readUIAsset(t, "js/settings.js"))
	for _, id := range []string{"Delete selected hosts", "Keep only selected", "Purge by pattern"} {
		at := strings.Index(settings, "confirmTyped(uiConfirm,'"+id+"'")
		if at < 0 {
			t.Errorf("%q must use confirmTyped", id)
		}
	}
	confirm := executableJS(readUIAsset(t, "js/settings-confirm.js"))
	requireUIContains(t, confirm, "typedConfirmMatches(", "confirmOk", "disabled", "aria-describedby", "export function confirmTyped(")
	if got := strings.Count(settings, "registerProjectSwitchGuard("); got != 1 {
		t.Errorf("registerProjectSwitchGuard registrations changed: %d, want the single existing one", got)
	}
}

func TestUISetupHasFinalTargetAndScopeStep(t *testing.T) {
	src := executableJS(readUIAsset(t, "js/setup.js"))
	requireUIContains(t, src, "const LAST = 4", "Set target and enable scope", "setupTargetInput", "'/api/engagement-brief'")
}

func TestUIChecklistIsDerivedNeverTicked(t *testing.T) {
	src := executableJS(readUIAsset(t, "js/checklist.js"))
	requireUIContains(t, src, "export function mountChecklist(", "deriveChecklist(", "'progress'", "projectStorageKey(", "registerHook('mountChecklist'",
		"projectState.subscribe(", "'/api/readiness'", "Do it", "aria-live")
	if strings.Contains(src, `type="checkbox"`) || strings.Contains(src, "'checkbox'") {
		t.Error("checklist steps must be derived from state, not manual checkboxes")
	}
}

func TestUISettingsStylesheetContract(t *testing.T) {
	css := readUIAsset(t, "settings.css")
	requireUIContains(t, css, ":focus-visible", "@media (pointer:coarse)", "min-height:44px", ".checklist", ".settings-appearance")
	if m := regexp.MustCompile(`min-width:\s*(\d+)px`).FindAllStringSubmatch(css, -1); m != nil {
		for _, x := range m {
			if px, _ := strconv.Atoi(x[1]); px > 375 {
				t.Errorf("settings.css sets min-width %spx; nothing may be wider than the 375px floor", x[1])
			}
		}
	}
}

func TestUIEngagementSheetIsRegisteredAsModal(t *testing.T) {
	core := readUIAsset(t, "js/core.js")
	if !strings.Contains(core, "'engagementSheet'") {
		t.Error("engagementSheet must stay in MODAL_IDS so shortcut gating and the focus trap see it")
	}
}

// The checklist module is optional and registers its hook after settings.js
// loads; reading the hook once at load left Settings > Project & data without
// the Get started card.
func TestUISettingsChecklistWaitsForOptionalModuleHook(t *testing.T) {
	settings := executableJS(readUIAsset(t, "js/settings.js"))
	requireUIContains(t, settings, "onHook('mountChecklist'")
	if strings.Contains(settings, "getHook('mountChecklist')") {
		t.Error("settings.js must not read the optional mountChecklist hook once at load")
	}
	core := executableJS(readUIAsset(t, "js/core.js"))
	requireUIContains(t, core, "export function onHook(", "hookWaiters")
}

// A project switched from another client re-execs the server; the stream's next
// hello must notice the project changed and reload like the local switch does.
func TestUIStreamHelloReloadsWhenProjectChanged(t *testing.T) {
	app := executableJS(readUIAsset(t, "js/app.js"))
	requireUIContains(t, app, "checkProjectIdentityAfterHello()", "'/api/project?_t='", "location.reload()")
}
