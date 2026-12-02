package control

import (
	"regexp"
	"strings"
	"testing"
)

func TestUIUXAuditRegressions(t *testing.T) {
	t.Run("flow drawer bottom layout keeps header and tabs non-shrinking", func(t *testing.T) {
		css := readUIAsset(t, "flow.css")
		for _, sel := range []string{
			".flow-drawer-head",
			".flow-drawer-status",
			".flow-drawer-linked",
			".flow-drawer-tabs",
			".flow-drawer-foot",
		} {
			idx := strings.Index(css, sel+"{")
			if idx < 0 {
				t.Fatalf("flow.css missing rule for %s", sel)
			}
			lineEnd := strings.IndexByte(css[idx:], '\n')
			if lineEnd < 0 {
				lineEnd = len(css) - idx
			}
			rule := css[idx : idx+lineEnd]
			if !strings.Contains(rule, "flex:none") && !strings.Contains(rule, "flex:0 0") {
				t.Errorf("%s rule %q must include flex:none so bottom-layout drawer never collapses tabs/headers to 0px", sel, rule)
			}
		}
	})

	t.Run("repeater options popover inputs and mobile button stay styled and labeled", func(t *testing.T) {
		css := readUIAsset(t, "app.css")
		if !regexp.MustCompile(`\.rep-options-popover input:not\(\[type=checkbox\]\),\.rep-options-popover select\{[^}]*border:`).MatchString(css) {
			t.Error("app.css .rep-options-popover input/select must have explicit border/background styling")
		}
		if strings.Contains(css, "#repOptionsBtn span:not(.rep-option-badges){display:none}") {
			t.Error("app.css must not hide #repOptionsBtn label at <=480px leaving a blank icon button")
		}
	})

	t.Run("websocket replay input has explicit field styling", func(t *testing.T) {
		proxyJS := readUIAsset(t, "js/proxy.js")
		appCSS := readUIAsset(t, "app.css")
		hasBtnField := strings.Contains(proxyJS, `class="btn btn-field ws-replay-input"`)
		hasCSSChrome := regexp.MustCompile(`\.ws-replay-input\{[^}]*border:`).MatchString(appCSS)
		if !hasBtnField && !hasCSSChrome {
			t.Error("#wsMsg / .ws-replay-input must use .btn-field or explicit border/background styling")
		}
	})

	t.Run("mobile more sheet opens at full detent and flight bar stays legible", func(t *testing.T) {
		dockJS := readUIAsset(t, "js/dock.js")
		if !regexp.MustCompile(`openSheet\(\{[^}]*id:\s*'moreSheet'[^}]*detent:\s*'full'`).MatchString(dockJS) {
			t.Error("dock.js openMore must open #moreSheet at detent:'full' so Density buttons are not clipped on 390x844")
		}
		shellCSS := readUIAsset(t, "shell.css")
		if !strings.Contains(shellCSS, "#mobileProjectChip") {
			t.Error("shell.css must bound #mobileProjectChip width on small screens so #cmdkBtn does not collapse")
		}
	})

	t.Run("split-pane toolbars and settings panels remain readable", func(t *testing.T) {
		appCSS := readUIAsset(t, "app.css")
		if regexp.MustCompile(`\.icpt-bar\{[^}]*flex-wrap:nowrap`).MatchString(appCSS) {
			t.Error("app.css .icpt-bar should wrap instead of clipping filter inputs inside narrow split panes")
		}
		settingsCSS := readUIAsset(t, "settings.css")
		if !strings.Contains(settingsCSS, `.settings-wrap.split[data-mode="stack"]`) {
			t.Error("settings.css must style stacked .settings-wrap containers even when viewport >= 720px (e.g. split canvas)")
		}
		deskSettings := readUIAsset(t, "css/desktop/panel-settings.css")
		if !strings.Contains(deskSettings, `.settings-wrap.split[data-mode="stack"]`) {
			t.Error("css/desktop/panel-settings.css must unlock .settings-nav 100% width when stacked in split canvas")
		}
		deskTools := readUIAsset(t, "css/desktop/panel-tools.css")
		if !regexp.MustCompile(`\.intr-results>\.pane-head\{[^}]*flex-wrap:wrap`).MatchString(deskTools) {
			t.Error("css/desktop/panel-tools.css .intr-results>.pane-head must allow flex-wrap:wrap so actions never clip in split panes")
		}
		deskIcpt := readUIAsset(t, "css/desktop/panel-intercept.css")
		if !strings.Contains(deskIcpt, ".icpt-bar{flex-wrap:wrap") {
			t.Error("css/desktop/panel-intercept.css .icpt-bar must wrap so regex filter does not clip in split panes")
		}
	})

	t.Run("modal code tokens wrap without overflowing confirm dialogs", func(t *testing.T) {
		surfCSS := readUIAsset(t, "surfaces.css")
		if !strings.Contains(surfCSS, ".modal-plain-body code") {
			t.Error("surfaces.css must constrain .modal-plain-body code with overflow-wrap/word-break so SHA-256 hashes do not overflow")
		}
	})

	t.Run("report heading focus ring fits text width", func(t *testing.T) {
		css := readUIAsset(t, "report.css")
		if regexp.MustCompile(`\.rp-head h2\{[^}]*flex:1 1 auto`).MatchString(css) {
			t.Error("report.css .rp-head h2 must not use flex:1 1 auto which stretches focus outlines across blank space")
		}
	})

	t.Run("checklist assigns unique heading IDs per mount", func(t *testing.T) {
		js := readUIAsset(t, "js/checklist.js")
		if strings.Contains(js, `'checklistTitle'`) {
			t.Error("checklist.js must generate unique heading IDs per mount rather than duplicating id='checklistTitle'")
		}
	})

	t.Run("connection popover renders non-blank idle state", func(t *testing.T) {
		appJS := readUIAsset(t, "js/app.js")
		if strings.Contains(appJS, `if(!capLast){ s.textContent=''; return; }`) {
			t.Error("app.js renderCapStat() must show an idle status label when !capLast")
		}
	})

	t.Run("findings attach dismisses pending progress toast", func(t *testing.T) {
		src := readUIAsset(t, "js/findings.js")
		if strings.Contains(src, "\n  toast('attaching '+ids.length") {
			t.Error("findings.js attachFlowsToFinding should capture and dismiss the progress toast before showing the final toast")
		}
	})

	t.Run("abilities empty state renders a single unified empty state", func(t *testing.T) {
		abJS := readUIAsset(t, "js/abilities.js")
		abCSS := readUIAsset(t, "css/abilities.css")
		if !strings.Contains(abJS, "ab-workspace-empty") && !strings.Contains(abCSS, "is-empty") {
			t.Error("abilities.js/abilities.css must collapse into a single empty workspace state when zero abilities exist")
		}
	})

	t.Run("map root host node separates circle marker from host label", func(t *testing.T) {
		mapJS := readUIAsset(t, "js/map.js")
		if strings.Contains(mapJS, `<text class="g-host" x="${x+10}"`) {
			t.Error("map.js gNode should give host text at least x+14 offset so the r=6 dot does not touch the host label")
		}
	})

	t.Run("stale removed scanner shortcut fallback text is gone", func(t *testing.T) {
		html := readUIAsset(t, "index.html")
		if strings.Contains(html, "s Scanner") {
			t.Error("index.html shortcut sheet fallback still references removed s Scanner")
		}
	})
}
