package control

import (
	"strings"
	"testing"
)

// Phone-width workspaces must keep primary controls visible without relying on
// an undiscoverable horizontal swipe. Desktop keeps the compact, single-row
// toolbars; only the established narrow breakpoint wraps these two dense panels.
func TestUINarrowProxyAndMapToolbarsKeepControlsVisible(t *testing.T) {
	css := readUIAsset(t, "app.css")
	narrow := strings.Index(css, "@media (max-width:480px){")
	if narrow < 0 {
		t.Fatal("phone viewport media rule not found")
	}
	block := css[narrow:]
	for _, contract := range []string{
		// first-of-type: each panel opens with a visually hidden h2 (app.js).
		"#panel-proxy>.toolbar:first-of-type",
		"#panel-proxy>div.toolbar-secondary",
		"#panel-map>.toolbar",
		"flex-wrap:wrap",
		"overflow-x:visible",
		"#mapViewSeg{flex:1 1 100%",
	} {
		if !strings.Contains(block, contract) {
			t.Errorf("phone toolbar contract missing %q", contract)
		}
	}
}

// Scanner's desktop master/detail split becomes unusably narrow on a phone.
// Stack it at the same breakpoint as the other dense workspaces so both the
// issue list and evidence detail retain a readable width.
func TestUINarrowScannerStacksMasterDetail(t *testing.T) {
	css := readUIAsset(t, "app.css")
	narrow := strings.Index(css, "@media (max-width:720px){")
	if narrow < 0 {
		t.Fatal("narrow viewport media rule not found")
	}
	block := css[narrow:]
	for _, contract := range []string{
		".scan-passive-view{flex-direction:column",
		".scan-passive-view .scan-list{width:100%",
		".scan-detail-pane{min-height:0",
	} {
		if !strings.Contains(block, contract) {
			t.Errorf("narrow Scanner contract missing %q", contract)
		}
	}
}

// Intruder payload editors are generated dynamically, so their accessible name
// cannot be supplied by index.html. Keep the runtime naming contract explicit.
func TestUIIntruderPayloadEditorsHaveAccessibleNames(t *testing.T) {
	tools := readUIAsset(t, "js/tools.js")
	for _, contract := range []string{
		"ta.setAttribute('aria-label'",
		"Payload list for all injection positions",
		"Payload list for injection position",
	} {
		if !strings.Contains(tools, contract) {
			t.Errorf("Intruder payload editor accessibility contract missing %q", contract)
		}
	}
}

func TestUIResponsiveTabletRepeaterRailHeightAndPhoneInspector(t *testing.T) {
	css := readUIAsset(t, "app.css")
	tablet := strings.Index(css, "@media (max-width:1100px){")
	if tablet < 0 {
		t.Fatal("tablet 1100px media rule not found")
	}
	endTablet := strings.Index(css[tablet:], "\n}\n")
	tabletBlock := css[tablet : tablet+endTablet]
	for _, want := range []string{
		".rep-line{display:grid;grid-template-columns:auto minmax(0,1fr) auto;overflow:visible}",
		"#repSend{grid-column:3;grid-row:1}",
		"#repSend .kbd{display:none}",
	} {
		if !strings.Contains(tabletBlock, want) {
			t.Errorf("@media (max-width:1100px) missing %q so tablet Repeater wraps without clipping Send", want)
		}
	}

	shortH := strings.Index(css, "@media (max-height:820px){")
	if shortH < 0 {
		t.Fatal("app.css missing @media (max-height:820px) rule to fit all 13 rail tabs at 768px height")
	}
	if !strings.Contains(css[shortH:], ".tab{min-height:30px") {
		t.Error("@media (max-height:820px) must tighten .tab min-height so Settings fits at 768px height")
	}

	index := readUIAsset(t, "index.html")
	requireUIContains(t, index, `id="inspectMobileBar"`, `data-inspect-side="req"`, `data-inspect-side="res"`, `id="inspectMobileClose"`, `inspect-pane-req`, `inspect-pane-res`)

	proxyCSS := readUIAsset(t, "panel-proxy.css")
	requireUIContains(t, proxyCSS, `.inspect-mobile-bar{display:none}`, `#inspect[data-mobile-side="req"]>.inspect-pane-res,#inspect[data-mobile-side="res"]>.inspect-pane-req{display:none}`)

	proxyJS := executableJS(readUIAsset(t, "js/proxy.js"))
	requireUIContains(t, proxyJS, "#inspectMobileBar", "#inspectMobileClose", "closeInspector()")
}
