package control

import (
	"os/exec"
	"regexp"
	"testing"
)

func TestUIQuickDecodePureLogicUnderNode(t *testing.T) {
	node := requireNode(t)
	cmd := exec.Command(node, "--test", "_js-tests/quick-decode-model.test.mjs", "_js-tests/quick-decode.test.mjs")
	cmd.Dir = "ui"
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("quick-decode node tests failed: %v\n%s", err, out)
	}
}

func TestUIQuickDecodeModelStaysDOMFree(t *testing.T) {
	src := executableJS(readUIAsset(t, "js/quick-decode-model.js"))
	if regexp.MustCompile(`(?m)^import `).MatchString(src) {
		t.Error("quick-decode-model.js must have no static imports so it runs standalone under node")
	}
	if regexp.MustCompile(`\b(document|window)\b`).MatchString(src) {
		t.Error("quick-decode-model.js must remain DOM-free")
	}
}

func TestUIQuickDecodeNoUnsafeHTMLOrInlineDesignStyles(t *testing.T) {
	src := executableJS(readUIAsset(t, "js/quick-decode.js"))
	if regexp.MustCompile(`\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML`).MatchString(src) {
		t.Error("quick-decode.js must build nodes via textContent/DOM APIs, never HTML strings")
	}
	requireUIContains(t, src,
		"from './quick-decode-model.js'",
		"from './surface-position.js'",
		"from './decoder.js'",
		"placeFloatingSurface(",
		"openDecoder(",
		"copyText(",
		"'#inspect'",
		"'#flowDrawer'",
		"'#panel-repeater'",
		"'#panel-intercept'",
		"dispatchEvent(new Event('input'",
	)
}

func TestUIQuickDecodeSettingsAndBootWiring(t *testing.T) {
	index := readUIAsset(t, "index.html")
	requireUIContains(t, index,
		`id="quickDecodeSwitch"`,
		`aria-pressed="true"`,
		"Inline quick-decode on selection",
	)
	model := executableJS(readUIAsset(t, "js/settings-model.js"))
	requireUIContains(t, model,
		"export const QUICK_DECODE_PREF = 'interseptor.quickDecode'",
		"export function readQuickDecodePref(",
		"export function writeQuickDecodePref(",
	)
	appearance := executableJS(readUIAsset(t, "js/settings-appearance.js"))
	requireUIContains(t, appearance,
		"quickDecodeSwitch",
		"readQuickDecodePref",
		"writeQuickDecodePref",
		"'quickdecodechange'",
	)
	app := executableJS(readUIAsset(t, "js/app.js"))
	requireUIContains(t, app,
		"from './quick-decode.js'",
		"initQuickDecode()",
	)
	surfaces := readUIAsset(t, "surfaces.css")
	requireUIContains(t, surfaces,
		".qd-pop",
		".qd-kind",
		".qd-preview",
		".qd-actions",
		".qd-warn",
	)
}
