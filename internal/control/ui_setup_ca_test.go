package control

import (
	"os/exec"
	"strings"
	"testing"
)

// The setup wizard's CA step decides what to show (waiting, plain HTTP only,
// certificate rejected, decrypted, check failed) in a pure module, and polls
// through a watcher whose timers are injected. Both run under node.
func TestUISetupCAPureLogicUnderNode(t *testing.T) {
	node := requireNode(t)
	cmd := exec.Command(node, "--test", "_js-tests/setup-ca-model.test.mjs", "_js-tests/setup-ca-watch.test.mjs",
		"_js-tests/setup-model.test.mjs", "_js-tests/setup-model-qa.test.mjs")
	cmd.Dir = "ui"
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("setup wizard node tests failed: %v\n%s", err, out)
	}
}

// Verify setup.js replaces the manual CA checkbox with the live check panel,
// curl proof line, non-blocking skip button, honest outcome summary, and
// watcher cleanup on navigation/close.
func TestUISetupCACheckPanelWiring(t *testing.T) {
	src := executableJS(readUIAsset(t, "js/setup.js"))
	if strings.Contains(src, "setupTrusted") {
		t.Fatal("setup.js still contains the manual #setupTrusted checkbox")
	}
	requireUIContains(t, src,
		"setup-ca-model.js",
		"setup-ca-watch.js",
		`id="setupCaCheckPanel"`,
		`id="setupCaCurlBox"`,
		`id="setupCaSkip"`,
		"caCurlLines(",
		"createCaWatcher(",
		"caOutcomeSummary(",
		"stopCaWatcher()",
		"setupCaWatcher.start()",
	)
}
