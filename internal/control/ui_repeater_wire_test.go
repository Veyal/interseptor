package control

import (
	"os/exec"
	"testing"
)

// The Repeater's wire notice is pure logic: what net/http changes about the
// request a tester typed. Its promises are asserted against a raw-socket origin
// in internal/sender/raw_headers_verbatim_test.go and
// internal/control/repeater_raw_test.go, so the model runs under node here.
func TestRepeaterWireModel(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	if out, err := exec.Command("node", "--test", "ui/_js-tests/repeater-wire-model.test.mjs").CombinedOutput(); err != nil {
		t.Fatalf("repeater-wire-model.test.mjs failed:\n%s", out)
	}
}
