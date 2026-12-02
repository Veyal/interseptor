package control

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The macOS app declares LSMinimumSystemVersion 12.0, and the web view on
// macOS 12.0 to 12.2 is older than Safari 15.4, which is where structuredClone
// arrived. A call to it throws there, and in the findings editor that stopped
// target and claim editing. The values cloned in the UI are JSON from the API,
// so a JSON round trip copies them on every supported system.
func TestUIModulesDoNotCallStructuredClone(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("ui", "js", "*.js"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) < 50 {
		t.Fatalf("found %d UI modules, expected the whole ui/js directory", len(paths))
	}
	for _, path := range paths {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if strings.Contains(line, "structuredClone(") {
				t.Errorf("%s:%d calls structuredClone, which the web view on macOS 12.0 does not have", filepath.ToSlash(path), i+1)
			}
		}
	}
}
