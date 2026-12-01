package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeToolCountPage writes body to rel under root, creating parents.
func writeToolCountPage(t *testing.T, root, rel, body string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The count the site states must come from the registry, not from memory.
func TestToolCountMismatchFails(t *testing.T) {
	want := registryToolCount()
	if want < 100 {
		t.Fatalf("registry tool count = %d, expected a three-digit count", want)
	}
	root := t.TempDir()
	writeToolCountPage(t, root, "website/pages/index.html", fmt.Sprintf("<p>%d tools in the binary</p>\n", want-1))
	err := validateToolCounts(root, want)
	if err == nil {
		t.Fatalf("%d tools in the binary must fail when the registry has %d", want-1, want)
	}
	for _, mention := range []string{
		"website/pages/index.html:1",
		fmt.Sprintf("says %d", want-1),
		fmt.Sprintf("registry has %d", want),
	} {
		if !strings.Contains(err.Error(), mention) {
			t.Fatalf("error %q does not name %q", err.Error(), mention)
		}
	}
	writeToolCountPage(t, root, "website/pages/index.html", fmt.Sprintf("<p>%d tools in the binary</p>\n", want))
	if err := validateToolCounts(root, want); err != nil {
		t.Fatalf("the current count must pass: %v", err)
	}
}

// Every way a page states the count is a claim, and README counts too.
func TestToolCountCoversEachPhrasingAndReadme(t *testing.T) {
	want := registryToolCount()
	stale := want - 1
	root := t.TempDir()
	for rel, body := range map[string]string{
		"website/pages/index.html": strings.Join([]string{
			fmt.Sprintf("<p>a %d-tool MCP server</p>", stale),
			fmt.Sprintf("<p>%d MCP tools in the binary</p>", stale),
			fmt.Sprintf("<p>%d tools over stdio</p>", stale),
			fmt.Sprintf("<p>%d first-party tools</p>", stale),
		}, "\n"),
		"website/pages/compare.md": fmt.Sprintf("%d tools from recon through report export\n", stale),
		"README.md":                fmt.Sprintf("%d tools in the binary\n", stale),
	} {
		writeToolCountPage(t, root, rel, body)
	}
	err := validateToolCounts(root, want)
	if err == nil {
		t.Fatal("every stale phrasing must fail")
	}
	for _, rel := range []string{"website/pages/index.html", "website/pages/compare.md", "README.md"} {
		if !strings.Contains(err.Error(), rel) {
			t.Fatalf("error %q does not name %s", err.Error(), rel)
		}
	}
	if got := strings.Count(err.Error(), "says"); got != 6 {
		t.Fatalf("reported %d stale claims, want 6:\n%s", got, err.Error())
	}
}

// Numbers that are not MCP tool counts must not be dragged in.
func TestToolCountIgnoresUnrelatedNumbers(t *testing.T) {
	want := registryToolCount()
	root := t.TempDir()
	writeToolCountPage(t, root, "website/pages/index.html", fmt.Sprintf(
		"<p>15 steps, 137 flows, a 200 status, the toolbelt, %d tools in the docs table.</p>\n", want))
	if err := validateToolCounts(root, want); err != nil {
		t.Fatalf("unrelated numbers must pass: %v", err)
	}
}

// The real site and README must state the registry count.
func TestRepositoryToolCountsMatchRegistry(t *testing.T) {
	if err := validateToolCounts(repoRoot, registryToolCount()); err != nil {
		t.Fatalf("%v", err)
	}
}
