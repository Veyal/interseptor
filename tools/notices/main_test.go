package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

func TestIsLicenseFileName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"LICENSE", true},
		{"LICENSE.txt", true},
		{"LICENSE.md", true},
		{"LICENSE-3RD-PARTY.md", true},
		{"LICENSE-GO", true},
		{"LICENSE-MMAP-GO", true},
		{"LICENSE_GO", true},
		{"license", true},
		{"License", true},
		{"LICENCE", true},
		{"COPYING", true},
		{"COPYING.LESSER", true},
		{"NOTICE", true},
		{"NOTICES", true},
		{"PATENTS", true},
		{"AUTHORS", true},

		// Not licenses: code, docs and tests that merely mention the word.
		{"README.md", false},
		{"license_test.go", false},
		{"license.go", false},
		{"NOTICE_test.go", false},
		{"COPYING.go", false},
		{"AUTHOR", false},
		{"MANIFEST", false},
		{"", false},
	}
	for _, tc := range tests {
		if got := isLicenseFileName(tc.name); got != tc.want {
			t.Errorf("isLicenseFileName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestLicenseFilesIn(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"LICENSE":         "Apache License 2.0\n",
		"AUTHORS":         "Jane Doe <jane@example.com>\n",
		"LICENSE-GO":      "Go license text\n",
		"README.md":       "readme\n",
		"license_test.go": "package x\n",
	})
	// A directory with a license-ish name must be skipped, not read.
	if err := os.Mkdir(filepath.Join(dir, "LICENSE.d"), 0o755); err != nil {
		t.Fatal(err)
	}

	mod := module{Path: "example.com/mod", Version: "v1.0.0", Dir: dir}
	files, err := licenseFilesIn(mod)
	if err != nil {
		t.Fatalf("licenseFilesIn: %v", err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Name)
	}
	// Ordered by file name, so the output does not depend on readdir order.
	want := []string{"AUTHORS", "LICENSE", "LICENSE-GO"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("license files = %v, want %v", names, want)
	}
	if files[1].Text != "Apache License 2.0\n" {
		t.Errorf("LICENSE text = %q", files[1].Text)
	}
}

func TestLicenseFilesInMissing(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"README.md": "no license here\n"})

	_, err := licenseFilesIn(module{Path: "example.com/nolicense", Version: "v0.1.0", Dir: dir})
	if err == nil {
		t.Fatal("module without a license file did not fail")
	}
	if !strings.Contains(err.Error(), "example.com/nolicense") {
		t.Errorf("error does not name the module: %v", err)
	}
	if !strings.Contains(err.Error(), "v0.1.0") {
		t.Errorf("error does not name the version: %v", err)
	}
}

func TestParseModuleList(t *testing.T) {
	// `go list -f '{{.Path}}\t{{.Version}}\t{{.Dir}}'` prints one line per
	// module; stdlib packages print an empty line and must be ignored.
	out := strings.Join([]string{
		"github.com/b/b\tv1.0.0\t/go/pkg/mod/github.com/b/b@v1.0.0",
		"",
		"golang.org/x/net\tv0.62.0\t/go/pkg/mod/golang.org/x/net@v0.62.0",
		"",
	}, "\n")

	mods, err := parseModuleList(strings.NewReader(out))
	if err != nil {
		t.Fatalf("parseModuleList: %v", err)
	}
	if len(mods) != 2 {
		t.Fatalf("got %d modules, want 2: %+v", len(mods), mods)
	}
	if mods[1].Path != "golang.org/x/net" || mods[1].Version != "v0.62.0" {
		t.Errorf("second module = %+v", mods[1])
	}

	if _, err := parseModuleList(strings.NewReader("not-a-module-line\n")); err == nil {
		t.Error("malformed line was accepted")
	}
}

func TestMergeModules(t *testing.T) {
	// The same module shows up once per command and platform; merge collapses
	// the copies and sorts by path so the file never depends on evaluation order.
	in := []module{
		{Path: "gopkg.in/yaml.v3", Version: "v3.0.1", Dir: "/c/yaml"},
		{Path: "golang.org/x/net", Version: "v0.62.0", Dir: "/c/net"},
		{Path: "gopkg.in/yaml.v3", Version: "v3.0.1", Dir: "/c/yaml"},
		{Path: "github.com/a/b", Version: "v1.2.3", Dir: "/c/ab"},
		{Path: "golang.org/x/net", Version: "v0.62.0", Dir: "/c/net"},
	}

	got := mergeModules(in)
	if len(got) != 3 {
		t.Fatalf("merged to %d modules, want 3: %+v", len(got), got)
	}
	want := []string{"github.com/a/b", "golang.org/x/net", "gopkg.in/yaml.v3"}
	for i, p := range want {
		if got[i].Path != p {
			t.Errorf("module %d = %q, want %q", i, got[i].Path, p)
		}
	}
}

func TestGoVersionFromGoMod(t *testing.T) {
	// The toolchain directive is identical on every checkout, unlike
	// `go env GOVERSION`, which reports whichever patch release is installed.
	mod := []byte("module example.com/x\n\ngo 1.26.0\n\ntoolchain go1.26.11\n")
	if got := goVersionFromGoMod(mod); got != "go1.26.11" {
		t.Errorf("goVersionFromGoMod = %q, want go1.26.11", got)
	}

	if got := goVersionFromGoMod([]byte("module example.com/x\n\ngo 1.26.0\n")); got != "go1.26.0" {
		t.Errorf("without a toolchain line: %q, want go1.26.0", got)
	}

	if got := goVersionFromGoMod([]byte("module example.com/x\n")); got != "" {
		t.Errorf("without a go line: %q, want empty", got)
	}
}

func TestRenderNotices(t *testing.T) {
	stdlib := []licenseFile{{Name: "LICENSE", Text: "Go license text\n"}}
	mods := []moduleLicenses{
		{
			Module: module{Path: "github.com/a/b", Version: "v1.2.3", Dir: "/Users/someone/go/pkg/mod/github.com/a/b@v1.2.3"},
			Files:  []licenseFile{{Name: "LICENSE", Text: "b license\n"}, {Name: "NOTICE", Text: "b notice\n"}},
		},
		{
			Module: module{Path: "gopkg.in/yaml.v3", Version: "v3.0.1", Dir: "/Users/someone/go/pkg/mod/gopkg.in/yaml.v3@v3.0.1"},
			Files:  []licenseFile{{Name: "LICENSE", Text: "yaml license\n"}},
		},
	}

	out := renderNotices("go1.26.11", stdlib, mods)
	text := string(out)

	if again := renderNotices("go1.26.11", stdlib, mods); !bytes.Equal(out, again) {
		t.Fatal("renderNotices is not deterministic")
	}

	checks := []struct {
		what string
		ok   bool
	}{
		{"starts with the title", strings.HasPrefix(text, "# Third-party notices\n")},
		{"names the generator", strings.Contains(text, "go run ./tools/notices")},
		{"says not to edit", strings.Contains(strings.ToLower(text), "do not edit")},
		{"go stdlib entry", strings.Contains(text, "## Go standard library and runtime (go1.26.11)")},
		{"go stdlib license", strings.Contains(text, "Go license text")},
		{"module heading", strings.Contains(text, "## github.com/a/b v1.2.3")},
		{"second license file", strings.Contains(text, "### NOTICE")},
		{"module order", strings.Index(text, "github.com/a/b") < strings.Index(text, "gopkg.in/yaml.v3")},
		{"file order", strings.Index(text, "### LICENSE") < strings.Index(text, "### NOTICE")},
		{"no absolute paths", !strings.Contains(text, "/Users/someone")},
		{"no CRLF", !strings.Contains(text, "\r")},
		{"single trailing newline", strings.HasSuffix(text, "```\n")},
	}
	for _, c := range checks {
		if !c.ok {
			t.Errorf("%s: check failed", c.what)
		}
	}
}

func TestRenderNoticesFenceOutgrown(t *testing.T) {
	// A license text that itself contains a fenced block must not close the
	// outer fence early: the fence grows to be longer than any run of backticks.
	text := "sample\n```\nquoted block\n```\n"
	stdlib := []licenseFile{{Name: "LICENSE", Text: text}}
	out := string(renderNotices("go1.26.11", stdlib, nil))
	if !strings.Contains(out, "````\n"+text+"````") {
		t.Errorf("fence did not grow around embedded backticks:\n%s", out)
	}
}

func TestCheckNotices(t *testing.T) {
	if err := checkNotices([]byte("same\n"), []byte("same\n")); err != nil {
		t.Fatalf("identical files reported as stale: %v", err)
	}

	err := checkNotices([]byte("old\n"), []byte("new\n"))
	if err == nil {
		t.Fatal("stale notices file accepted")
	}
	if !strings.Contains(err.Error(), "go run ./tools/notices") {
		t.Errorf("error does not tell the reader how to fix it: %v", err)
	}
}

// TestCommittedNoticesAreCurrent is the same check CI runs: regenerate from the
// real module graph and compare with the committed file.
func TestCommittedNoticesAreCurrent(t *testing.T) {
	root, err := repoRoot()
	if err != nil {
		t.Fatalf("locate repository root: %v", err)
	}

	committed, err := os.ReadFile(filepath.Join(root, noticesFileName))
	if err != nil {
		t.Fatalf("%s is missing or unreadable: %v — run `go run ./tools/notices` and commit the result", noticesFileName, err)
	}

	generated, _, err := generate(root)
	if err != nil {
		// Not a skip: generating needs the module cache, and a silent skip
		// would let a broken environment hide a stale file.
		t.Fatalf("cannot generate notices; the module cache must be populated (`go mod download`): %v", err)
	}

	if !bytes.Equal(committed, generated) {
		t.Fatalf("%s is out of date: run `go run ./tools/notices` and commit the result", noticesFileName)
	}
}
