package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// desktopUmask reproduces a default desktop login (umask 022): directories are
// created 0755 and files 0644 unless the caller says otherwise. That default is
// how a fresh install ended up with world-readable project data.
func desktopUmask(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not enforced on Windows")
	}
	old := syscallUmask(0o022)
	t.Cleanup(func() { syscallUmask(old) })
}

func permOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return info.Mode().Perm()
}

// TestSelectProjectCreatesPrivateProjectDir: the project directory holds the
// capture database and bodies, so a project created from the UI must be closed
// to other local users from the first byte.
func TestSelectProjectCreatesPrivateProjectDir(t *testing.T) {
	desktopUmask(t)
	root := t.TempDir()

	_, dir, err := selectProject(root, "acme", root)
	if err != nil {
		t.Fatalf("selectProject: %v", err)
	}
	if got := permOf(t, dir); got != 0o700 {
		t.Errorf("project dir mode = %o, want 700", got)
	}
	if got := permOf(t, filepath.Join(root, "projects")); got != 0o700 {
		t.Errorf("projects dir mode = %o, want 700", got)
	}
}

// TestWriteLastProjectCreatesPrivateGlobalDir: the global data directory holds
// keys.db, the CA and the project registry. A plain launch creates it through
// writeLastProject before any store exists, so that creation must be private.
func TestWriteLastProjectCreatesPrivateGlobalDir(t *testing.T) {
	desktopUmask(t)
	global := filepath.Join(t.TempDir(), "data")

	writeLastProject(global, "acme")

	if got := permOf(t, global); got != 0o700 {
		t.Errorf("global data dir mode = %o, want 700", got)
	}
}

// TestLoadOrCreateLauncherTokenCreatesPrivateGlobalDir covers the launcher's
// own creation of the global directory.
func TestLoadOrCreateLauncherTokenCreatesPrivateGlobalDir(t *testing.T) {
	desktopUmask(t)
	global := filepath.Join(t.TempDir(), "data")

	if _, err := loadOrCreateLauncherToken(global); err != nil {
		t.Fatalf("loadOrCreateLauncherToken: %v", err)
	}
	if got := permOf(t, global); got != 0o700 {
		t.Errorf("global data dir mode = %o, want 700", got)
	}
}

// TestEnsureLauncherDataDirsCreatesPrivateLogsDir: per-project logs can quote
// captured requests, so the logs directory follows the same rule.
func TestEnsureLauncherDataDirsCreatesPrivateLogsDir(t *testing.T) {
	desktopUmask(t)
	global := filepath.Join(t.TempDir(), "data")

	logsDir, err := ensureLauncherDataDirs(global)
	if err != nil {
		t.Fatalf("ensureLauncherDataDirs: %v", err)
	}
	if got := permOf(t, logsDir); got != 0o700 {
		t.Errorf("logs dir mode = %o, want 700", got)
	}
}

// TestCopyFileCreatesPrivateParentDir: the cross-device data-dir migration
// copies files into directories it has to create itself.
func TestCopyFileCreatesPrivateParentDir(t *testing.T) {
	desktopUmask(t)
	src := filepath.Join(t.TempDir(), "src.db")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "nested", "deeper", "dst.db")

	if err := copyFile(src, dst, 0o600); err != nil {
		t.Fatalf("copyFile: %v", err)
	}
	if got := permOf(t, filepath.Dir(dst)); got != 0o700 {
		t.Errorf("copied parent dir mode = %o, want 700", got)
	}
}

// TestEnsureProjectCodecsDirCreatesPrivateDir: custom Starlark codecs live
// per-project alongside captured flows and must be owner-only.
func TestEnsureProjectCodecsDirCreatesPrivateDir(t *testing.T) {
	desktopUmask(t)
	projectDir := t.TempDir()

	ensureProjectCodecsDir(projectDir)

	if got := permOf(t, filepath.Join(projectDir, "codecs")); got != 0o700 {
		t.Errorf("codecs dir mode = %o, want 700", got)
	}
}
