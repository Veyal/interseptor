//go:build !windows

package store

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// desktopUmask reproduces the default of a desktop login (022): everything
// created without an explicit mode is world-readable, which is exactly how
// captured traffic used to end up readable by other local users.
func desktopUmask(t *testing.T) {
	t.Helper()
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return info.Mode().Perm()
}

func mustChmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

// TestOpenCreatesPrivateCaptureData pins that a fresh instance never leaves
// captured traffic — session tokens, credentials of the systems under test —
// readable by other local users.
func TestOpenCreatesPrivateCaptureData(t *testing.T) {
	desktopUmask(t)
	dir := filepath.Join(t.TempDir(), "project")

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	if got := modeOf(t, dir); got != 0o700 {
		t.Errorf("project dir mode = %o, want 700", got)
	}
	if got := modeOf(t, s.BodiesDir()); got != 0o700 {
		t.Errorf("bodies dir mode = %o, want 700", got)
	}
	dbPath := filepath.Join(dir, currentDBName)
	if got := modeOf(t, dbPath); got != 0o600 {
		t.Errorf("database mode = %o, want 600", got)
	}
	if err := s.SetSetting("perm.test", "1"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	// The WAL only exists once the database has been written to; when it is
	// there it must not be more readable than the database itself.
	if _, err := os.Stat(dbPath + "-wal"); err == nil {
		if got := modeOf(t, dbPath+"-wal"); got != 0o600 {
			t.Errorf("wal mode = %o, want 600", got)
		}
	}
}

// TestOpenTightensExistingCaptureData covers an install created before this
// fix: the directories and the database are already there, world-readable, and
// the next Open must close them without touching the data.
func TestOpenTightensExistingCaptureData(t *testing.T) {
	desktopUmask(t)
	dir := filepath.Join(t.TempDir(), "legacy")
	bodies := filepath.Join(dir, "bodies")
	if err := os.MkdirAll(bodies, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, currentDBName)
	if err := os.WriteFile(dbPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	mustChmod(t, dir, 0o755)
	mustChmod(t, bodies, 0o755)
	mustChmod(t, dbPath, 0o644)

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	if got := modeOf(t, dir); got != 0o700 {
		t.Errorf("project dir mode = %o, want 700", got)
	}
	if got := modeOf(t, bodies); got != 0o700 {
		t.Errorf("bodies dir mode = %o, want 700", got)
	}
	if got := modeOf(t, dbPath); got != 0o600 {
		t.Errorf("database mode = %o, want 600", got)
	}
}

// TestTightenModeNeverLoosens pins the two edges of tightenMode: it strips
// group/other access, and it never adds a permission back to something the
// operator already made stricter.
func TestTightenModeNeverLoosens(t *testing.T) {
	desktopUmask(t)
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "keys.db")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	readOnly := filepath.Join(dir, "readonly.db")
	if err := os.WriteFile(readOnly, []byte("x"), 0o400); err != nil {
		t.Fatal(err)
	}
	mustChmod(t, dir, 0o700)
	mustChmod(t, file, 0o600)
	mustChmod(t, readOnly, 0o400)

	tightenMode(dir, 0o700)
	tightenMode(file, 0o600)
	tightenMode(readOnly, 0o600)
	tightenMode(filepath.Join(dir, "does-not-exist"), 0o600)

	if got := modeOf(t, dir); got != 0o700 {
		t.Errorf("dir mode = %o, want 700", got)
	}
	if got := modeOf(t, file); got != 0o600 {
		t.Errorf("file mode = %o, want 600", got)
	}
	if got := modeOf(t, readOnly); got != 0o400 {
		t.Errorf("read-only file was loosened to %o, want 400", got)
	}
}

// TestAttachGlobalKeysCreatesPrivateKeyStore: keys.db holds API-key hashes and
// lives in the global data directory, so it follows the same rule as the
// project database.
func TestAttachGlobalKeysCreatesPrivateKeyStore(t *testing.T) {
	desktopUmask(t)
	global := filepath.Join(t.TempDir(), "data")
	s, err := Open(filepath.Join(global, "projects", "p1"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	if err := s.AttachGlobalKeys(global); err != nil {
		t.Fatalf("AttachGlobalKeys: %v", err)
	}
	if got := modeOf(t, global); got != 0o700 {
		t.Errorf("global data dir mode = %o, want 700", got)
	}
	keysPath := filepath.Join(global, "keys.db")
	if got := modeOf(t, keysPath); got != 0o600 {
		t.Errorf("keys.db mode = %o, want 600", got)
	}
	if _, _, err := s.CreateAPIKey("laptop", ScopeFull, 0); err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if _, err := os.Stat(keysPath + "-wal"); err == nil {
		if got := modeOf(t, keysPath+"-wal"); got != 0o600 {
			t.Errorf("keys.db wal mode = %o, want 600", got)
		}
	}
}

// TestAttachGlobalKeysTightensExistingKeyStore: an install that already has a
// keys.db gets it closed on the next start, without losing any key.
func TestAttachGlobalKeysTightensExistingKeyStore(t *testing.T) {
	desktopUmask(t)
	global := filepath.Join(t.TempDir(), "legacy")
	first, err := Open(filepath.Join(t.TempDir(), "p"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := first.AttachGlobalKeys(global); err != nil {
		t.Fatalf("AttachGlobalKeys: %v", err)
	}
	token, _, err := first.CreateAPIKey("laptop", ScopeFull, 0)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	first.Close()

	keysPath := filepath.Join(global, "keys.db")
	mustChmod(t, global, 0o755)
	mustChmod(t, keysPath, 0o644)

	second, err := Open(filepath.Join(t.TempDir(), "p2"))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer second.Close()
	if err := second.AttachGlobalKeys(global); err != nil {
		t.Fatalf("AttachGlobalKeys: %v", err)
	}
	if got := modeOf(t, global); got != 0o700 {
		t.Errorf("global data dir mode = %o, want 700", got)
	}
	if got := modeOf(t, keysPath); got != 0o600 {
		t.Errorf("keys.db mode = %o, want 600", got)
	}
	ok, _, err := second.VerifyAPIKeyScope(token)
	if err != nil || !ok {
		t.Fatalf("tightening lost the key: ok=%v err=%v", ok, err)
	}
}
