package tlsca

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestWriteFileAtomicSyncsBeforeRename pins the durability order of the CA key
// write: the bytes must reach stable storage before the rename publishes the
// new name. Otherwise a power loss can leave the rename durable and the file
// empty, and an empty ca.key makes every later start fail.
func TestWriteFileAtomicSyncsBeforeRename(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "ca.key")

	var calls int
	existedBeforeFirstSync := true
	orig := syncFile
	syncFile = func(f *os.File) error {
		calls++
		if calls == 1 {
			_, err := os.Stat(dst)
			existedBeforeFirstSync = err == nil
		}
		return f.Sync()
	}
	t.Cleanup(func() { syncFile = orig })

	if err := writeFileAtomic(dst, []byte("key material"), 0o600); err != nil {
		t.Fatalf("writeFileAtomic: %v", err)
	}
	if calls == 0 {
		t.Fatal("writeFileAtomic renamed the temp file without syncing it")
	}
	if existedBeforeFirstSync {
		t.Fatal("first sync happened after the destination existed; the flush must come before the rename")
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "key material" {
		t.Fatalf("written file = %q, err %v", got, err)
	}
	if perm := mustPerm(t, dst); perm != 0o600 {
		t.Fatalf("written file mode = %o, want 600", perm)
	}
}

// TestWriteFileAtomicSyncFailureLeavesNoFile: if the flush fails there is no
// point renaming a file whose contents are not on disk, and nothing may be left
// behind for the next start to trip on.
func TestWriteFileAtomicSyncFailureLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "ca.key")

	orig := syncFile
	syncFile = func(*os.File) error { return errors.New("disk gone") }
	t.Cleanup(func() { syncFile = orig })

	if err := writeFileAtomic(dst, []byte("key material"), 0o600); err == nil {
		t.Fatal("writeFileAtomic succeeded although the sync failed")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("a failed write left %s behind (stat err %v)", dst, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func mustPerm(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return info.Mode().Perm()
}
