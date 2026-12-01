package store

import (
	"log"
	"os"
	"runtime"
)

// tightenMode strips every permission bit from path that want does not grant.
// It is the second half of "private from the first byte": an install created by
// an older build already has 0755 directories and 0644 databases on disk, and
// the next Open has to close them without the operator having to chmod by hand.
//
// It only ever removes bits. A path the operator made stricter than want (a
// 0400 database) is left alone, and so is a missing path: callers also name
// files that may not exist yet (-wal, -shm). Failures are logged and ignored —
// an unreadable mode must never lock the operator out of their own capture.
func tightenMode(path string, want os.FileMode) {
	if runtime.GOOS == "windows" {
		return // no POSIX permission bits to tighten
	}
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	have := info.Mode().Perm()
	if have&^want.Perm() == 0 {
		return // nothing beyond want; do not touch the file at all
	}
	if err := os.Chmod(path, have&want.Perm()); err != nil {
		log.Printf("store: tighten permissions on %s: %v", path, err)
	}
}

// createPrivateFile makes path exist with 0600 before SQLite opens it. The
// driver creates a missing database itself with the process umask (0644 on a
// default login), and the -wal/-shm files it adds inherit the database file's
// mode, so the mode has to be there first.
func createPrivateFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// tightenDBFiles closes an existing database and its WAL siblings to owner-only.
func tightenDBFiles(dbPath string) {
	tightenMode(dbPath, 0o600)
	for _, suffix := range []string{"-wal", "-shm"} {
		tightenMode(dbPath+suffix, 0o600)
	}
}
