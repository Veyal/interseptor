package store

import (
	"bytes"
	"database/sql"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// setUserVersion stamps a raw SQLite file with a schema version, the way a
// database written by another build would carry one.
func setUserVersion(t *testing.T, dbPath string, v int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+dsnPathEscaper.Replace(dbPath))
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec("PRAGMA user_version = " + strconv.Itoa(v)); err != nil {
		t.Fatalf("set user_version: %v", err)
	}
}

func userVersionOf(t *testing.T, dbPath string) int {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+dsnPathEscaper.Replace(dbPath)+"?mode=ro")
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	defer db.Close()
	var v int
	if err := db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatalf("read user_version: %v", err)
	}
	return v
}

// TestSchemaVersionRecordedOnNewStore: a fresh project records the schema it
// was created with, so an older binary opening it later can tell that the file
// was written by a newer build instead of failing on an unknown column.
func TestSchemaVersionRecordedOnNewStore(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	if database, build := s.SchemaVersion(); database != 1 || build != 1 {
		t.Fatalf("SchemaVersion() = (%d, %d), want (1, 1)", database, build)
	}
	if got := userVersionOf(t, filepath.Join(dir, currentDBName)); got != 1 {
		t.Fatalf("user_version on disk = %d, want 1", got)
	}
}

// TestNewerSchemaVersionIsKeptAndLogged: a project written by a newer build
// still opens — refusing would lock the operator out of their capture — but the
// build says once that it does not understand everything in the file. It never
// lowers the number, or the next binary would think the schema is older than
// it is.
func TestNewerSchemaVersionIsKeptAndLogged(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, currentDBName)
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	setUserVersion(t, dbPath, 99)

	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(old) })

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open a newer schema: %v", err)
	}
	if database, build := s.SchemaVersion(); database != 99 || build != schemaVersion {
		t.Fatalf("SchemaVersion() = (%d, %d), want (99, %d)", database, build, schemaVersion)
	}
	if got := logs.String(); !strings.Contains(got, "newer than this build") {
		t.Fatalf("no warning about the newer schema; log = %q", got)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := userVersionOf(t, dbPath); got != 99 {
		t.Fatalf("user_version after close = %d, want 99", got)
	}

	again, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen a newer schema: %v", err)
	}
	defer again.Close()
	if database, _ := again.SchemaVersion(); database != 99 {
		t.Fatalf("user_version after reopen = %d, want 99", database)
	}
}

// TestExistingDatabaseWithoutVersionIsStamped: every project written before
// versioning existed has user_version 0. The next open stamps it with the
// version the migrations just produced.
func TestExistingDatabaseWithoutVersionIsStamped(t *testing.T) {
	dir := t.TempDir()
	first, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	dbPath := filepath.Join(dir, currentDBName)
	setUserVersion(t, dbPath, 0)

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()
	if database, build := s.SchemaVersion(); database != 1 || build != 1 {
		t.Fatalf("SchemaVersion() = (%d, %d), want (1, 1)", database, build)
	}
	if got := userVersionOf(t, dbPath); got != 1 {
		t.Fatalf("user_version after open = %d, want 1", got)
	}
}
