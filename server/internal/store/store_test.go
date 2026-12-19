package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// rawDB opens path with plain SQL, to set up a database by hand.
func rawDB(t *testing.T, path string, stmts ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenNewGetsTheBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var v int
	s.db.QueryRow("PRAGMA user_version").Scan(&v)
	if v != baseVersion+len(migrations) {
		t.Fatalf("user_version %d", v)
	}
	s.Close()
	// Opening it again changes nothing.
	s, err = Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	s.Close()
}

func TestOpenRefusesOldOrForeign(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "old.db")
	rawDB(t, old, "CREATE TABLE families (id INTEGER PRIMARY KEY)", "PRAGMA user_version = 5")
	if _, err := Open(old); err == nil || !strings.Contains(err.Error(), "0.2.3") {
		t.Fatalf("version 5: %v", err)
	}
	foreign := filepath.Join(dir, "foreign.db")
	rawDB(t, foreign, "CREATE TABLE stuff (id INTEGER PRIMARY KEY)")
	if _, err := Open(foreign); err == nil || !strings.Contains(err.Error(), "isn't a Timewheel database") {
		t.Fatalf("no version: %v", err)
	}
	newer := filepath.Join(dir, "newer.db")
	rawDB(t, newer, "CREATE TABLE families (id INTEGER PRIMARY KEY)", "PRAGMA user_version = 999")
	if _, err := Open(newer); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("version 999: %v", err)
	}
}
