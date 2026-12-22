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

// TestUpgradeFillsInDueTimes upgrades a version 7 database: activity
// entries get the due time from the task's history, where there is one.
func TestUpgradeFillsInDueTimes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v7.db")
	rawDB(t, path, baseline, migrations[0], "PRAGMA user_version = 7",
		`INSERT INTO users (id, username, display_name, password_hash, timezone, created_at) VALUES (1, 'ann', 'Ann', 'x', 'UTC', 0)`,
		`INSERT INTO tasks (id, owner_id, title, repeat, time_of_day, start_date, timezone, created_at, updated_at)
			VALUES (5, 1, 'T', 'daily', 0, '2026-01-01', 'UTC', 0, 0)`,
		`INSERT INTO task_events (task_id, user_id, kind, due_at, at) VALUES (5, 1, 'completed', 1000, 2000), (5, 1, 'completed', 9000, 3000)`,
		`INSERT INTO activity (at, owner_id, subject_type, subject_id, kind) VALUES
			(2000, 1, 'task', 5, 'completed'), (3000, 1, 'task', 5, 'completed'), (2000, 1, 'task', 6, 'completed'), (2000, 1, 'book', 5, 'completed')`)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	list, err := s.ListActivity(ActivityFilter{Limit: 10})
	if err != nil || len(list) != 4 {
		t.Fatalf("%d entries, %v", len(list), err)
	}
	for i, want := range []int64{0, 0, 9000, 1000} { // newest first
		var got int64
		if list[i].DueAt != nil {
			got = list[i].DueAt.UnixMilli()
		}
		if got != want {
			t.Errorf("entry %d: due %d, want %d", list[i].ID, got, want)
		}
	}
}
