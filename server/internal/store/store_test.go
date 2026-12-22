package store

import (
	"database/sql"
	"os"
	"os/exec"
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

func TestOpenNewGetsTheSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var v int
	s.db.QueryRow("PRAGMA user_version").Scan(&v)
	if v != schemaVersion {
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
	if _, err := Open(old); err == nil || !strings.Contains(err.Error(), "update-db.sh") {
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

// runUpdate runs deploy/update-db.sh on path.
func runUpdate(t *testing.T, path string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("update-db.sh needs the sqlite3 program")
	}
	out, err := exec.Command("bash", "../../deploy/update-db.sh", path).CombinedOutput()
	return string(out), err
}

// layout lists every table's columns and every index, for comparing two
// databases. (Columns added later come last, so their order is left out.)
func layout(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT m.name || '.' || c.name || ' ' || c.type || ' ' || c."notnull" || ' ' || COALESCE(c.dflt_value, '-') || ' ' || c.pk
			FROM sqlite_master m, pragma_table_info(m.name) c WHERE m.type = 'table'
		UNION ALL SELECT m.name || ' -> ' || f."table" || ' ' || f."from" || ' ' || f.on_delete
			FROM sqlite_master m, pragma_foreign_key_list(m.name) f WHERE m.type = 'table'
		UNION ALL SELECT name || ' ' || COALESCE(sql, '') FROM sqlite_master WHERE type = 'index' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// TestUpdateScript runs update-db.sh on a version 6 database: it must end
// with the layout a new database gets, and keep what was in it.
func TestUpdateScript(t *testing.T) {
	v6, err := os.ReadFile("testdata/v6.sql")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "it's old.db")
	rawDB(t, path, string(v6),
		`INSERT INTO users (id, username, display_name, password_hash, timezone, created_at) VALUES (1, 'ann', 'Ann', 'x', 'UTC', 0)`,
		`INSERT INTO tasks (id, owner_id, title, repeat, time_of_day, start_date, timezone, reminder_max, reminder_interval_hours, created_at, updated_at)
			VALUES (5, 1, 'T', 'daily', 0, '2026-01-01', 'UTC', 3, 6, 0, 0)`,
		`INSERT INTO task_events (task_id, user_id, kind, due_at, at) VALUES (5, 1, 'completed', 1000, 2000), (5, 1, 'completed', 9000, 3000)`,
		`INSERT INTO activity (at, owner_id, subject_type, subject_id, kind) VALUES
			(2000, 1, 'task', 5, 'completed'), (3000, 1, 'task', 5, 'completed'), (2000, 1, 'task', 6, 'completed'), (2000, 1, 'book', 5, 'completed')`)
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "update-db.sh") {
		t.Fatalf("opening version 6: %v", err)
	}
	if out, err := runUpdate(t, path); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if b, _ := filepath.Glob(filepath.Join(dir, "*.bak")); len(b) != 1 {
		t.Fatalf("backups %v, want one", b)
	}
	fresh := filepath.Join(dir, "fresh.db")
	if s, err := Open(fresh); err != nil {
		t.Fatal(err)
	} else {
		s.Close()
	}
	if got, want := layout(t, path), layout(t, fresh); got != want {
		t.Fatalf("the updated database differs from a new one.\nupdated:\n%s\nnew:\n%s", got, want)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if tk, err := s.Task(5); err != nil || tk.ReminderIntervalMinutes != 360 || tk.ReminderMax != 3 {
		t.Fatalf("task: %d minutes, %d times, %v", tk.ReminderIntervalMinutes, tk.ReminderMax, err)
	}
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
	// It won't touch a database in use, and has nothing to do twice.
	if out, err := runUpdate(t, path); err == nil || !strings.Contains(out, "in use") {
		t.Errorf("while open: %v %s", err, out)
	}
	s.Close()
	if out, err := runUpdate(t, path); err != nil || !strings.Contains(out, "nothing to do") {
		t.Errorf("again: %v %s", err, out)
	}
}

// TestUpdateScriptFailing: a step that fails leaves the database as it was.
func TestUpdateScriptFailing(t *testing.T) {
	v6, _ := os.ReadFile("testdata/v6.sql")
	path := filepath.Join(t.TempDir(), "odd.db")
	rawDB(t, path, string(v6), "ALTER TABLE recipes RENAME COLUMN reminder_interval_hours TO odd")
	before := layout(t, path)
	if out, err := runUpdate(t, path); err == nil || !strings.Contains(out, "as it was") {
		t.Fatalf("%v %s", err, out)
	}
	if layout(t, path) != before {
		t.Fatal("the database changed")
	}
}
