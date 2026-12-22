// Package store is the server's SQLite database: families, users, web
// sessions, app devices, login attempts, tasks and their history, and
// recipe books. It uses
// the pure-Go modernc.org/sqlite driver, so the server builds without CGO.
// Times are stored as Unix milliseconds; a missing time is NULL.
package store

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"modernc.org/sqlite" // registers the "sqlite" driver

	"timewheel/internal/config"
	"timewheel/internal/fold"
)

// The fold(text) SQL function is fold.Key: queries compare book names and
// recipe titles with it, since SQLite's NOCASE and LIKE ignore case only
// for A to Z. (The NOCASE unique index on recipe titles stays as a
// backstop: anything it refuses, fold refuses too.)
func init() {
	err := sqlite.RegisterDeterministicScalarFunction("fold", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		switch v := args[0].(type) {
		case string:
			return fold.Key(v), nil
		case []byte:
			return fold.Key(string(v)), nil
		case nil:
			return nil, nil
		default:
			return nil, fmt.Errorf("fold: not text: %T", v)
		}
	})
	if err != nil {
		panic(err)
	}
}

// Errors the store returns for expected conditions.
var (
	ErrNotFound      = errors.New("not found")
	ErrUsernameTaken = errors.New("that username is already taken")
	ErrFamilyTaken   = errors.New("a family with that name already exists")
	ErrLastAdmin     = errors.New("can't remove the last administrator")
	ErrBookNameTaken = errors.New("you already have a task list with that name")
	ErrRecipeExists  = errors.New("that task list already has a task with that title")
)

// Store is an open database.
type Store struct {
	db *sql.DB
	// changed gets a token after each write that committed (it never
	// blocks: one waiting token stands for any number of writes).
	changed chan struct{}

	// touched holds the activity entries changed or deleted since
	// live.Hub last took them (TakeTouched), so the pages that show them
	// refresh too; new entries it finds by id.
	touchedMu sync.Mutex
	touched   []Activity
}

// schemaVersion is the version of the schema below (the database's
// user_version). The server only ever creates it, in a new database. It
// never changes an existing one: deploy/update-db.sh does that, and the
// server refuses a database of any other version. To change the schema:
// change it here, raise schemaVersion, and add the step from the version
// before to update-db.sh (TestUpdateScript checks that the two agree).
const schemaVersion = 10

// Some notes on the tables:
//   - devices.disabled: a device turned off from the website gets no
//     access and no notifications until it is turned back on.
//   - tasks.hold_until: after an Undo, the occurrence isn't marked missed
//     before then (the end of that day).
//   - books and recipes are task lists and their tasks (called recipe
//     books until Dec 2026). A recipe is a copy of a task's definition
//     (no start date or state); task_id links it to the task it was copied
//     from or made into, in the book owner's account, so the list can turn
//     its tasks on and off.
//   - activity is the log of what happened, per family. Entries copy the
//     names they show and don't depend on what they are about, so they
//     outlive deleted tasks, books, devices and people.
//   - tasks.paused_until: when a pause ends on its own (NULL: when someone
//     resumes it).
//   - email_links are the Done and Skip links in reminder emails. email is
//     the address a link was sent to: it stops working if that changes.
//   - activity.due_at is when the occurrence an entry is about was due.
const schema = `CREATE TABLE families (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		name       TEXT    NOT NULL UNIQUE COLLATE NOCASE,
		created_at INTEGER NOT NULL
	);
	CREATE TABLE users (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
		display_name  TEXT    NOT NULL,
		email         TEXT    NOT NULL DEFAULT '',
		phone         TEXT    NOT NULL DEFAULT '',
		sms_opt_in_at INTEGER,
		password_hash TEXT    NOT NULL,
		is_admin      INTEGER NOT NULL DEFAULT 0,
		disabled      INTEGER NOT NULL DEFAULT 0,
		family_id     INTEGER REFERENCES families(id) ON DELETE SET NULL,
		timezone      TEXT    NOT NULL,
		notify_push   INTEGER NOT NULL DEFAULT 1,
		notify_email  INTEGER NOT NULL DEFAULT 1,
		created_at    INTEGER NOT NULL,
		clock24       INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX users_family ON users(family_id);
	CREATE TABLE sessions (
		token_hash TEXT    PRIMARY KEY,
		user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX sessions_expires ON sessions(expires_at);
	CREATE INDEX sessions_user ON sessions(user_id);
	CREATE TABLE devices (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		token_hash   TEXT    NOT NULL UNIQUE,
		user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		name         TEXT    NOT NULL,
		platform     TEXT    NOT NULL,
		push_token   TEXT    NOT NULL DEFAULT '',
		created_at   INTEGER NOT NULL,
		last_seen_at INTEGER NOT NULL,
		disabled     INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX devices_user ON devices(user_id);
	CREATE TABLE login_attempts (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		username     TEXT    NOT NULL COLLATE NOCASE,
		ip           TEXT    NOT NULL,
		ok           INTEGER NOT NULL,
		attempted_at INTEGER NOT NULL
	);
	CREATE INDEX login_attempts_user ON login_attempts(username, attempted_at);
	CREATE TABLE tasks (
		id                      INTEGER PRIMARY KEY AUTOINCREMENT,
		owner_id                INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		family_id               INTEGER REFERENCES families(id) ON DELETE CASCADE,
		assignee_id             INTEGER REFERENCES users(id) ON DELETE SET NULL,
		title                   TEXT    NOT NULL,
		notes                   TEXT    NOT NULL DEFAULT '',
		repeat                  TEXT    NOT NULL CHECK (repeat IN ('once','daily','weekly','monthly','yearly')),
		every                   INTEGER NOT NULL DEFAULT 1,
		weekdays                INTEGER NOT NULL DEFAULT 0,
		month_day               INTEGER NOT NULL DEFAULT 0,
		month                   INTEGER NOT NULL DEFAULT 0,
		time_of_day             INTEGER NOT NULL,
		start_date              TEXT    NOT NULL,
		timezone                TEXT    NOT NULL,
		reminder_max            INTEGER NOT NULL DEFAULT 0,
		reminder_interval_minutes INTEGER NOT NULL DEFAULT 1440,
		paused                  INTEGER NOT NULL DEFAULT 0,
		due_at                  INTEGER,
		notified_at             INTEGER,
		reminders_sent          INTEGER NOT NULL DEFAULT 0,
		last_notified_at        INTEGER,
		created_at              INTEGER NOT NULL,
		updated_at              INTEGER NOT NULL,
		hold_until              INTEGER,
		paused_until            INTEGER
	);
	CREATE INDEX tasks_owner ON tasks(owner_id);
	CREATE INDEX tasks_family ON tasks(family_id);
	CREATE INDEX tasks_due ON tasks(paused, due_at);
	CREATE TABLE task_events (
		id      INTEGER PRIMARY KEY AUTOINCREMENT,
		task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
		user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
		kind    TEXT    NOT NULL,
		due_at  INTEGER,
		note    TEXT    NOT NULL DEFAULT '',
		at      INTEGER NOT NULL
	);
	CREATE INDEX task_events_task ON task_events(task_id, at);
	CREATE INDEX task_events_at ON task_events(at);
	CREATE TABLE books (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		owner_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		family_id   INTEGER REFERENCES families(id) ON DELETE SET NULL,
		name        TEXT    NOT NULL,
		description TEXT    NOT NULL DEFAULT '',
		public      INTEGER NOT NULL DEFAULT 0,
		created_at  INTEGER NOT NULL,
		updated_at  INTEGER NOT NULL
	);
	CREATE INDEX books_owner ON books(owner_id);
	CREATE INDEX books_family ON books(family_id);
	CREATE INDEX books_public ON books(public);
	CREATE TABLE recipes (
		id                      INTEGER PRIMARY KEY AUTOINCREMENT,
		book_id                 INTEGER NOT NULL REFERENCES books(id) ON DELETE CASCADE,
		task_id                 INTEGER REFERENCES tasks(id) ON DELETE SET NULL,
		position                INTEGER NOT NULL,
		title                   TEXT    NOT NULL,
		notes                   TEXT    NOT NULL DEFAULT '',
		repeat                  TEXT    NOT NULL CHECK (repeat IN ('once','daily','weekly','monthly','yearly')),
		every                   INTEGER NOT NULL DEFAULT 1,
		weekdays                INTEGER NOT NULL DEFAULT 0,
		month_day               INTEGER NOT NULL DEFAULT 0,
		month                   INTEGER NOT NULL DEFAULT 0,
		time_of_day             INTEGER NOT NULL,
		reminder_max            INTEGER NOT NULL DEFAULT 0,
		reminder_interval_minutes INTEGER NOT NULL DEFAULT 1440,
		created_at              INTEGER NOT NULL
	);
	CREATE UNIQUE INDEX recipes_title ON recipes(book_id, title COLLATE NOCASE);
	CREATE INDEX recipes_task ON recipes(task_id);
	CREATE TABLE activity (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		at           INTEGER NOT NULL,
		family_id    INTEGER REFERENCES families(id) ON DELETE SET NULL,
		owner_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
		private      INTEGER NOT NULL DEFAULT 0,
		actor_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
		actor_name   TEXT    NOT NULL DEFAULT '',
		as_admin     INTEGER NOT NULL DEFAULT 0,
		subject_type TEXT    NOT NULL,
		subject_id   INTEGER NOT NULL DEFAULT 0,
		kind         TEXT    NOT NULL,
		subject      TEXT    NOT NULL DEFAULT '',
		detail       TEXT    NOT NULL DEFAULT '',
		due_at       INTEGER
	);
	CREATE INDEX activity_family ON activity(family_id, id);
	CREATE INDEX activity_owner ON activity(owner_id, id);
	CREATE INDEX activity_at ON activity(at);
	CREATE TABLE email_links (
		token_hash TEXT    PRIMARY KEY,
		user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		email      TEXT    NOT NULL,
		task_id    INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
		due_at     INTEGER NOT NULL,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX email_links_expires ON email_links(expires_at);
	CREATE INDEX email_links_user ON email_links(user_id);
	CREATE INDEX email_links_task ON email_links(task_id);`

// Open opens the database at path, creating it if missing. It refuses one
// whose schema isn't this server's (see schemaVersion).
func Open(path string) (*Store, error) {
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	// Temporary tables and sorts in memory: the service can write only
	// its data directory, so SQLite must not need /tmp.
	q.Add("_pragma", "temp_store(MEMORY)")
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", config.DBBusyTimeout.Milliseconds()))
	escaped := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(path)
	db, err := sql.Open("sqlite", "file:"+escaped+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	// One connection: SQLite has one writer anyway, and this keeps
	// transactions from waiting on each other's locks.
	db.SetMaxOpenConns(1)
	s := &Store{db: db, changed: make(chan struct{}, 1)}
	if err := s.prepare(); err != nil {
		return nil, errors.Join(fmt.Errorf("open %s: %w", path, err), db.Close())
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// prepare creates the schema in a new database, and refuses one that isn't
// at this server's version.
func (s *Store) prepare() error {
	var have int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&have); err != nil {
		return err
	}
	switch {
	case have == schemaVersion:
		return nil
	case have > schemaVersion:
		return fmt.Errorf("the database is at schema version %d, newer than this server's %d", have, schemaVersion)
	case have > 0:
		return fmt.Errorf("the database is at schema version %d and this server needs %d: stop the server, run update-db.sh (it comes with the server), then start it again", have, schemaVersion)
	}
	var tables int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'").Scan(&tables); err != nil {
		return err
	}
	if tables > 0 {
		return errors.New("the database has tables but no schema version: it isn't a Timewheel database")
	}
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(schema); err != nil {
			return fmt.Errorf("create the schema: %w", err)
		}
		_, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", schemaVersion))
		return err
	})
}

// tx runs fn in a transaction, committing when it returns nil.
func (s *Store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			return errors.Join(err, rbErr)
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.poke()
	return nil
}

func (s *Store) poke() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// noteTouched records activity entries a write changed or deleted, for
// TakeTouched; the commit's poke wakes live.Hub to take them.
func (s *Store) noteTouched(list ...Activity) {
	s.touchedMu.Lock()
	defer s.touchedMu.Unlock()
	s.touched = append(s.touched, list...)
}

// TakeTouched returns and forgets the activity entries changed or deleted
// since it was last called (only their ids and who may see them are set).
func (s *Store) TakeTouched() []Activity {
	s.touchedMu.Lock()
	defer s.touchedMu.Unlock()
	out := s.touched
	s.touched = nil
	return out
}

// Changed has a token whenever something was written since it was last
// read: live.Hub waits on it to look for new activity.
func (s *Store) Changed() <-chan struct{} { return s.changed }

// affected turns "no row changed" into ErrNotFound.
func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// notFound turns sql.ErrNoRows into ErrNotFound.
func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// ms is t as stored: Unix milliseconds.
func ms(t time.Time) int64 { return t.UnixMilli() }

// fromMS is a stored time back as a time.Time.
func fromMS(v int64) time.Time { return time.UnixMilli(v) }

// msPtr is an optional time as stored: NULL when nil.
func msPtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UnixMilli()
}

// fromNull is an optional stored time back as a *time.Time.
func fromNull(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := fromMS(v.Int64)
	return &t
}

// idPtr is an optional id as stored: NULL when nil.
func idPtr(id *int64) any {
	if id == nil {
		return nil
	}
	return *id
}

// idFromNull is an optional stored id back as an *int64.
func idFromNull(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	id := v.Int64
	return &id
}
