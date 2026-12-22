-- The schema at version 6 (Timewheel 0.2.3), for testing deploy/update-db.sh.
CREATE TABLE families (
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
	reminder_interval_hours INTEGER NOT NULL DEFAULT 24,
	paused                  INTEGER NOT NULL DEFAULT 0,
	due_at                  INTEGER,
	notified_at             INTEGER,
	reminders_sent          INTEGER NOT NULL DEFAULT 0,
	last_notified_at        INTEGER,
	created_at              INTEGER NOT NULL,
	updated_at              INTEGER NOT NULL,
	hold_until              INTEGER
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
	reminder_interval_hours INTEGER NOT NULL DEFAULT 24,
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
	detail       TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX activity_family ON activity(family_id, id);
CREATE INDEX activity_owner ON activity(owner_id, id);
CREATE INDEX activity_at ON activity(at);
PRAGMA user_version = 6;
