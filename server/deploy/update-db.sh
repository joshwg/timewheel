#!/usr/bin/env bash
# update-db.sh: bring a Timewheel database up to the version this release's
# server needs. The server never changes an existing database's layout: it
# refuses to start on an old one until this has been run.
#
#   sudo ./update-db.sh              the installed database
#   ./update-db.sh path/to/file.db   another one (development: data/timewheel.db)
#
# Stop the server first. The script backs the database up beside itself,
# then makes every change in one transaction: if anything fails, the
# database is left as it was. Running it again on an updated database does
# nothing.
#
# Adding a step: append a step_N that takes the database from version N-1
# to N, raise TARGET, and change the schema and schemaVersion in
# server/internal/store/store.go to match (TestUpdateScript compares them).
# Never edit a step that has shipped.
set -euo pipefail

OLDEST=6    # the layout of Timewheel 0.2.3
TARGET=10

# 7: a pause can end on its own (NULL: paused until someone resumes it).
step_7() { cat <<'SQL'
ALTER TABLE tasks ADD COLUMN paused_until INTEGER;
SQL
}

# 8: the Done and Skip links in reminder emails.
step_8() { cat <<'SQL'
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
CREATE INDEX email_links_task ON email_links(task_id);
SQL
}

# 9: activity entries keep the due time of the occurrence they are about,
# filled in for past ones from the history of tasks that remain.
step_9() { cat <<'SQL'
ALTER TABLE activity ADD COLUMN due_at INTEGER;
UPDATE activity SET due_at = (SELECT e.due_at FROM task_events e
	WHERE e.task_id = activity.subject_id AND e.at = activity.at AND e.kind = activity.kind
	ORDER BY e.id DESC LIMIT 1) WHERE subject_type = 'task';
SQL
}

# 10: the time between reminders is kept in minutes, not hours.
step_10() { cat <<'SQL'
ALTER TABLE tasks ADD COLUMN reminder_interval_minutes INTEGER NOT NULL DEFAULT 1440;
UPDATE tasks SET reminder_interval_minutes = reminder_interval_hours * 60;
ALTER TABLE tasks DROP COLUMN reminder_interval_hours;
ALTER TABLE recipes ADD COLUMN reminder_interval_minutes INTEGER NOT NULL DEFAULT 1440;
UPDATE recipes SET reminder_interval_minutes = reminder_interval_hours * 60;
ALTER TABLE recipes DROP COLUMN reminder_interval_hours;
SQL
}

die() { echo "update-db: $*" >&2; exit 1; }

[[ $# -le 1 && ${1:-} != -* ]] || die "usage: update-db.sh [database file]"
DB=${1:-/var/lib/timewheel/data/timewheel.db}

command -v sqlite3 >/dev/null || die "sqlite3 isn't installed (sudo apt install sqlite3)"
# DROP COLUMN needs SQLite 3.35.
SV=$(sqlite3 --version | cut -d' ' -f1)
[[ $(printf '%s\n' 3.35.0 "$SV" | sort -V | head -1) == 3.35.0 ]] || die "sqlite3 is $SV; this needs 3.35 or later"
[[ -f $DB && -r $DB && -w $DB ]] || die "can't open $DB (missing, or run this with sudo)"
DB=$(realpath "$DB")
[[ $DB != *[\"\\]* ]] || die "the path mustn't hold a quote mark or backslash"

# A running server would be reading the old layout.
# (find also reports an error for each process it may not look into.)
users=$(find /proc/[0-9]*/fd -lname "$DB" 2>/dev/null || true)
if [[ -n $users ]]; then
  die "$DB is in use: stop the server first (sudo systemctl stop timewheel)"
fi

have=$(sqlite3 -bail "$DB" 'PRAGMA user_version;') || die "$DB isn't readable as a database"
if (( have == TARGET )); then echo "already up to date (version $TARGET): nothing to do"; exit 0; fi
(( have != 0 )) || die "$DB isn't a Timewheel database"
(( have < TARGET )) || die "the database is at version $have, newer than this script's $TARGET: use the script from the newer release"
(( have >= OLDEST )) || die "the database is at version $have, from before Timewheel 0.2.3: open it once with 0.2.3 first"

umask 077
BACKUP="$DB.v$have-$(date +%Y%m%d-%H%M%S).bak"
[[ ! -e $BACKUP ]] || die "$BACKUP already exists"
sqlite3 -bail "$DB" ".backup \"$BACKUP\"" || die "the backup failed; nothing was changed"
[[ $(sqlite3 "$BACKUP" 'PRAGMA integrity_check;') == ok ]] || die "the backup $BACKUP isn't sound; nothing was changed"
echo "backed up to $BACKUP"

{
  echo 'BEGIN EXCLUSIVE;'
  for (( v = have + 1; v <= TARGET; v++ )); do "step_$v"; done
  echo "PRAGMA user_version = $TARGET;"
  echo 'COMMIT;'
} | sqlite3 -bail "$DB" || die "the update failed; the database is as it was"

[[ $(sqlite3 "$DB" 'PRAGMA integrity_check; PRAGMA foreign_key_check;') == ok ]] ||
  die "the updated database failed its check: don't start the server; put $BACKUP back in its place"
echo "updated from version $have to $TARGET: start the server"
