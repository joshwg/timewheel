// The activity log: what happened to tasks (including the notifications
// they sent), recipe books and devices, kept per family.

package store

import (
	"database/sql"
	"strings"
	"time"

	"timewheel/internal/fold"
)

// What an activity entry is about.
const (
	SubjectTask   = "task"
	SubjectBook   = "book"
	SubjectDevice = "device"
)

// Activity is one entry in the log.
type Activity struct {
	ID int64
	At time.Time
	// FamilyID is the owner's family at the time: the log the entry is
	// in. OwnerID is whose task, book or device it is about.
	FamilyID *int64
	OwnerID  *int64
	// Private entries (a private task, a device) are shown only to their
	// owner (and administrators), not to the rest of the family.
	Private bool
	// ActorID did it; nil for Timewheel itself (the reminder loop).
	ActorID   *int64
	ActorName string
	// AsAdmin: the actor did it only as an administrator.
	AsAdmin     bool
	SubjectType string // SubjectTask, ...
	SubjectID   int64
	Kind        string // created, edited, notified, ...
	Subject     string // the task's title, book's or device's name, at the time
	// DueAt is when the task occurrence it is about was due (for a
	// postponed one, its new time); nil when it isn't about one.
	DueAt  *time.Time
	Detail string // who was notified and how, a completion note, ...
	// Exists: the task or book is still there (listing only).
	Exists bool
}

// LogActivity adds an entry; FamilyID is filled from the owner when nil.
func (s *Store) LogActivity(a Activity) error {
	return s.tx(func(tx *sql.Tx) error { return logActivity(tx, a) })
}

func logActivity(tx *sql.Tx, a Activity) error {
	_, err := tx.Exec(`INSERT INTO activity (at, family_id, owner_id, private, actor_id, actor_name, as_admin,
		subject_type, subject_id, kind, subject, detail)
		VALUES (?, COALESCE(?, (SELECT family_id FROM users WHERE id = ?)), ?, ?, ?,
		COALESCE((SELECT COALESCE(NULLIF(display_name, ''), username) FROM users WHERE id = ?), ?), ?, ?, ?, ?, ?, ?)`,
		ms(a.At), idPtr(a.FamilyID), idPtr(a.OwnerID), idPtr(a.OwnerID), a.Private, idPtr(a.ActorID),
		idPtr(a.ActorID), a.ActorName, a.AsAdmin, a.SubjectType, a.SubjectID, a.Kind, a.Subject, a.Detail)
	return err
}

// logTaskEvent copies a task history event into the activity log, with
// the task's title, owner and family as they are now. A private task's
// entries are private. AsAdmin follows tasks.OnBehalf.
func logTaskEvent(tx *sql.Tx, e Event) error {
	_, err := tx.Exec(`INSERT INTO activity (at, family_id, owner_id, private, actor_id, actor_name, as_admin,
		subject_type, subject_id, kind, subject, detail, due_at)
		SELECT ?, COALESCE(t.family_id, o.family_id), t.owner_id, t.family_id IS NULL, a.id,
			COALESCE(NULLIF(a.display_name, ''), a.username, ''),
			COALESCE(a.is_admin = 1 AND a.id != t.owner_id
				AND NOT (t.family_id IS NOT NULL AND a.family_id IS NOT NULL AND a.family_id = t.family_id), 0),
			'task', t.id, ?, t.title, ?, ?
		FROM tasks t JOIN users o ON o.id = t.owner_id LEFT JOIN users a ON a.id = ?
		WHERE t.id = ?`, ms(e.At), e.Kind, e.Note, msPtr(e.DueAt), idPtr(e.UserID), e.TaskID)
	return err
}

// ActivityFilter says which entries to list.
type ActivityFilter struct {
	// Viewer, when set, limits the list to what they may see: their
	// family's entries but for other people's private ones, and their own.
	Viewer *User
	// FamilyID, when set, limits it to one family's log; UserID to
	// entries about or by one person (administrators' views).
	FamilyID *int64
	UserID   int64
	// Types limits it to some subject types; "notified" stands for the
	// notifications tasks sent (task entries of kind notified or reminded).
	Types []string
	// Before, when set, lists only entries older than that id (paging);
	// Since only entries from then on.
	Before int64
	Since  time.Time
	// Search, when set, lists only entries whose subject, detail or
	// actor's name contains it, case ignored.
	Search string
	Limit  int
}

// ListActivity returns entries newest first.
func (s *Store) ListActivity(f ActivityFilter) ([]Activity, error) {
	var where []string
	var args []any
	if v := f.Viewer; v != nil {
		where = append(where, "(a.owner_id = ? OR (COALESCE(a.family_id, -1) = ? AND a.private = 0))")
		args = append(args, v.ID, familyKey(v.FamilyID))
	}
	if f.FamilyID != nil {
		where = append(where, "a.family_id = ?")
		args = append(args, *f.FamilyID)
	}
	if f.UserID != 0 {
		where = append(where, "(a.owner_id = ? OR a.actor_id = ?)")
		args = append(args, f.UserID, f.UserID)
	}
	if len(f.Types) > 0 {
		var any []string
		for _, t := range f.Types {
			if t == "notified" {
				any = append(any, "(a.subject_type = 'task' AND a.kind IN ('notified', 'reminded'))")
			} else {
				any = append(any, "a.subject_type = ?")
				args = append(args, t)
			}
		}
		where = append(where, "("+strings.Join(any, " OR ")+")")
	}
	if f.Before > 0 {
		where = append(where, "a.id < ?")
		args = append(args, f.Before)
	}
	if f.Search != "" {
		where = append(where, "(instr(fold(a.subject), ?) > 0 OR instr(fold(a.detail), ?) > 0 OR instr(fold(a.actor_name), ?) > 0)")
		k := fold.Key(f.Search)
		args = append(args, k, k, k)
	}
	if !f.Since.IsZero() {
		where = append(where, "a.at >= ?")
		args = append(args, ms(f.Since))
	}
	q := `SELECT a.id, a.at, a.family_id, a.owner_id, a.private, a.actor_id, a.actor_name, a.as_admin,
		a.subject_type, a.subject_id, a.kind, a.subject, a.detail, a.due_at,
		CASE a.subject_type WHEN 'task' THEN EXISTS (SELECT 1 FROM tasks WHERE id = a.subject_id)
			WHEN 'book' THEN EXISTS (SELECT 1 FROM books WHERE id = a.subject_id) ELSE 0 END
		FROM activity a`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY a.id DESC LIMIT ?"
	args = append(args, f.Limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Activity
	for rows.Next() {
		var a Activity
		var at int64
		var family, owner, actor, due sql.NullInt64
		if err := rows.Scan(&a.ID, &at, &family, &owner, &a.Private, &actor, &a.ActorName, &a.AsAdmin,
			&a.SubjectType, &a.SubjectID, &a.Kind, &a.Subject, &a.Detail, &due, &a.Exists); err != nil {
			return nil, err
		}
		a.At, a.FamilyID, a.OwnerID, a.ActorID = fromMS(at), idFromNull(family), idFromNull(owner), idFromNull(actor)
		a.DueAt = fromNull(due)
		out = append(out, a)
	}
	return out, rows.Err()
}

// LastActivityID is the newest entry's id, 0 when the log is empty.
func (s *Store) LastActivityID() (int64, error) {
	var id int64
	err := s.db.QueryRow("SELECT COALESCE(MAX(id), 0) FROM activity").Scan(&id)
	return id, err
}

// ActivityAfter returns up to limit entries newer than id, oldest first,
// with only who may see them filled in (family, owner, private).
func (s *Store) ActivityAfter(id int64, limit int) ([]Activity, error) {
	rows, err := s.db.Query("SELECT id, family_id, owner_id, private FROM activity WHERE id > ? ORDER BY id LIMIT ?", id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Activity
	for rows.Next() {
		var a Activity
		var family, owner sql.NullInt64
		if err := rows.Scan(&a.ID, &family, &owner, &a.Private); err != nil {
			return nil, err
		}
		a.FamilyID, a.OwnerID = idFromNull(family), idFromNull(owner)
		out = append(out, a)
	}
	return out, rows.Err()
}

// pruneActivity drops the entries that are both older than before and
// not among their family's newest keep (someone without a family counts
// as their own): a family keeps whichever is more, its recent entries or
// its last keep.
func pruneActivity(db *sql.DB, before time.Time, keep int) error {
	_, err := db.Exec(`DELETE FROM activity WHERE at < ? AND id IN (SELECT id FROM (
		SELECT id, ROW_NUMBER() OVER (PARTITION BY COALESCE(family_id, -COALESCE(owner_id, 0)) ORDER BY id DESC) AS n
		FROM activity) WHERE n > ?)`, ms(before), keep)
	return err
}
