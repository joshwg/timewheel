// Tasks and their history.

package store

import (
	"database/sql"
	"errors"
	"time"

	"timewheel/internal/schedule"
)

// ErrConflict is returned by SetTaskState when the task changed since it
// was read (the reminder loop and a user acting at the same moment).
var ErrConflict = errors.New("the task changed meanwhile; try again")

// Task is a recurring reminder.
type Task struct {
	ID         int64
	OwnerID    int64
	FamilyID   *int64 // set: shared with that family
	AssigneeID *int64 // set: only this person is notified
	Title      string
	Notes      string
	Rule       schedule.Rule
	Timezone   string
	// ReminderMax is how many follow-up reminders an occurrence gets if it
	// isn't done, ReminderIntervalMinutes apart.
	ReminderMax             int
	ReminderIntervalMinutes int
	State                   TaskState
	CreatedAt               time.Time
	UpdatedAt               time.Time

	// Joined for display.
	OwnerName    string
	AssigneeName string
	FamilyName   string
}

// TaskState is the part of a task the reminder loop and the Done/Skip
// buttons change.
type TaskState struct {
	Paused bool
	// DueAt is the current occurrence; nil when there is none left (a
	// one-time task that is done).
	DueAt *time.Time
	// NotifiedAt is when the current occurrence was first announced; nil
	// while it is still upcoming.
	NotifiedAt *time.Time
	// RemindersSent counts the follow-ups sent for the current occurrence.
	RemindersSent  int
	LastNotifiedAt *time.Time
	// HoldUntil, set by an Undo, keeps the current occurrence from being
	// marked missed before then (the end of that day).
	HoldUntil *time.Time
	// PausedUntil is when a paused task resumes on its own; nil while it
	// is paused until someone resumes it (or isn't paused).
	PausedUntil *time.Time
}

// Pending reports whether the current occurrence has been announced and is
// waiting to be done.
func (st TaskState) Pending() bool { return st.DueAt != nil && st.NotifiedAt != nil }

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.UnixMilli() == b.UnixMilli()
}

// Equal reports whether two states are the same as stored.
func (st TaskState) Equal(o TaskState) bool {
	return st.Paused == o.Paused && st.RemindersSent == o.RemindersSent &&
		sameTime(st.DueAt, o.DueAt) && sameTime(st.NotifiedAt, o.NotifiedAt) && sameTime(st.LastNotifiedAt, o.LastNotifiedAt) &&
		sameTime(st.HoldUntil, o.HoldUntil) && sameTime(st.PausedUntil, o.PausedUntil)
}

const taskCols = `t.id, t.owner_id, t.family_id, t.assignee_id, t.title, t.notes,
	t.repeat, t.every, t.weekdays, t.month_day, t.month, t.time_of_day, t.start_date, t.timezone,
	t.reminder_max, t.reminder_interval_minutes, t.paused, t.due_at, t.notified_at, t.reminders_sent, t.last_notified_at,
	t.hold_until, t.paused_until, t.created_at, t.updated_at,
	COALESCE(NULLIF(o.display_name, ''), o.username), COALESCE(NULLIF(a.display_name, ''), a.username, ''), COALESCE(f.name, '')`

const taskFrom = ` FROM tasks t JOIN users o ON o.id = t.owner_id
	LEFT JOIN users a ON a.id = t.assignee_id LEFT JOIN families f ON f.id = t.family_id `

func scanTask(row scanner) (Task, error) {
	var t Task
	var family, assignee, due, notified, last, hold, pausedUntil sql.NullInt64
	var repeat, start string
	var month, created, updated int64
	err := row.Scan(&t.ID, &t.OwnerID, &family, &assignee, &t.Title, &t.Notes,
		&repeat, &t.Rule.Every, &t.Rule.Weekdays, &t.Rule.MonthDay, &month, &t.Rule.TimeOfDay, &start, &t.Timezone,
		&t.ReminderMax, &t.ReminderIntervalMinutes, &t.State.Paused, &due, &notified, &t.State.RemindersSent, &last,
		&hold, &pausedUntil, &created, &updated, &t.OwnerName, &t.AssigneeName, &t.FamilyName)
	if err != nil {
		return Task{}, notFound(err)
	}
	t.FamilyID, t.AssigneeID = idFromNull(family), idFromNull(assignee)
	t.Rule.Repeat, t.Rule.Month = schedule.Repeat(repeat), time.Month(month)
	if t.Rule.Start, err = schedule.ParseDate(start); err != nil {
		return Task{}, err
	}
	t.State.DueAt, t.State.NotifiedAt, t.State.LastNotifiedAt = fromNull(due), fromNull(notified), fromNull(last)
	t.State.HoldUntil, t.State.PausedUntil = fromNull(hold), fromNull(pausedUntil)
	t.CreatedAt, t.UpdatedAt = fromMS(created), fromMS(updated)
	return t, nil
}

func (s *Store) queryTasks(query string, args ...any) ([]Task, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Task returns the task with this id.
func (s *Store) Task(id int64) (Task, error) {
	return scanTask(s.db.QueryRow("SELECT "+taskCols+taskFrom+"WHERE t.id = ?", id))
}

// VisibleTasks returns the tasks a user can see: their own and their
// family's, soonest first, with paused and finished ones last.
func (s *Store) VisibleTasks(u User) ([]Task, error) {
	return s.queryTasks("SELECT "+taskCols+taskFrom+`WHERE t.owner_id = ? OR (t.family_id IS NOT NULL AND t.family_id = ?)
		ORDER BY t.paused, t.due_at IS NULL, t.due_at, t.title`, u.ID, idPtr(u.FamilyID))
}

// ActiveTasks returns the tasks the reminder loop must look at: not
// paused, and either announced and waiting or due by now.
func (s *Store) ActiveTasks(now time.Time) ([]Task, error) {
	return s.queryTasks("SELECT "+taskCols+taskFrom+`WHERE t.paused = 0 AND t.due_at IS NOT NULL
		AND (t.notified_at IS NOT NULL OR t.due_at <= ?) ORDER BY t.due_at`, ms(now))
}

// PauseEnded returns the paused tasks whose pause ends by now.
func (s *Store) PauseEnded(now time.Time) ([]Task, error) {
	return s.queryTasks("SELECT "+taskCols+taskFrom+`WHERE t.paused = 1 AND t.paused_until IS NOT NULL
		AND t.paused_until <= ? ORDER BY t.paused_until`, ms(now))
}

// Event is one line of a task's history.
type Event struct {
	ID       int64
	TaskID   int64
	UserID   *int64
	UserName string
	Kind     string
	DueAt    *time.Time
	Note     string
	At       time.Time
}

// Event kinds.
const (
	EventCreated   = "created"
	EventEdited    = "edited"
	EventNotified  = "notified"
	EventReminded  = "reminded"
	EventCompleted = "completed"
	EventSkipped   = "skipped"
	EventPostponed = "postponed" // put off until tomorrow; DueAt is the new time
	EventMissed    = "missed"
	EventPaused    = "paused"
	EventResumed   = "resumed"
	EventDeleted   = "deleted" // in the activity log only: the history goes with the task
)

// addEvent adds a line to a task's history, and to the activity log.
func addEvent(tx *sql.Tx, e Event) error {
	_, err := tx.Exec("INSERT INTO task_events (task_id, user_id, kind, due_at, note, at) VALUES (?, ?, ?, ?, ?, ?)",
		e.TaskID, idPtr(e.UserID), e.Kind, msPtr(e.DueAt), e.Note, ms(e.At))
	if err != nil {
		return err
	}
	return logTaskEvent(tx, e)
}

// AddEvent adds one line to a task's history.
func (s *Store) AddEvent(e Event) error {
	return s.tx(func(tx *sql.Tx) error { return addEvent(tx, e) })
}

// CreateTask adds a task with its first state and a "created" event.
func (s *Store) CreateTask(t Task, by int64, now time.Time) (int64, error) {
	var id int64
	err := s.tx(func(tx *sql.Tx) error {
		var err error
		id, err = insertTask(tx, t, by, now)
		return err
	})
	return id, err
}

// insertTask adds a task and its "created" event inside a transaction.
func insertTask(tx *sql.Tx, t Task, by int64, now time.Time) (int64, error) {
	res, err := tx.Exec(`INSERT INTO tasks (owner_id, family_id, assignee_id, title, notes, repeat, every, weekdays, month_day,
			month, time_of_day, start_date, timezone, reminder_max, reminder_interval_minutes, paused, due_at, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.OwnerID, idPtr(t.FamilyID), idPtr(t.AssigneeID), t.Title, t.Notes, string(t.Rule.Repeat), t.Rule.Every,
		t.Rule.Weekdays, t.Rule.MonthDay, int(t.Rule.Month), t.Rule.TimeOfDay, t.Rule.Start.String(), t.Timezone,
		t.ReminderMax, t.ReminderIntervalMinutes, t.State.Paused, msPtr(t.State.DueAt), ms(now), ms(now))
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, addEvent(tx, Event{TaskID: id, UserID: &by, Kind: EventCreated, At: now})
}

// UpdateTask saves an edited task: its fields and a fresh state (an edit
// restarts the current occurrence), with an "edited" event.
func (s *Store) UpdateTask(t Task, by int64, now time.Time) error {
	return s.tx(func(tx *sql.Tx) error {
		err := affected(tx.Exec(`UPDATE tasks SET family_id = ?, assignee_id = ?, title = ?, notes = ?, repeat = ?, every = ?,
			weekdays = ?, month_day = ?, month = ?, time_of_day = ?, start_date = ?, timezone = ?, reminder_max = ?,
			reminder_interval_minutes = ?, paused = ?, due_at = ?, notified_at = ?, reminders_sent = ?, last_notified_at = ?,
			hold_until = ?, paused_until = ?, updated_at = ? WHERE id = ?`,
			idPtr(t.FamilyID), idPtr(t.AssigneeID), t.Title, t.Notes, string(t.Rule.Repeat), t.Rule.Every,
			t.Rule.Weekdays, t.Rule.MonthDay, int(t.Rule.Month), t.Rule.TimeOfDay, t.Rule.Start.String(), t.Timezone,
			t.ReminderMax, t.ReminderIntervalMinutes, t.State.Paused, msPtr(t.State.DueAt), msPtr(t.State.NotifiedAt),
			t.State.RemindersSent, msPtr(t.State.LastNotifiedAt), msPtr(t.State.HoldUntil), msPtr(t.State.PausedUntil), ms(now), t.ID))
		if err != nil {
			return err
		}
		return addEvent(tx, Event{TaskID: t.ID, UserID: &by, Kind: EventEdited, At: now})
	})
}

// SetTaskState changes a task's state from old to new, adding events, but
// only if its state is still old; otherwise it returns ErrConflict.
func (s *Store) SetTaskState(id int64, old, new TaskState, now time.Time, events ...Event) error {
	return s.tx(func(tx *sql.Tx) error {
		t, err := scanTask(tx.QueryRow("SELECT "+taskCols+taskFrom+"WHERE t.id = ?", id))
		if err != nil {
			return err
		}
		if !t.State.Equal(old) {
			return ErrConflict
		}
		if err := writeState(tx, id, new, now); err != nil {
			return err
		}
		for _, e := range events {
			e.TaskID = id
			if err := addEvent(tx, e); err != nil {
				return err
			}
		}
		return nil
	})
}

// writeState saves a task's state inside a transaction.
func writeState(tx *sql.Tx, id int64, st TaskState, now time.Time) error {
	_, err := tx.Exec(`UPDATE tasks SET paused = ?, due_at = ?, notified_at = ?, reminders_sent = ?, last_notified_at = ?,
		hold_until = ?, paused_until = ?, updated_at = ? WHERE id = ?`, st.Paused, msPtr(st.DueAt), msPtr(st.NotifiedAt),
		st.RemindersSent, msPtr(st.LastNotifiedAt), msPtr(st.HoldUntil), msPtr(st.PausedUntil), ms(now), id)
	return err
}

// UndoAnswer takes back event e (a task's done or skipped): it puts the
// task's state back from old to prev and deletes e from the task's history
// and the activity log, as if it never happened. It returns ErrConflict if
// the state is no longer old.
func (s *Store) UndoAnswer(e Event, old, prev TaskState, now time.Time) error {
	return s.tx(func(tx *sql.Tx) error {
		t, err := scanTask(tx.QueryRow("SELECT "+taskCols+taskFrom+"WHERE t.id = ?", e.TaskID))
		if err != nil {
			return err
		}
		if !t.State.Equal(old) {
			return ErrConflict
		}
		// e must still be the task's latest event: the reminder loop may
		// have announced the next occurrence meanwhile.
		var newest int64
		if err := tx.QueryRow(`SELECT id FROM task_events WHERE task_id = ? ORDER BY at DESC, id DESC LIMIT 1`,
			e.TaskID).Scan(&newest); err != nil {
			return err
		}
		if newest != e.ID {
			return ErrConflict
		}
		if err := writeState(tx, e.TaskID, prev, now); err != nil {
			return err
		}
		if err := affected(tx.Exec("DELETE FROM task_events WHERE id = ? AND task_id = ?", e.ID, e.TaskID)); err != nil {
			return err
		}
		var a Activity
		var family, owner sql.NullInt64
		err = tx.QueryRow(`SELECT id, family_id, owner_id, private FROM activity
			WHERE subject_type = 'task' AND subject_id = ? AND kind = ? AND at = ? ORDER BY id DESC LIMIT 1`,
			e.TaskID, e.Kind, ms(e.At)).Scan(&a.ID, &family, &owner, &a.Private)
		if errors.Is(err, sql.ErrNoRows) {
			return nil // already pruned from the log
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM activity WHERE id = ?", a.ID); err != nil {
			return err
		}
		a.FamilyID, a.OwnerID = idFromNull(family), idFromNull(owner)
		s.noteTouched(a)
		return nil
	})
}

// NoteEvent sets the note of task taskID's event of this kind at at, in
// its history and its activity entry: the reminder loop saves an
// announcement before sending it, then notes how the sending went.
func (s *Store) NoteEvent(taskID int64, kind string, at time.Time, note string) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE task_events SET note = ? WHERE task_id = ? AND kind = ? AND at = ?",
			note, taskID, kind, ms(at)); err != nil {
			return err
		}
		rows, err := tx.Query(`UPDATE activity SET detail = ? WHERE subject_type = 'task' AND subject_id = ? AND kind = ? AND at = ?
			RETURNING id, family_id, owner_id, private`, note, taskID, kind, ms(at))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Activity
			var family, owner sql.NullInt64
			if err := rows.Scan(&a.ID, &family, &owner, &a.Private); err != nil {
				return err
			}
			a.FamilyID, a.OwnerID = idFromNull(family), idFromNull(owner)
			s.noteTouched(a)
		}
		return rows.Err()
	})
}

// DeleteTask deletes a task and its history; the activity log keeps a
// "deleted" entry by user by.
func (s *Store) DeleteTask(id, by int64, now time.Time) error {
	return s.tx(func(tx *sql.Tx) error {
		if err := logTaskEvent(tx, Event{TaskID: id, UserID: &by, Kind: EventDeleted, At: now}); err != nil {
			return err
		}
		return affected(tx.Exec("DELETE FROM tasks WHERE id = ?", id))
	})
}

// Events returns a task's latest events, newest first.
func (s *Store) Events(taskID int64, limit int) ([]Event, error) {
	rows, err := s.db.Query(`SELECT e.id, e.task_id, e.user_id, COALESCE(NULLIF(u.display_name, ''), u.username, ''),
		e.kind, e.due_at, e.note, e.at FROM task_events e LEFT JOIN users u ON u.id = e.user_id
		WHERE e.task_id = ? ORDER BY e.at DESC, e.id DESC LIMIT ?`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var user, due sql.NullInt64
		var at int64
		if err := rows.Scan(&e.ID, &e.TaskID, &user, &e.UserName, &e.Kind, &due, &e.Note, &at); err != nil {
			return nil, err
		}
		e.UserID, e.DueAt, e.At = idFromNull(user), fromNull(due), fromMS(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// TaskCountsByOwner returns how many tasks each user owns, by user id.
func (s *Store) TaskCountsByOwner() (map[int64]int, error) {
	rows, err := s.db.Query("SELECT owner_id, COUNT(*) FROM tasks GROUP BY owner_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// Ping checks the database answers (for the health check).
func (s *Store) Ping() error {
	var one int
	return s.db.QueryRow("SELECT 1").Scan(&one)
}
