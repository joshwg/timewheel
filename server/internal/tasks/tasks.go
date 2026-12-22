// Package tasks is what can be done with tasks, for the website and the
// app's API alike: who may see and change a task, creating and editing
// one from a person's input, marking an occurrence done or skipped or
// putting it off until tomorrow, pausing, and the reminder loop that announces due tasks and repeats the
// reminder until someone acts.
//
// An occurrence's life: upcoming (DueAt set, NotifiedAt nil) → due (the
// loop announced it: NotifiedAt set, follow-up reminders every
// ReminderIntervalMinutes up to ReminderMax) → done or skipped by a person,
// or missed when the next occurrence comes round or the reminders run out
// (one interval after the last), whichever is first; then the people it is
// for are told, and it moves on to the next occurrence. A person may also
// put it off until tomorrow, which makes it upcoming again. Each move goes to
// the task's history.
package tasks

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"timewheel/internal/auth"
	"timewheel/internal/config"
	"timewheel/internal/notify"
	"timewheel/internal/schedule"
	"timewheel/internal/store"
)

// Errors returned to the website and API.
var (
	// ErrForbidden: the user can't see or change this task.
	ErrForbidden = errors.New("you can't change that task")
	// ErrNothingDue: the task has no occurrence to complete or skip.
	ErrNothingDue = errors.New("that task has nothing due")
	// ErrCantUndo: the task has no done or skipped from today to take
	// back, or something has happened to it since.
	ErrCantUndo = errors.New("that can't be undone any more")
)

// InvalidError is a problem with what the user entered; its message is
// meant for them.
type InvalidError struct{ Msg string }

func (e *InvalidError) Error() string { return e.Msg }

func invalid(format string, args ...any) error { return &InvalidError{fmt.Sprintf(format, args...)} }

// Service does task operations against a store, and sends notifications.
type Service struct {
	Store  *store.Store
	Notify *notify.Dispatcher
	// BaseURL is the website's address, for links in emails
	// ("https://timewheel.example.com").
	BaseURL string
	Log     *log.Logger
	// Now is the clock; nil uses time.Now (tests set it).
	Now func() time.Time

	testMu sync.Mutex
	testAt map[int64]time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ---- access ----

// CanSee reports whether u may see (and so act on) t: their own task, or
// one shared with their family. Family members trust each other: anyone
// who sees a task may edit it, complete it or pause it. Administrators
// may see and act on every task (see admin.go).
func CanSee(u store.User, t store.Task) bool {
	return t.OwnerID == u.ID || u.InFamily(t.FamilyID) || u.IsAdmin
}

// CanDelete reports whether u may delete t: its owner, or an administrator.
func CanDelete(u store.User, t store.Task) bool { return t.OwnerID == u.ID || u.IsAdmin }

// Get returns a task u may see.
func (s *Service) Get(u store.User, id int64) (store.Task, error) {
	t, err := s.Store.Task(id)
	if err != nil {
		return store.Task{}, err
	}
	if !CanSee(u, t) {
		return store.Task{}, store.ErrNotFound // don't reveal that it exists
	}
	return t, nil
}

// ---- input ----

// Input is a task as a person enters it, on the website or in the app.
type Input struct {
	Title    string `json:"title"`
	Notes    string `json:"notes"`
	Repeat   string `json:"repeat"`    // once, daily, weekly, monthly, yearly
	Every    int    `json:"every"`     // N in "every N weeks"; 0 means 1
	Weekdays []int  `json:"weekdays"`  // weekly: 0 = Sunday … 6 = Saturday
	MonthDay int    `json:"month_day"` // monthly/yearly: 1–31, -1 = last day, 0 = the start date's day
	Month    int    `json:"month"`     // yearly: 1–12, 0 = the start date's month
	Time     string `json:"time"`      // "HH:MM", 24-hour
	Start    string `json:"start"`     // "YYYY-MM-DD"; "" = today
	Timezone string `json:"timezone"`  // IANA name; "" = the user's
	// Shared puts the task in the user's family, for everyone to see.
	Shared bool `json:"shared"`
	// AssigneeID, when not 0, is the one family member who is notified;
	// otherwise a shared task notifies the whole family, a private one its owner.
	AssigneeID  int64 `json:"assignee_id"`
	ReminderMax int   `json:"reminder_max"`
	// ReminderMins is the time between follow-ups in minutes, 0 for a day
	// (see ValidInterval). ReminderHrs is the same in whole hours, rounded
	// up, for app versions before 0.3.1, which know only that one: see
	// intervalMinutes for which counts.
	ReminderMins int  `json:"reminder_interval_minutes"`
	ReminderHrs  int  `json:"reminder_interval_hours,omitempty"`
	Paused       bool `json:"paused"`
}

// InputFor is the input that would recreate t, for filling in its edit form.
func InputFor(t store.Task) Input {
	in := Input{
		Title: t.Title, Notes: t.Notes, Repeat: string(t.Rule.Repeat), Every: t.Rule.Every,
		MonthDay: t.Rule.MonthDay, Month: int(t.Rule.Month), Time: fmt.Sprintf("%02d:%02d", t.Rule.TimeOfDay/60, t.Rule.TimeOfDay%60),
		Start: t.Rule.Start.String(), Timezone: t.Timezone, Shared: t.FamilyID != nil,
		ReminderMax: t.ReminderMax, ReminderMins: t.ReminderIntervalMinutes, ReminderHrs: hoursUp(t.ReminderIntervalMinutes), Paused: t.State.Paused,
	}
	for d := range 7 {
		if t.Rule.Weekdays&(1<<d) != 0 {
			in.Weekdays = append(in.Weekdays, d)
		}
	}
	if t.AssigneeID != nil {
		in.AssigneeID = *t.AssigneeID
	}
	return in
}

// DefaultInput is a new task's form: weekly on today's weekday at 9:00,
// with up to three daily follow-up reminders.
func DefaultInput(u store.User, now time.Time) Input {
	loc := loadLocation(u.Timezone)
	return Input{Repeat: "weekly", Every: 1, Weekdays: []int{int(now.In(loc).Weekday())}, Time: "09:00",
		Start: schedule.DateOf(now.In(loc)).String(), Timezone: u.Timezone, Shared: u.FamilyID != nil,
		ReminderMax: 3, ReminderMins: 24 * 60}
}

// loadLocation returns the named zone, or UTC when it is unknown (it was
// validated when saved, so that only happens if tzdata changes).
func loadLocation(name string) *time.Location {
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return loc
}

// ValidTimezone reports whether name is a usable IANA zone name.
func ValidTimezone(name string) bool { return auth.ValidTimezone(name) }

// build checks in and turns it into the task's fields (not its state).
func (s *Service) build(u store.User, in Input, t *store.Task) error {
	t.Title = strings.TrimSpace(in.Title)
	t.Notes = strings.TrimSpace(strings.ReplaceAll(in.Notes, "\r\n", "\n"))
	if t.Title == "" {
		return invalid("a title is required")
	}
	if utf8.RuneCountInString(t.Title) > config.TaskTitleMaxLength {
		return invalid("title must be at most %d characters", config.TaskTitleMaxLength)
	}
	if utf8.RuneCountInString(t.Notes) > config.TaskNotesMaxLength {
		return invalid("notes must be at most %d characters", config.TaskNotesMaxLength)
	}
	t.Timezone = in.Timezone
	if t.Timezone == "" {
		t.Timezone = u.Timezone
	}
	if !ValidTimezone(t.Timezone) {
		return invalid("unknown time zone %q", t.Timezone)
	}
	loc := loadLocation(t.Timezone)

	r := schedule.Rule{Repeat: schedule.Repeat(in.Repeat), Every: max(in.Every, 1), MonthDay: in.MonthDay, Month: time.Month(in.Month)}
	var err error
	if r.TimeOfDay, err = schedule.ParseTimeOfDay(in.Time); err != nil {
		return invalid("%v", err)
	}
	if strings.TrimSpace(in.Start) == "" {
		r.Start = schedule.DateOf(s.now().In(loc))
	} else if r.Start, err = schedule.ParseDate(in.Start); err != nil {
		return invalid("%v", err)
	}
	for _, d := range in.Weekdays {
		if d < 0 || d > 6 {
			return invalid("weekday %d isn't 0–6", d)
		}
		r.Weekdays |= 1 << d
	}
	switch r.Repeat {
	case schedule.Once:
		r.Every = 1
	case schedule.Weekly:
		if r.Weekdays == 0 {
			r.Weekdays = 1 << time.Date(r.Start.Year, r.Start.Month, r.Start.Day, 0, 0, 0, 0, time.UTC).Weekday()
		}
	case schedule.Monthly, schedule.Yearly:
		if r.MonthDay == 0 {
			r.MonthDay = r.Start.Day
		}
		if r.Repeat == schedule.Yearly && r.Month == 0 {
			r.Month = r.Start.Month
		}
	}
	// Keep only the fields the repeat uses, so stored rules compare simply.
	if r.Repeat != schedule.Weekly {
		r.Weekdays = 0
	}
	if r.Repeat != schedule.Monthly && r.Repeat != schedule.Yearly {
		r.MonthDay = 0
	}
	if r.Repeat != schedule.Yearly {
		r.Month = 0
	}
	if err := r.Validate(config.TaskRepeatEveryMax); err != nil {
		return invalid("%v", err)
	}
	t.Rule = r

	if in.ReminderMax < 0 || in.ReminderMax > config.ReminderMaxCount {
		return invalid("follow-up reminders must be between 0 and %d", config.ReminderMaxCount)
	}
	t.ReminderIntervalMinutes = intervalMinutes(in.ReminderMins, in.ReminderHrs)
	if !ValidInterval(t.ReminderIntervalMinutes) {
		return invalid("the time between reminders must be %d to %d minutes in steps of %d, 1 to %d hours, or 1 to %d days",
			config.ReminderMinutesStep, config.ReminderMinutesMax, config.ReminderMinutesStep, config.ReminderHoursMax, config.ReminderDaysMax)
	}
	// The follow-ups must fit before the next occurrence (the forms warn
	// when they cut the count down; the API cuts it quietly).
	t.ReminderMax = min(in.ReminderMax, MaxReminders(r, t.ReminderIntervalMinutes))

	// Sharing and assignment. An edit by a family member keeps the task's
	// family; a new or private task uses the editor's.
	t.FamilyID, t.AssigneeID = nil, nil
	family := u.FamilyID
	if in.Shared {
		if family == nil {
			return invalid("you aren't in a family, so the task can't be shared")
		}
		t.FamilyID = family
	}
	if in.AssigneeID != 0 {
		switch {
		case t.FamilyID == nil && (in.AssigneeID == t.OwnerID || in.AssigneeID == u.ID):
			// A private task notifies its owner anyway.
		case t.FamilyID == nil:
			return invalid("only a shared task can be assigned to someone else")
		default:
			a, err := s.Store.User(in.AssigneeID)
			if err != nil || !a.InFamily(t.FamilyID) || a.Disabled {
				return invalid("the assignee must be a member of your family")
			}
			t.AssigneeID = &a.ID
		}
	}
	return nil
}

// firstState is the state of a new, edited or resumed task: the first
// occurrence from now, nothing announced yet.
func firstState(t store.Task, paused bool, now time.Time) (store.TaskState, error) {
	st := store.TaskState{Paused: paused}
	due, ok := t.Rule.First(now, loadLocation(t.Timezone))
	if !ok {
		if t.Rule.Repeat == schedule.Once {
			return st, invalid("that date and time has already passed")
		}
		return st, invalid("that schedule never comes due")
	}
	st.DueAt = &due
	return st, nil
}

// Create makes a task owned by u.
func (s *Service) Create(u store.User, in Input) (int64, error) { return s.CreateFor(u, 0, in) }

// CreateFor makes a task owned by ownerID (0: u), which only an
// administrator may do for someone else.
func (s *Service) CreateFor(u store.User, ownerID int64, in Input) (int64, error) {
	owner, err := s.forUser(u, ownerID)
	if err != nil {
		return 0, err
	}
	t := store.Task{OwnerID: owner.ID}
	if err := s.build(owner, in, &t); err != nil {
		return 0, err
	}
	if err := s.checkTitle(owner, t.Title, 0); err != nil {
		return 0, err
	}
	now := s.now()
	if t.State, err = firstState(t, in.Paused, now); err != nil {
		return 0, err
	}
	id, err := s.Store.CreateTask(t, u.ID, now)
	if err == nil {
		s.TellOwner(u, owner.ID, t.FamilyID, "created the task "+quote(t.Title), fmt.Sprintf("/tasks/%d", id))
	}
	return id, err
}

// Update edits a task u may see. The current occurrence starts over from
// the new schedule.
func (s *Service) Update(u store.User, id int64, in Input) error {
	t, err := s.Get(u, id)
	if err != nil {
		return err
	}
	// An administrator edits as the owner would.
	family := t.FamilyID
	editor, err := s.actor(u, t.OwnerID, t.FamilyID)
	if err != nil {
		return err
	}
	// A member editing someone else's shared task can't take it out of
	// the family: only its owner can make it private.
	if t.OwnerID != editor.ID && t.FamilyID != nil {
		in.Shared = true
	}
	old := t.Title
	if err := s.build(editor, in, &t); err != nil {
		return err
	}
	// A new title mustn't be taken (an old clash may stay).
	if titleKey(t.Title) != titleKey(old) {
		if err := s.checkTitle(editor, t.Title, t.ID); err != nil {
			return err
		}
	}
	now := s.now()
	wasPaused := t.State
	if t.State, err = firstState(t, in.Paused, now); err != nil {
		return err
	}
	if in.Paused && wasPaused.Paused { // still paused: the pause keeps its end
		t.State.PausedUntil = wasPaused.PausedUntil
	}
	if err := s.Store.UpdateTask(t, u.ID, now); err != nil {
		return err
	}
	s.TellOwner(u, t.OwnerID, family, "edited the task "+quote(t.Title), fmt.Sprintf("/tasks/%d", t.ID))
	return nil
}

// Delete deletes a task u owns (or any, for an administrator) that u can see.
func (s *Service) Delete(u store.User, id int64) error {
	t, err := s.Get(u, id)
	if err != nil {
		return err
	}
	if !CanDelete(u, t) {
		return ErrForbidden
	}
	if err := s.Store.DeleteTask(id, u.ID, s.now()); err != nil {
		return err
	}
	s.TellOwner(u, t.OwnerID, t.FamilyID, "deleted the task "+quote(t.Title), "/")
	return nil
}

const minutesPerDay = 24 * 60

// ValidInterval reports whether follow-ups can be m minutes apart: whether
// it is an allowed number of minutes, hours or days.
func ValidInterval(m int) bool {
	return m > 0 && (m%config.ReminderMinutesStep == 0 && m <= config.ReminderMinutesMax ||
		m%60 == 0 && m/60 <= config.ReminderHoursMax ||
		m%minutesPerDay == 0 && m/minutesPerDay <= config.ReminderDaysMax)
}

// SplitInterval writes m minutes in the largest unit that holds it whole:
// 1440 is 1 "days", 90 is 90 "minutes". The forms show it so.
func SplitInterval(m int) (count int, unit string) {
	switch {
	case m > 0 && m%minutesPerDay == 0:
		return m / minutesPerDay, "days"
	case m > 0 && m%60 == 0:
		return m / 60, "hours"
	}
	return m, "minutes"
}

// JoinInterval is the reverse of SplitInterval; 0 for an unknown unit.
func JoinInterval(count int, unit string) int {
	switch unit {
	case "minutes":
		return count
	case "hours":
		return count * 60
	case "days":
		return count * minutesPerDay
	}
	return 0
}

// IntervalText follows "every": "5 minutes", "hour", "2 days".
func IntervalText(m int) string {
	n, unit := SplitInterval(m)
	if n == 1 {
		return strings.TrimSuffix(unit, "s")
	}
	return fmt.Sprintf("%d %s", n, unit)
}

func hoursUp(minutes int) int { return (minutes + 59) / 60 }

// intervalMinutes settles the time between follow-ups from an input's two
// fields. App versions before 0.3.1 change only the hours, and send the
// minutes back as they got them: so when the two disagree the hours are
// what the user chose. 0 in both means a day.
func intervalMinutes(minutes, hours int) int {
	if hours != 0 && hours != hoursUp(minutes) {
		return hours * 60
	}
	if minutes == 0 {
		return minutesPerDay
	}
	return minutes
}

// MaxReminders is the most follow-up reminders, minutes apart, that fit
// before r's next occurrence: all of them within the shortest gap between
// occurrences less an hour (so a daily task can be reminded 3 times every
// 6 hours, not 4). A one-time task is held only by config.ReminderMaxCount.
// app.js and app/src/reminders.ts work it out the same way.
func MaxReminders(r schedule.Rule, minutes int) int {
	gap, ok := r.ShortestGapHours()
	if !ok || minutes <= 0 {
		return config.ReminderMaxCount
	}
	return min(config.ReminderMaxCount, max(gap-1, 0)*60/minutes)
}

// ---- acting on occurrences ----

// Complete marks the task's current occurrence done (even before it is
// due) and moves to the next.
func (s *Service) Complete(u store.User, id int64, note string) error {
	return s.finish(u, id, store.EventCompleted, note, nil)
}

// Skip passes over the current occurrence without doing it.
func (s *Service) Skip(u store.User, id int64, note string) error {
	return s.finish(u, id, store.EventSkipped, note, nil)
}

// Answer completes, skips or postpones (kind store.EventCompleted,
// EventSkipped or EventPostponed) the task's occurrence due at due, and
// only that one: if it isn't the current one, it returns ErrMovedOn. It is
// for answers to a notification, which may be an old one.
func (s *Service) Answer(u store.User, id int64, kind, note string, due time.Time) error {
	if kind == store.EventPostponed {
		return s.postpone(u, id, note, &due)
	}
	return s.finish(u, id, kind, note, &due)
}

// PostponeTo says when Postpone would move t's current occurrence: to
// tomorrow (in the task's time zone), at the time of day it was due.
// ok is false when there is nothing due, or it isn't due until tomorrow
// or later anyway.
func PostponeTo(t store.Task, now time.Time) (time.Time, bool) {
	if t.State.DueAt == nil {
		return time.Time{}, false
	}
	loc := loadLocation(t.Timezone)
	due, today := t.State.DueAt.In(loc), now.In(loc)
	tomorrow := schedule.DateOf(time.Date(today.Year(), today.Month(), today.Day()+1, 12, 0, 0, 0, loc))
	to := t.Rule.At(tomorrow, loc)
	return to, to.After(due)
}

// Postpone puts the task's current occurrence off until tomorrow at the
// same time of day (see PostponeTo). It is announced again then, with its
// reminders starting over. An occurrence of a repeating task that falls
// before then is absorbed into it, not missed.
func (s *Service) Postpone(u store.User, id int64, note string) error {
	return s.postpone(u, id, note, nil)
}

// postpone does Postpone; only is as for finish.
func (s *Service) postpone(u store.User, id int64, note string, only *time.Time) error {
	note = strings.TrimSpace(note)
	if utf8.RuneCountInString(note) > config.TaskEventNoteMaxLength {
		return invalid("note must be at most %d characters", config.TaskEventNoteMaxLength)
	}
	for range 3 { // retry if the reminder loop changes it meanwhile
		t, err := s.Get(u, id)
		if err != nil {
			return err
		}
		if t.State.DueAt == nil {
			return ErrNothingDue
		}
		if only != nil && !t.State.DueAt.Equal(*only) {
			return ErrMovedOn
		}
		now := s.now()
		to, ok := PostponeTo(t, now)
		if !ok {
			return invalid("%s isn't due until tomorrow or later anyway", quote(t.Title))
		}
		next := store.TaskState{DueAt: &to, Paused: t.State.Paused}
		err = s.Store.SetTaskState(id, t.State, next, now,
			store.Event{UserID: &u.ID, Kind: store.EventPostponed, DueAt: &to, Note: note, At: now})
		if err == nil {
			s.TellOwner(u, t.OwnerID, t.FamilyID, "put off the task "+quote(t.Title)+" until tomorrow", fmt.Sprintf("/tasks/%d", t.ID))
		}
		if !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
	return store.ErrConflict
}

// finish closes the task's current occurrence as kind (done or skipped).
// With only set, it does so only if that is when the current occurrence is
// due, and otherwise returns ErrMovedOn.
func (s *Service) finish(u store.User, id int64, kind, note string, only *time.Time) error {
	note = strings.TrimSpace(note)
	if utf8.RuneCountInString(note) > config.TaskEventNoteMaxLength {
		return invalid("note must be at most %d characters", config.TaskEventNoteMaxLength)
	}
	for range 3 { // retry if the reminder loop changes it meanwhile
		t, err := s.Get(u, id)
		if err != nil {
			return err
		}
		if t.State.DueAt == nil {
			return ErrNothingDue
		}
		if only != nil && !t.State.DueAt.Equal(*only) {
			return ErrMovedOn
		}
		now := s.now()
		after := *t.State.DueAt
		if now.After(after) {
			after = now
		}
		next := store.TaskState{Paused: t.State.Paused}
		if due, ok := t.Rule.Next(after, loadLocation(t.Timezone)); ok {
			next.DueAt = &due
		}
		err = s.Store.SetTaskState(id, t.State, next, now,
			store.Event{UserID: &u.ID, Kind: kind, DueAt: t.State.DueAt, Note: note, At: now})
		if err == nil {
			what := "marked the task " + quote(t.Title) + " done"
			if kind == store.EventSkipped {
				what = "skipped the task " + quote(t.Title) + " this time"
			}
			s.TellOwner(u, t.OwnerID, t.FamilyID, what, fmt.Sprintf("/tasks/%d", t.ID))
		}
		if !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
	return store.ErrConflict
}

// ---- undo ----

// undoScan is how far back in a task's history Undo looks for the
// reminders sent for the occurrence it puts back.
const undoScan = 200

// startOfToday is midnight today in u's time zone.
func (s *Service) startOfToday(u store.User) time.Time {
	local := s.now().In(loadLocation(u.Timezone))
	return time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, local.Location())
}

// lastAnswer returns the done or skipped that Undo would take back on
// task id, with the state the task had before it: the task's latest event,
// when it is a done or skipped from today (in u's time zone). Anything
// later (an edit, a pause, the next occurrence's reminder) ends the chance.
func (s *Service) lastAnswer(u store.User, id int64) (store.Event, store.TaskState, bool, error) {
	evs, err := s.Store.Events(id, undoScan)
	if err != nil || len(evs) == 0 {
		return store.Event{}, store.TaskState{}, false, err
	}
	e := evs[0]
	if (e.Kind != store.EventCompleted && e.Kind != store.EventSkipped) || e.DueAt == nil || e.At.Before(s.startOfToday(u)) {
		return store.Event{}, store.TaskState{}, false, nil
	}
	// The occurrence comes back as it was: announced, with the follow-ups
	// already sent, so the reminder loop carries on rather than starting
	// over. An edit, postpone or resume restarted it: what came before
	// doesn't count.
	prev := store.TaskState{DueAt: e.DueAt}
scan:
	for _, x := range evs[1:] {
		switch x.Kind {
		case store.EventEdited, store.EventPostponed, store.EventResumed, store.EventCreated:
			break scan
		}
		if x.DueAt == nil || !x.DueAt.Equal(*e.DueAt) {
			continue
		}
		at := x.At
		switch x.Kind {
		case store.EventNotified:
			if prev.LastNotifiedAt == nil {
				prev.LastNotifiedAt = &at
			}
			prev.NotifiedAt = &at
		case store.EventReminded:
			if prev.LastNotifiedAt == nil {
				prev.LastNotifiedAt = &at
			}
			prev.RemindersSent++
		}
		if x.Kind == store.EventNotified {
			break
		}
	}
	if prev.NotifiedAt == nil {
		prev.LastNotifiedAt, prev.RemindersSent = nil, 0
		// Due already but not announced since its restart: the undo
		// notice announces it, so it isn't announced again.
		if now := s.now(); !e.DueAt.After(now) {
			prev.NotifiedAt, prev.LastNotifiedAt = &now, &now
		}
	}
	return e, prev, true, nil
}

// Undo takes back today's done or skipped on a task (see lastAnswer): the
// occurrence is due again, held from being marked missed until the end of
// today (in u's time zone), and the done or skipped is gone from the
// task's history and the activity log.
func (s *Service) Undo(u store.User, id int64) error {
	for range 3 { // retry if the reminder loop changes it meanwhile
		t, err := s.Get(u, id)
		if err != nil {
			return err
		}
		e, prev, ok, err := s.lastAnswer(u, id)
		if err != nil {
			return err
		}
		if !ok {
			return ErrCantUndo
		}
		prev.Paused = t.State.Paused
		// It isn't marked missed before the end of today, even if its
		// reminders have run out or the next occurrence has come round.
		hold := s.startOfToday(u).AddDate(0, 0, 1)
		prev.HoldUntil = &hold
		err = s.Store.UndoAnswer(e, t.State, prev, s.now())
		if err == nil {
			what := "took back marking the task " + quote(t.Title) + " done"
			if e.Kind == store.EventSkipped {
				what = "took back skipping the task " + quote(t.Title)
			}
			s.TellOwner(u, t.OwnerID, t.FamilyID, what, fmt.Sprintf("/tasks/%d", t.ID))
			// Tell the people it's for that it is waiting again, without
			// holding up the page.
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), undoNoticeTimeout)
				defer cancel()
				s.announceUndo(ctx, t, *e.DueAt, u.Name(), e.Kind == store.EventSkipped)
			}()
		}
		if !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
	return store.ErrConflict
}

// undoNoticeTimeout bounds sending the notice that a task was undone.
const undoNoticeTimeout = 30 * time.Second

// announceUndo tells t's recipients (see Recipients) that who took back a
// done (or skipped) on the occurrence due at due, so it is waiting again.
func (s *Service) announceUndo(ctx context.Context, t store.Task, due time.Time, who string, skipped bool) {
	users, err := s.Recipients(t)
	if err != nil {
		s.Log.Printf("undo: task %d recipients: %v", t.ID, err)
		return
	}
	if len(users) == 0 {
		return
	}
	what := "marking it done"
	if skipped {
		what = "skipping it"
	}
	s.Notify.SendEach(ctx, users, func(r store.User) notify.Message {
		m := notify.Message{Title: "Undone: " + t.Title, TaskID: t.ID, DueAt: &due, URL: s.TaskURL(t.ID)}
		m.Body = fmt.Sprintf("%s undid %s. It's waiting to be done again (due %s).", who, what, FormatWhen(due, t.Timezone, r.Clock24))
		s.addEmailLinks(&m, r, t, due)
		if t.AssigneeName != "" && t.FamilyID != nil {
			m.Body += " Assigned to " + t.AssigneeName + "."
		}
		return m
	})
}

// Undoable returns which of the tasks ids (ones u can see) have a done or
// skipped that Undo would take back, and that event's time.
func (s *Service) Undoable(u store.User, ids []int64) (map[int64]time.Time, error) {
	out := map[int64]time.Time{}
	for _, id := range ids {
		if _, ok := out[id]; ok {
			continue
		}
		e, _, ok, err := s.lastAnswer(u, id)
		if err != nil {
			return nil, err
		}
		if ok {
			out[id] = e.At
		}
	}
	return out, nil
}

// UndoableEntries returns the ids of the activity entries in list that
// Undo would take back: a task's done or skipped that is still its latest
// event.
func (s *Service) UndoableEntries(u store.User, list []store.Activity) (map[int64]bool, error) {
	var ids []int64
	for _, a := range list {
		if a.SubjectType == store.SubjectTask && a.Exists && (a.Kind == store.EventCompleted || a.Kind == store.EventSkipped) {
			ids = append(ids, a.SubjectID)
		}
	}
	can, err := s.Undoable(u, ids)
	if err != nil {
		return nil, err
	}
	out := map[int64]bool{}
	seen := map[int64]bool{}
	for _, a := range list { // newest first: only a task's latest counts
		if at, ok := can[a.SubjectID]; ok && !seen[a.SubjectID] && a.SubjectType == store.SubjectTask &&
			(a.Kind == store.EventCompleted || a.Kind == store.EventSkipped) {
			seen[a.SubjectID] = true
			out[a.ID] = at.Equal(a.At)
		}
	}
	return out, nil
}

// PauseFor says how long a pause lasts: For is "week", "month" or "year"
// (from today), "date" (until Until, a YYYY-MM-DD date), or "" or
// "forever" (until someone resumes it). A timed pause ends at the start of its last day, in
// the task's time zone.
type PauseFor struct {
	For   string `json:"for"`
	Until string `json:"until"`
}

// PauseChoices are the lengths a pause may have, in menu order.
var PauseChoices = []Option{
	{"week", "for a week"}, {"month", "for a month"}, {"year", "for a year"},
	{"forever", "until I resume it"}, {"date", "until a date…"},
}

// End returns when a pause starting now ends for a task in zone tz: nil
// for one until resumed.
func (p PauseFor) End(tz string, now time.Time) (*time.Time, error) {
	loc := loadLocation(tz)
	today := now.In(loc)
	y, m, d := today.Date()
	addMonths := func(n int) (int, time.Month, int) {
		// The same day n months on, or that month's last day (Jan 31 + 1
		// month is Feb 28).
		first := time.Date(y, m+time.Month(n), 1, 0, 0, 0, 0, time.UTC)
		last := time.Date(first.Year(), first.Month()+1, 0, 0, 0, 0, 0, time.UTC).Day()
		return first.Year(), first.Month(), min(d, last)
	}
	var end time.Time
	switch p.For {
	case "", "forever":
		return nil, nil
	case "week":
		end = time.Date(y, m, d+7, 0, 0, 0, 0, loc)
	case "month":
		ey, em, ed := addMonths(1)
		end = time.Date(ey, em, ed, 0, 0, 0, 0, loc)
	case "year":
		ey, em, ed := addMonths(12)
		end = time.Date(ey, em, ed, 0, 0, 0, 0, loc)
	case "date":
		day, err := schedule.ParseDate(p.Until)
		if err != nil {
			return nil, invalid("choose the date the pause ends")
		}
		end = time.Date(day.Year, day.Month, day.Day, 0, 0, 0, 0, loc)
		if !end.After(today) {
			return nil, invalid("the pause must end after today")
		}
		if end.After(time.Date(y, m, d+config.PauseMaxDays, 0, 0, 0, 0, loc)) {
			return nil, invalid("a pause can end at most %d years ahead; for longer, pause it until you resume it",
				config.PauseMaxDays/366)
		}
	default:
		return nil, invalid("unknown pause length %q", p.For)
	}
	return &end, nil
}

// FormatDay writes the day t falls on in zone tz: "Mon Jan 18", with the
// year when it isn't this year.
func FormatDay(t time.Time, tz string) string {
	loc := loadLocation(tz)
	lt := t.In(loc)
	if lt.Year() != time.Now().In(loc).Year() {
		return lt.Format("Mon Jan 2 2006")
	}
	return lt.Format("Mon Jan 2")
}

// pauseWords says how a task was paused: "paused" or "paused until Mon
// Jan 18".
func pauseWords(t store.Task) string {
	if t.State.PausedUntil == nil {
		return "paused"
	}
	return "paused until " + FormatDay(*t.State.PausedUntil, t.Timezone)
}

// SetPaused resumes a task from the next occurrence after now (paused
// false), or pauses it (no notifications) for the length p says. Pausing
// a paused task again sets its new end.
func (s *Service) SetPaused(u store.User, id int64, paused bool, p PauseFor) error {
	t, changed, err := s.setPaused(u, id, paused, p)
	if err == nil && changed {
		what := "resumed the task " + quote(t.Title)
		if paused {
			what = strings.Replace(pauseWords(t), "paused", "paused the task "+quote(t.Title), 1)
		}
		s.TellOwner(u, t.OwnerID, t.FamilyID, what, fmt.Sprintf("/tasks/%d", t.ID))
	}
	return err
}

// setPaused does SetPaused without telling the owner, and returns the
// task as it now is and whether it changed.
func (s *Service) setPaused(u store.User, id int64, paused bool, p PauseFor) (store.Task, bool, error) {
	for range 3 {
		t, err := s.Get(u, id)
		if err != nil {
			return t, false, err
		}
		now := s.now()
		var until *time.Time
		if paused {
			if until, err = p.End(t.Timezone, now); err != nil {
				return t, false, err
			}
		}
		if t.State.Paused == paused && (!paused || sameDay(t.State.PausedUntil, until)) {
			return t, false, nil
		}
		next := t.State
		next.Paused, next.PausedUntil = paused, until
		kind := store.EventPaused
		if !paused {
			kind = store.EventResumed
			if next, err = resumedState(t, now); err != nil {
				return t, false, err
			}
		}
		t2 := t
		t2.State = next
		note := ""
		if paused && until != nil {
			note = "until " + FormatDay(*until, t.Timezone)
		}
		err = s.Store.SetTaskState(id, t.State, next, now, store.Event{UserID: &u.ID, Kind: kind, Note: note, At: now})
		if !errors.Is(err, store.ErrConflict) {
			return t2, err == nil, err
		}
	}
	return store.Task{}, false, store.ErrConflict
}

// sameDay reports whether two pause ends are the same (both nil: until
// resumed).
func sameDay(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// resumedState is t's state when it resumes at now: from its next
// occurrence, or finished for a one-time task whose time passed.
func resumedState(t store.Task, now time.Time) (store.TaskState, error) {
	next, err := firstState(t, false, now)
	if err != nil {
		if t.Rule.Repeat != schedule.Once {
			return next, err
		}
		next = store.TaskState{} // a passed one-time task stays finished
	}
	return next, nil
}

// ---- the reminder loop ----

// Run announces due tasks and sends reminders every ReminderTick until ctx
// ends.
func (s *Service) Run(ctx context.Context) {
	tick := time.NewTicker(config.ReminderTick)
	defer tick.Stop()
	for {
		s.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Tick does one pass of the reminder loop: resumes the tasks whose pause
// is over, then moves the active ones along.
func (s *Service) Tick(ctx context.Context) {
	now := s.now()
	ended, err := s.Store.PauseEnded(now)
	if err != nil {
		s.Log.Printf("reminders: %v", err)
	}
	for _, t := range ended {
		if ctx.Err() != nil {
			return
		}
		if err := s.endPause(ctx, t, now); err != nil && !errors.Is(err, store.ErrConflict) {
			s.Log.Printf("reminders: task %d: %v", t.ID, err)
		}
	}
	list, err := s.Store.ActiveTasks(now)
	if err != nil {
		s.Log.Printf("reminders: %v", err)
		return
	}
	for _, t := range list {
		if ctx.Err() != nil {
			return
		}
		if err := s.step(ctx, t, s.now()); err != nil && !errors.Is(err, store.ErrConflict) {
			s.Log.Printf("reminders: task %d: %v", t.ID, err)
		}
	}
}

// step moves one active task along: marks an occurrence missed (and says
// so), announces a newly due one, or sends a follow-up reminder. It saves
// the new state before sending, so a task someone completes at the same
// moment isn't announced twice.
func (s *Service) step(ctx context.Context, t store.Task, now time.Time) error {
	loc := loadLocation(t.Timezone)
	st := t.State
	var events []store.Event
	var missed *time.Time // the announced occurrence given up on, to tell people about

	// Occurrences whose successor has already come round are missed (if
	// announced) or passed over (if the server was down); jump to the
	// latest one that is due.
	// An undone occurrence is held until the end of that day: neither
	// rule applies before then.
	held := st.HoldUntil != nil && now.Before(*st.HoldUntil)
	if next, ok := t.Rule.Next(*st.DueAt, loc); ok && !held && !next.After(now) {
		if st.NotifiedAt != nil {
			events = append(events, store.Event{Kind: store.EventMissed, DueAt: st.DueAt, At: now})
			m := *st.DueAt
			missed = &m
		}
		due := next
		for range 10000 {
			n, ok := t.Rule.Next(due, loc)
			if !ok || n.After(now) {
				break
			}
			due = n
		}
		st = store.TaskState{DueAt: &due}
	} else if !held && t.ReminderMax > 0 && t.Rule.Repeat != schedule.Once &&
		st.NotifiedAt != nil && st.RemindersSent >= t.ReminderMax &&
		!now.Before(st.LastNotifiedAt.Add(time.Duration(t.ReminderIntervalMinutes)*time.Minute)) {
		// Its follow-ups have run out: missed, and on to the next
		// occurrence. A task with no follow-ups stays due until the next
		// occurrence comes round, and a one-time task until it is done.
		events = append(events, store.Event{Kind: store.EventMissed, DueAt: st.DueAt, At: now})
		m := *st.DueAt
		missed = &m
		next := store.TaskState{}
		if n, ok := t.Rule.Next(*st.DueAt, loc); ok {
			next.DueAt = &n
		}
		st = next
	}

	kind := ""
	switch {
	case st.DueAt == nil:
	case st.NotifiedAt == nil && !st.DueAt.After(now):
		kind = store.EventNotified
		st.NotifiedAt, st.LastNotifiedAt, st.RemindersSent = &now, &now, 0
	case st.NotifiedAt != nil && st.RemindersSent < t.ReminderMax &&
		!now.Before(st.LastNotifiedAt.Add(time.Duration(t.ReminderIntervalMinutes)*time.Minute)):
		kind = store.EventReminded
		st.LastNotifiedAt = &now
		st.RemindersSent++
	}
	if kind == "" && len(events) == 0 {
		return nil
	}
	// The announcement is saved with the new state, before sending, so
	// nothing (an Undo) can come between them; how the sending went is
	// noted on it afterwards.
	if kind != "" {
		events = append(events, store.Event{Kind: kind, DueAt: st.DueAt, Note: "sending…", At: now})
	}
	if err := s.Store.SetTaskState(t.ID, t.State, st, now, events...); err != nil {
		return err
	}
	if missed != nil {
		s.announceMissed(ctx, t, *missed, st.DueAt)
	}
	if kind == "" {
		return nil
	}
	note := s.announce(ctx, t, *st.DueAt, kind == store.EventReminded, st.RemindersSent)
	return s.Store.NoteEvent(t.ID, kind, now, note)
}

// endPause resumes t, whose pause is over, and tells the people it's for.
func (s *Service) endPause(ctx context.Context, t store.Task, now time.Time) error {
	next, err := resumedState(t, now)
	if err != nil {
		return err
	}
	if err := s.Store.SetTaskState(t.ID, t.State, next, now,
		store.Event{Kind: store.EventResumed, Note: "its pause ended", At: now}); err != nil {
		return err
	}
	users, err := s.Recipients(t)
	if err != nil {
		s.Log.Printf("reminders: task %d recipients: %v", t.ID, err)
		return nil
	}
	if len(users) == 0 {
		return nil
	}
	s.Notify.SendEach(ctx, users, func(u store.User) notify.Message {
		m := notify.Message{Title: "Resumed: " + t.Title, TaskID: t.ID, DueAt: next.DueAt, URL: s.TaskURL(t.ID)}
		if next.DueAt != nil {
			m.Body = "Its pause is over. Next: " + FormatWhen(*next.DueAt, t.Timezone, u.Clock24) + "."
		} else {
			m.Body = "Its pause is over, but its date passed while it was paused, so it's finished."
		}
		if t.AssigneeName != "" && t.FamilyID != nil {
			m.Body += " Assigned to " + t.AssigneeName + "."
		}
		return m
	})
	return nil
}

// announceMissed tells t's recipients that the occurrence due at due went
// undone and was given up on; next is the occurrence after it (nil when
// there is none).
func (s *Service) announceMissed(ctx context.Context, t store.Task, due time.Time, next *time.Time) {
	users, err := s.Recipients(t)
	if err != nil {
		s.Log.Printf("reminders: task %d recipients: %v", t.ID, err)
		return
	}
	if len(users) == 0 {
		return
	}
	s.Notify.SendEach(ctx, users, func(u store.User) notify.Message {
		m := notify.Message{Title: "Missed: " + t.Title, TaskID: t.ID, URL: s.TaskURL(t.ID)}
		m.Body = "Not done (was due " + FormatWhen(due, t.Timezone, u.Clock24) + ")."
		if next != nil {
			m.Body += " Next: " + FormatWhen(*next, t.Timezone, u.Clock24) + "."
		}
		if t.AssigneeName != "" && t.FamilyID != nil {
			m.Body += " Assigned to " + t.AssigneeName + "."
		}
		return m
	})
}

// Recipients returns who is notified about t: its assignee, else its
// whole family when shared, else its owner.
func (s *Service) Recipients(t store.Task) ([]store.User, error) {
	if t.AssigneeID != nil {
		u, err := s.Store.User(*t.AssigneeID)
		if err != nil {
			return nil, err
		}
		if t.FamilyID == nil || u.InFamily(t.FamilyID) {
			if u.Disabled {
				return nil, nil
			}
			return []store.User{u}, nil
		}
	}
	if t.FamilyID != nil {
		return s.Store.FamilyMembers(*t.FamilyID)
	}
	u, err := s.Store.User(t.OwnerID)
	if err != nil || u.Disabled {
		return nil, err
	}
	return []store.User{u}, nil
}

// announce notifies t's recipients and returns the history note.
func (s *Service) announce(ctx context.Context, t store.Task, due time.Time, reminder bool, n int) string {
	users, err := s.Recipients(t)
	if err != nil {
		s.Log.Printf("reminders: task %d recipients: %v", t.ID, err)
		return "couldn't find recipients"
	}
	if len(users) == 0 {
		return "nobody to notify"
	}
	// Each person gets the due time on their own clock.
	return s.Notify.SendEach(ctx, users, func(u store.User) notify.Message {
		m := notify.Message{Title: t.Title, TaskID: t.ID, DueAt: &due, URL: s.TaskURL(t.ID)}
		when := FormatWhen(due, t.Timezone, u.Clock24)
		if reminder {
			m.Title = "Reminder: " + t.Title
			m.Body = fmt.Sprintf("Still not done (due %s). Reminder %d of %d.", when, n, t.ReminderMax)
		} else {
			m.Body = "Due " + when + "."
		}
		if t.AssigneeName != "" && t.FamilyID != nil {
			m.Body += " Assigned to " + t.AssigneeName + "."
		}
		if t.Notes != "" {
			m.Body += "\n\n" + t.Notes
		}
		s.addEmailLinks(&m, u, t, due)
		return m
	})
}

// TaskURL is the website address of a task.
func (s *Service) TaskURL(id int64) string {
	return fmt.Sprintf("%s/tasks/%d", strings.TrimRight(s.BaseURL, "/"), id)
}

// testMessage is the message of a test notification.
func (s *Service) testMessage() notify.Message {
	return notify.Message{Title: "Timewheel test", Body: "Notifications are working.",
		URL: strings.TrimRight(s.BaseURL, "/") + "/account"}
}

const testCooldown = 15 * time.Second

func (s *Service) allowTest(userID int64) error {
	now := s.now()
	s.testMu.Lock()
	defer s.testMu.Unlock()
	if s.testAt == nil {
		s.testAt = map[int64]time.Time{}
	}
	if prev, ok := s.testAt[userID]; ok {
		if wait := testCooldown - now.Sub(prev); wait > 0 {
			sec := int((wait + time.Second - 1) / time.Second)
			return invalid("wait %d seconds before sending another test", sec)
		}
	}
	s.testAt[userID] = now
	return nil
}

// SendTest sends u a test notification on every channel they have on.
func (s *Service) SendTest(ctx context.Context, u store.User) (string, error) {
	if err := s.allowTest(u.ID); err != nil {
		return "", err
	}
	return s.Notify.Send(ctx, []store.User{u}, s.testMessage()), nil
}

// TestBlocked says why a test on one channel (notify.KindEmail, KindPush,
// KindSMS) can't reach u, or "" if it can.
func (s *Service) TestBlocked(u store.User, kind string) string {
	return s.Notify.WhyNotVia(u, kind)
}

// SendTestVia sends u a test on one channel and returns how many
// deliveries it made (push sends one per phone).
func (s *Service) SendTestVia(ctx context.Context, u store.User, kind string) (int, error) {
	if why := s.TestBlocked(u, kind); why != "" {
		return 0, invalid("%s", why)
	}
	if err := s.allowTest(u.ID); err != nil {
		return 0, err
	}
	return s.Notify.SendVia(ctx, u, kind, s.testMessage())
}

// ---- display ----

// Status says where a task stands at now, for display: "paused",
// "finished" (a one-time task done), "due" (announced, waiting),
// "overdue" (due but not yet announced, for the moment before the loop
// runs) or "upcoming".
func Status(t store.Task, now time.Time) string {
	switch {
	case t.State.Paused:
		return "paused"
	case t.State.DueAt == nil:
		return "finished"
	case t.State.NotifiedAt != nil:
		return "due"
	case !t.State.DueAt.After(now):
		return "overdue"
	}
	return "upcoming"
}

// FormatWhen writes t in zone tz: "Tue Dec 8, 9:00 AM", or with h24
// "Tue Dec 8, 09:00"; with the year when it isn't this year.
func FormatWhen(t time.Time, tz string, h24 bool) string {
	loc := loadLocation(tz)
	lt := t.In(loc)
	day := "Mon Jan 2, "
	if lt.Year() != time.Now().In(loc).Year() {
		day = "Mon Jan 2 2006, "
	}
	return lt.Format(day + schedule.ClockLayout(h24))
}
