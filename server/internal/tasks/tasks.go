// Package tasks is what can be done with tasks, for the website and the
// app's API alike: who may see and change a task, creating and editing
// one from a person's input, marking an occurrence done or skipped or
// putting it off until tomorrow, pausing, and the reminder loop that announces due tasks and repeats the
// reminder until someone acts.
//
// An occurrence's life: upcoming (DueAt set, NotifiedAt nil) → due (the
// loop announced it: NotifiedAt set, follow-up reminders every
// ReminderIntervalHours up to ReminderMax) → done or skipped by a person,
// or missed when the next occurrence comes round first. A person may also
// put it off until tomorrow, which makes it upcoming again. Each move goes to
// the task's history.
package tasks

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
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
	ReminderHrs int   `json:"reminder_interval_hours"`
	Paused      bool  `json:"paused"`
}

// InputFor is the input that would recreate t, for filling in its edit form.
func InputFor(t store.Task) Input {
	in := Input{
		Title: t.Title, Notes: t.Notes, Repeat: string(t.Rule.Repeat), Every: t.Rule.Every,
		MonthDay: t.Rule.MonthDay, Month: int(t.Rule.Month), Time: fmt.Sprintf("%02d:%02d", t.Rule.TimeOfDay/60, t.Rule.TimeOfDay%60),
		Start: t.Rule.Start.String(), Timezone: t.Timezone, Shared: t.FamilyID != nil,
		ReminderMax: t.ReminderMax, ReminderHrs: t.ReminderIntervalHours, Paused: t.State.Paused,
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
		ReminderMax: 3, ReminderHrs: 24}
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
	t.ReminderMax = in.ReminderMax
	t.ReminderIntervalHours = in.ReminderHrs
	if t.ReminderIntervalHours == 0 {
		t.ReminderIntervalHours = 24
	}
	if t.ReminderIntervalHours < config.ReminderMinIntervalHours || t.ReminderIntervalHours > config.ReminderMaxIntervalHours {
		return invalid("hours between reminders must be between %d and %d", config.ReminderMinIntervalHours, config.ReminderMaxIntervalHours)
	}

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
	if err := s.build(editor, in, &t); err != nil {
		return err
	}
	now := s.now()
	if t.State, err = firstState(t, in.Paused, now); err != nil {
		return err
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

// ---- acting on occurrences ----

// Complete marks the task's current occurrence done (even before it is
// due) and moves to the next.
func (s *Service) Complete(u store.User, id int64, note string) error {
	return s.finish(u, id, store.EventCompleted, note)
}

// Skip passes over the current occurrence without doing it.
func (s *Service) Skip(u store.User, id int64, note string) error {
	return s.finish(u, id, store.EventSkipped, note)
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
	to := time.Date(today.Year(), today.Month(), today.Day()+1, due.Hour(), due.Minute(), 0, 0, loc)
	return to, to.After(due)
}

// Postpone puts the task's current occurrence off until tomorrow at the
// same time of day (see PostponeTo). It is announced again then, with its
// reminders starting over. An occurrence of a repeating task that falls
// before then is absorbed into it, not missed.
func (s *Service) Postpone(u store.User, id int64, note string) error {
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

func (s *Service) finish(u store.User, id int64, kind, note string) error {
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

// SetPaused pauses a task (no notifications) or resumes it from the next
// occurrence after now.
func (s *Service) SetPaused(u store.User, id int64, paused bool) error {
	t, changed, err := s.setPaused(u, id, paused)
	if err == nil && changed {
		verb := "resumed"
		if paused {
			verb = "paused"
		}
		s.TellOwner(u, t.OwnerID, t.FamilyID, verb+" the task "+quote(t.Title), fmt.Sprintf("/tasks/%d", t.ID))
	}
	return err
}

// setPaused does SetPaused without telling the owner, and returns the
// task and whether it changed.
func (s *Service) setPaused(u store.User, id int64, paused bool) (store.Task, bool, error) {
	for range 3 {
		t, err := s.Get(u, id)
		if err != nil {
			return t, false, err
		}
		if t.State.Paused == paused {
			return t, false, nil
		}
		now := s.now()
		next := t.State
		next.Paused = paused
		kind := store.EventPaused
		if !paused {
			kind = store.EventResumed
			if next, err = firstState(t, false, now); err != nil {
				if t.Rule.Repeat != schedule.Once {
					return t, false, err
				}
				next = store.TaskState{} // a passed one-time task stays finished
			}
		}
		err = s.Store.SetTaskState(id, t.State, next, now, store.Event{UserID: &u.ID, Kind: kind, At: now})
		if !errors.Is(err, store.ErrConflict) {
			return t, err == nil, err
		}
	}
	return store.Task{}, false, store.ErrConflict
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

// Tick does one pass of the reminder loop.
func (s *Service) Tick(ctx context.Context) {
	now := s.now()
	list, err := s.Store.ActiveTasks(now)
	if err != nil {
		s.Log.Printf("reminders: %v", err)
		return
	}
	for _, t := range list {
		if ctx.Err() != nil {
			return
		}
		if err := s.step(ctx, t, now); err != nil && !errors.Is(err, store.ErrConflict) {
			s.Log.Printf("reminders: task %d: %v", t.ID, err)
		}
	}
}

// step moves one active task along: marks a passed occurrence missed,
// announces a newly due one, or sends a follow-up reminder. It saves the
// new state before sending, so a task someone completes at the same moment
// isn't announced twice.
func (s *Service) step(ctx context.Context, t store.Task, now time.Time) error {
	loc := loadLocation(t.Timezone)
	st := t.State
	var events []store.Event

	// Occurrences whose successor has already come round are missed (if
	// announced) or passed over (if the server was down); jump to the
	// latest one that is due.
	if next, ok := t.Rule.Next(*st.DueAt, loc); ok && !next.After(now) {
		if st.NotifiedAt != nil {
			events = append(events, store.Event{Kind: store.EventMissed, DueAt: st.DueAt, At: now})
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
	}

	kind := ""
	switch {
	case st.NotifiedAt == nil && !st.DueAt.After(now):
		kind = store.EventNotified
		st.NotifiedAt, st.LastNotifiedAt, st.RemindersSent = &now, &now, 0
	case st.NotifiedAt != nil && st.RemindersSent < t.ReminderMax &&
		!now.Before(st.LastNotifiedAt.Add(time.Duration(t.ReminderIntervalHours)*time.Hour)):
		kind = store.EventReminded
		st.LastNotifiedAt = &now
		st.RemindersSent++
	}
	if kind == "" && len(events) == 0 {
		return nil
	}
	if err := s.Store.SetTaskState(t.ID, t.State, st, now, events...); err != nil {
		return err
	}
	if kind == "" {
		return nil
	}
	note := s.announce(ctx, t, *st.DueAt, kind == store.EventReminded, st.RemindersSent)
	return s.Store.AddEvent(store.Event{TaskID: t.ID, Kind: kind, DueAt: st.DueAt, Note: note, At: now})
}

// Recipients returns who is notified about t: its assignee, else its
// whole family when shared, else its owner.
func (s *Service) Recipients(t store.Task) ([]store.User, error) {
	if t.AssigneeID != nil {
		u, err := s.Store.User(*t.AssigneeID)
		if err != nil || u.Disabled {
			return nil, err
		}
		return []store.User{u}, nil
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
		m := notify.Message{Title: t.Title, TaskID: t.ID, URL: s.TaskURL(t.ID)}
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

// SendTest sends u a test notification on every channel they have on.
func (s *Service) SendTest(ctx context.Context, u store.User) string {
	return s.Notify.Send(ctx, []store.User{u}, s.testMessage())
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
		return 0, errors.New(why)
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

// ---- finding tasks ----

// Matches reports whether t's title contains q, case ignored ("" matches
// everything).
func Matches(t store.Task, q string) bool {
	q = strings.TrimSpace(q)
	return q == "" || strings.Contains(strings.ToLower(t.Title), strings.ToLower(q))
}

// Search narrows list (in display order) to the tasks whose title contains
// q and, for upcoming ones, that come due in the timeframe (see Within).
// A search ("" q shows everything) shows at most config.TaskSearchShown
// of them unless all is set and q has at least
// config.TaskSearchAllMinChars characters. It returns those shown and how
// many matched in all.
func Search(list []store.Task, q string, all bool, frame, tz string, now time.Time) ([]store.Task, int) {
	var found []store.Task
	for _, t := range list {
		if Matches(t, q) && (Status(t, now) != "upcoming" || Within(t, frame, tz, now)) {
			found = append(found, t)
		}
	}
	total := len(found)
	if strings.TrimSpace(q) != "" && !(all && CanSearchAll(q)) && total > config.TaskSearchShown {
		found = found[:config.TaskSearchShown]
	}
	return found, total
}

// CanSearchAll reports whether q is long enough to show every match.
func CanSearchAll(q string) bool {
	return utf8.RuneCountInString(strings.TrimSpace(q)) >= config.TaskSearchAllMinChars
}

// Timeframes are the ranges the upcoming list can be narrowed to.
var Timeframes = []struct{ Key, Label string }{
	{"", "All"}, {"today", "Today"}, {"tomorrow", "Tomorrow"}, {"week", "Next 7 days"},
}

// Within reports whether t next comes due in the timeframe (a key of
// Timeframes; "" is any time), by the calendar in tz: "today" is until
// midnight, "tomorrow" the day after, "week" today and the six days after.
func Within(t store.Task, frame, tz string, now time.Time) bool {
	if frame == "" {
		return true
	}
	if t.State.DueAt == nil {
		return false
	}
	loc := loadLocation(tz)
	local := now.In(loc)
	midnight := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc)
	from, to := midnight, midnight.AddDate(0, 0, 1)
	switch frame {
	case "today":
	case "tomorrow":
		from, to = to, midnight.AddDate(0, 0, 2)
	case "week":
		to = midnight.AddDate(0, 0, 7)
	default:
		return true
	}
	return !t.State.DueAt.Before(from) && t.State.DueAt.Before(to)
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
