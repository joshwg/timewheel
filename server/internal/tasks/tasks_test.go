package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"timewheel/internal/config"
	"timewheel/internal/notify"
	"timewheel/internal/store"
)

// recorder is a notify.Channel that remembers what it was asked to send.
type recorder struct {
	mu   sync.Mutex
	sent []string          // "username: title"
	body map[string]string // each user's last message body
}

func (r *recorder) Name() string          { return "test" }
func (r *recorder) Wants(store.User) bool { return true }
func (r *recorder) Send(_ context.Context, u store.User, m notify.Message) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, u.Username+": "+m.Title)
	if r.body == nil {
		r.body = map[string]string{}
	}
	r.body[u.Username] = m.Body
	return 1, nil
}

func (r *recorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.sent
	r.sent = nil
	return out
}

type fixture struct {
	t     *testing.T
	st    *store.Store
	svc   *Service
	rec   *recorder
	clock time.Time
	fam   int64
	ann   store.User
	bob   store.User
	carl  store.User // not in the family
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &fixture{t: t, st: st, rec: &recorder{}}
	// Tuesday 2026-12-08 08:00 in Denver.
	den, _ := time.LoadLocation("America/Denver")
	f.clock = time.Date(2026, 12, 8, 8, 0, 0, 0, den)
	quiet := log.New(io.Discard, "", 0)
	f.svc = &Service{Store: st, Notify: &notify.Dispatcher{Channels: []notify.Channel{f.rec}, Log: quiet},
		BaseURL: "https://tw.test", Log: quiet, Now: func() time.Time { return f.clock }}
	fam, err := st.CreateFamily("Smiths", f.clock)
	if err != nil {
		t.Fatal(err)
	}
	f.fam = fam.ID
	mk := func(name string, family *int64) store.User {
		u, err := st.CreateUser(store.NewUser{Username: name, DisplayName: strings.ToUpper(name[:1]) + name[1:],
			PasswordHash: "x", FamilyID: family, Timezone: "America/Denver"}, f.clock)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	f.ann, f.bob, f.carl = mk("ann", &f.fam), mk("bob", &f.fam), mk("carl", nil)
	return f
}

func (f *fixture) advance(d time.Duration) {
	f.clock = f.clock.Add(d)
	f.svc.Tick(context.Background())
}

func (f *fixture) task(id int64) store.Task {
	f.t.Helper()
	t, err := f.st.Task(id)
	if err != nil {
		f.t.Fatal(err)
	}
	return t
}

func daily(title string) Input {
	return Input{Title: title, Repeat: "daily", Time: "09:00", ReminderMax: 2, ReminderHrs: 1}
}

func TestLifecycle(t *testing.T) {
	f := newFixture(t)
	id, err := f.svc.Create(f.ann, daily("Feed fish"))
	if err != nil {
		t.Fatal(err)
	}
	if got := f.task(id).State.DueAt; got == nil || got.Hour() != 9 || got.Day() != 8 {
		t.Fatalf("first due = %v, want today 09:00", got)
	}

	f.advance(59 * time.Minute) // 08:59: nothing yet
	if got := f.rec.take(); len(got) != 0 {
		t.Fatalf("sent %v before due", got)
	}
	f.advance(time.Minute) // 09:00: announced to the owner
	if got := f.rec.take(); len(got) != 1 || got[0] != "ann: Feed fish" {
		t.Fatalf("at due sent %v", got)
	}
	if s := Status(f.task(id), f.clock); s != "due" {
		t.Fatalf("status %q, want due", s)
	}
	f.advance(30 * time.Minute) // too soon for a reminder
	if got := f.rec.take(); len(got) != 0 {
		t.Fatalf("early reminder %v", got)
	}
	f.advance(30 * time.Minute) // 10:00: first reminder
	f.advance(time.Hour)        // 11:00: second reminder, the last
	f.advance(30 * time.Minute) // 11:30: still due (missed only at 12:00)
	if got := f.rec.take(); len(got) != 2 || got[0] != "ann: Reminder: Feed fish" {
		t.Fatalf("reminders sent %v, want 2", got)
	}

	if err := f.svc.Complete(f.ann, id, "done"); err != nil {
		t.Fatal(err)
	}
	tk := f.task(id)
	if tk.State.NotifiedAt != nil || tk.State.DueAt.Day() != 9 || tk.State.RemindersSent != 0 {
		t.Fatalf("after complete: %+v", tk.State)
	}
	evs, _ := f.st.Events(id, 10)
	kinds := []string{}
	for _, e := range evs {
		kinds = append(kinds, e.Kind)
	}
	if got := strings.Join(kinds, ","); got != "completed,reminded,reminded,notified,created" {
		t.Fatalf("history %s", got)
	}
}

func TestMissedWhenNextComesRound(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, Input{Title: "Pills", Repeat: "daily", Time: "09:00"})
	f.advance(time.Hour) // 09:00 announced
	f.rec.take()
	f.advance(24 * time.Hour) // next day 09:00: yesterday's missed, today's announced
	if got := f.rec.take(); len(got) != 2 || got[0] != "ann: Missed: Pills" || got[1] != "ann: Pills" {
		t.Fatalf("sent %v, want the missed notice then today's announcement", got)
	}
	evs, _ := f.st.Events(id, 10)
	if evs[0].Kind != store.EventNotified || evs[1].Kind != store.EventMissed {
		t.Fatalf("history %v, %v", evs[0].Kind, evs[1].Kind)
	}
}

// TestMissedWhenRemindersRunOut: a weekly task with two daily follow-ups is
// missed a day after the last one, everyone is told, and it moves on to
// next week.
func TestMissedWhenRemindersRunOut(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, Input{Title: "Bins", Repeat: "weekly", Weekdays: []int{2}, Time: "09:00",
		ReminderMax: 2, ReminderHrs: 24}) // Tuesdays
	f.advance(time.Hour)      // Tue 09:00: announced
	f.advance(24 * time.Hour) // Wed: first follow-up
	f.advance(24 * time.Hour) // Thu: second, the last
	if got := f.rec.take(); len(got) != 3 {
		t.Fatalf("sent %v, want the announcement and two follow-ups", got)
	}
	f.advance(23 * time.Hour) // Fri 08:00: not yet
	if got := f.rec.take(); len(got) != 0 {
		t.Fatalf("sent %v early", got)
	}
	f.advance(time.Hour) // Fri 09:00: reminders ran out
	if got := f.rec.take(); len(got) != 1 || got[0] != "ann: Missed: Bins" {
		t.Fatalf("sent %v, want the missed notice", got)
	}
	if b := f.rec.body["ann"]; !strings.Contains(b, "Not done (was due Tue Dec 8") || !strings.Contains(b, "Next: Tue Dec 15") {
		t.Fatalf("missed notice %q", b)
	}
	tk := f.task(id)
	if Status(tk, f.clock) != "upcoming" || tk.State.DueAt.Day() != 15 {
		t.Fatalf("after missed: %s %+v", Status(tk, f.clock), tk.State)
	}
	evs, _ := f.st.Events(id, 1)
	if evs[0].Kind != store.EventMissed {
		t.Fatalf("history %v", evs[0].Kind)
	}
	f.advance(24 * time.Hour) // nothing more until next Tuesday
	if got := f.rec.take(); len(got) != 0 {
		t.Fatalf("sent %v after missed", got)
	}
}

// TestOneTimeStaysDue: a one-time task is never marked missed: it stays
// due, after its follow-ups, until it is done.
func TestOneTimeStaysDue(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, Input{Title: "Call vet", Repeat: "once", Start: "2026-12-08", Time: "09:00",
		ReminderMax: 1, ReminderHrs: 2})
	f.advance(time.Hour)      // 09:00 announced
	f.advance(2 * time.Hour)  // 11:00 follow-up
	f.advance(48 * time.Hour) // days later
	if got := f.rec.take(); len(got) != 2 {
		t.Fatalf("sent %v", got)
	}
	if s := Status(f.task(id), f.clock); s != "due" {
		t.Fatalf("status %q, want due", s)
	}
}

// TestNoFollowUpsStaysDueUntilNext: with no follow-ups, an occurrence
// stays due until the next one comes round.
func TestNoFollowUpsStaysDueUntilNext(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, Input{Title: "Rent", Repeat: "monthly", MonthDay: 8, Time: "09:00"})
	f.advance(time.Hour)           // Dec 8 announced
	f.advance(10 * 24 * time.Hour) // Dec 18
	if got := f.rec.take(); len(got) != 1 {
		t.Fatalf("sent %v", got)
	}
	if tk := f.task(id); Status(tk, f.clock) != "due" || tk.State.DueAt.Day() != 8 {
		t.Fatalf("%s %+v", Status(tk, f.clock), tk.State)
	}
}

func TestDowntimeCatchUpAnnouncesOnce(t *testing.T) {
	f := newFixture(t)
	f.svc.Create(f.ann, Input{Title: "Pills", Repeat: "daily", Time: "09:00"})
	f.advance(5 * 24 * time.Hour) // the server was off for five days
	if got := f.rec.take(); len(got) != 1 {
		t.Fatalf("sent %v, want one catch-up announcement", got)
	}
}

func TestCompleteEarlySkipsThatOccurrence(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, Input{Title: "Trash", Repeat: "weekly", Weekdays: []int{4}, Time: "07:00"}) // Thursdays
	if err := f.svc.Complete(f.ann, id, ""); err != nil {                                                    // on Tuesday
		t.Fatal(err)
	}
	if got := f.task(id).State.DueAt; got.Day() != 17 {
		t.Fatalf("next due %v, want Thu Dec 17", got)
	}
}

func TestFamilySharingAndAssignment(t *testing.T) {
	f := newFixture(t)
	in := daily("Walk dog")
	in.Shared = true
	id, err := f.svc.Create(f.ann, in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Get(f.bob, id); err != nil {
		t.Fatalf("family member can't see shared task: %v", err)
	}
	if _, err := f.svc.Get(f.carl, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("outsider sees shared task: %v", err)
	}
	if err := f.svc.Delete(f.bob, id); !errors.Is(err, ErrForbidden) {
		t.Fatalf("non-owner delete: %v", err)
	}
	f.advance(time.Hour)
	if got := f.rec.take(); len(got) != 2 {
		t.Fatalf("shared task notified %v, want ann and bob", got)
	}

	in.AssigneeID = f.bob.ID
	if err := f.svc.Update(f.ann, id, in); err != nil {
		t.Fatal(err)
	}
	f.advance(24 * time.Hour)
	if got := f.rec.take(); len(got) != 1 || !strings.HasPrefix(got[0], "bob:") {
		t.Fatalf("assigned task notified %v, want bob only", got)
	}

	in.AssigneeID = f.carl.ID
	var inv *InvalidError
	if err := f.svc.Update(f.ann, id, in); !errors.As(err, &inv) {
		t.Fatalf("assigning an outsider: %v", err)
	}
}

func TestPrivateTaskInvisibleToFamily(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, daily("Diary"))
	if _, err := f.svc.Get(f.bob, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("family member sees private task: %v", err)
	}
}

func TestPauseResume(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, daily("Water plants"))
	if err := f.svc.SetPaused(f.ann, id, true, PauseFor{}); err != nil {
		t.Fatal(err)
	}
	f.advance(3 * 24 * time.Hour)
	if got := f.rec.take(); len(got) != 0 {
		t.Fatalf("paused task sent %v", got)
	}
	if err := f.svc.SetPaused(f.ann, id, false, PauseFor{}); err != nil {
		t.Fatal(err)
	}
	if due := f.task(id).State.DueAt; !due.After(f.clock) {
		t.Fatalf("resumed due %v is not after now %v", due, f.clock)
	}
}

func TestOnceFinishes(t *testing.T) {
	f := newFixture(t)
	id, err := f.svc.Create(f.ann, Input{Title: "Dentist", Repeat: "once", Time: "10:00", Start: "2026-12-09"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Complete(f.ann, id, ""); err != nil {
		t.Fatal(err)
	}
	if s := Status(f.task(id), f.clock); s != "finished" {
		t.Fatalf("status %q, want finished", s)
	}
	if err := f.svc.Complete(f.ann, id, ""); !errors.Is(err, ErrNothingDue) {
		t.Fatalf("completing a finished task: %v", err)
	}
	if _, err := f.svc.Create(f.ann, Input{Title: "Past", Repeat: "once", Time: "07:00", Start: "2026-12-08"}); err == nil {
		t.Fatal("created a one-time task in the past")
	}
}

func TestValidation(t *testing.T) {
	f := newFixture(t)
	bad := []Input{
		{Repeat: "daily", Time: "09:00"},                                       // no title
		{Title: "x", Repeat: "hourly", Time: "09:00"},                          // bad repeat
		{Title: "x", Repeat: "daily", Time: "9am"},                             // bad time
		{Title: "x", Repeat: "daily", Time: "09:00", Timezone: "Mars/Olympus"}, // bad zone
		{Title: "x", Repeat: "daily", Time: "09:00", ReminderMax: 99},
		{Title: "x", Repeat: "daily", Time: "09:00", Shared: true}, // carl has no family
	}
	for i, in := range bad {
		if _, err := f.svc.Create(f.carl, in); err == nil {
			t.Errorf("input %d accepted", i)
		}
	}
}

func TestMatchesAndWithin(t *testing.T) {
	f := newFixture(t) // Tuesday 2026-12-08 08:00 in Denver
	at := func(day, hour int) store.Task {
		due := time.Date(2026, 12, day, hour, 0, 0, 0, f.clock.Location())
		return store.Task{Title: "Change the Furnace filter", State: store.TaskState{DueAt: &due}}
	}
	noted := at(8, 9)
	noted.Notes = "the one in the basement"
	if !Matches(at(8, 9), "furnace") || !Matches(at(8, 9), "") || Matches(at(8, 9), "oven") || !Matches(noted, "BASEMENT") {
		t.Error("Matches")
	}
	for _, c := range []struct {
		task  store.Task
		frame string
		want  bool
	}{
		{at(8, 23), "today", true},
		{at(9, 0), "today", false},
		{at(9, 0), "tomorrow", true},
		{at(9, 23), "tomorrow", true},
		{at(10, 0), "tomorrow", false},
		{at(14, 23), "week", true},
		{at(15, 0), "week", false},
		{store.Task{}, "week", false}, // finished: nothing due
		{store.Task{}, "", true},
	} {
		if got := Within(c.task, c.frame, "America/Denver", f.clock); got != c.want {
			t.Errorf("Within(%v, %q) = %v, want %v", c.task.State.DueAt, c.frame, got, c.want)
		}
	}
	// The day ends at the user's midnight, not UTC's: 20:00 in Denver is
	// tomorrow in UTC but still today.
	if !Within(at(8, 20), "today", "America/Denver", f.clock) {
		t.Error("today follows the user's time zone")
	}
}

// TestFamilyOfTwoEditing: Bob changes Ann's shared task the way family
// members may. He edits, completes and pauses it, his name goes in its
// history, and Ann isn't sent "an administrator changed" messages. He
// can't make it private or delete it.
func TestFamilyOfTwoEditing(t *testing.T) {
	f := newFixture(t)
	in := daily("Water plants")
	in.Shared = true
	id, err := f.svc.Create(f.ann, in)
	if err != nil {
		t.Fatal(err)
	}
	edit := in
	edit.Title, edit.Shared = "Water the plants", false // tries to make it private
	if err := f.svc.Update(f.bob, id, edit); err != nil {
		t.Fatal(err)
	}
	task := f.task(id)
	if task.Title != "Water the plants" || task.FamilyID == nil || task.OwnerID != f.ann.ID {
		t.Fatalf("after bob's edit: %+v", task)
	}
	if err := f.svc.Complete(f.bob, id, "done by bob"); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.SetPaused(f.bob, id, true, PauseFor{}); err != nil {
		t.Fatal(err)
	}
	events, _ := f.st.Events(id, 10)
	if len(events) < 3 || events[0].UserName != "Bob" || events[0].Kind != store.EventPaused {
		t.Fatalf("history = %+v", events)
	}
	if got := f.rec.take(); len(got) != 0 {
		t.Fatalf("family changes sent %v", got)
	}
	if err := f.svc.Delete(f.bob, id); !errors.Is(err, ErrForbidden) {
		t.Fatalf("bob deleting ann's task: %v", err)
	}
	// Ann's own private task stays hers alone, even when searched for.
	private, _ := f.svc.Create(f.ann, daily("Water diary"))
	if err := f.svc.Update(f.bob, private, daily("Mine")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("bob editing ann's private task: %v", err)
	}
	list, _ := f.st.VisibleTasks(f.bob)
	var found []string
	for _, x := range list {
		if Matches(x, "water") {
			found = append(found, x.Title)
		}
	}
	if len(found) != 1 || found[0] != "Water the plants" {
		t.Fatalf("bob searching water finds %v", found)
	}
}

// TestFamilyOfTwoBooks: a book belongs to the whole family. Bob sees
// Ann's private book, adds his tasks to it and turns its tasks on, but he
// can't reuse its name or delete it.
func TestFamilyOfTwoBooks(t *testing.T) {
	f := newFixture(t)
	book := f.bookWith(f.ann, BookInput{Name: "Chores"})
	mine, _, _ := f.svc.Books(f.bob, "chor")
	if len(mine) != 1 || mine[0].ID != book {
		t.Fatalf("bob's books = %+v", mine)
	}
	shared := daily("Take out trash")
	shared.Shared = true
	bobTask, _ := f.svc.Create(f.bob, shared)
	if err := f.svc.AddTask(f.bob, book, bobTask); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateBook(f.bob, BookInput{Name: "chores"}); !isInvalid(err, "already have") {
		t.Fatalf("bob reusing the family's book name: %v", err)
	}
	if err := f.svc.DeleteBook(f.bob, book); !errors.Is(err, ErrBookForbidden) {
		t.Fatalf("bob deleting ann's book: %v", err)
	}

	// Ann imports a book: its tasks are shared with the family, so Bob
	// turns them all on.
	file := BookFile{Format: BookFileFormat, Version: 1, Name: "Pool", Recipes: []RecipeFile{
		{Title: "Skim", Repeat: "daily", Time: "09:00"}, {Title: "Test water", Repeat: "weekly", Weekdays: []int{6}, Time: "10:00"}}}
	pool, err := f.svc.ImportFile(f.ann, file)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := f.svc.SetBookOn(f.bob, pool, true, PauseFor{}); err != nil || n != 2 {
		t.Fatalf("bob turning on ann's book: %d, %v", n, err)
	}
	for _, r := range f.recipes(pool) {
		task := f.task(*r.TaskID)
		if task.OwnerID != f.ann.ID || task.FamilyID == nil || task.State.Paused {
			t.Errorf("%s: %+v", r.Title, task)
		}
	}
	if got := f.rec.take(); len(got) != 0 {
		t.Fatalf("family changes sent %v", got)
	}
}

// TestSearchShowsAFewUnlessLongEnough: a search shows the first ten
// matches; all of them only when asked and the search has 3+ characters.
func TestSearchShowsAFewUnlessLongEnough(t *testing.T) {
	f := newFixture(t)
	for i := range 12 {
		if _, err := f.svc.Create(f.ann, daily(fmt.Sprintf("Plant bed %d", i+1))); err != nil {
			t.Fatal(err)
		}
	}
	f.svc.Create(f.ann, daily("Dishes"))
	list, _ := f.st.VisibleTasks(f.ann)
	for _, c := range []struct {
		q          string
		all        bool
		shown, got int
	}{
		{"", false, 13, 13}, // no search: everything
		{"pl", false, 10, 12},
		{"pl", true, 10, 12}, // too short to show all
		{"pla", false, 10, 12},
		{"pla", true, 12, 12},
		{"dish", false, 1, 1},
	} {
		shown, total := Search(f.ann, list, Filter{Q: c.q, All: c.all}, nil, f.clock)
		if len(shown) != c.shown || total != c.got {
			t.Errorf("Search(%q, all=%v) = %d of %d, want %d of %d", c.q, c.all, len(shown), total, c.shown, c.got)
		}
	}
	if CanSearchAll("  ab ") || !CanSearchAll("abc") {
		t.Error("CanSearchAll counts trimmed characters")
	}
}

func TestRemindersUseEachPersonsClock(t *testing.T) {
	f := newFixture(t)
	if err := f.st.UpdateProfile(f.bob.ID, store.Profile{DisplayName: "Bob", Timezone: f.bob.Timezone, Clock24: true}); err != nil {
		t.Fatal(err)
	}
	in := daily("Feed the cat")
	in.Time = "18:30"
	in.Shared = true
	if _, err := f.svc.Create(f.ann, in); err != nil {
		t.Fatal(err)
	}
	f.advance(12 * time.Hour) // 18:30 comes round
	if b := f.rec.body; !strings.Contains(b["ann"], ", 6:30 PM.") || !strings.Contains(b["bob"], ", 18:30.") {
		t.Errorf("bodies = %q", b)
	}
	if got := FormatWhen(time.Date(2026, 12, 8, 7, 5, 0, 0, time.UTC), "UTC", true); got != "Tue Dec 8, 07:05" {
		t.Errorf("FormatWhen 24h = %q", got)
	}
}

func TestPostponeUntilTomorrow(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, Input{Title: "Trash", Repeat: "weekly", Weekdays: []int{4}, Time: "07:00",
		ReminderMax: 2, ReminderHrs: 1}) // Thursdays
	var inv *InvalidError
	if err := f.svc.Postpone(f.ann, id, ""); !errors.As(err, &inv) { // on Tuesday: not due till Thursday
		t.Fatalf("postponing an occurrence two days off: %v, want refused", err)
	}

	f.advance(47 * time.Hour) // Thu 07:00: announced
	f.advance(time.Hour)      // 08:00: a reminder
	if got := f.rec.take(); len(got) != 2 {
		t.Fatalf("sent %v", got)
	}
	if err := f.svc.Postpone(f.ann, id, "bins full"); err != nil {
		t.Fatal(err)
	}
	st := f.task(id).State
	if st.DueAt.Day() != 11 || st.DueAt.Hour() != 7 || st.NotifiedAt != nil || st.RemindersSent != 0 {
		t.Fatalf("after postponing: %+v, want Fri 07:00, not yet announced", st)
	}
	if err := f.svc.Postpone(f.ann, id, ""); !errors.As(err, &inv) {
		t.Fatalf("postponing twice in a day: %v, want refused", err)
	}
	evs, _ := f.st.Events(id, 1)
	if e := evs[0]; e.Kind != store.EventPostponed || e.Note != "bins full" || e.DueAt.Day() != 11 {
		t.Fatalf("history %+v", e)
	}

	f.advance(23 * time.Hour) // Fri 07:00: announced again
	if got := f.rec.take(); len(got) != 1 || got[0] != "ann: Trash" {
		t.Fatalf("Friday sent %v", got)
	}
	if err := f.svc.Complete(f.ann, id, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.task(id).State.DueAt; got.Day() != 17 {
		t.Fatalf("next due %v, want Thu Dec 17", got)
	}
}

func TestPostponeDailyAbsorbsTomorrowAndSkipCloses(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, Input{Title: "Pills", Repeat: "daily", Time: "09:00"})
	f.advance(time.Hour) // 09:00 announced
	f.rec.take()
	if err := f.svc.Postpone(f.ann, id, ""); err != nil {
		t.Fatal(err)
	}
	f.advance(24 * time.Hour) // tomorrow 09:00: one announcement, nothing missed
	if got := f.rec.take(); len(got) != 1 {
		t.Fatalf("sent %v", got)
	}
	// Skip: not doing it; the occurrence closes without being done.
	if err := f.svc.Skip(f.ann, id, "out of town"); err != nil {
		t.Fatal(err)
	}
	if got := f.task(id).State; got.DueAt.Day() != 10 || got.NotifiedAt != nil {
		t.Fatalf("after skip %+v, want Dec 10 upcoming", got)
	}
	evs, _ := f.st.Events(id, 10)
	kinds := []string{}
	for _, e := range evs {
		kinds = append(kinds, e.Kind)
	}
	if got := strings.Join(kinds, ","); got != "skipped,notified,postponed,notified,created" {
		t.Fatalf("history %s", got)
	}
}

// TestTaskInSeveralBooks: a task can be in any number of books; each
// person sees the books they may see; taking it out of one leaves it in
// the others.
func TestTaskInSeveralBooks(t *testing.T) {
	f := newFixture(t)
	yard := f.bookWith(f.ann, BookInput{Name: "Yard"})
	spring := f.bookWith(f.ann, BookInput{Name: "Spring"})
	carls := f.bookWith(f.carl, BookInput{Name: "Carl's"})
	shared := daily("Mow")
	shared.Shared = true
	mow, _ := f.svc.Create(f.ann, shared)
	water, _ := f.svc.Create(f.ann, daily("Water"))

	if n, err := f.svc.AddTasks(f.ann, yard, []int64{mow, water}, false); err != nil || n != 2 {
		t.Fatalf("adding two: %d, %v", n, err)
	}
	if err := f.svc.AddTask(f.ann, spring, mow); err != nil {
		t.Fatal(err)
	}
	// One already there: nothing is added.
	if n, err := f.svc.AddTasks(f.ann, spring, []int64{water, mow}, false); n != 0 || !isInvalid(err, "already in") || len(f.recipes(spring)) != 1 {
		t.Fatalf("adding one already there: %d, %v", n, err)
	}
	if err := f.svc.AddTask(f.carl, carls, mow); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("carl adding a task he can't see: %v", err)
	}

	names := func(u store.User, id int64) string {
		t.Helper()
		got, err := f.svc.BooksOf(u, []int64{mow, water})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, l := range got[id] {
			out = append(out, l.Book.Name)
		}
		return strings.Join(out, ",")
	}
	if got := names(f.ann, mow); got != "Spring,Yard" {
		t.Fatalf("ann sees mow in %q", got)
	}
	if got := names(f.bob, mow); got != "Spring,Yard" { // the family's books
		t.Fatalf("bob sees mow in %q", got)
	}
	if got := names(f.carl, mow); got != "" {
		t.Fatalf("carl sees mow in %q", got)
	}

	if err := f.svc.RemoveTaskFromBook(f.bob, yard, mow); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.RemoveTaskFromBook(f.bob, yard, mow); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("taking it out twice: %v", err)
	}
	if got := names(f.ann, mow); got != "Spring" {
		t.Fatalf("after taking it out of Yard: %q", got)
	}
	if err := f.svc.RemoveTaskFromBook(f.carl, spring, water); !errors.Is(err, ErrBookForbidden) && !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("carl changing ann's book: %v", err)
	}
}

// TestFiltersAndSorts: the Tasks page's filters narrow the list, and its
// sort orders reorder it.
func TestFiltersAndSorts(t *testing.T) {
	f := newFixture(t)
	mk := func(u store.User, in Input) int64 {
		t.Helper()
		id, err := f.svc.Create(u, in)
		if err != nil {
			t.Fatal(err)
		}
		f.clock = f.clock.Add(time.Minute) // distinct created times
		return id
	}
	water := mk(f.ann, Input{Title: "Water plants", Repeat: "daily", Time: "09:00"})
	shared := daily("Bins")
	shared.Shared = true
	shared.AssigneeID = f.ann.ID
	bins := mk(f.bob, shared)
	filter := Input{Title: "Furnace filter", Notes: "basement", Repeat: "monthly", Time: "10:00", ReminderHrs: 24}
	furnace := mk(f.ann, filter)
	once := mk(f.ann, Input{Title: "Call plumber", Repeat: "once", Time: "08:30", Start: "2026-12-09"})
	if err := f.svc.SetPaused(f.ann, furnace, true, PauseFor{}); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Hour) // 09:0x: Water and Bins are due
	book := f.bookWith(f.ann, BookInput{Name: "House"})
	if err := f.svc.AddTask(f.ann, book, furnace); err != nil {
		t.Fatal(err)
	}

	list, _ := f.st.VisibleTasks(f.ann)
	books, _ := f.svc.BooksOf(f.ann, []int64{water, bins, furnace, once})
	titles := func(fl Filter) string {
		shown, _ := Search(f.ann, list, fl, books, f.clock)
		var out []string
		for _, t := range shown {
			out = append(out, t.Title)
		}
		return strings.Join(out, ",")
	}
	for _, c := range []struct {
		name string
		f    Filter
		want string
	}{
		{"notes", Filter{Q: "basement"}, "Furnace filter"},
		{"due", Filter{Status: "due", Sort: "name"}, "Bins,Water plants"},
		{"paused", Filter{Status: "paused"}, "Furnace filter"},
		{"finished", Filter{Status: "finished"}, ""},
		{"once", Filter{Repeat: "once"}, "Call plumber"},
		{"mine", Filter{Who: "mine", Sort: "name"}, "Call plumber,Furnace filter,Water plants"},
		{"shared", Filter{Who: "shared"}, "Bins"},
		{"assigned", Filter{Who: "assigned"}, "Bins"},
		{"in book", Filter{Book: book}, "Furnace filter"},
		{"no book", Filter{Book: NoBook, Sort: "name"}, "Bins,Call plumber,Water plants"},
		{"name", Filter{Sort: "name"}, "Bins,Call plumber,Furnace filter,Water plants"},
		{"newest", Filter{Sort: "newest"}, "Call plumber,Furnace filter,Bins,Water plants"},
		{"changed", Filter{Sort: "changed", Status: "upcoming"}, "Call plumber"},
	} {
		if got := titles(c.f); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// TestTitlesAreUnique: a new or renamed task can't take a title one of
// the person's tasks has (case ignored); tasks made from recipes are
// numbered instead.
func TestTitlesAreUnique(t *testing.T) {
	f := newFixture(t)
	shared := daily("Mow lawn")
	shared.Shared = true
	mow, err := f.svc.Create(f.ann, shared)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Create(f.bob, daily(" MOW LAWN ")); !isInvalid(err, "already a task called “MOW LAWN”") {
		t.Fatalf("bob reusing the family's title: %v", err)
	}
	if _, err := f.svc.Create(f.carl, daily("Mow lawn")); err != nil {
		t.Fatalf("carl, outside the family: %v", err)
	}
	water, _ := f.svc.Create(f.ann, daily("Water"))
	rename := daily("mow lawn")
	if err := f.svc.Update(f.ann, water, rename); !isInvalid(err, "already a task called") {
		t.Fatalf("renaming onto a taken title: %v", err)
	}
	keep := daily("Mow lawn") // its own title, unchanged
	keep.Shared = true
	if err := f.svc.Update(f.ann, mow, keep); err != nil {
		t.Fatalf("saving a task under its own title: %v", err)
	}

	// Importing numbers the tasks it makes past the titles in use.
	file := BookFile{Format: BookFileFormat, Version: 1, Name: "Yard", Recipes: []RecipeFile{
		{Title: "Mow lawn", Repeat: "weekly", Weekdays: []int{6}, Time: "09:00"}, {Title: "Rake", Repeat: "daily", Time: "09:00"}}}
	book, err := f.svc.ImportFile(f.ann, file)
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, r := range f.recipes(book) {
		titles = append(titles, r.Title+"→"+f.task(*r.TaskID).Title)
	}
	if got := strings.Join(titles, ", "); got != "Mow lawn→Mow lawn 2, Rake→Rake" {
		t.Fatalf("imported: %s", got)
	}
	if got := NumberedTitle("Mow lawn", map[string]bool{"mow lawn": true, "mow lawn 2": true}); got != "Mow lawn 3" {
		t.Fatalf("NumberedTitle = %q", got)
	}
	long := strings.Repeat("x", 120)
	if got := NumberedTitle(long, map[string]bool{long: true}); utf8.RuneCountInString(got) != 120 || !strings.HasSuffix(got, " 2") {
		t.Fatalf("NumberedTitle of a full-length title = %q", got)
	}
}

// TestEmoji: titles, notes, book names and descriptions with emoji are
// kept as typed, counted by character, compared case-blind around them,
// found by search, numbered without breaking one apart, and survive an
// export and import.
func TestEmoji(t *testing.T) {
	f := newFixture(t)
	family := "👨‍👩‍👧" // one emoji of five characters (joined by zero-width joiners)
	in := daily("🌱 Water the Plants 💧")
	in.Notes = "Use the 🚿 can. " + family + " job 👍🏽"
	id, err := f.svc.Create(f.ann, in)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.task(id); got.Title != "🌱 Water the Plants 💧" || got.Notes != in.Notes {
		t.Fatalf("stored %q / %q", got.Title, got.Notes)
	}
	if _, err := f.svc.Create(f.ann, daily("🌱 WATER THE PLANTS 💧")); !isInvalid(err, "already a task called “🌱 WATER THE PLANTS 💧”") {
		t.Fatalf("same title, other case: %v", err)
	}
	if _, err := f.svc.Create(f.ann, daily("🌱 Water the Plants 💦")); err != nil {
		t.Fatalf("a different emoji is a different title: %v", err)
	}
	list, _ := f.st.VisibleTasks(f.ann)
	for _, q := range []string{"💧", "🚿", family, "👍🏽", "PLANTS 💧"} {
		if shown, _ := Search(f.ann, list, Filter{Q: q}, nil, f.clock); len(shown) != 1 || shown[0].ID != id {
			t.Errorf("search %q found %d", q, len(shown))
		}
	}

	// Lengths count characters, not bytes: 120 four-byte emoji fit.
	if _, err := f.svc.Create(f.ann, daily(strings.Repeat("🌻", config.TaskTitleMaxLength))); err != nil {
		t.Errorf("120 emoji: %v", err)
	}
	if _, err := f.svc.Create(f.ann, daily(strings.Repeat("🌼", config.TaskTitleMaxLength+1))); !isInvalid(err, "at most") {
		t.Errorf("121 emoji: %v", err)
	}
	// Numbering a full-length title of joined emoji cuts it at a whole
	// character and leaves no joiner dangling.
	long := strings.Repeat(family, config.TaskTitleMaxLength/5) // exactly 120 characters
	got := NumberedTitle(long, map[string]bool{titleKey(long): true})
	if !utf8.ValidString(got) || utf8.RuneCountInString(got) > config.TaskTitleMaxLength || !strings.HasSuffix(got, " 2") ||
		strings.Contains(got, "‍ 2") {
		t.Errorf("NumberedTitle = %q", got)
	}

	// Books: names and descriptions with emoji, case-blind unique, and
	// through an export and import.
	book, err := f.svc.CreateBook(f.ann, BookInput{Name: "🏡 Garden ✨", Description: "Outdoor jobs 🌻 " + family})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateBook(f.bob, BookInput{Name: "🏡 GARDEN ✨"}); !isInvalid(err, "already have a task list called “🏡 GARDEN ✨”") {
		t.Errorf("family duplicate with emoji: %v", err)
	}
	if err := f.svc.AddTask(f.ann, book, id); err != nil {
		t.Fatal(err)
	}
	file, err := f.svc.ExportBook(f.ann, book)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(file)
	var back BookFile
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	back.Name = "🏡 Garden ✨ copy"
	copyID, err := f.svc.ImportFile(f.carl, back)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := f.svc.GetBook(f.carl, copyID)
	rs := f.recipes(copyID)
	if b.Description != "Outdoor jobs 🌻 "+family || len(rs) != 1 || rs[0].Title != "🌱 Water the Plants 💧" || rs[0].Notes != in.Notes {
		t.Errorf("imported %+v, %+v", b, rs)
	}
	if tk := f.task(*rs[0].TaskID); tk.Title != "🌱 Water the Plants 💧" || tk.Notes != in.Notes {
		t.Errorf("imported task %q / %q", tk.Title, tk.Notes)
	}
}

func TestNaturalLess(t *testing.T) {
	want := []string{"bed", "Plant bed 2", "plant bed 02b", "Plant bed 10", "Plant bed 10 2", "plant BED 11", "🌱 Water"}
	for i := range want {
		for j := range want {
			if got := NaturalLess(want[i], want[j]); got != (i < j) {
				t.Errorf("NaturalLess(%q, %q) = %v", want[i], want[j], got)
			}
		}
	}
}
