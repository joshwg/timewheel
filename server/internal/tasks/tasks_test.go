package tasks

import (
	"context"
	"errors"
	"io"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"timewheel/internal/notify"
	"timewheel/internal/store"
)

// recorder is a notify.Channel that remembers what it was asked to send.
type recorder struct {
	mu   sync.Mutex
	sent []string // "username: title"
}

func (r *recorder) Name() string          { return "test" }
func (r *recorder) Wants(store.User) bool { return true }
func (r *recorder) Send(_ context.Context, u store.User, m notify.Message) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, u.Username+": "+m.Title)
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
	f.advance(time.Hour)        // 11:00: second reminder
	f.advance(time.Hour)        // 12:00: limit reached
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
	if got := f.rec.take(); len(got) != 1 {
		t.Fatalf("sent %v, want today's announcement", got)
	}
	evs, _ := f.st.Events(id, 10)
	if evs[0].Kind != store.EventNotified || evs[1].Kind != store.EventMissed {
		t.Fatalf("history %v, %v", evs[0].Kind, evs[1].Kind)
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
	if err := f.svc.SetPaused(f.ann, id, true); err != nil {
		t.Fatal(err)
	}
	f.advance(3 * 24 * time.Hour)
	if got := f.rec.take(); len(got) != 0 {
		t.Fatalf("paused task sent %v", got)
	}
	if err := f.svc.SetPaused(f.ann, id, false); err != nil {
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
