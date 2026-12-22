package tasks

import (
	"strings"
	"testing"
	"time"

	"timewheel/internal/store"
)

// lines lists what u sees in the log, oldest first, as "Who What".
func (f *fixture) lines(u store.User, q ActivityQuery) []string {
	f.t.Helper()
	list, _, err := f.svc.Activity(u, q)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for i := len(list) - 1; i >= 0; i-- {
		l := DescribeActivity(u, list[i])
		out = append(out, l.Who+" "+l.What)
	}
	return out
}

// adminUser makes an administrator outside any family.
func (f *fixture) adminUser() store.User {
	f.t.Helper()
	u, err := f.st.CreateUser(store.NewUser{Username: "root", DisplayName: "Root", PasswordHash: "x", IsAdmin: true,
		Timezone: "America/Denver"}, f.clock)
	if err != nil {
		f.t.Fatal(err)
	}
	return u
}

func has(lines []string, want string) bool {
	for _, l := range lines {
		if strings.Contains(l, want) {
			return true
		}
	}
	return false
}

func TestActivityLogsTasksAndKeepsDeleted(t *testing.T) {
	f := newFixture(t)
	in := daily("Water plants")
	in.Shared = true
	id, _ := f.svc.Create(f.ann, in)
	in.Title = "Water the plants"
	f.svc.Update(f.bob, id, in)
	f.advance(2 * time.Hour) // 09:00 comes round: announced
	f.svc.Complete(f.bob, id, "all done")
	f.svc.Delete(f.ann, id)

	got := f.lines(f.bob, ActivityQuery{})
	for _, want := range []string{
		"Ann created the task “Water plants”",
		"Bob edited the task “Water the plants”",
		"Timewheel sent the reminder for “Water the plants”",
		"Bob marked “Water the plants” done",
		"Ann deleted the task “Water the plants”",
	} {
		if !has(got, want) {
			t.Errorf("missing %q in\n%s", want, strings.Join(got, "\n"))
		}
	}
	list, _, _ := f.svc.Activity(f.bob, ActivityQuery{Type: "notified"})
	if len(list) != 1 || !strings.Contains(DescribeActivity(f.bob, list[0]).Detail, "Sent to Ann: test; Bob: test") {
		t.Errorf("notifications = %+v", list)
	}
	if l := DescribeActivity(f.bob, list[0]); l.Link != "" {
		t.Errorf("a deleted task's entry links to %q", l.Link)
	}
	if got := f.lines(f.carl, ActivityQuery{}); has(got, "Water") {
		t.Errorf("carl, in no family, sees the Smiths' log: %v", got)
	}
}

func TestActivityIsPerFamilyAndPrivateStaysPrivate(t *testing.T) {
	f := newFixture(t)
	f.svc.Create(f.ann, daily("Diary")) // private
	book, _ := f.svc.CreateBook(f.ann, BookInput{Name: "Chores"})
	if got := f.lines(f.ann, ActivityQuery{}); !has(got, "Ann created the task “Diary”") || !has(got, "Ann created the task list “Chores”") {
		t.Errorf("ann's own log: %v", got)
	}
	got := f.lines(f.bob, ActivityQuery{})
	if has(got, "Diary") || !has(got, "Ann created the task list “Chores”") {
		t.Errorf("bob sees %v; want the family's book but not ann's private task", got)
	}
	f.svc.SetBookOn(f.bob, book, true, PauseFor{}) // nothing to turn on: no entry
	if _, _, err := f.svc.Activity(f.bob, ActivityQuery{All: true}); err != ErrAdminOnly {
		t.Errorf("non-admin asking for every family: %v", err)
	}

	// An administrator outside the family acting for Ann is marked so.
	admin := f.adminUser()
	f.svc.UpdateBook(admin, book, BookInput{Name: "House chores"})
	got = f.lines(f.ann, ActivityQuery{Type: store.SubjectBook})
	if !has(got, "Root (administrator) edited the task list “House chores”") {
		t.Errorf("ann's book log: %v", got)
	}
	if got := f.lines(admin, ActivityQuery{FamilyID: f.fam}); !has(got, "Diary") {
		t.Errorf("an administrator's view of the family: %v", got)
	}
}

func TestActivityPruneKeepsWhicheverIsMore(t *testing.T) {
	f := newFixture(t)
	old := f.clock.AddDate(-2, 0, 0)
	add := func(u store.User, n int, at time.Time) {
		for range n {
			if err := f.st.LogActivity(store.Activity{At: at, OwnerID: &u.ID, ActorID: &u.ID, SubjectType: store.SubjectTask,
				Kind: "edited", Subject: "x"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(f.ann, 30, old)     // Smiths: 30 old,
	add(f.bob, 10, f.clock) // then 10 recent
	add(f.carl, 8, old)     // Carl, on his own: 8 old
	count := func(u store.User) int {
		list, _ := f.st.ListActivity(store.ActivityFilter{Viewer: &u, Limit: 1000})
		return len(list)
	}
	prune := func(keep int) {
		if err := f.st.Cleanup(f.clock, old.AddDate(-1, 0, 0), f.clock, old.AddDate(-1, 0, 0), f.clock.AddDate(-1, 0, 0), keep); err != nil {
			t.Fatal(err)
		}
	}
	prune(25) // the newest 25 beat the 10 from this year
	if n, c := count(f.ann), count(f.carl); n != 25 || c != 8 {
		t.Fatalf("keep 25: smiths %d, carl %d; want 25 and 8", n, c)
	}
	prune(5) // this year's 10 beat the newest 5
	if n, c := count(f.ann), count(f.carl); n != 10 || c != 5 {
		t.Fatalf("keep 5: smiths %d, carl %d; want 10 and 5", n, c)
	}
}

// TestActivityTellsOccurrencesApart: two occurrences done on one day show
// their own due dates, and are undone newest first, down to the older one.
func TestActivityTellsOccurrencesApart(t *testing.T) {
	f := newFixture(t) // Tuesday Dec 8
	id, err := f.svc.Create(f.ann, Input{Title: "Check in", Repeat: "weekly", Weekdays: []int{2}, Time: "09:00"})
	if err != nil {
		t.Fatal(err)
	}
	f.advance(time.Hour)
	details := func() (out []string) {
		t.Helper()
		list, _, err := f.svc.Activity(f.ann, ActivityQuery{})
		if err != nil {
			t.Fatal(err)
		}
		can, err := f.svc.UndoableEntries(f.ann, list)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range list {
			if a.Kind == store.EventCompleted {
				d := DescribeActivity(f.ann, a).Detail
				if can[a.ID] {
					d += " [undo]"
				}
				out = append(out, d)
			}
		}
		return out
	}
	want := func(w ...string) {
		t.Helper()
		if got := details(); strings.Join(got, "|") != strings.Join(w, "|") {
			t.Fatalf("got %q, want %q", got, w)
		}
	}
	f.svc.Complete(f.ann, id, "")
	f.clock = f.clock.Add(time.Minute)
	f.svc.Complete(f.ann, id, "early")
	want("Due Tue Dec 15, 9:00 AM · Note: early [undo]", "Due Tue Dec 8, 9:00 AM")
	if err := f.svc.Undo(f.ann, id); err != nil {
		t.Fatal(err)
	}
	want("Due Tue Dec 8, 9:00 AM [undo]")
	f.ann.Clock24 = true
	want("Due Tue Dec 8, 09:00 [undo]")
	if err := f.svc.Undo(f.ann, id); err != nil {
		t.Fatal(err)
	}
	if due := f.task(id).State.DueAt; due == nil || due.Day() != 8 {
		t.Fatalf("due %v, want Dec 8", due)
	}
	f.waitSent()
}
