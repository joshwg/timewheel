package tasks

import (
	"strings"
	"testing"
	"time"

	"timewheel/internal/store"
)

func TestPauseEnd(t *testing.T) {
	den, _ := time.LoadLocation("America/Denver")
	day := func(y int, m time.Month, d int) string { return time.Date(y, m, d, 0, 0, 0, 0, den).String() }
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, den)
	jan31 := time.Date(2027, 1, 31, 15, 0, 0, 0, den)
	feb29 := time.Date(2028, 2, 29, 15, 0, 0, 0, den)
	for _, c := range []struct {
		p    PauseFor
		now  time.Time
		want string // "" for none; "!" for an error
	}{
		{PauseFor{}, now, ""},
		{PauseFor{For: "forever"}, now, ""},
		{PauseFor{For: "week"}, now, day(2026, 12, 15)},
		{PauseFor{For: "month"}, now, day(2027, 1, 8)},
		{PauseFor{For: "year"}, now, day(2027, 12, 8)},
		{PauseFor{For: "month"}, jan31, day(2027, 2, 28)},
		{PauseFor{For: "year"}, feb29, day(2029, 2, 28)},
		{PauseFor{For: "date", Until: "2027-03-03"}, now, day(2027, 3, 3)},
		{PauseFor{For: "date", Until: "2026-12-08"}, now, "!"}, // today
		{PauseFor{For: "date", Until: "2040-01-01"}, now, "!"}, // too far
		{PauseFor{For: "date", Until: "soon"}, now, "!"},
		{PauseFor{For: "fortnight"}, now, "!"},
	} {
		end, err := c.p.End("America/Denver", c.now)
		got := ""
		switch {
		case err != nil:
			got = "!"
		case end != nil:
			got = end.String()
		}
		if got != c.want {
			t.Errorf("%+v at %v: got %q, want %q (%v)", c.p, c.now, got, c.want, err)
		}
	}
}

// TestPauseForAWeekResumesWithANotice: a timed pause ends on its own at
// the start of its last day, from the next occurrence, and says so.
func TestPauseForAWeekResumesWithANotice(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, Input{Title: "Pills", Repeat: "daily", Time: "09:00"})
	if err := f.svc.SetPaused(f.ann, id, true, PauseFor{For: "week"}); err != nil {
		t.Fatal(err)
	}
	tk := f.task(id)
	if !tk.State.Paused || tk.State.PausedUntil == nil || tk.State.PausedUntil.Day() != 15 {
		t.Fatalf("paused %+v", tk.State)
	}
	if evs, _ := f.st.Events(id, 1); evs[0].Kind != store.EventPaused || evs[0].Note != "until Tue Dec 15" {
		t.Fatalf("history %+v", evs[0])
	}
	f.advance(6*24*time.Hour + 15*time.Hour) // Mon Dec 14 23:00: still paused
	if got := f.rec.take(); len(got) != 0 || !f.task(id).State.Paused {
		t.Fatalf("sent %v during the pause", got)
	}
	f.advance(90 * time.Minute) // Tue Dec 15 00:30
	if got := f.rec.take(); len(got) != 1 || got[0] != "ann: Resumed: Pills" {
		t.Fatalf("at the end sent %v", got)
	}
	if b := f.rec.body["ann"]; !strings.Contains(b, "Next: Tue Dec 15, 9:00 AM") {
		t.Fatalf("resumed notice %q", b)
	}
	tk = f.task(id)
	if tk.State.Paused || tk.State.PausedUntil != nil || tk.State.DueAt.Day() != 15 {
		t.Fatalf("after the pause %+v", tk.State)
	}
	if evs, _ := f.st.Events(id, 1); evs[0].Kind != store.EventResumed || evs[0].UserID != nil {
		t.Fatalf("history %+v", evs[0])
	}
	f.advance(9 * time.Hour) // 09:30: announced as usual
	if got := f.rec.take(); len(got) != 1 || got[0] != "ann: Pills" {
		t.Fatalf("after resuming sent %v", got)
	}
}

// TestPauseAgainSetsANewEnd: pausing a paused task changes when it ends;
// an edit that keeps it paused keeps the end; resuming clears it.
func TestPauseAgainSetsANewEnd(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, Input{Title: "Pills", Repeat: "daily", Time: "09:00"})
	f.svc.SetPaused(f.ann, id, true, PauseFor{})
	if f.task(id).State.PausedUntil != nil {
		t.Fatal("an open pause has an end")
	}
	f.svc.SetPaused(f.ann, id, true, PauseFor{For: "date", Until: "2027-01-05"})
	if u := f.task(id).State.PausedUntil; u == nil || u.Month() != time.January || u.Day() != 5 {
		t.Fatalf("new end %v", u)
	}
	in := f.task(id)
	input := InputFor(in)
	input.Title = "Morning pills"
	if err := f.svc.Update(f.ann, id, input); err != nil {
		t.Fatal(err)
	}
	if u := f.task(id).State.PausedUntil; u == nil || u.Day() != 5 {
		t.Fatalf("after an edit the end is %v", u)
	}
	f.svc.SetPaused(f.ann, id, false, PauseFor{})
	if st := f.task(id).State; st.Paused || st.PausedUntil != nil {
		t.Fatalf("after resuming %+v", st)
	}
}

// TestPauseAllForAMonth: a task list pauses its tasks for a length too.
func TestPauseAllForAMonth(t *testing.T) {
	f := newFixture(t)
	a, _ := f.svc.Create(f.ann, Input{Title: "Skim pool", Repeat: "weekly", Weekdays: []int{6}, Time: "10:00"})
	b, _ := f.svc.Create(f.ann, Input{Title: "Test water", Repeat: "weekly", Weekdays: []int{0}, Time: "10:00"})
	book, err := f.svc.CreateBook(f.ann, BookInput{Name: "Pool care"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.AddTasks(f.ann, book, []int64{a, b}, false); err != nil {
		t.Fatal(err)
	}
	if n, err := f.svc.SetBookOn(f.ann, book, false, PauseFor{For: "month"}); err != nil || n != 2 {
		t.Fatalf("pause all: %d, %v", n, err)
	}
	for _, id := range []int64{a, b} {
		if st := f.task(id).State; !st.Paused || st.PausedUntil == nil || st.PausedUntil.Month() != time.January {
			t.Fatalf("task %d %+v", id, st)
		}
	}
	// Again with a new length: the paused ones get the new end.
	if n, _ := f.svc.SetBookOn(f.ann, book, false, PauseFor{For: "week"}); n != 2 {
		t.Fatalf("re-pause changed %d", n)
	}
	if st := f.task(a).State; st.PausedUntil == nil || st.PausedUntil.Day() != 15 {
		t.Fatalf("re-paused %+v", st)
	}
}
