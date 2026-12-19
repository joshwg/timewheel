package tasks

import (
	"errors"
	"strings"
	"testing"
	"time"

	"timewheel/internal/store"
)

// waitSent waits for the background undo notice and returns what was sent.
func (f *fixture) waitSent() []string {
	f.t.Helper()
	for range 200 {
		if got := f.rec.take(); len(got) > 0 {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	return nil
}

func TestUndoPutsTheOccurrenceBackAndClearsTheLog(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, daily("Feed fish"))
	f.advance(time.Hour) // 09:00: announced
	f.advance(time.Hour) // 10:00: a follow-up
	before := f.task(id).State
	f.rec.take()

	if err := f.svc.Complete(f.ann, id, "fed"); err != nil {
		t.Fatal(err)
	}
	if done, _ := f.svc.DoneToday(f.ann); !done[id] {
		t.Fatal("not done today after Done")
	}
	if can, _ := f.svc.Undoable(f.ann, []int64{id}); len(can) != 1 {
		t.Fatal("Done can't be undone")
	}
	f.st.TakeTouched() // the notes on the notices sent so far
	if err := f.svc.Undo(f.ann, id); err != nil {
		t.Fatal(err)
	}
	// Put back as it was, held until the end of today.
	midnight := time.Date(2026, 12, 9, 0, 0, 0, 0, f.clock.Location())
	before.HoldUntil = &midnight
	if got := f.task(id).State; !got.Equal(before) {
		t.Fatalf("after undo %+v, want %+v", got, before)
	}
	if s := Status(f.task(id), f.clock); s != "due" {
		t.Fatalf("status %q, want due", s)
	}
	// The done is gone from the history and the log.
	evs, _ := f.st.Events(id, 10)
	for _, e := range evs {
		if e.Kind == "completed" {
			t.Fatal("history still has the done")
		}
	}
	if has(f.lines(f.ann, ActivityQuery{}), "done") {
		t.Fatal("log still has the done")
	}
	if done, _ := f.svc.DoneToday(f.ann); done[id] {
		t.Fatal("still done today after Undo")
	}
	// Open pages that showed the done are told it's gone.
	if touched := f.st.TakeTouched(); len(touched) != 1 || touched[0].FamilyID == nil || *touched[0].FamilyID != f.fam {
		t.Fatalf("touched %+v, want the deleted log entry", touched)
	}
	// The people it's for are told.
	if got := f.waitSent(); len(got) != 1 || got[0] != "ann: Undone: Feed fish" {
		t.Fatalf("undo notice %v", got)
	}
	if b := f.rec.body["ann"]; !strings.Contains(b, "Ann undid marking it done") {
		t.Fatalf("undo notice body %q", b)
	}
	// Nothing left to undo; the reminder loop carries on from where it was.
	if err := f.svc.Undo(f.ann, id); !errors.Is(err, ErrCantUndo) {
		t.Fatalf("second undo: %v", err)
	}
	f.advance(time.Hour) // 11:00: the second follow-up, not a fresh announcement
	if got := f.rec.take(); len(got) != 1 || got[0] != "ann: Reminder: Feed fish" {
		t.Fatalf("after undo sent %v", got)
	}
}

func TestUndoEndsWithTheDayOrTheNextEvent(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, daily("Feed fish"))
	f.advance(time.Hour)
	f.svc.Skip(f.ann, id, "")
	f.svc.SetPaused(f.ann, id, true, PauseFor{}) // something happened since
	if err := f.svc.Undo(f.ann, id); !errors.Is(err, ErrCantUndo) {
		t.Fatalf("undo after pause: %v", err)
	}

	id2, _ := f.svc.Create(f.ann, daily("Walk dog"))
	f.svc.Complete(f.ann, id2, "")        // early, at 09:00 today
	f.clock = f.clock.Add(16 * time.Hour) // past midnight
	if err := f.svc.Undo(f.ann, id2); !errors.Is(err, ErrCantUndo) {
		t.Fatalf("undo next day: %v", err)
	}
}

// TestUndoHoldsUntilTheEndOfTheDay: an undone occurrence whose follow-ups
// have run out isn't marked missed again until the day ends.
func TestUndoHoldsUntilTheEndOfTheDay(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, Input{Title: "Bins", Repeat: "weekly", Weekdays: []int{2}, Time: "09:00",
		ReminderMax: 1, ReminderHrs: 2}) // Tuesdays
	f.advance(time.Hour)     // 09:00 announced
	f.advance(2 * time.Hour) // 11:00 the follow-up, the last
	f.clock = f.clock.Add(time.Hour)
	f.svc.Complete(f.ann, id, "") // 12:00
	f.rec.take()
	f.clock = f.clock.Add(30 * time.Minute)
	if err := f.svc.Undo(f.ann, id); err != nil {
		t.Fatal(err)
	}
	f.waitSent()                // the undo notice
	f.advance(30 * time.Minute) // 13:00: its follow-ups ran out long ago
	f.advance(10 * time.Hour)   // 23:00
	if got := f.rec.take(); len(got) != 0 {
		t.Fatalf("sent %v during the hold", got)
	}
	if s := Status(f.task(id), f.clock); s != "due" {
		t.Fatalf("status %q, want due", s)
	}
	f.advance(90 * time.Minute) // 00:30: the day is over
	if got := f.rec.take(); len(got) != 1 || got[0] != "ann: Missed: Bins" {
		t.Fatalf("after the hold sent %v", got)
	}
}

// TestUndoHoldsPastTheNextOccurrence: a late done taken back today isn't
// marked missed when the next occurrence comes round today.
func TestUndoHoldsPastTheNextOccurrence(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, Input{Title: "Pills", Repeat: "daily", Time: "09:00"})
	f.advance(time.Hour) // Tue 09:00 announced
	f.clock = f.clock.Add(23*time.Hour + 30*time.Minute)
	f.svc.Complete(f.ann, id, "") // Wed 08:30, for Tuesday's
	f.rec.take()
	f.clock = f.clock.Add(90 * time.Minute)
	if err := f.svc.Undo(f.ann, id); err != nil { // Wed 10:00
		t.Fatal(err)
	}
	f.waitSent()
	f.advance(time.Minute) // Wednesday's 09:00 has passed
	if tk := f.task(id); tk.State.DueAt.Day() != 8 || Status(tk, f.clock) != "due" {
		t.Fatalf("during the hold %s %+v", Status(tk, f.clock), tk.State)
	}
	if got := f.rec.take(); len(got) != 0 {
		t.Fatalf("sent %v during the hold", got)
	}
	f.advance(15 * time.Hour) // Thu 01:00
	if got := f.rec.take(); len(got) != 2 || got[0] != "ann: Missed: Pills" || got[1] != "ann: Pills" {
		t.Fatalf("after the hold sent %v", got)
	}
}

// TestUndoAfterAnEditStartsFresh: what happened to the occurrence before
// something restarted it (an edit) doesn't come back with an Undo.
func TestUndoAfterAnEditStartsFresh(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, Input{Title: "Feed fish", Repeat: "daily", Time: "09:00"})
	due := f.task(id).State.DueAt // today 09:00
	at := func(h int) time.Time { return time.Date(2026, 12, 8, h, 0, 0, 0, f.clock.Location()) }
	for _, e := range []store.Event{
		{Kind: store.EventNotified, DueAt: due, At: at(9)},
		{Kind: store.EventReminded, DueAt: due, At: at(10)},
		{Kind: store.EventEdited, At: at(11)},
		{Kind: store.EventCompleted, DueAt: due, UserID: &f.ann.ID, At: at(12)},
	} {
		e.TaskID = id
		if err := f.st.AddEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	f.clock = at(13)
	_, prev, ok, err := f.svc.lastAnswer(f.ann, id)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if prev.RemindersSent != 0 || prev.NotifiedAt == nil || !prev.NotifiedAt.Equal(f.clock) {
		t.Fatalf("put back %+v, want announced now with no follow-ups", prev)
	}
}

// TestUndoAnswerRefusesWhenNotLatest: the store won't take back a done
// that is no longer the task's latest event (the reminder loop moved on).
func TestUndoAnswerRefusesWhenNotLatest(t *testing.T) {
	f := newFixture(t)
	id, _ := f.svc.Create(f.ann, daily("Feed fish"))
	f.advance(time.Hour)
	f.svc.Complete(f.ann, id, "")
	e, prev, ok, err := f.svc.lastAnswer(f.ann, id)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	old := f.task(id).State
	f.clock = f.clock.Add(time.Minute)
	f.st.AddEvent(store.Event{TaskID: id, Kind: store.EventNotified, DueAt: old.DueAt, At: f.clock})
	if err := f.st.UndoAnswer(e, old, prev, f.clock); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("undo after a newer event: %v", err)
	}
}
