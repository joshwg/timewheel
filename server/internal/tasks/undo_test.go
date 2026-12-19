package tasks

import (
	"errors"
	"strings"
	"testing"
	"time"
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
	if err := f.svc.Undo(f.ann, id); err != nil {
		t.Fatal(err)
	}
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
	f.svc.SetPaused(f.ann, id, true) // something happened since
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
