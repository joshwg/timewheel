package tasks

import (
	"testing"
	"time"

	"timewheel/internal/store"
)

func TestHorizon(t *testing.T) {
	den, err := time.LoadLocation("America/Denver")
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, den)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct{ now, due, want string }{
		{"2026-12-22 23:30", "2026-12-20 09:00", HorizonToday}, // overdue
		{"2026-12-22 23:30", "2026-12-22 23:45", HorizonToday},
		{"2026-12-22 23:30", "2026-12-23 00:15", HorizonTomorrow}, // minutes away, but tomorrow
		{"2026-12-22 08:00", "2026-12-24 09:00", HorizonWeek},
		{"2026-12-22 08:00", "2026-12-29 23:45", HorizonWeek},
		{"2026-12-22 08:00", "2026-12-30 00:00", HorizonMonth},
		{"2026-12-22 08:00", "2027-01-22 23:45", HorizonMonth},
		{"2026-12-22 08:00", "2027-01-23 00:00", HorizonLater},
		{"2026-12-22 08:00", "2027-03-22 23:45", HorizonLater}, // across the clock change
		{"2026-12-22 08:00", "2027-03-23 00:00", HorizonFar},
		{"2027-01-31 08:00", "2027-02-28 09:00", HorizonMonth}, // short month
		{"2027-01-31 08:00", "2027-03-01 09:00", HorizonLater},
	} {
		due := at(c.due)
		task := store.Task{Timezone: "America/Denver", State: store.TaskState{DueAt: &due}}
		if got := Horizon(task, at(c.now).UTC()); got != c.want {
			t.Errorf("now %s, due %s: %q, want %q", c.now, c.due, got, c.want)
		}
		task.State.Paused = true
		if got := Horizon(task, at(c.now)); got != "" {
			t.Errorf("paused: %q", got)
		}
	}
	if got := Horizon(store.Task{}, time.Now()); got != "" {
		t.Errorf("finished: %q", got)
	}
}
