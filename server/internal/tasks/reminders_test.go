package tasks

import (
	"testing"
	"time"

	"timewheel/internal/schedule"
)

func TestMaxReminders(t *testing.T) {
	daily := schedule.Rule{Repeat: schedule.Daily, Every: 1}
	for _, c := range []struct {
		name  string
		r     schedule.Rule
		hours int
		want  int
	}{
		{"daily, every 6h: 3 fit in 23h, not 4", daily, 6, 3},
		{"daily, every 23h: one", daily, 23, 1},
		{"daily, every 24h: none", daily, 24, 0},
		{"every 2 days, every 24h: one", schedule.Rule{Repeat: schedule.Daily, Every: 2}, 24, 1},
		{"Mon and Wed: two days apart", schedule.Rule{Repeat: schedule.Weekly, Every: 1, Weekdays: 1<<1 | 1<<3}, 24, 1},
		{"Mon and Sat: Sat round to Mon is 2 days", schedule.Rule{Repeat: schedule.Weekly, Every: 1, Weekdays: 1<<1 | 1<<6}, 12, 3},
		{"weekly, every 24h: six", schedule.Rule{Repeat: schedule.Weekly, Every: 1, Weekdays: 1 << 2}, 24, 6},
		{"monthly: held by the most allowed", schedule.Rule{Repeat: schedule.Monthly, Every: 1}, 24, 10},
		{"once: held by the most allowed", schedule.Rule{Repeat: schedule.Once, Every: 1}, 1, 10},
	} {
		if got := MaxReminders(c.r, c.hours*60); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestSaveCutsRemindersToFit(t *testing.T) {
	f := newFixture(t)
	in := daily("Feed fish")
	in.ReminderMax, in.ReminderHrs = 4, 6
	id, err := f.svc.Create(f.ann, in)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.task(id).ReminderMax; got != 3 {
		t.Fatalf("saved %d follow-ups, want 3", got)
	}
}

func TestIntervals(t *testing.T) {
	for m, want := range map[int]bool{0: false, 1: false, 5: true, 7: false, 500: true, 505: false, 540: true, 60: true,
		200 * 60: true, 201 * 60: false, 240 * 60: true, 365 * 1440: true, 366 * 1440: false, -5: false} {
		if got := ValidInterval(m); got != want {
			t.Errorf("ValidInterval(%d) = %v", m, got)
		}
		if n, unit := SplitInterval(m); JoinInterval(n, unit) != m {
			t.Errorf("%d minutes became %d %s", m, n, unit)
		}
	}
	for m, want := range map[int]string{5: "5 minutes", 60: "hour", 90: "90 minutes", 120: "2 hours", 1440: "day", 2880: "2 days"} {
		if got := IntervalText(m); got != want {
			t.Errorf("IntervalText(%d) = %q, want %q", m, got, want)
		}
	}
	for _, c := range []struct{ minutes, hours, want int }{
		{0, 0, 1440}, {5, 0, 5}, {0, 6, 360}, // new task: default, this app, an older app
		{5, 1, 5},     // an older app saved something else: the minutes stay
		{5, 2, 120},   // an older app chose 2 hours
		{360, 6, 360}, // the same in both
	} {
		if got := intervalMinutes(c.minutes, c.hours); got != c.want {
			t.Errorf("intervalMinutes(%d, %d) = %d, want %d", c.minutes, c.hours, got, c.want)
		}
	}
}

// Reminders five minutes apart go out on time, ten at most, and then the
// occurrence is missed.
func TestFiveMinuteReminders(t *testing.T) {
	f := newFixture(t)
	in := daily("Take pills")
	in.ReminderMax, in.ReminderMins, in.ReminderHrs = 10, 5, 0
	id, err := f.svc.Create(f.ann, in)
	if err != nil {
		t.Fatal(err)
	}
	f.advance(time.Hour) // 09:00: due
	f.advance(4 * time.Minute)
	if got := f.rec.take(); len(got) != 1 {
		t.Fatalf("by 09:04 sent %v, want just the first", got)
	}
	f.advance(time.Minute)
	if got := f.rec.take(); len(got) != 1 || got[0] != "ann: Reminder: Take pills" {
		t.Fatalf("at 09:05 sent %v", got)
	}
	for range 9 {
		f.advance(5 * time.Minute)
	}
	if got := f.rec.take(); len(got) != 9 || f.task(id).State.RemindersSent != 10 {
		t.Fatalf("sent %d more, %d in all", len(got), f.task(id).State.RemindersSent)
	}
	f.advance(5 * time.Minute)
	if got := f.rec.take(); len(got) != 1 || got[0] != "ann: Missed: Take pills" {
		t.Fatalf("after the last sent %v", got)
	}
}
