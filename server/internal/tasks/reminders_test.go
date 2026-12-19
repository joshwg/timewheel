package tasks

import (
	"testing"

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
		if got := MaxReminders(c.r, c.hours); got != c.want {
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
