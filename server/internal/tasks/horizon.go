package tasks

import (
	"time"

	"timewheel/internal/store"
)

// How far off a task's next occurrence is, for colour coding.
const (
	HorizonToday    = "today" // or already due
	HorizonTomorrow = "tomorrow"
	HorizonWeek     = "week"  // within 7 days
	HorizonMonth    = "month" // within a month
	HorizonLater    = "later" // within 3 months
	HorizonFar      = "far"   // more than 3 months away
)

// HorizonLabels are the words shown with each colour.
var HorizonLabels = map[string]string{
	HorizonToday: "Today", HorizonTomorrow: "Tomorrow", HorizonWeek: "This week",
	HorizonMonth: "This month", HorizonLater: "Later", HorizonFar: "Far away",
}

// Horizon says how far off t's current occurrence is, by calendar days in
// the task's time zone; "" when it is paused or finished. "This week" and
// "this month" run from today, so Monday is still this week on a Saturday.
func Horizon(t store.Task, now time.Time) string {
	if t.State.Paused || t.State.DueAt == nil {
		return ""
	}
	loc := loadLocation(t.Timezone)
	y, m, d := now.In(loc).Date()
	dy, dm, dd := t.State.DueAt.In(loc).Date()
	// Whole dates, in UTC so that a clock change can't shift one.
	due := time.Date(dy, dm, dd, 0, 0, 0, 0, time.UTC)
	within := func(months, days int) bool {
		if months > 0 { // the same day months on, or that month's last day
			last := time.Date(y, m+time.Month(months)+1, 0, 0, 0, 0, 0, time.UTC)
			return !due.After(time.Date(last.Year(), last.Month(), min(d, last.Day()), 0, 0, 0, 0, time.UTC))
		}
		return !due.After(time.Date(y, m, d+days, 0, 0, 0, 0, time.UTC))
	}
	switch {
	case within(0, 0):
		return HorizonToday
	case within(0, 1):
		return HorizonTomorrow
	case within(0, 7):
		return HorizonWeek
	case within(1, 0):
		return HorizonMonth
	case within(3, 0):
		return HorizonLater
	}
	return HorizonFar
}
