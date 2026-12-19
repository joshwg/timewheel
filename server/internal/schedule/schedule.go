// Package schedule is the recurrence math of tasks: a Rule says when a task
// comes due (once, or every N days, weeks, months or years, at a time of
// day in the owner's time zone), and Next finds its next occurrence after a
// given instant. Every repeat is anchored on the rule's start date, so
// "every 2 weeks" means the start date's week, then every second week
// after it, however late the task is completed.
package schedule

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Repeat is how a task repeats.
type Repeat string

// The repeat kinds.
const (
	Once    Repeat = "once"
	Daily   Repeat = "daily"
	Weekly  Repeat = "weekly"
	Monthly Repeat = "monthly"
	Yearly  Repeat = "yearly"
)

// LastDay as a MonthDay means the last day of the month.
const LastDay = -1

// Date is a calendar date without a time or zone.
type Date struct {
	Year  int
	Month time.Month
	Day   int
}

// ParseDate reads a date written YYYY-MM-DD.
func ParseDate(s string) (Date, error) {
	t, err := time.Parse("2006-01-02", strings.TrimSpace(s))
	if err != nil {
		return Date{}, fmt.Errorf("date %q isn't YYYY-MM-DD", s)
	}
	return DateOf(t), nil
}

// DateOf is t's calendar date in t's own location.
func DateOf(t time.Time) Date {
	y, m, d := t.Date()
	return Date{y, m, d}
}

// String writes the date as YYYY-MM-DD.
func (d Date) String() string { return fmt.Sprintf("%04d-%02d-%02d", d.Year, d.Month, d.Day) }

// IsZero reports whether d is the zero Date.
func (d Date) IsZero() bool { return d == Date{} }

// dayNum is the number of days from 1970-01-01 to d.
func (d Date) dayNum() int64 {
	return time.Date(d.Year, d.Month, d.Day, 0, 0, 0, 0, time.UTC).Unix() / 86400
}

// dateFromNum is the inverse of dayNum.
func dateFromNum(n int64) Date { return DateOf(time.Unix(n*86400, 0).UTC()) }

// weekday of day number n (1970-01-01 was a Thursday).
func weekdayOf(n int64) time.Weekday { return time.Weekday(mod(n+4, 7)) }

func mod(a, b int64) int64 {
	m := a % b
	if m < 0 {
		m += b
	}
	return m
}

// daysIn is the number of days in month m of year y.
func daysIn(y int, m time.Month) int {
	return time.Date(y, m+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// Rule says when a task comes due.
type Rule struct {
	Repeat Repeat
	// Every is N in "every N days/weeks/months/years" (1 for Once).
	Every int
	// Weekdays is the set of days a Weekly rule falls on: bit 0 is Sunday,
	// bit 6 Saturday.
	Weekdays uint8
	// MonthDay is the day of the month for Monthly and Yearly rules, 1–31,
	// or LastDay. Months without that day use their last day.
	MonthDay int
	// Month is the month of a Yearly rule.
	Month time.Month
	// TimeOfDay is minutes after midnight, local time.
	TimeOfDay int
	// Start is the first date the task can fall on and the anchor of its
	// repeat; a Once task falls on exactly this date.
	Start Date
}

// ShortestGapHours is the least time between two of r's occurrences, in
// whole hours on the calendar (a day is 24, whatever daylight saving
// does): every N days is 24N; weekly, the closest two chosen weekdays (or
// a week apart for one); monthly 28 days a month, the shortest; yearly
// 365 days a year. ok is false for a one-time rule, which doesn't repeat.
func (r Rule) ShortestGapHours() (hours int, ok bool) {
	every := max(r.Every, 1)
	switch r.Repeat {
	case Daily:
		return 24 * every, true
	case Weekly:
		var days []int
		for d := range 7 {
			if r.Weekdays&(1<<d) != 0 {
				days = append(days, d)
			}
		}
		if len(days) == 0 {
			return 24 * 7 * every, true
		}
		gap := 7*every - (days[len(days)-1] - days[0]) // the last chosen day round to the first
		for i := 1; i < len(days); i++ {
			gap = min(gap, days[i]-days[i-1])
		}
		return 24 * gap, true
	case Monthly:
		return 24 * 28 * every, true
	case Yearly:
		return 24 * 365 * every, true
	}
	return 0, false
}

// Validate returns why r can't be used, or nil.
func (r Rule) Validate(maxEvery int) error {
	if r.Start.IsZero() {
		return errors.New("a start date is required")
	}
	if r.TimeOfDay < 0 || r.TimeOfDay >= 24*60 {
		return errors.New("time of day must be between 00:00 and 23:59")
	}
	if r.Repeat != Once && (r.Every < 1 || r.Every > maxEvery) {
		return fmt.Errorf("repeat interval must be between 1 and %d", maxEvery)
	}
	switch r.Repeat {
	case Once, Daily:
	case Weekly:
		if r.Weekdays&0x7f == 0 {
			return errors.New("choose at least one day of the week")
		}
	case Monthly:
		if r.MonthDay != LastDay && (r.MonthDay < 1 || r.MonthDay > 31) {
			return errors.New("day of month must be between 1 and 31, or the last day")
		}
	case Yearly:
		if r.Month < time.January || r.Month > time.December {
			return errors.New("choose a month")
		}
		if r.MonthDay != LastDay && (r.MonthDay < 1 || r.MonthDay > daysIn(2024, r.Month)) {
			return fmt.Errorf("%s doesn't have a day %d", r.Month, r.MonthDay)
		}
	default:
		return fmt.Errorf("unknown repeat %q", r.Repeat)
	}
	return nil
}

// dayInMonth is the day the rule falls on in month m of year y.
func (r Rule) dayInMonth(y int, m time.Month) int {
	n := daysIn(y, m)
	if r.MonthDay == LastDay || r.MonthDay > n {
		return n
	}
	return r.MonthDay
}

// falls reports whether the rule has an occurrence on date d (on or after
// its start).
func (r Rule) falls(d Date, n, start int64) bool {
	if n < start {
		return false
	}
	switch r.Repeat {
	case Once:
		return n == start
	case Daily:
		return (n-start)%int64(r.Every) == 0
	case Weekly:
		if r.Weekdays&(1<<weekdayOf(n)) == 0 {
			return false
		}
		weeks := ((n - int64(weekdayOf(n))) - (start - int64(weekdayOf(start)))) / 7
		return weeks%int64(r.Every) == 0
	case Monthly:
		months := (d.Year-r.Start.Year)*12 + int(d.Month-r.Start.Month)
		return months%r.Every == 0 && d.Day == r.dayInMonth(d.Year, d.Month)
	case Yearly:
		return (d.Year-r.Start.Year)%r.Every == 0 && d.Month == r.Month && d.Day == r.dayInMonth(d.Year, d.Month)
	}
	return false
}

// At is the instant of the rule's time of day on date d in loc. A time
// that a daylight-saving change skips moves forward by the gap.
func (r Rule) At(d Date, loc *time.Location) time.Time {
	t := time.Date(d.Year, d.Month, d.Day, r.TimeOfDay/60, r.TimeOfDay%60, 0, 0, loc)
	// In a skipped hour Go may pick either side of the gap; always move
	// forward, so 02:30 on a spring-forward day becomes 03:30.
	if got := t.Hour()*60 + t.Minute(); got != r.TimeOfDay {
		t = t.Add(time.Duration((r.TimeOfDay-got+24*60)%(24*60)) * time.Minute)
	}
	return t
}

// Next returns the rule's first occurrence strictly after `after`, in loc,
// and false when there is none (a Once task already past).
func (r Rule) Next(after time.Time, loc *time.Location) (time.Time, bool) {
	start := r.Start.dayNum()
	from := DateOf(after.In(loc)).dayNum()
	if from < start {
		from = start
	}
	// No two occurrences are more than Every years apart (a day a month
	// lacks falls on its last day), so this many days always finds one.
	limit := from + 366*int64(r.Every+1)
	for n := from; n <= limit; n++ {
		d := dateFromNum(n)
		if !r.falls(d, n, start) {
			continue
		}
		if t := r.At(d, loc); t.After(after) {
			return t, true
		}
		if r.Repeat == Once {
			return time.Time{}, false
		}
	}
	return time.Time{}, false
}

// First returns the rule's first occurrence at or after `from`, for a new
// or edited task.
func (r Rule) First(from time.Time, loc *time.Location) (time.Time, bool) {
	return r.Next(from.Add(-time.Nanosecond), loc)
}

// weekdayShort are the day abbreviations Describe uses.
var weekdayShort = [7]string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}

// Describe says the rule in words: "Every 2 weeks on Mon, Thu at 9:00 AM",
// or with h24 "... at 09:00".
func (r Rule) Describe(h24 bool) string {
	at := " at " + FormatTimeOfDay(r.TimeOfDay, h24)
	unit := func(one string) string {
		if r.Every == 1 {
			return "Every " + one
		}
		return fmt.Sprintf("Every %d %ss", r.Every, one)
	}
	switch r.Repeat {
	case Once:
		return "Once on " + time.Date(r.Start.Year, r.Start.Month, r.Start.Day, 0, 0, 0, 0, time.UTC).Format("Mon Jan 2, 2006") + at
	case Daily:
		return unit("day") + at
	case Weekly:
		var days []string
		for i := range 7 {
			if r.Weekdays&(1<<i) != 0 {
				days = append(days, weekdayShort[i])
			}
		}
		return unit("week") + " on " + strings.Join(days, ", ") + at
	case Monthly:
		return unit("month") + " on the " + ordinalDay(r.MonthDay) + at
	case Yearly:
		if r.MonthDay == LastDay {
			return unit("year") + " on the last day of " + r.Month.String() + at
		}
		return fmt.Sprintf("%s on %s %d%s", unit("year"), r.Month, r.MonthDay, at)
	}
	return string(r.Repeat)
}

// ordinalDay writes a month day as "1st", "22nd" or "last day".
func ordinalDay(d int) string {
	if d == LastDay {
		return "last day"
	}
	suffix := "th"
	if d < 11 || d > 13 {
		switch d % 10 {
		case 1:
			suffix = "st"
		case 2:
			suffix = "nd"
		case 3:
			suffix = "rd"
		}
	}
	return fmt.Sprintf("%d%s", d, suffix)
}

// ClockLayout is the time.Format layout for a time of day: "3:04 PM", or
// with h24 (a 24-hour clock) "15:04".
func ClockLayout(h24 bool) string {
	if h24 {
		return "15:04"
	}
	return "3:04 PM"
}

// FormatTimeOfDay writes minutes after midnight as "9:05 AM", or with h24
// as "09:05".
func FormatTimeOfDay(m int, h24 bool) string {
	return time.Date(2000, 1, 1, m/60, m%60, 0, 0, time.UTC).Format(ClockLayout(h24))
}

// ParseTimeOfDay reads "HH:MM" (24-hour, as an HTML time input sends it).
func ParseTimeOfDay(s string) (int, error) {
	t, err := time.Parse("15:04", strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("time %q isn't HH:MM", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}
