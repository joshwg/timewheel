package schedule

import (
	"testing"
	"time"
)

func mustLoc(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func date(y int, m time.Month, d int) Date { return Date{y, m, d} }

func TestNext(t *testing.T) {
	den := mustLoc(t, "America/Denver")
	at := func(y int, m time.Month, d, h, min int) time.Time { return time.Date(y, m, d, h, min, 0, 0, den) }
	const nine = 9 * 60
	tests := []struct {
		name  string
		rule  Rule
		after time.Time
		want  time.Time // zero: no occurrence
	}{
		{"once ahead", Rule{Repeat: Once, Every: 1, TimeOfDay: nine, Start: date(2026, 12, 10)},
			at(2026, 12, 8, 12, 0), at(2026, 12, 10, 9, 0)},
		{"once passed", Rule{Repeat: Once, Every: 1, TimeOfDay: nine, Start: date(2026, 12, 10)},
			at(2026, 12, 10, 9, 0), time.Time{}},
		{"daily later today", Rule{Repeat: Daily, Every: 1, TimeOfDay: nine, Start: date(2026, 1, 1)},
			at(2026, 12, 8, 8, 0), at(2026, 12, 8, 9, 0)},
		{"daily tomorrow", Rule{Repeat: Daily, Every: 1, TimeOfDay: nine, Start: date(2026, 1, 1)},
			at(2026, 12, 8, 9, 0), at(2026, 12, 9, 9, 0)},
		{"every 3 days anchored", Rule{Repeat: Daily, Every: 3, TimeOfDay: nine, Start: date(2026, 12, 1)},
			at(2026, 12, 5, 0, 0), at(2026, 12, 7, 9, 0)},
		{"before start", Rule{Repeat: Daily, Every: 1, TimeOfDay: nine, Start: date(2027, 1, 1)},
			at(2026, 12, 8, 0, 0), at(2027, 1, 1, 9, 0)},
		// 2026-12-08 is a Tuesday.
		{"weekly mon+thu", Rule{Repeat: Weekly, Every: 1, Weekdays: 1<<1 | 1<<4, TimeOfDay: nine, Start: date(2026, 1, 1)},
			at(2026, 12, 8, 12, 0), at(2026, 12, 10, 9, 0)},
		// Start Wed 2026-12-02: its week (from Sun 11-29) is on, 12-06's is off, 12-13's on.
		{"biweekly anchored on start week", Rule{Repeat: Weekly, Every: 2, Weekdays: 1 << 1, TimeOfDay: nine, Start: date(2026, 12, 2)},
			at(2026, 12, 2, 12, 0), at(2026, 12, 14, 9, 0)},
		{"monthly 31st in short month", Rule{Repeat: Monthly, Every: 1, MonthDay: 31, TimeOfDay: nine, Start: date(2026, 1, 1)},
			at(2027, 2, 1, 0, 0), at(2027, 2, 28, 9, 0)},
		{"monthly last day", Rule{Repeat: Monthly, Every: 1, MonthDay: LastDay, TimeOfDay: nine, Start: date(2026, 1, 1)},
			at(2028, 2, 1, 0, 0), at(2028, 2, 29, 9, 0)},
		{"quarterly anchored", Rule{Repeat: Monthly, Every: 3, MonthDay: 15, TimeOfDay: nine, Start: date(2026, 1, 15)},
			at(2026, 5, 1, 0, 0), at(2026, 7, 15, 9, 0)},
		{"yearly feb 29 in common year", Rule{Repeat: Yearly, Every: 1, Month: time.February, MonthDay: 29, TimeOfDay: nine, Start: date(2024, 1, 1)},
			at(2026, 12, 8, 0, 0), at(2027, 2, 28, 9, 0)},
		{"every 100 years", Rule{Repeat: Yearly, Every: 100, Month: time.March, MonthDay: 1, TimeOfDay: nine, Start: date(2026, 1, 1)},
			at(2026, 3, 2, 0, 0), at(2126, 3, 1, 9, 0)},
		// US DST began 2027-03-14 at 02:00: 02:30 doesn't exist that day.
		{"spring forward gap", Rule{Repeat: Daily, Every: 1, TimeOfDay: 2*60 + 30, Start: date(2027, 3, 1)},
			at(2027, 3, 13, 12, 0), time.Date(2027, 3, 14, 3, 30, 0, 0, den)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.rule.Validate(100); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			got, ok := tt.rule.Next(tt.after, den)
			if tt.want.IsZero() {
				if ok {
					t.Fatalf("Next = %v, want none", got)
				}
				return
			}
			if !ok || !got.Equal(tt.want) {
				t.Fatalf("Next = %v (%v), want %v", got, ok, tt.want)
			}
		})
	}
}

func TestFirstIncludesExactInstant(t *testing.T) {
	r := Rule{Repeat: Daily, Every: 1, TimeOfDay: 9 * 60, Start: date(2026, 1, 1)}
	from := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	got, ok := r.First(from, time.UTC)
	if !ok || !got.Equal(from) {
		t.Fatalf("First = %v, want %v", got, from)
	}
}

func TestValidate(t *testing.T) {
	bad := []Rule{
		{Repeat: Daily, Every: 1, TimeOfDay: 60},                                             // no start
		{Repeat: Daily, Every: 0, Start: date(2026, 1, 1)},                                   // every 0
		{Repeat: Weekly, Every: 1, Start: date(2026, 1, 1)},                                  // no weekdays
		{Repeat: Monthly, Every: 1, MonthDay: 32, Start: date(2026, 1, 1)},                   // day 32
		{Repeat: Yearly, Every: 1, Month: time.April, MonthDay: 31, Start: date(2026, 1, 1)}, // Apr 31
		{Repeat: "hourly", Every: 1, Start: date(2026, 1, 1)},
		{Repeat: Daily, Every: 1, TimeOfDay: 24 * 60, Start: date(2026, 1, 1)},
	}
	for i, r := range bad {
		if r.Validate(100) == nil {
			t.Errorf("rule %d: Validate passed, want error", i)
		}
	}
}

func TestDescribe(t *testing.T) {
	tests := []struct {
		rule Rule
		want string
	}{
		{Rule{Repeat: Daily, Every: 1, TimeOfDay: 9 * 60}, "Every day at 9:00 AM"},
		{Rule{Repeat: Weekly, Every: 2, Weekdays: 1<<1 | 1<<4, TimeOfDay: 18*60 + 30}, "Every 2 weeks on Mon, Thu at 6:30 PM"},
		{Rule{Repeat: Monthly, Every: 1, MonthDay: 22, TimeOfDay: 0}, "Every month on the 22nd at 12:00 AM"},
		{Rule{Repeat: Monthly, Every: 3, MonthDay: LastDay, TimeOfDay: 0}, "Every 3 months on the last day at 12:00 AM"},
		{Rule{Repeat: Yearly, Every: 1, Month: time.March, MonthDay: 5, TimeOfDay: 0}, "Every year on March 5 at 12:00 AM"},
		{Rule{Repeat: Once, Every: 1, Start: date(2026, 12, 25), TimeOfDay: 8 * 60}, "Once on Fri Dec 25, 2026 at 8:00 AM"},
	}
	for _, tt := range tests {
		if got := tt.rule.Describe(false); got != tt.want {
			t.Errorf("Describe = %q, want %q", got, tt.want)
		}
	}
}

func TestDescribe24Hour(t *testing.T) {
	r := Rule{Repeat: Daily, Every: 1, TimeOfDay: 18*60 + 30}
	if got := r.Describe(true); got != "Every day at 18:30" {
		t.Errorf("Describe(true) = %q", got)
	}
	if got := FormatTimeOfDay(7*60+5, true); got != "07:05" {
		t.Errorf("FormatTimeOfDay = %q", got)
	}
}
