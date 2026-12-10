// Finding tasks: the Tasks page's search, filters and sort orders, which
// the app's task list mirrors (app/src/filters.ts).

package tasks

import (
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"timewheel/internal/config"
	"timewheel/internal/store"
)

// Option is one choice of a filter or sort order: Key is its value in
// the address ("" for the default), Label what the page shows.
type Option struct{ Key, Label string }

// Timeframes are the ranges the upcoming list can be narrowed to.
var Timeframes = []Option{{"", "All"}, {"today", "Today"}, {"tomorrow", "Tomorrow"}, {"week", "Next 7 days"}}

// Statuses narrow the list to tasks in one state (see Status; "due"
// takes in "overdue").
var Statuses = []Option{{"", "Any status"}, {"due", "Due now"}, {"upcoming", "Upcoming"}, {"paused", "Paused"}, {"finished", "Finished"}}

// Repeats narrow the list to one kind of schedule.
var Repeats = []Option{{"", "Any schedule"}, {"once", "Once"}, {"daily", "Daily"}, {"weekly", "Weekly"}, {"monthly", "Monthly"}, {"yearly", "Yearly"}}

// Whos narrow the list by whose task it is; they matter only in a family.
var Whos = []Option{{"", "Anyone's"}, {"mine", "Created by me"}, {"private", "Private"}, {"shared", "Shared"}, {"assigned", "Assigned to me"}}

// Sorts order each part of the list.
var Sorts = []Option{{"", "Next due"}, {"name", "Name"}, {"newest", "Newest"}, {"changed", "Recently changed"}}

// NoBook is Filter.Book for tasks in no recipe book.
const NoBook = -1

// Filter is what the task list is narrowed to, and how it is ordered.
// Keys not in the option lists are treated as the default.
type Filter struct {
	Q      string // part of the title or notes
	All    bool   // show every match of a search (see Search)
	Frame  string // Timeframes: when upcoming tasks next come due
	Status string // Statuses
	Repeat string // Repeats
	Who    string // Whos
	Book   int64  // 0: any; NoBook: in none; else in that book
	Sort   string // Sorts
}

// Narrowed reports whether f narrows or reorders the list beyond the
// search and timeframe.
func (f Filter) Narrowed() bool {
	return f.Status != "" || f.Repeat != "" || f.Who != "" || f.Book != 0 || f.Sort != ""
}

// Matches reports whether t's title or notes contain q, case ignored (""
// matches everything).
func Matches(t store.Task, q string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	return q == "" || strings.Contains(strings.ToLower(t.Title), q) || strings.Contains(strings.ToLower(t.Notes), q)
}

// Within reports whether t next comes due in the timeframe (a key of
// Timeframes; "" is any time), by the calendar in tz: "today" is until
// midnight, "tomorrow" the day after, "week" today and the six days after.
func Within(t store.Task, frame, tz string, now time.Time) bool {
	if frame == "" {
		return true
	}
	if t.State.DueAt == nil {
		return false
	}
	loc := loadLocation(tz)
	local := now.In(loc)
	midnight := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc)
	from, to := midnight, midnight.AddDate(0, 0, 1)
	switch frame {
	case "today":
	case "tomorrow":
		from, to = to, midnight.AddDate(0, 0, 2)
	case "week":
		to = midnight.AddDate(0, 0, 7)
	default:
		return true
	}
	return !t.State.DueAt.Before(from) && t.State.DueAt.Before(to)
}

// Keep reports whether t passes f's filters, for u at now. books says
// which recipe books hold each task (for f.Book).
func (f Filter) Keep(u store.User, t store.Task, books map[int64][]store.BookLink, now time.Time) bool {
	status := Status(t, now)
	if !Matches(t, f.Q) || (status == "upcoming" && !Within(t, f.Frame, u.Timezone, now)) {
		return false
	}
	switch f.Status {
	case "due":
		if status != "due" && status != "overdue" {
			return false
		}
	case "upcoming", "paused", "finished":
		if status != f.Status {
			return false
		}
	}
	if f.Repeat != "" && string(t.Rule.Repeat) != f.Repeat {
		return false
	}
	switch f.Who {
	case "mine":
		if t.OwnerID != u.ID {
			return false
		}
	case "private":
		if t.FamilyID != nil {
			return false
		}
	case "shared":
		if t.FamilyID == nil {
			return false
		}
	case "assigned":
		if t.AssigneeID == nil || *t.AssigneeID != u.ID {
			return false
		}
	}
	switch {
	case f.Book == NoBook:
		return len(books[t.ID]) == 0
	case f.Book > 0:
		for _, l := range books[t.ID] {
			if l.Book.ID == f.Book {
				return true
			}
		}
		return false
	}
	return true
}

// Search narrows list (in next-due order) to the tasks that pass f, in
// f's order. A search shows at most config.TaskSearchShown of them unless
// f.All is set and f.Q has at least config.TaskSearchAllMinChars
// characters. It returns those shown and how many matched in all.
func Search(u store.User, list []store.Task, f Filter, books map[int64][]store.BookLink, now time.Time) ([]store.Task, int) {
	var found []store.Task
	for _, t := range list {
		if f.Keep(u, t, books, now) {
			found = append(found, t)
		}
	}
	Order(found, f.Sort)
	total := len(found)
	if strings.TrimSpace(f.Q) != "" && !(f.All && CanSearchAll(f.Q)) && total > config.TaskSearchShown {
		found = found[:config.TaskSearchShown]
	}
	return found, total
}

// Order sorts tasks by a key of Sorts; "" keeps the next-due order the
// list came in.
func Order(list []store.Task, by string) {
	var less func(a, b store.Task) bool
	switch by {
	case "name":
		less = func(a, b store.Task) bool { return NaturalLess(a.Title, b.Title) }
	case "newest":
		less = func(a, b store.Task) bool { return a.CreatedAt.After(b.CreatedAt) }
	case "changed":
		less = func(a, b store.Task) bool { return a.UpdatedAt.After(b.UpdatedAt) }
	default:
		return
	}
	sort.SliceStable(list, func(i, j int) bool { return less(list[i], list[j]) })
}

// CanSearchAll reports whether q is long enough to show every match.
func CanSearchAll(q string) bool {
	return utf8.RuneCountInString(strings.TrimSpace(q)) >= config.TaskSearchAllMinChars
}

// OptionKey returns key when it is one of opts, else "" (the default).
func OptionKey(opts []Option, key string) string {
	for _, o := range opts {
		if o.Key == key {
			return key
		}
	}
	return ""
}

// NaturalLess orders titles case-blind with runs of digits by value, so
// "Plant bed 2" comes before "Plant bed 10".
func NaturalLess(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	for a != "" && b != "" {
		if isDigit(a[0]) && isDigit(b[0]) {
			na, nb := digits(a), digits(b)
			x, y := strings.TrimLeft(a[:na], "0"), strings.TrimLeft(b[:nb], "0")
			if len(x) != len(y) {
				return len(x) < len(y)
			}
			if x != y {
				return x < y
			}
			a, b = a[na:], b[nb:]
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// digits is the length of s's leading run of digits.
func digits(s string) int {
	n := 0
	for n < len(s) && isDigit(s[n]) {
		n++
	}
	return n
}
