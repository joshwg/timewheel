// Task titles: no two tasks a person sees share a title (case ignored,
// by fold.Key; each keeps the case it was typed in),
// so one can be told from another. A new or renamed task whose title is
// taken is refused; tasks made from recipes (importing a book, turning a
// recipe on) are numbered instead: "Mow lawn 2", "Mow lawn 3".

package tasks

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"timewheel/internal/config"
	"timewheel/internal/fold"
	"timewheel/internal/store"
)

// titleKey is how titles are compared: trimmed, case ignored.
func titleKey(title string) string { return fold.Key(title) }

// TitlesInUse returns the titles, as typed, of the tasks u sees but task
// except (0: none), for a form to warn of a clash as one types.
func (s *Service) TitlesInUse(u store.User, except int64) ([]string, error) {
	list, err := s.Store.VisibleTasks(u)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(list))
	for _, t := range list {
		if t.ID != except {
			out = append(out, t.Title)
		}
	}
	sort.Slice(out, func(i, j int) bool { return NaturalLess(out[i], out[j]) })
	return out, nil
}

// TakenTitles returns the titles (as titleKey) of the tasks u sees, but
// task except (0: none).
func (s *Service) TakenTitles(u store.User, except int64) (map[string]bool, error) {
	list, err := s.Store.VisibleTasks(u)
	if err != nil {
		return nil, err
	}
	taken := make(map[string]bool, len(list))
	for _, t := range list {
		if t.ID != except {
			taken[titleKey(t.Title)] = true
		}
	}
	return taken, nil
}

// titleTaken is the error for a title already in use.
func titleTaken(title string) error {
	return invalid("there's already a task called %s: give this one a different name", quote(title))
}

// checkTitle refuses title when one of u's tasks (but except) has it.
func (s *Service) checkTitle(u store.User, title string, except int64) error {
	taken, err := s.TakenTitles(u, except)
	if err != nil {
		return err
	}
	if taken[titleKey(title)] {
		return titleTaken(strings.TrimSpace(title))
	}
	return nil
}

// NumberedTitle returns title when it isn't in taken (titleKey keys),
// else the first free "title 2", "title 3"... cut to fit
// config.TaskTitleMaxLength.
func NumberedTitle(title string, taken map[string]bool) string {
	title = strings.TrimSpace(title)
	if !taken[titleKey(title)] {
		return title
	}
	for n := 2; ; n++ {
		suffix := fmt.Sprintf(" %d", n)
		base := title
		for utf8.RuneCountInString(base)+len(suffix) > config.TaskTitleMaxLength {
			_, size := utf8.DecodeLastRuneInString(base)
			base = base[:len(base)-size]
		}
		if base != title {
			base = cutJoiners(base)
		}
		if t := strings.TrimSpace(base) + suffix; !taken[titleKey(t)] {
			return t
		}
	}
}

// cutJoiners drops the zero-width joiners a cut can leave dangling at
// the end of a title ("👨‍👩‍👧" cut to "👨‍👩‍" becomes "👨‍👩"). A
// skin tone or variation selector there belongs to the emoji before it.
func cutJoiners(s string) string {
	return strings.TrimRight(s, "\u200d")
}
