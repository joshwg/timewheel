// Administrators acting for other people. An administrator may see and
// change anyone's tasks and recipe books, and make them for anyone. A
// change made that way (not as the owner or a member of their family) is
// done in the owner's name, as the owner would have made it (their family,
// their time zone), recorded in the history as the administrator's, and
// the owner is notified.

package tasks

import (
	"context"
	"fmt"
	"strings"
	"time"

	"timewheel/internal/notify"
	"timewheel/internal/store"
)

// OnBehalf reports whether u can act on something owned by ownerID (and
// shared with familyID) only because u is an administrator.
func OnBehalf(u store.User, ownerID int64, familyID *int64) bool {
	return u.IsAdmin && u.ID != ownerID && !u.InFamily(familyID)
}

// actor is who a change is made as: the owner when u acts for them as an
// administrator, else u.
func (s *Service) actor(u store.User, ownerID int64, familyID *int64) (store.User, error) {
	if !OnBehalf(u, ownerID, familyID) {
		return u, nil
	}
	return s.Store.User(ownerID)
}

// forUser is who a new task or book is made for: u, or for an
// administrator anyone (ownerID 0 means u).
func (s *Service) forUser(u store.User, ownerID int64) (store.User, error) {
	if ownerID == 0 || ownerID == u.ID {
		return u, nil
	}
	if !u.IsAdmin {
		return store.User{}, ErrForbidden
	}
	return s.Store.User(ownerID)
}

// TellOwner notifies ownerID that the administrator admin did something
// (what: "edited the task “Skim pool”") to their things, with a link to
// path on the website. It does nothing unless admin acted as an
// administrator (OnBehalf).
func (s *Service) TellOwner(admin store.User, ownerID int64, familyID *int64, what, path string) {
	if !OnBehalf(admin, ownerID, familyID) {
		return
	}
	owner, err := s.Store.User(ownerID)
	if err != nil || owner.Disabled {
		return
	}
	m := notify.Message{
		Title: "An administrator changed your Timewheel",
		Body:  fmt.Sprintf("%s (administrator) %s.", admin.Name(), what),
		URL:   strings.TrimRight(s.BaseURL, "/") + path,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := s.Notify.Send(ctx, []store.User{owner}, m)
	s.Log.Printf("admin %s %s for %s: told them (%s)", admin.Username, what, owner.Username, result)
}

// quote puts a name in curly quotes for messages.
func quote(name string) string { return "“" + name + "”" }
