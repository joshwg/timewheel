// The activity log: recording what people do to recipe books and devices
// (task events are logged by the store as they happen), listing it, and
// the device actions themselves.

package tasks

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"timewheel/internal/config"
	"timewheel/internal/store"
)

// logBook records what u did to b; detail adds what it was done with.
func (s *Service) logBook(u store.User, b store.Book, kind, detail string) {
	a := store.Activity{At: s.now(), FamilyID: b.FamilyID, OwnerID: &b.OwnerID, ActorID: &u.ID,
		AsAdmin: OnBehalf(u, b.OwnerID, b.FamilyID), SubjectType: store.SubjectBook, SubjectID: b.ID,
		Kind: kind, Subject: b.Name, Detail: detail}
	if err := s.Store.LogActivity(a); err != nil {
		s.Log.Printf("activity: %v", err)
	}
}

// LogDevice records what actor did to owner's device (a sign-in, a sign-out,
// turning it off). Device entries are private to their owner.
func (s *Service) LogDevice(actor store.User, ownerID int64, d store.Device, kind string) {
	a := store.Activity{At: s.now(), OwnerID: &ownerID, Private: true, ActorID: &actor.ID,
		AsAdmin: actor.IsAdmin && actor.ID != ownerID, SubjectType: store.SubjectDevice, SubjectID: d.ID,
		Kind: kind, Subject: d.Name}
	if err := s.Store.LogActivity(a); err != nil {
		s.Log.Printf("activity: %v", err)
	}
}

// ---- devices ----

// device finds owner's device id, which u may change: their own, or as
// an administrator anyone's.
func (s *Service) device(u store.User, ownerID, id int64) (store.User, store.Device, error) {
	if ownerID != u.ID && !u.IsAdmin {
		return store.User{}, store.Device{}, store.ErrNotFound
	}
	owner, err := s.forUser(u, ownerID)
	if err != nil {
		return store.User{}, store.Device{}, err
	}
	devices, err := s.Store.UserDevices(owner.ID)
	if err != nil {
		return store.User{}, store.Device{}, err
	}
	for _, d := range devices {
		if d.ID == id {
			return owner, d, nil
		}
	}
	return store.User{}, store.Device{}, store.ErrNotFound
}

// SetDeviceOn turns one of owner's devices off (no access, no
// notifications) or back on.
func (s *Service) SetDeviceOn(u store.User, ownerID, id int64, on bool) error {
	owner, d, err := s.device(u, ownerID, id)
	if err != nil {
		return err
	}
	if err := s.Store.SetDeviceDisabled(id, owner.ID, !on); err != nil {
		return err
	}
	kind, what := "turned off", "turned off your device "+quote(d.Name)
	if on {
		kind, what = "turned on", "turned your device "+quote(d.Name)+" back on"
	}
	s.LogDevice(u, owner.ID, d, kind)
	s.TellOwner(u, owner.ID, nil, what, "/account")
	return nil
}

// RemoveDevice signs one of owner's devices out.
func (s *Service) RemoveDevice(u store.User, ownerID, id int64) error {
	owner, d, err := s.device(u, ownerID, id)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteDevice(id, owner.ID); err != nil {
		return err
	}
	s.LogDevice(u, owner.ID, d, "removed")
	s.TellOwner(u, owner.ID, nil, "removed your device "+quote(d.Name), "/account")
	return nil
}

// ---- listing ----

// CanSeeActivity says whether u may see entry a (only its family, owner
// and private filled in is enough): their own, their family's unless
// private, and as an administrator anyone's.
func CanSeeActivity(u store.User, a store.Activity) bool {
	switch {
	case u.IsAdmin, a.OwnerID != nil && *a.OwnerID == u.ID:
		return true
	case a.Private || a.FamilyID == nil || u.FamilyID == nil:
		return false
	}
	return *a.FamilyID == *u.FamilyID
}

// ActivityTypes are the log's filters: subject types, and "notified" for
// the notifications tasks sent.
var ActivityTypes = []struct{ Key, Label string }{
	{"", "Everything"}, {store.SubjectTask, "Tasks"}, {"notified", "Notifications"},
	{store.SubjectBook, "Task lists"}, {store.SubjectDevice, "Devices"},
}

// ActivityQuery is what to list.
type ActivityQuery struct {
	Type string // a key of ActivityTypes
	// FamilyID and UserID narrow an administrator's view: one family's
	// log, or entries about or by one person. Others always see their own
	// family's log.
	FamilyID int64
	UserID   int64
	All      bool  // an administrator's view of every family's log
	Before   int64 // entries older than this id (paging)
	// Today limits it to entries since midnight in u's time zone.
	Today bool
	// Search keeps only entries whose name, detail or actor contains it.
	Search string
	// Limit is how many to return; 0 is config.ActivityShown.
	Limit int
}

// ErrAdminOnly: only administrators may look at other families' logs.
var ErrAdminOnly = errors.New("only administrators can see other families' activity")

// Activity returns a page of the log u may see, newest first, and whether
// there are older entries.
func (s *Service) Activity(u store.User, q ActivityQuery) ([]store.Activity, bool, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = config.ActivityShown
	}
	f := store.ActivityFilter{Before: q.Before, Search: strings.TrimSpace(q.Search), Limit: limit + 1}
	if q.Today {
		local := s.now().In(loadLocation(u.Timezone))
		f.Since = time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, local.Location())
	}
	if q.Type != "" {
		f.Types = []string{q.Type}
	}
	switch {
	case q.FamilyID != 0 || q.UserID != 0 || q.All:
		if !u.IsAdmin {
			return nil, false, ErrAdminOnly
		}
		if q.FamilyID != 0 {
			f.FamilyID = &q.FamilyID
		}
		f.UserID = q.UserID
	case u.IsAdmin && u.FamilyID == nil:
		// An administrator outside any family sees everyone's.
	default:
		f.Viewer = &u
	}
	list, err := s.Store.ListActivity(f)
	if err != nil {
		return nil, false, err
	}
	more := len(list) > limit
	if more {
		list = list[:limit]
	}
	return list, more, nil
}

// DoneToday returns the tasks u may see that someone marked done since
// midnight in u's time zone.
func (s *Service) DoneToday(u store.User) (map[int64]bool, error) {
	list, err := s.Store.ListActivity(store.ActivityFilter{
		Viewer: &u,
		Types:  []string{store.SubjectTask},
		Since:  s.startOfToday(u),
		Limit:  config.ActivityKeepPerFamily,
	})
	if err != nil {
		return nil, err
	}
	done := map[int64]bool{}
	for _, a := range list {
		if a.Kind == store.EventCompleted {
			done[a.SubjectID] = true
		}
	}
	return done, nil
}

// ---- wording ----

// ActivityLine is an entry in words: Who did What; Link (when not "")
// opens what it was about; Detail adds which occurrence (its due time), who was notified, a note, ...
type ActivityLine struct {
	Who    string
	What   string
	Link   string
	Detail string
}

// DescribeActivity puts an entry into words for u: times are in their time
// zone and on their clock.
func DescribeActivity(u store.User, a store.Activity) ActivityLine {
	l := ActivityLine{Who: a.ActorName, Detail: a.Detail}
	if a.ActorID == nil && a.ActorName == "" {
		l.Who = "Timewheel"
	}
	if a.AsAdmin {
		l.Who += " (administrator)"
	}
	q := quote(a.Subject)
	switch a.SubjectType {
	case store.SubjectTask:
		if a.Exists {
			l.Link = fmt.Sprintf("/tasks/%d", a.SubjectID)
		}
		l.What = map[string]string{
			store.EventCreated:   "created the task " + q,
			store.EventEdited:    "edited the task " + q,
			store.EventDeleted:   "deleted the task " + q,
			store.EventCompleted: "marked " + q + " done",
			store.EventSkipped:   "skipped " + q + " this time",
			store.EventPostponed: "put off " + q + " until tomorrow",
			store.EventMissed:    "logged " + q + " as missed",
			store.EventPaused:    "paused " + q,
			store.EventResumed:   "resumed " + q,
			store.EventNotified:  "sent the reminder for " + q,
			store.EventReminded:  "sent a follow-up reminder for " + q,
		}[a.Kind]
		if (a.Kind == store.EventCompleted || a.Kind == store.EventSkipped || a.Kind == store.EventPostponed) && a.Detail != "" {
			l.Detail = "Note: " + a.Detail
		}
		if a.Kind == store.EventNotified || a.Kind == store.EventReminded {
			l.Detail = "Sent to " + a.Detail
		}
		if a.DueAt != nil {
			due := "Due " + FormatWhen(*a.DueAt, u.Timezone, u.Clock24)
			if a.Kind == store.EventPostponed {
				due = "Now due " + FormatWhen(*a.DueAt, u.Timezone, u.Clock24)
			}
			if l.Detail != "" {
				due += " · "
			}
			l.Detail = due + l.Detail
		}
	case store.SubjectBook:
		if a.Exists {
			l.Link = fmt.Sprintf("/books/%d", a.SubjectID)
		}
		what := quote(a.Detail)
		if strings.HasSuffix(a.Detail, "task(s)") {
			what = a.Detail // "3 task(s)", from turning a whole book on or off
		}
		l.What = map[string]string{
			"created":   "created the task list " + q,
			"edited":    "edited the task list " + q,
			"deleted":   "deleted the task list " + q,
			"imported":  "imported the task list " + q,
			"added":     "added " + what + " to the task list " + q,
			"removed":   "took " + what + " out of the task list " + q,
			"turned on": "turned on " + what + " in the task list " + q,
			"paused":    "paused " + what + " in the task list " + q,
		}[a.Kind]
		if a.Kind != "edited" && a.Kind != "imported" {
			l.Detail = ""
		}
	case store.SubjectDevice:
		l.What = map[string]string{
			"signed in":  "signed in on a new device, " + q,
			"signed out": "signed out the device " + q,
			"turned off": "turned off the device " + q,
			"turned on":  "turned the device " + q + " back on",
			"removed":    "removed the device " + q,
		}[a.Kind]
		l.Detail = ""
	}
	if l.What == "" {
		l.What = a.Kind + " " + q
	}
	return l
}
