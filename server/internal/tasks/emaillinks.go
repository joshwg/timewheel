package tasks

import (
	"errors"
	"strings"
	"time"

	"timewheel/internal/auth"
	"timewheel/internal/config"
	"timewheel/internal/notify"
	"timewheel/internal/store"
)

// The Done and Skip links in emails. A link carries a random token that
// stands for one user, one task and one occurrence, and can do nothing but
// answer it. Opening a link only shows a page asking to confirm: mail
// scanners and previews open links by themselves.

var (
	// ErrLinkEnded: an emailed link that is unknown, used, expired or
	// revoked (it doesn't say which).
	ErrLinkEnded = errors.New("this link has been used or has expired")
	// ErrMovedOn: the occurrence an emailed link or a phone notification is
	// about isn't the current one.
	ErrMovedOn = errors.New("that reminder has already been answered, or the task has moved on")
)

// emailNote is the history note on an answer given from an email.
const emailNote = "from an email"

// addEmailLinks gives m Done and Skip links for t's occurrence due at due,
// if u gets email. Without them (an error, which is logged) the message
// still goes.
func (s *Service) addEmailLinks(m *notify.Message, u store.User, t store.Task, due time.Time) {
	if notify.EmailWhyNot(u) != "" {
		return
	}
	token, hash, err := auth.NewToken()
	if err == nil {
		now := s.now()
		err = s.Store.CreateEmailLink(hash, u, t.ID, due, now, now.Add(config.EmailLinkLife))
	}
	if err != nil {
		s.Log.Printf("email links: task %d: %v", t.ID, err)
		return
	}
	link := strings.TrimRight(s.BaseURL, "/") + "/email/" + token
	m.DoneURL, m.SkipURL = link+"?do=done", link+"?do=skip"
}

// EmailLink returns what an emailed link's token is for, changing nothing:
// ErrLinkEnded or ErrMovedOn if it can't be used.
func (s *Service) EmailLink(token string) (store.EmailLink, store.Task, error) {
	l, err := s.Store.EmailLinkByHash(auth.HashToken(token), s.now())
	if errors.Is(err, store.ErrNotFound) {
		return l, store.Task{}, ErrLinkEnded
	}
	if err != nil {
		return l, store.Task{}, err
	}
	t, err := s.Get(l.User, l.TaskID) // they may have lost access since
	if errors.Is(err, store.ErrNotFound) {
		return l, store.Task{}, ErrLinkEnded
	}
	if err != nil {
		return l, store.Task{}, err
	}
	if t.State.DueAt == nil || !t.State.DueAt.Equal(l.DueAt) {
		return l, t, ErrMovedOn
	}
	return l, t, nil
}

// AnswerEmailLink marks the occurrence an emailed link is for done, or
// skipped, as the user it was sent to, and ends the link.
func (s *Service) AnswerEmailLink(token string, skip bool) (store.Task, error) {
	l, t, err := s.EmailLink(token)
	if err != nil {
		return t, err
	}
	kind := store.EventCompleted
	if skip {
		kind = store.EventSkipped
	}
	if err := s.finish(l.User, t.ID, kind, emailNote, &l.DueAt); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			err = ErrLinkEnded
		}
		return t, err
	}
	// The occurrence is answered, so the link is spent even if this fails.
	if err := s.Store.DeleteEmailLink(auth.HashToken(token)); err != nil {
		s.Log.Printf("email links: task %d: %v", t.ID, err)
	}
	return t, nil
}
