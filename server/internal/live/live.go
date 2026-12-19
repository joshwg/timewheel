// Package live tells open web pages when something they may show has
// changed, so they can refresh themselves. Every write to the database
// pokes the hub; it reads the activity entries added since it last looked,
// and those the store says were changed or deleted, and signals each
// subscriber allowed to see one of them.
package live

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"timewheel/internal/config"
	"timewheel/internal/store"
	"timewheel/internal/tasks"
)

// ErrTooMany: the user already has config.LiveStreamsPerUser streams open.
var ErrTooMany = errors.New("too many live pages open")

// Sub is one open page. C gets a token when something it may show has
// changed; one waiting token stands for any number of changes. Done is
// closed when the hub shuts down.
type Sub struct {
	User store.User
	C    chan struct{}
	Done <-chan struct{}
}

// Hub hands out changes to subscribers.
type Hub struct {
	Store *store.Store
	Log   *log.Logger

	last   int64 // the newest activity entry handed out (Run's alone)
	mu     sync.Mutex
	subs   map[*Sub]struct{}
	done   chan struct{}
	closed bool
}

// New makes a hub, which hands out activity from now on; Run starts it.
func New(st *store.Store, logger *log.Logger) *Hub {
	h := &Hub{Store: st, Log: logger, subs: map[*Sub]struct{}{}, done: make(chan struct{})}
	var err error
	if h.last, err = st.LastActivityID(); err != nil {
		logger.Printf("live: %v", err)
	}
	return h
}

// Subscribe opens a stream for u; Unsubscribe must follow.
func (h *Hub) Subscribe(u store.User) (*Sub, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for s := range h.subs {
		if s.User.ID == u.ID {
			n++
		}
	}
	if n >= config.LiveStreamsPerUser {
		return nil, ErrTooMany
	}
	s := &Sub{User: u, C: make(chan struct{}, 1), Done: h.done}
	h.subs[s] = struct{}{}
	return s, nil
}

// Unsubscribe closes a stream.
func (h *Hub) Unsubscribe(s *Sub) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.subs, s)
}

// UpdateUser refreshes the user snapshot held for an open stream (for
// example after an administrator changes their family or admin status).
func (h *Hub) UpdateUser(s *Sub, u store.User) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subs[s]; ok {
		s.User = u
	}
}

// Close ends every stream: for server shutdown, which otherwise waits for
// them.
func (h *Hub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.closed {
		h.closed = true
		close(h.done)
	}
}

// Run watches for new activity until ctx ends: when the store says it
// changed, and every config.LiveScanEvery in case of a write it missed.
func (h *Hub) Run(ctx context.Context) {
	tick := time.NewTicker(config.LiveScanEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.Store.Changed():
		case <-tick.C:
		}
		var err error
		if h.last, err = h.scan(h.last); err != nil {
			h.Log.Printf("live: %v", err)
		}
		// Entries changed or deleted (an Undo): they have no new id.
		if list := h.Store.TakeTouched(); len(list) > 0 {
			h.signal(list)
		}
	}
}

// scan signals the subscribers of the entries after last, and returns the
// newest id seen.
func (h *Hub) scan(last int64) (int64, error) {
	for {
		list, err := h.Store.ActivityAfter(last, 500)
		if err != nil || len(list) == 0 {
			return last, err
		}
		last = list[len(list)-1].ID
		h.signal(list)
	}
}

func (h *Hub) signal(list []store.Activity) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		for _, a := range list {
			if tasks.CanSeeActivity(s.User, a) {
				select {
				case s.C <- struct{}{}:
				default:
				}
				break
			}
		}
	}
}
