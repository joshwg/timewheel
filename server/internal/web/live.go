package web

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"timewheel/internal/auth"
	"timewheel/internal/config"
	"timewheel/internal/live"
)

// isLiveRefresh: the request is app.js refreshing the page by itself.
func isLiveRefresh(r *http.Request) bool { return r.Header.Get("X-Live-Refresh") == "1" }

// events is the stream that tells an open page to refresh (Server-Sent
// Events). It sends "changed" when something the user may see has
// happened, a comment every config.LivePing to keep proxies from closing
// it, and "signedout" (then ends) once the session is gone. It answers 401
// when signed out and 503 when switched off or too many are open, which
// makes the browser give up rather than retry.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Live == nil {
		http.Error(w, "live updates are off", http.StatusServiceUnavailable)
		return
	}
	token := s.sessionToken(r)
	sess, err := s.cfg.Auth.Peek(token)
	if errors.Is(err, auth.ErrNoSession) {
		http.Error(w, "not logged in", http.StatusUnauthorized)
		return
	} else if err != nil {
		s.serverError(w, err)
		return
	}
	sub, err := s.cfg.Live.Subscribe(sess.User)
	if errors.Is(err, live.ErrTooMany) {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer s.cfg.Live.Unsubscribe(sub)

	// The stream outlives the server's read and write timeouts.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	send := func(msg string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprint(w, msg); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send("retry: 5000\n\n") {
		return
	}
	ping := time.NewTicker(config.LivePing)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-sub.Done:
			return
		case <-sub.C:
			if !send("event: changed\ndata: {}\n\n") {
				return
			}
		case <-ping.C:
			sess, err := s.cfg.Auth.Peek(token)
			if errors.Is(err, auth.ErrNoSession) {
				send("event: signedout\ndata: {}\n\n")
				return
			}
			if err == nil {
				s.cfg.Live.UpdateUser(sub, sess.User)
			}
			if !send(": ping\n\n") {
				return
			}
		}
	}
}
