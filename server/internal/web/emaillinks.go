package web

import (
	"errors"
	"net/http"

	"timewheel/internal/store"
	"timewheel/internal/tasks"
)

// emailLinkData is what the page behind an email's Done and Skip shows.
type emailLinkData struct {
	Ask    bool   // ask to confirm; otherwise it only says what happened
	Skip   bool   // the email's Skip was clicked, rather than Done
	Path   string // where the form posts
	Title  string // the task's
	When   string // the occurrence's due time
	Who    string // who it is answered as
	TaskID int64
}

// emailLinkPage is where an email's Done and Skip lead. It needs no login,
// and changes nothing: it asks, and its form does it (answerEmailLink).
func (s *Server) emailLinkPage(w http.ResponseWriter, r *http.Request) {
	l, t, err := s.cfg.Tasks.EmailLink(r.PathValue("token"))
	if err != nil {
		s.emailLinkProblem(w, r, t, err)
		return
	}
	s.render(w, r, http.StatusOK, "email_link", page{Title: "Answer a reminder", Data: emailLinkData{
		Ask: true, Skip: r.URL.Query().Get("do") == "skip", Path: r.URL.Path, Title: t.Title, TaskID: t.ID,
		When: tasks.FormatWhen(l.DueAt, t.Timezone, l.User.Clock24), Who: l.User.Name()}})
}

// answerEmailLink marks the link's occurrence done or skipped.
func (s *Server) answerEmailLink(w http.ResponseWriter, r *http.Request) {
	do := r.PostFormValue("do")
	if do != "done" && do != "skip" {
		http.Error(w, "choose done or skip", http.StatusBadRequest)
		return
	}
	t, err := s.cfg.Tasks.AnswerEmailLink(r.PathValue("token"), do == "skip")
	if err != nil {
		s.emailLinkProblem(w, r, t, err)
		return
	}
	msg := "Marked done."
	if do == "skip" {
		msg = messages["skipped"]
	}
	s.render(w, r, http.StatusOK, "email_link", page{Title: "Reminder answered", Msg: msg,
		Data: emailLinkData{Title: t.Title, TaskID: t.ID}})
}

// emailLinkProblem says why a link can't be used. t is set only when the
// link was good but its occurrence isn't the current one.
func (s *Server) emailLinkProblem(w http.ResponseWriter, r *http.Request, t store.Task, err error) {
	status := http.StatusConflict
	switch {
	case errors.Is(err, tasks.ErrLinkEnded):
		status, t = http.StatusGone, store.Task{}
	case errors.Is(err, tasks.ErrMovedOn), errors.Is(err, tasks.ErrNothingDue), errors.Is(err, store.ErrConflict):
	default:
		s.serverError(w, err)
		return
	}
	s.render(w, r, status, "email_link", page{Title: "Answer a reminder", Err: sentence(err.Error()),
		Data: emailLinkData{Title: t.Title, TaskID: t.ID}})
}
