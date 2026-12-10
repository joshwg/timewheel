package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"timewheel/internal/config"
	"timewheel/internal/store"
	"timewheel/internal/tasks"
)

// ---- home: the task list ----

type homeData struct {
	Due      []store.Task // announced or overdue
	Upcoming []store.Task
	Inactive []store.Task // paused or finished
	Q        string       // the search: titles containing it
	When     string       // the upcoming list's timeframe (tasks.Timeframes)
	Frames   []frameLink
	Any      bool // the user has tasks at all, before searching
	// A search shows a few matches at first: Shown of Total.
	Shown, Total int
	AllURL       string // shows every match; "" when the search is too short
	MinChars     int    // how long a search must be to show every match
	// Today is today's activity in the user's family, newest first;
	// TodayMore is set when there was more than it shows.
	Today     []activityRow
	TodayMore bool
}

// frameLink is one of the upcoming list's timeframe buttons.
type frameLink struct {
	Label, URL string
	On         bool
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	list, err := s.cfg.Store.VisibleTasks(u)
	if err != nil {
		s.serverError(w, err)
		return
	}
	d := homeData{Q: strings.TrimSpace(r.URL.Query().Get("q")), When: r.URL.Query().Get("when"), Any: len(list) > 0,
		MinChars: config.TaskSearchAllMinChars}
	for _, f := range tasks.Timeframes {
		v := url.Values{}
		if d.Q != "" {
			v.Set("q", d.Q)
		}
		if f.Key != "" {
			v.Set("when", f.Key)
		}
		link := "/"
		if len(v) > 0 {
			link += "?" + v.Encode()
		}
		d.Frames = append(d.Frames, frameLink{Label: f.Label, URL: link, On: f.Key == d.When})
	}
	now := time.Now()
	today, more, err := s.cfg.Tasks.Activity(u, tasks.ActivityQuery{Today: true, Limit: config.ActivityTodayShown})
	if err != nil {
		s.serverError(w, err)
		return
	}
	d.Today, d.TodayMore = activityRows(today), more
	shown, total := tasks.Search(list, d.Q, r.URL.Query().Get("all") == "1", d.When, u.Timezone, now)
	d.Shown, d.Total = len(shown), total
	if d.Shown < d.Total && tasks.CanSearchAll(d.Q) {
		v := url.Values{"q": {d.Q}, "all": {"1"}}
		if d.When != "" {
			v.Set("when", d.When)
		}
		d.AllURL = "/?" + v.Encode()
	}
	for _, t := range shown {
		switch tasks.Status(t, now) {
		case "due", "overdue":
			d.Due = append(d.Due, t)
		case "upcoming":
			d.Upcoming = append(d.Upcoming, t)
		default:
			d.Inactive = append(d.Inactive, t)
		}
	}
	s.render(w, r, http.StatusOK, "home", page{Title: "Tasks", Data: d})
}

// ---- one task ----

type taskData struct {
	Task   store.Task
	Events []store.Event
	Books  []store.Book // the user's recipe books, to add the task to
}

// loadTask finds the {id} task the user may see, answering 404 otherwise.
func (s *Server) loadTask(w http.ResponseWriter, r *http.Request) (store.Task, bool) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return store.Task{}, false
	}
	t, err := s.cfg.Tasks.Get(currentUser(r), id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return store.Task{}, false
	} else if err != nil {
		s.serverError(w, err)
		return store.Task{}, false
	}
	return t, true
}

func (s *Server) taskPage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadTask(w, r)
	if !ok {
		return
	}
	events, err := s.cfg.Store.Events(t.ID, config.TaskHistoryShown)
	if err != nil {
		s.serverError(w, err)
		return
	}
	books, err := s.cfg.Store.Books(currentUser(r), "", false, config.BookSearchResults)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.render(w, r, http.StatusOK, "task", page{Title: t.Title, Nav: "home", Data: taskData{Task: t, Events: events, Books: books}})
}

// ---- the task form ----

type formData struct {
	ID        int64 // 0 for a new task
	In        tasks.Input
	Members   []store.User // the family, for "assign to"
	InFamily  bool
	Timezones []string
	// OwnerOnly is set when editing someone else's shared task: it can't be
	// made private.
	OwnerOnly bool
	// For is the user an administrator is making or editing the task for;
	// nil when it is the user's own (or their family's).
	For *store.User
}

func (s *Server) renderForm(w http.ResponseWriter, r *http.Request, status int, d formData, errMsg string) {
	u := currentUser(r)
	if d.For != nil {
		u = *d.For // their family and its members
	}
	d.InFamily, d.Timezones = u.FamilyID != nil, Timezones
	if u.FamilyID != nil {
		var err error
		if d.Members, err = s.cfg.Store.FamilyMembers(*u.FamilyID); err != nil {
			s.serverError(w, err)
			return
		}
	}
	title := "New task"
	if d.ID != 0 {
		title = "Edit task"
	}
	s.render(w, r, status, "task_form", page{Title: title, Nav: "new", Err: errMsg, Data: d})
}

// forUser reads the "for" value (a query or form field): the user an
// administrator is making something for. It answers and returns false
// when that is wrong.
func (s *Server) forUser(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	v := r.FormValue("for")
	if v == "" {
		return nil, true
	}
	id, err := strconv.ParseInt(v, 10, 64)
	u := currentUser(r)
	if err != nil || id == u.ID {
		return nil, true
	}
	if !u.IsAdmin {
		http.Error(w, "administrators only", http.StatusForbidden)
		return nil, false
	}
	owner, err := s.cfg.Store.User(id)
	if err != nil {
		http.NotFound(w, r)
		return nil, false
	}
	return &owner, true
}

// ownerFor is the owner of t when the user acts on it only as an
// administrator, else nil.
func (s *Server) ownerFor(r *http.Request, t store.Task) (*store.User, error) {
	if !tasks.OnBehalf(currentUser(r), t.OwnerID, t.FamilyID) {
		return nil, nil
	}
	owner, err := s.cfg.Store.User(t.OwnerID)
	return &owner, err
}

func (s *Server) newTaskPage(w http.ResponseWriter, r *http.Request) {
	owner, ok := s.forUser(w, r)
	if !ok {
		return
	}
	who := currentUser(r)
	if owner != nil {
		who = *owner
	}
	s.renderForm(w, r, http.StatusOK, formData{In: tasks.DefaultInput(who, time.Now()), For: owner}, "")
}

func (s *Server) editTaskPage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadTask(w, r)
	if !ok {
		return
	}
	owner, err := s.ownerFor(r, t)
	if err != nil {
		s.serverError(w, err)
		return
	}
	editor := currentUser(r)
	if owner != nil {
		editor = *owner
	}
	s.renderForm(w, r, http.StatusOK, formData{ID: t.ID, In: tasks.InputFor(t), OwnerOnly: t.OwnerID != editor.ID, For: owner}, "")
}

// readInput reads the task form.
func readInput(r *http.Request) tasks.Input {
	num := func(name string) int {
		n, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue(name)))
		return n
	}
	in := tasks.Input{
		Title:       r.PostFormValue("title"),
		Notes:       r.PostFormValue("notes"),
		Repeat:      r.PostFormValue("repeat"),
		Every:       num("every"),
		MonthDay:    num("month_day"),
		Month:       num("month"),
		Time:        r.PostFormValue("time"),
		Start:       r.PostFormValue("start"),
		Timezone:    r.PostFormValue("timezone"),
		Shared:      r.PostFormValue("shared") == "1",
		ReminderMax: num("reminder_max"),
		ReminderHrs: num("reminder_hours"),
		Paused:      r.PostFormValue("paused") == "1",
	}
	in.AssigneeID, _ = strconv.ParseInt(r.PostFormValue("assignee"), 10, 64)
	for _, v := range r.PostForm["weekday"] {
		if d, err := strconv.Atoi(v); err == nil {
			in.Weekdays = append(in.Weekdays, d)
		}
	}
	return in
}

// formError shows the form again with the user's input when err is
// theirs to fix, and reports whether it did.
func (s *Server) formError(w http.ResponseWriter, r *http.Request, d formData, err error) bool {
	var inv *tasks.InvalidError
	if !errors.As(err, &inv) {
		return false
	}
	s.renderForm(w, r, http.StatusBadRequest, d, inv.Msg)
	return true
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	in := readInput(r)
	owner, ok := s.forUser(w, r)
	if !ok {
		return
	}
	var ownerID int64
	if owner != nil {
		ownerID = owner.ID
	}
	id, err := s.cfg.Tasks.CreateFor(currentUser(r), ownerID, in)
	if err != nil {
		if !s.formError(w, r, formData{In: in, For: owner}, err) {
			s.serverError(w, err)
		}
		return
	}
	redirect(w, r, fmt.Sprintf("/tasks/%d", id), "created")
}

func (s *Server) updateTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadTask(w, r)
	if !ok {
		return
	}
	in := readInput(r)
	owner, err := s.ownerFor(r, t)
	if err != nil {
		s.serverError(w, err)
		return
	}
	editor := currentUser(r)
	if owner != nil {
		editor = *owner
	}
	err = s.cfg.Tasks.Update(currentUser(r), t.ID, in)
	if err != nil {
		if !s.formError(w, r, formData{ID: t.ID, In: in, OwnerOnly: t.OwnerID != editor.ID, For: owner}, err) {
			s.serverError(w, err)
		}
		return
	}
	redirect(w, r, fmt.Sprintf("/tasks/%d", t.ID), "saved")
}

// ---- actions ----

// back is where an action returns to: the page it was posted from (the
// list or the task), as the form's "back" field says.
func back(r *http.Request, id int64) string {
	if r.PostFormValue("back") == "list" {
		return "/"
	}
	return fmt.Sprintf("/tasks/%d", id)
}

// act runs a task action and returns to the page it came from.
func (s *Server) act(w http.ResponseWriter, r *http.Request, msg string, fn func(store.User, int64) error) {
	t, ok := s.loadTask(w, r)
	if !ok {
		return
	}
	err := fn(currentUser(r), t.ID)
	var inv *tasks.InvalidError
	switch {
	case err == nil:
		redirect(w, r, back(r, t.ID), msg)
	case errors.Is(err, tasks.ErrNothingDue), errors.Is(err, tasks.ErrForbidden), errors.Is(err, store.ErrConflict), errors.As(err, &inv):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		s.serverError(w, err)
	}
}

func (s *Server) completeTask(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "completed", func(u store.User, id int64) error {
		return s.cfg.Tasks.Complete(u, id, r.PostFormValue("note"))
	})
}

func (s *Server) skipTask(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "skipped", func(u store.User, id int64) error {
		return s.cfg.Tasks.Skip(u, id, r.PostFormValue("note"))
	})
}

func (s *Server) pauseTask(w http.ResponseWriter, r *http.Request) {
	paused := r.PostFormValue("paused") == "1"
	msg := "resumed"
	if paused {
		msg = "paused"
	}
	s.act(w, r, msg, func(u store.User, id int64) error { return s.cfg.Tasks.SetPaused(u, id, paused) })
}

func (s *Server) deleteTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadTask(w, r)
	if !ok {
		return
	}
	if err := s.cfg.Tasks.Delete(currentUser(r), t.ID); err != nil {
		if errors.Is(err, tasks.ErrForbidden) {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		s.serverError(w, err)
		return
	}
	redirect(w, r, "/", "deleted")
}
