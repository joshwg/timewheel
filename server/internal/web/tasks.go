package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"timewheel/internal/config"
	"timewheel/internal/store"
	"timewheel/internal/tasks"
)

// ---- home: the task list ----

type homeData struct {
	// Books are the user's recipe books, to drag tasks onto and filter by;
	// InBooks the books that hold each task.
	Books   []store.Book
	InBooks map[int64][]store.BookLink
	// HidePaused leaves paused tasks out (the "Hide paused tasks" box,
	// remembered in a cookie); PausedHidden is how many it left out.
	HidePaused   bool
	PausedHidden int
	Due          []store.Task   // announced or overdue
	DoneToday    []store.Task   // marked done today and not due again yet (also listed below)
	Undo         map[int64]bool // DoneToday tasks whose done can be undone
	Upcoming     []store.Task
	Inactive     []store.Task // paused or finished
	F            tasks.Filter // the search, filters and sort order
	Params       []param      // F as form fields, for other forms on the page
	Frames       []frameLink
	Opts         filterOptions
	InFamily     bool // the Who filter matters
	Any          bool // the user has tasks at all, before searching
	// A search shows a few matches at first: Shown of Total.
	Shown, Total int
	AllURL       string // shows every match; "" when the search is too short
	MinChars     int    // how long a search must be to show every match
	// Today is today's activity in the user's family, newest first;
	// TodayMore is set when there was more than it shows.
	Today     []activityRow
	TodayMore bool
}

// filterOptions are the choices of the Tasks page's filter lists.
type filterOptions struct{ Statuses, Repeats, Whos, Sorts []tasks.Option }

// param is one form field.
type param struct{ Name, Value string }

// frameLink is one of the upcoming list's timeframe buttons.
type frameLink struct {
	Label, URL string
	On         bool
}

// readFilter reads the Tasks page's search, filters and sort order from
// the address (the timeframe, when it has none, from the last one chosen:
// see timeframe); anything unknown is the default.
func readFilter(w http.ResponseWriter, r *http.Request) tasks.Filter {
	q := r.URL.Query()
	f := tasks.Filter{Q: strings.TrimSpace(q.Get("q")), All: q.Get("all") == "1",
		Frame: timeframe(w, r), Status: tasks.OptionKey(tasks.Statuses, q.Get("status")),
		Repeat: tasks.OptionKey(tasks.Repeats, q.Get("repeat")), Who: tasks.OptionKey(tasks.Whos, q.Get("who")),
		Sort: tasks.OptionKey(tasks.Sorts, q.Get("sort"))}
	if book, err := strconv.ParseInt(q.Get("book"), 10, 64); err == nil && (book > 0 || book == tasks.NoBook) {
		f.Book = book
	}
	return f
}

// filterValues writes f (all but All) as address values.
func filterValues(f tasks.Filter) url.Values {
	v := url.Values{}
	for _, kv := range [][2]string{{"q", f.Q}, {"when", f.Frame}, {"status", f.Status}, {"repeat", f.Repeat}, {"who", f.Who}, {"sort", f.Sort}} {
		if kv[1] != "" {
			v.Set(kv[0], kv[1])
		}
	}
	if f.Book != 0 {
		v.Set("book", strconv.FormatInt(f.Book, 10))
	}
	return v
}

// homeLink is the Tasks page's address for v.
func homeLink(v url.Values) string {
	if len(v) == 0 {
		return "/"
	}
	return "/?" + v.Encode()
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	s.renderHome(w, r, http.StatusOK, "")
}

// renderHome shows the Tasks page; errMsg, when set, says what went wrong.
func (s *Server) renderHome(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	u := currentUser(r)
	list, err := s.cfg.Store.VisibleTasks(u)
	if err != nil {
		s.serverError(w, err)
		return
	}
	f := readFilter(w, r)
	d := homeData{F: f, Any: len(list) > 0, InFamily: u.FamilyID != nil, MinChars: config.TaskSearchAllMinChars,
		HidePaused: hidePaused(w, r), Opts: filterOptions{tasks.Statuses, tasks.Repeats, tasks.Whos, tasks.Sorts}}
	if d.HidePaused && f.Status != "paused" { // asking for paused ones shows them
		kept := list[:0:0]
		for _, t := range list {
			if t.State.Paused {
				d.PausedHidden++
			} else {
				kept = append(kept, t)
			}
		}
		list = kept
	}
	values := filterValues(f)
	for name, vs := range values {
		d.Params = append(d.Params, param{name, vs[0]})
	}
	sort.Slice(d.Params, func(i, j int) bool { return d.Params[i].Name < d.Params[j].Name })
	for _, fr := range tasks.Timeframes {
		v := filterValues(f)
		v.Set("when", fr.Key)
		if fr.Key == "" {
			v.Set("when", frameAll) // remembered too
		}
		d.Frames = append(d.Frames, frameLink{Label: fr.Label, URL: homeLink(v), On: fr.Key == f.Frame})
	}
	now := time.Now()
	today, more, err := s.cfg.Tasks.Activity(u, tasks.ActivityQuery{Today: true, Limit: config.ActivityTodayShown})
	if err != nil {
		s.serverError(w, err)
		return
	}
	undoEntries, err := s.cfg.Tasks.UndoableEntries(u, today)
	if err != nil {
		s.serverError(w, err)
		return
	}
	d.Today, d.TodayMore = activityRows(today, undoEntries), more
	ids := make([]int64, len(list))
	for i, t := range list {
		ids[i] = t.ID
	}
	if d.InBooks, err = s.cfg.Tasks.BooksOf(u, ids); err != nil {
		s.serverError(w, err)
		return
	}
	if d.Books, err = s.cfg.Store.Books(u, "", false, config.BookSearchResults); err != nil {
		s.serverError(w, err)
		return
	}
	shown, total := tasks.Search(u, list, f, d.InBooks, now)
	d.Shown, d.Total = len(shown), total
	if d.Shown < d.Total && tasks.CanSearchAll(f.Q) {
		v := filterValues(f)
		v.Set("all", "1")
		d.AllURL = homeLink(v)
	}
	doneToday, err := s.cfg.Tasks.DoneToday(u)
	if err != nil {
		s.serverError(w, err)
		return
	}
	// Tasks done today are struck through under today's activities
	// whatever the timeframe, and listed under Upcoming too when their next
	// time falls in it.
	var done []int64
	anyTime := f
	anyTime.Frame = ""
	everyFrame, _ := tasks.Search(u, list, anyTime, d.InBooks, now)
	for _, t := range everyFrame {
		if st := tasks.Status(t, now); doneToday[t.ID] && st != "due" && st != "overdue" {
			d.DoneToday = append(d.DoneToday, t)
			done = append(done, t.ID)
		}
	}
	for _, t := range shown {
		st := tasks.Status(t, now)
		switch {
		case st == "due" || st == "overdue":
			d.Due = append(d.Due, t)
		case st == "upcoming":
			d.Upcoming = append(d.Upcoming, t)
		default:
			d.Inactive = append(d.Inactive, t)
		}
	}
	undo, err := s.cfg.Tasks.Undoable(u, done)
	if err != nil {
		s.serverError(w, err)
		return
	}
	d.Undo = map[int64]bool{}
	for id := range undo {
		d.Undo[id] = true
	}
	s.render(w, r, status, "home", page{Title: "Tasks", Err: errMsg, Data: d})
}

// hidePausedCookie remembers the Tasks page's "Hide paused tasks" box in
// this browser.
const hidePausedCookie = "tw_hide_paused"

// hidePaused reports whether the Tasks page hides paused tasks: as the
// box's form says (?paused=hide or show, remembered for next time), else
// as last remembered.
func hidePaused(w http.ResponseWriter, r *http.Request) bool {
	if v := r.URL.Query()["paused"]; len(v) > 0 && r.Method == http.MethodGet {
		hide := v[len(v)-1] == "hide" // the box's value comes after the hidden "show"
		c := &http.Cookie{Name: hidePausedCookie, Value: "1", Path: "/", MaxAge: 400 * 24 * 3600, SameSite: http.SameSiteLaxMode}
		if !hide {
			c.MaxAge = -1
		}
		http.SetCookie(w, c)
		return hide
	}
	c, err := r.Cookie(hidePausedCookie)
	return err == nil && c.Value == "1"
}

// timeframeCookie remembers the Tasks page's timeframe for upcoming tasks
// in the browser, as hidePausedCookie does its box.
const timeframeCookie = "tw_when"

// frameAll is the address's "when" value for every upcoming task: unlike no
// value, it replaces the remembered timeframe.
const frameAll = "all"

// timeframe returns the Tasks page's timeframe: the address's "when"
// (which it remembers, on a GET), or else the one last chosen.
func timeframe(w http.ResponseWriter, r *http.Request) string {
	if v, ok := r.URL.Query()["when"]; ok && r.Method == http.MethodGet {
		frame := tasks.OptionKey(tasks.Timeframes, v[0]) // "all" and unknown keys: ""
		c := &http.Cookie{Name: timeframeCookie, Value: frame, Path: "/", MaxAge: 400 * 24 * 3600, SameSite: http.SameSiteLaxMode}
		if frame == "" {
			c.MaxAge = -1
		}
		http.SetCookie(w, c)
		return frame
	}
	if c, err := r.Cookie(timeframeCookie); err == nil {
		return tasks.OptionKey(tasks.Timeframes, c.Value)
	}
	return ""
}

// ---- one task ----

type taskData struct {
	Task    store.Task
	Events  []store.Event
	InBooks []store.BookLink // the task lists holding it
	Books   []store.Book     // the user's other task lists, to add it to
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
	if t, ok := s.loadTask(w, r); ok {
		s.renderTask(w, r, http.StatusOK, t, "")
	}
}

// renderTask shows a task's page; errMsg, when set, says what went wrong.
func (s *Server) renderTask(w http.ResponseWriter, r *http.Request, status int, t store.Task, errMsg string) {
	events, err := s.cfg.Store.Events(t.ID, config.TaskHistoryShown)
	if err != nil {
		s.serverError(w, err)
		return
	}
	u := currentUser(r)
	d := taskData{Task: t, Events: events}
	links, err := s.cfg.Tasks.BooksOf(u, []int64{t.ID})
	if err != nil {
		s.serverError(w, err)
		return
	}
	d.InBooks = links[t.ID]
	books, err := s.cfg.Store.Books(u, "", false, config.BookSearchResults)
	if err != nil {
		s.serverError(w, err)
		return
	}
	in := map[int64]bool{}
	for _, l := range d.InBooks {
		in[l.Book.ID] = true
	}
	for _, b := range books {
		if !in[b.ID] {
			d.Books = append(d.Books, b)
		}
	}
	s.render(w, r, status, "task", page{Title: t.Title, Nav: "home", Err: errMsg, Data: d})
}

// ---- the task form ----

type formData struct {
	ID       int64 // 0 for a new task
	In       tasks.Input
	Members  []store.User // the family, for "assign to"
	InFamily bool
	// OwnerOnly is set when editing someone else's shared task: it can't be
	// made private.
	OwnerOnly bool
	// For is the user an administrator is making or editing the task for;
	// nil when it is the user's own (or their family's).
	For *store.User
	// Taken is a JSON list of the titles (as typed) of the other tasks the
	// owner sees; Own the task's saved title, which may stay.
	Taken, Own string
}

func (s *Server) renderForm(w http.ResponseWriter, r *http.Request, status int, d formData, errMsg string) {
	u := currentUser(r)
	if d.For != nil {
		u = *d.For // their family and its members
	}
	d.InFamily = u.FamilyID != nil
	if u.FamilyID != nil {
		var err error
		if d.Members, err = s.cfg.Store.FamilyMembers(*u.FamilyID); err != nil {
			s.serverError(w, err)
			return
		}
	}
	// The titles in use, for the page to warn of a clash as one types (the
	// task's own saved title may stay, even if it clashes).
	titles, err := s.cfg.Tasks.TitlesInUse(u, d.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	b, _ := json.Marshal(titles)
	d.Taken = string(b)
	if d.ID != 0 {
		if t, err := s.cfg.Store.Task(d.ID); err == nil {
			d.Own = t.Title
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
	s.renderForm(w, r, http.StatusBadRequest, d, sentence(inv.Msg))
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
	switch r.PostFormValue("back") {
	case "list":
		return "/"
	case "activity":
		return "/activity"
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
	case errors.Is(err, tasks.ErrNothingDue), errors.Is(err, tasks.ErrCantUndo), errors.Is(err, tasks.ErrForbidden), errors.Is(err, store.ErrConflict), errors.As(err, &inv):
		s.taskProblem(w, r, t.ID, http.StatusConflict, err.Error())
	default:
		s.serverError(w, err)
	}
}

// taskProblem shows the page an action on task id came from (see back)
// again, with what went wrong.
func (s *Server) taskProblem(w http.ResponseWriter, r *http.Request, id int64, status int, msg string) {
	msg = sentence(msg)
	if back(r, id) == "/" {
		s.renderHome(w, r, status, msg)
		return
	}
	t, err := s.cfg.Tasks.Get(currentUser(r), id)
	if err != nil { // gone meanwhile
		s.renderHome(w, r, status, msg)
		return
	}
	s.renderTask(w, r, status, t, msg)
}

// sentence makes an error message a sentence: capital first, full stop.
func sentence(msg string) string {
	msg = upperFirst(strings.TrimSpace(msg))
	if msg != "" && !strings.ContainsAny(msg[len(msg)-1:], ".!?") {
		msg += "."
	}
	return msg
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

// undoTask takes back today's done or skipped (see tasks.Service.Undo).
func (s *Server) undoTask(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "undone", func(u store.User, id int64) error {
		return s.cfg.Tasks.Undo(u, id)
	})
}

func (s *Server) postponeTask(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "postponed", func(u store.User, id int64) error {
		return s.cfg.Tasks.Postpone(u, id, r.PostFormValue("note"))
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
			s.taskProblem(w, r, t.ID, http.StatusForbidden, err.Error())
			return
		}
		s.serverError(w, err)
		return
	}
	redirect(w, r, "/", "deleted")
}
