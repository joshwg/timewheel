package web

import (
	"encoding/json"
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

// ---- home: today's tasks ----

// homeData is the Tasks page: what's due or done today, what's coming up,
// and today's activity. Searching and filtering are on the Task Admin page
// (taskSearch).
type homeData struct {
	InBooks   map[int64][]store.BookLink // the task lists holding each task
	Due       []store.Task               // announced or overdue
	DoneToday []store.Task               // marked done today and not due again yet (also listed below)
	Undo      map[int64]bool             // DoneToday tasks whose done can be undone
	Upcoming  []store.Task
	Any       bool // the user has tasks at all
	// Today is today's activity in the user's family, newest first;
	// TodayMore is set when there was more than it shows.
	Today     []activityRow
	TodayMore bool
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
	d := homeData{Any: len(list) > 0}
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
	d.Today, d.TodayMore = activityRows(u, today, undoEntries), more
	if d.InBooks, err = s.cfg.Tasks.BooksOf(u, taskIDs(list)); err != nil {
		s.serverError(w, err)
		return
	}
	doneToday, err := s.cfg.Tasks.DoneToday(u)
	if err != nil {
		s.serverError(w, err)
		return
	}
	// Tasks done today are struck through under today's activities, and
	// listed under Upcoming too for their next time. Paused and finished
	// ones are on the Task Admin page.
	var done []int64
	sorted, _ := tasks.Search(u, list, tasks.Filter{}, d.InBooks, now)
	for _, t := range sorted {
		st := tasks.Status(t, now)
		if doneToday[t.ID] && st != "due" && st != "overdue" {
			d.DoneToday = append(d.DoneToday, t)
			done = append(done, t.ID)
		}
		switch st {
		case "due", "overdue":
			d.Due = append(d.Due, t)
		case "upcoming":
			d.Upcoming = append(d.Upcoming, t)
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

func taskIDs(list []store.Task) []int64 {
	ids := make([]int64, len(list))
	for i, t := range list {
		ids[i] = t.ID
	}
	return ids
}

// ---- searching tasks (the Task Admin page) ----

// taskSearchData is the Task Admin page's Tasks section: the user's
// tasks, searched and filtered, by default those in no task list.
type taskSearchData struct {
	// Books are the user's task lists, to drag tasks onto and filter by;
	// InBooks the lists that hold each task.
	Books   []store.Book
	InBooks map[int64][]store.BookLink
	List    []store.Task // the matches shown
	F       tasks.Filter // the search, filters and sort order
	Query   string       // F as an address query, for coming back after an action
	Opts    filterOptions
	// BookAny is the task list filter's value for "any task list".
	BookAny  string
	InFamily bool // the Who filter matters
	Any      bool // the user has tasks at all, before searching
	// A search shows a few matches at first: Shown of Total.
	Shown, Total int
	AllURL       string // shows every match; "" when the search is too short
	MinChars     int    // how long a search must be to show every match
}

// param is one form field.
type param struct{ Name, Value string }

// frameLink is a link that is one of a set of choices (the Activity
// page's filters).
type frameLink struct {
	Label, URL string
	On         bool
}

// filterOptions are the choices of the task search's filter lists.
type filterOptions struct{ Statuses, Repeats, Whos, Sorts []tasks.Option }

// bookAny is the address's "book" value for tasks in any task list (or
// none): unlike no value, which means tasks in none.
const bookAny = "any"

// readFilter reads the task search, filters and sort order from the
// address; anything unknown is the default. With no task list chosen it
// lists the tasks in none.
func readFilter(r *http.Request) tasks.Filter {
	q := r.URL.Query()
	f := tasks.Filter{Q: strings.TrimSpace(q.Get("q")), All: q.Get("all") == "1",
		Status: tasks.OptionKey(tasks.Statuses, q.Get("status")), Repeat: tasks.OptionKey(tasks.Repeats, q.Get("repeat")),
		Who: tasks.OptionKey(tasks.Whos, q.Get("who")), Sort: tasks.OptionKey(tasks.Sorts, q.Get("sort")), Book: tasks.NoBook}
	switch b := q.Get("book"); {
	case b == bookAny:
		f.Book = 0
	default:
		if book, err := strconv.ParseInt(b, 10, 64); err == nil && book > 0 {
			f.Book = book
		}
	}
	return f
}

// filterValues writes f (all but All) as address values.
func filterValues(f tasks.Filter) url.Values {
	v := url.Values{}
	for _, kv := range [][2]string{{"q", f.Q}, {"status", f.Status}, {"repeat", f.Repeat}, {"who", f.Who}, {"sort", f.Sort}} {
		if kv[1] != "" {
			v.Set(kv[0], kv[1])
		}
	}
	switch {
	case f.Book == 0:
		v.Set("book", bookAny)
	case f.Book > 0:
		v.Set("book", strconv.FormatInt(f.Book, 10))
	}
	return v
}

// adminLink is the Task Admin page's address for v.
func adminLink(v url.Values) string {
	if len(v) == 0 {
		return "/books"
	}
	return "/books?" + v.Encode()
}

// taskSearch fills in the Task Admin page's Tasks section for u from the
// address.
func (s *Server) taskSearch(r *http.Request, u store.User) (taskSearchData, error) {
	list, err := s.cfg.Store.VisibleTasks(u)
	if err != nil {
		return taskSearchData{}, err
	}
	f := readFilter(r)
	d := taskSearchData{F: f, Any: len(list) > 0, InFamily: u.FamilyID != nil, MinChars: config.TaskSearchAllMinChars,
		Opts: filterOptions{tasks.Statuses, tasks.Repeats, tasks.Whos, tasks.Sorts}, BookAny: bookAny}
	v := filterValues(f)
	if lq := strings.TrimSpace(r.URL.Query().Get("lq")); lq != "" {
		v.Set("lq", lq)
	}
	d.Query = v.Encode()
	if d.InBooks, err = s.cfg.Tasks.BooksOf(u, taskIDs(list)); err != nil {
		return d, err
	}
	if d.Books, err = s.cfg.Store.Books(u, "", false, config.BookSearchResults); err != nil {
		return d, err
	}
	shown, total := tasks.Search(u, list, f, d.InBooks, time.Now())
	d.List, d.Shown, d.Total = shown, len(shown), total
	if d.Shown < d.Total && tasks.CanSearchAll(f.Q) {
		v := filterValues(f)
		v.Set("all", "1")
		d.AllURL = adminLink(v)
	}
	return d, nil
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
		Title:        r.PostFormValue("title"),
		Notes:        r.PostFormValue("notes"),
		Repeat:       r.PostFormValue("repeat"),
		Every:        num("every"),
		MonthDay:     num("month_day"),
		Month:        num("month"),
		Time:         r.PostFormValue("time"),
		Start:        r.PostFormValue("start"),
		Timezone:     r.PostFormValue("timezone"),
		Shared:       r.PostFormValue("shared") == "1",
		ReminderMax:  num("reminder_max"),
		ReminderMins: tasks.JoinInterval(num("reminder_every"), r.PostFormValue("reminder_unit")),
		Paused:       r.PostFormValue("paused") == "1",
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
	case "admin": // the Task Admin page, with its search as it was
		v, _ := url.ParseQuery(r.PostFormValue("query"))
		v.Del("msg")
		return adminLink(v)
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
	p := readPause(r)
	s.act(w, r, msg, func(u store.User, id int64) error { return s.cfg.Tasks.SetPaused(u, id, paused, p) })
}

// readPause reads how long a pause lasts from the pause menu's fields.
func readPause(r *http.Request) tasks.PauseFor {
	return tasks.PauseFor{For: r.PostFormValue("for"), Until: r.PostFormValue("until")}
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
	to := "/"
	if r.PostFormValue("back") == "admin" {
		to = back(r, t.ID)
	}
	redirect(w, r, to, "deleted")
}
