package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"timewheel/internal/config"
	"timewheel/internal/store"
	"timewheel/internal/tasks"
)

// ---- the list of books ----

// bookItem is a book with its recipes, for the list's tree.
type bookItem struct {
	Book    store.Book
	Recipes []recipeLink
}

// recipeLink is a recipe in the books tree, with its task's id when the
// viewer may open it (else 0).
type recipeLink struct {
	Title  string
	TaskID int64
}

// booksData is the Task Admin page: the user's tasks (searched; by
// default those in no task list) and task lists, to add, change and
// delete.
type booksData struct {
	Tasks taskSearchData
	Q     string // the task list search (the address's "lq")
	// ListClear clears the task list search, and ListFields keep the task
	// search when searching lists.
	ListClear  string
	ListFields []param
	Mine       []bookItem
	Public     []bookItem
	New        tasks.BookInput // the new-book form, refilled after an error
}

func (s *Server) withRecipes(u store.User, list []store.Book) ([]bookItem, error) {
	out := make([]bookItem, 0, len(list))
	for _, b := range list {
		rs, err := s.cfg.Store.Recipes(b.ID)
		if err != nil {
			return nil, err
		}
		item := bookItem{Book: b}
		for _, r := range rs {
			item.Recipes = append(item.Recipes, recipeLink{Title: r.Title, TaskID: tasks.RecipeTask(u, r)})
		}
		out = append(out, item)
	}
	return out, nil
}

// renderBooks shows the books page; errMsg, when set, is a problem with
// the new-book or import form.
func (s *Server) renderBooks(w http.ResponseWriter, r *http.Request, status int, d booksData, errMsg string) {
	mine, public, err := s.cfg.Tasks.Books(currentUser(r), d.Q)
	if err != nil {
		s.serverError(w, err)
		return
	}
	if d.Mine, err = s.withRecipes(currentUser(r), mine); err != nil {
		s.serverError(w, err)
		return
	}
	if d.Public, err = s.withRecipes(currentUser(r), public); err != nil {
		s.serverError(w, err)
		return
	}
	if d.Tasks, err = s.taskSearch(r, currentUser(r)); err != nil {
		s.serverError(w, err)
		return
	}
	keep, _ := url.ParseQuery(d.Tasks.Query)
	keep.Del("lq")
	d.ListClear = adminLink(keep)
	for _, name := range sortedKeys(keep) {
		d.ListFields = append(d.ListFields, param{name, keep.Get(name)})
	}
	s.render(w, r, status, "books", page{Title: "Task Admin", Err: errMsg, Data: d})
}

func (s *Server) booksPage(w http.ResponseWriter, r *http.Request) {
	s.renderBooks(w, r, http.StatusOK, booksData{Q: strings.TrimSpace(r.URL.Query().Get("lq"))}, "")
}

func readBookInput(r *http.Request) tasks.BookInput {
	return tasks.BookInput{Name: r.PostFormValue("name"), Description: r.PostFormValue("description"),
		Public: r.PostFormValue("public") == "1"}
}

func (s *Server) createBook(w http.ResponseWriter, r *http.Request) {
	in := readBookInput(r)
	owner, ok := s.forUser(w, r)
	if !ok {
		return
	}
	var ownerID int64
	if owner != nil {
		ownerID = owner.ID
	}
	id, err := s.cfg.Tasks.CreateBookFor(currentUser(r), ownerID, in)
	var inv *tasks.InvalidError
	switch {
	case err == nil:
		redirect(w, r, fmt.Sprintf("/books/%d", id), "book")
	case errors.As(err, &inv) && owner != nil:
		u, _ := s.cfg.Store.User(ownerID)
		s.renderUser(w, r, http.StatusBadRequest, u, upperFirst(inv.Msg)+".")
	case errors.As(err, &inv):
		s.renderBooks(w, r, http.StatusBadRequest, booksData{New: in}, inv.Msg)
	default:
		s.serverError(w, err)
	}
}

// importFile reads an uploaded recipe book file. The form is parsed in
// memory (the limit is above the body's cap), since the service can't
// write temporary files.
func (s *Server) importFile(w http.ResponseWriter, r *http.Request) {
	fail := func(msg string) { s.renderBooks(w, r, http.StatusBadRequest, booksData{}, msg) }
	if err := r.ParseMultipartForm(bookImportBodyMax); err != nil {
		fail("Couldn't read the upload: is the file over 1 MB?")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		fail("Choose a task list file to import.")
		return
	}
	defer file.Close()
	var f tasks.BookFile
	if err := json.NewDecoder(io.LimitReader(file, config.BookFileMaxBytes)).Decode(&f); err != nil {
		fail("That file isn't a Timewheel task list.")
		return
	}
	id, err := s.cfg.Tasks.ImportFile(currentUser(r), f)
	var inv *tasks.InvalidError
	switch {
	case err == nil:
		redirect(w, r, fmt.Sprintf("/books/%d", id), "imported")
	case errors.As(err, &inv):
		fail("Couldn't import it: " + inv.Msg + ".")
	default:
		s.serverError(w, err)
	}
}

// bookImportBodyMax caps the body of an import upload: the file plus the
// form around it.
const bookImportBodyMax = config.BookFileMaxBytes + config.HTTPMaxBody

// ---- one book ----

// recipeRow is a recipe as the book page shows it.
type recipeRow struct {
	R        store.Recipe
	Schedule string
	State    string // tasks.RecipeState, for those who can change the book
	TaskID   int64  // its task, when the viewer may open it
}

type bookData struct {
	Book      store.Book
	OnBehalf  bool // the user changes it only as an administrator
	Recipes   []recipeRow
	CanEdit   bool
	CanDelete bool
	CanImport bool
	On        int          // recipes whose task is on
	Off       int          // recipes paused or without a task
	Paused    int          // recipes whose task is paused (Pause all can set a new end)
	Tasks     []store.Task // the user's tasks not in the book yet, to add
	Edit      tasks.BookInput
	Unsaved   bool // Edit holds a failed save's input
}

// loadBook finds the {id} book the user may see, answering 404 otherwise.
func (s *Server) loadBook(w http.ResponseWriter, r *http.Request) (store.Book, bool) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return store.Book{}, false
	}
	b, err := s.cfg.Tasks.GetBook(currentUser(r), id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return store.Book{}, false
	} else if err != nil {
		s.serverError(w, err)
		return store.Book{}, false
	}
	return b, true
}

// renderBook shows a book's page; edit, when not nil, refills its form.
func (s *Server) renderBook(w http.ResponseWriter, r *http.Request, status int, b store.Book, edit *tasks.BookInput, errMsg string) {
	u := currentUser(r)
	rs, err := s.cfg.Store.Recipes(b.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	d := bookData{Book: b, OnBehalf: tasks.OnBehalf(u, b.OwnerID, b.FamilyID), CanEdit: tasks.CanEditBook(u, b), CanDelete: tasks.CanDeleteBook(u, b),
		CanImport: tasks.CanImportBook(u, b), Edit: tasks.BookInput{Name: b.Name, Description: b.Description, Public: b.Public}}
	if edit != nil {
		d.Edit, d.Unsaved = *edit, true
	}
	inBook := map[int64]bool{} // tasks the book holds
	for _, rc := range rs {
		row := recipeRow{R: rc, Schedule: tasks.DescribeRecipe(rc, u.Clock24), TaskID: tasks.RecipeTask(u, rc)}
		if d.CanEdit {
			row.State = tasks.RecipeState(u, rc)
			if row.State == "on" {
				d.On++
			} else if row.State != "finished" {
				d.Off++
			}
			if row.State == "paused" {
				d.Paused++
			}
		}
		d.Recipes = append(d.Recipes, row)
		if rc.TaskID != nil {
			inBook[*rc.TaskID] = true
		}
	}
	if d.CanEdit {
		// The tasks to add: the owner's when an administrator acts for them.
		who := u
		if d.OnBehalf {
			if who, err = s.cfg.Store.User(b.OwnerID); err != nil {
				s.serverError(w, err)
				return
			}
		}
		all, err := s.cfg.Store.VisibleTasks(who)
		if err != nil {
			s.serverError(w, err)
			return
		}
		for _, t := range all {
			if !inBook[t.ID] {
				d.Tasks = append(d.Tasks, t)
			}
		}
	}
	s.render(w, r, status, "book", page{Title: b.Name, Nav: "books", Err: errMsg, Data: d})
}

func (s *Server) bookPage(w http.ResponseWriter, r *http.Request) {
	if b, ok := s.loadBook(w, r); ok {
		s.renderBook(w, r, http.StatusOK, b, nil, "")
	}
}

// bookAct runs a change to the {id} book and returns to its page with
// msg; a problem the user can fix shows the page again with it.
func (s *Server) bookAct(w http.ResponseWriter, r *http.Request, msg string, edit *tasks.BookInput, fn func(store.User, store.Book) error) {
	b, ok := s.loadBook(w, r)
	if !ok {
		return
	}
	err := fn(currentUser(r), b)
	var inv *tasks.InvalidError
	var clash *tasks.TitlesTakenError
	switch {
	case err == nil:
		redirect(w, r, fmt.Sprintf("/books/%d", b.ID), msg)
	case errors.As(err, &clash):
		s.renderBook(w, withDialog(r, renumberDialog(r, clash, fmt.Sprintf("/books/%d", b.ID))), http.StatusConflict, b, edit, "")
	case errors.As(err, &inv):
		s.renderBook(w, r, http.StatusBadRequest, b, edit, sentence(inv.Msg))
	case errors.Is(err, tasks.ErrBookForbidden), errors.Is(err, tasks.ErrForbidden):
		s.renderBook(w, r, http.StatusForbidden, b, edit, sentence(err.Error()))
	case errors.Is(err, store.ErrNotFound):
		s.renderBook(w, r, http.StatusNotFound, b, edit, "That task isn't there any more.")
	case errors.Is(err, store.ErrConflict):
		s.renderBook(w, r, http.StatusConflict, b, edit, sentence(err.Error()))
	default:
		s.serverError(w, err)
	}
}

// upperFirst capitalizes s's first letter (a leading quote stays).
func upperFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

func (s *Server) updateBook(w http.ResponseWriter, r *http.Request) {
	in := readBookInput(r)
	s.bookAct(w, r, "saved", &in, func(u store.User, b store.Book) error {
		return s.cfg.Tasks.UpdateBook(u, b.ID, in)
	})
}

func (s *Server) deleteBook(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadBook(w, r)
	if !ok {
		return
	}
	if err := s.cfg.Tasks.DeleteBook(currentUser(r), b.ID); err != nil {
		if errors.Is(err, tasks.ErrBookForbidden) {
			s.renderBook(w, r, http.StatusForbidden, b, nil, sentence(err.Error()))
			return
		}
		s.serverError(w, err)
		return
	}
	redirect(w, r, "/books", "deleted")
}

// renumberDialog asks whether to add tasks whose titles the book already
// holds with numbered titles: it posts the form r had again, with
// renumber set. cancel is the page to go back to.
func renumberDialog(r *http.Request, clash *tasks.TitlesTakenError, cancel string) *confirmDialog {
	d := &confirmDialog{Message: upperFirst(clash.Error()), Confirm: "Add with the new names", Action: r.URL.Path, Cancel: cancel}
	if len(clash.Renamed) == 1 {
		d.Confirm = "Add as “" + clash.Renamed[0].AsNew + "”"
	}
	names := make([]string, 0, len(r.PostForm))
	for name := range r.PostForm {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "renumber" {
			continue
		}
		for _, v := range r.PostForm[name] {
			d.Fields = append(d.Fields, param{name, v})
		}
	}
	d.Fields = append(d.Fields, param{"renumber", "1"})
	return d
}

// addRecipe copies the ticked tasks into the book, from the book's page.
func (s *Server) addRecipe(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	var ids []int64
	for _, v := range r.PostForm["task"] {
		if id, _ := strconv.ParseInt(v, 10, 64); id > 0 {
			ids = append(ids, id)
		}
	}
	s.bookAct(w, r, "added", nil, func(u store.User, b store.Book) error {
		_, err := s.cfg.Tasks.AddTasks(u, b.ID, ids, r.PostFormValue("renumber") == "1")
		return err
	})
}

// addTaskToBook copies the {id} task into the chosen book, from the
// task's page, and returns there.
func (s *Server) addTaskToBook(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadTask(w, r)
	if !ok {
		return
	}
	bookID, _ := strconv.ParseInt(r.PostFormValue("book"), 10, 64)
	_, err := s.cfg.Tasks.AddTasks(currentUser(r), bookID, []int64{t.ID}, r.PostFormValue("renumber") == "1")
	var inv *tasks.InvalidError
	var clash *tasks.TitlesTakenError
	switch {
	case err == nil:
		redirect(w, r, fmt.Sprintf("/tasks/%d", t.ID), "added")
	case errors.As(err, &clash):
		s.renderTask(w, withDialog(r, renumberDialog(r, clash, fmt.Sprintf("/tasks/%d", t.ID))), http.StatusConflict, t, "")
	case errors.As(err, &inv):
		s.taskProblem(w, r, t.ID, http.StatusConflict, inv.Msg)
	case errors.Is(err, store.ErrNotFound):
		s.taskProblem(w, r, t.ID, http.StatusBadRequest, "choose one of your task lists")
	case errors.Is(err, tasks.ErrBookForbidden):
		s.taskProblem(w, r, t.ID, http.StatusForbidden, err.Error())
	default:
		s.serverError(w, err)
	}
}

// removeTaskFromBook takes the {id} task out of the chosen book, from
// the task's page, and returns there.
func (s *Server) removeTaskFromBook(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadTask(w, r)
	if !ok {
		return
	}
	bookID, _ := strconv.ParseInt(r.PostFormValue("book"), 10, 64)
	err := s.cfg.Tasks.RemoveTaskFromBook(currentUser(r), bookID, t.ID)
	switch {
	case err == nil:
		redirect(w, r, fmt.Sprintf("/tasks/%d", t.ID), "unbooked")
	case errors.Is(err, store.ErrNotFound):
		s.taskProblem(w, r, t.ID, http.StatusNotFound, "that task list doesn't hold this task")
	case errors.Is(err, tasks.ErrBookForbidden):
		s.taskProblem(w, r, t.ID, http.StatusForbidden, err.Error())
	default:
		s.serverError(w, err)
	}
}

// recipeID reads the {rid} path value.
func recipeID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	return id
}

func (s *Server) removeRecipe(w http.ResponseWriter, r *http.Request) {
	s.bookAct(w, r, "removed", nil, func(u store.User, b store.Book) error {
		return s.cfg.Tasks.RemoveRecipe(u, b.ID, recipeID(r))
	})
}

// onMsg is the message for turning tasks on or off.
func onMsg(on bool) string {
	if on {
		return "turnedon"
	}
	return "turnedoff"
}

func (s *Server) recipeOn(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("on") == "1"
	s.bookAct(w, r, onMsg(on), nil, func(u store.User, b store.Book) error {
		return s.cfg.Tasks.SetRecipeOn(u, b.ID, recipeID(r), on, readPause(r))
	})
}

func (s *Server) bookOn(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("on") == "1"
	s.bookAct(w, r, onMsg(on), nil, func(u store.User, b store.Book) error {
		_, err := s.cfg.Tasks.SetBookOn(u, b.ID, on, readPause(r))
		return err
	})
}

func (s *Server) importBook(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadBook(w, r)
	if !ok {
		return
	}
	id, err := s.cfg.Tasks.ImportBook(currentUser(r), b.ID)
	var inv *tasks.InvalidError
	switch {
	case err == nil:
		redirect(w, r, fmt.Sprintf("/books/%d", id), "imported")
	case errors.As(err, &inv):
		s.renderBook(w, r, http.StatusConflict, b, nil, "Couldn't import it: "+inv.Msg+".")
	default:
		s.serverError(w, err)
	}
}

// fileNameUnsafe is what a download's file name drops.
var fileNameUnsafe = regexp.MustCompile(`[^A-Za-z0-9]+`)

// bookFileName is the download name of an exported book: "pool-care.timewheel.json".
func bookFileName(name string) string {
	base := strings.Trim(strings.ToLower(fileNameUnsafe.ReplaceAllString(name, "-")), "-")
	if base == "" {
		base = "task-list"
	}
	return base + ".timewheel.json"
}

func (s *Server) exportBook(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadBook(w, r)
	if !ok {
		return
	}
	f, err := s.cfg.Tasks.ExportBook(currentUser(r), b.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	body, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		s.serverError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+bookFileName(b.Name)+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(append(body, '\n'))
}

// sortedKeys returns v's names in order.
func sortedKeys(v url.Values) []string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
