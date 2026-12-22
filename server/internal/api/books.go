package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"timewheel/internal/config"
	"timewheel/internal/store"
	"timewheel/internal/tasks"
)

// BookJSON is a recipe book as the app sees it, with its recipes.
type BookJSON struct {
	ID          int64        `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Public      bool         `json:"public"`
	OwnerName   string       `json:"owner_name"`
	FamilyName  string       `json:"family_name"`
	RecipeCount int          `json:"recipe_count"`
	CanEdit     bool         `json:"can_edit"`
	CanDelete   bool         `json:"can_delete"`
	CanImport   bool         `json:"can_import"`
	Recipes     []RecipeJSON `json:"recipes"`
}

// RecipeJSON is one recipe in a book. State is "on", "paused",
// "finished" or "none" for those who can change the book, "" otherwise;
// TaskID is set only when the caller can see that task.
type RecipeJSON struct {
	ID       int64  `json:"id"`
	Title    string `json:"title"`
	Notes    string `json:"notes"`
	Schedule string `json:"schedule"`
	State    string `json:"state"`
	TaskID   *int64 `json:"task_id"`
	// PausedUntil: when its paused task resumes on its own (state
	// "paused"; null: when someone resumes it).
	PausedUntil *time.Time `json:"paused_until,omitempty"`
}

func (a *API) bookJSON(u store.User, b store.Book) (BookJSON, error) {
	rs, err := a.Store.Recipes(b.ID)
	if err != nil {
		return BookJSON{}, err
	}
	out := BookJSON{ID: b.ID, Name: b.Name, Description: b.Description, Public: b.Public, OwnerName: b.OwnerName,
		FamilyName: b.FamilyName, RecipeCount: b.RecipeCount, CanEdit: tasks.CanEditBook(u, b),
		CanDelete: tasks.CanDeleteBook(u, b), CanImport: tasks.CanImportBook(u, b), Recipes: []RecipeJSON{}}
	for _, r := range rs {
		j := RecipeJSON{ID: r.ID, Title: r.Title, Notes: r.Notes, Schedule: tasks.DescribeRecipe(r, u.Clock24)}
		if out.CanEdit {
			j.State = tasks.RecipeState(u, r)
			if j.State != "none" {
				j.TaskID = r.TaskID
			}
			if j.State == "paused" {
				j.PausedUntil = r.TaskPausedUntil
			}
		}
		out.Recipes = append(out.Recipes, j)
	}
	return out, nil
}

// bookError answers for an error from the recipe book service.
func (a *API) bookError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "no such task list or task")
	case errors.Is(err, tasks.ErrBookForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	default:
		a.taskError(w, err)
	}
}

// writeBook answers with one book.
func (a *API) writeBook(w http.ResponseWriter, u store.User, id int64, status int) {
	b, err := a.Tasks.GetBook(u, id)
	if err != nil {
		a.bookError(w, err)
		return
	}
	j, err := a.bookJSON(u, b)
	if err != nil {
		a.serverError(w, err)
		return
	}
	writeJSON(w, status, map[string]any{"book": j})
}

func (a *API) listBooks(w http.ResponseWriter, r *http.Request) {
	u := from(r).User
	mine, public, err := a.Tasks.Books(u, r.URL.Query().Get("q"))
	if err != nil {
		a.serverError(w, err)
		return
	}
	conv := func(list []store.Book) ([]BookJSON, error) {
		out := make([]BookJSON, 0, len(list))
		for _, b := range list {
			j, err := a.bookJSON(u, b)
			if err != nil {
				return nil, err
			}
			out = append(out, j)
		}
		return out, nil
	}
	m, err := conv(mine)
	if err != nil {
		a.serverError(w, err)
		return
	}
	p, err := conv(public)
	if err != nil {
		a.serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mine": m, "public": p})
}

func (a *API) getBook(w http.ResponseWriter, r *http.Request) {
	a.writeBook(w, from(r).User, pathID(r), http.StatusOK)
}

func (a *API) createBook(w http.ResponseWriter, r *http.Request) {
	var in tasks.BookInput
	if !read(w, r, &in) {
		return
	}
	u := from(r).User
	id, err := a.Tasks.CreateBook(u, in)
	if err != nil {
		a.bookError(w, err)
		return
	}
	a.writeBook(w, u, id, http.StatusCreated)
}

func (a *API) updateBook(w http.ResponseWriter, r *http.Request) {
	var in tasks.BookInput
	if !read(w, r, &in) {
		return
	}
	u := from(r).User
	if err := a.Tasks.UpdateBook(u, pathID(r), in); err != nil {
		a.bookError(w, err)
		return
	}
	a.writeBook(w, u, pathID(r), http.StatusOK)
}

func (a *API) deleteBook(w http.ResponseWriter, r *http.Request) {
	if err := a.Tasks.DeleteBook(from(r).User, pathID(r)); err != nil {
		a.bookError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// RenamedJSON is a task whose title the book already holds for another
// task, and the title its copy would get.
type RenamedJSON struct {
	TaskID int64  `json:"task_id"`
	Title  string `json:"title"`
	AsNew  string `json:"as_new"`
}

// addRecipe adds a task (task_id) or several (task_ids) to a book. When
// the book already holds one's title for another task it answers 409
// with "renamed", the numbered titles their copies would get; sent again
// with renumber set, it adds them so.
func (a *API) addRecipe(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TaskID   int64   `json:"task_id"`
		TaskIDs  []int64 `json:"task_ids"`
		Renumber bool    `json:"renumber"`
	}
	if !read(w, r, &in) {
		return
	}
	if in.TaskID != 0 {
		in.TaskIDs = append(in.TaskIDs, in.TaskID)
	}
	u := from(r).User
	_, err := a.Tasks.AddTasks(u, pathID(r), in.TaskIDs, in.Renumber)
	var clash *tasks.TitlesTakenError
	if errors.As(err, &clash) {
		renamed := make([]RenamedJSON, len(clash.Renamed))
		for i, x := range clash.Renamed {
			renamed[i] = RenamedJSON{TaskID: x.TaskID, Title: x.Title, AsNew: x.AsNew}
		}
		writeJSON(w, http.StatusConflict, map[string]any{"error": upperFirst(clash.Error()), "renamed": renamed})
		return
	}
	if err != nil {
		a.bookError(w, err)
		return
	}
	a.writeBook(w, u, pathID(r), http.StatusOK)
}

func recipeID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	return id
}

func (a *API) removeRecipe(w http.ResponseWriter, r *http.Request) {
	u := from(r).User
	if err := a.Tasks.RemoveRecipe(u, pathID(r), recipeID(r)); err != nil {
		a.bookError(w, err)
		return
	}
	a.writeBook(w, u, pathID(r), http.StatusOK)
}

func (a *API) recipeOn(w http.ResponseWriter, r *http.Request) {
	var in struct {
		On             bool `json:"on"`
		tasks.PauseFor      // how long turning it off pauses it
	}
	if !read(w, r, &in) {
		return
	}
	u := from(r).User
	if err := a.Tasks.SetRecipeOn(u, pathID(r), recipeID(r), in.On, in.PauseFor); err != nil {
		a.bookError(w, err)
		return
	}
	a.writeBook(w, u, pathID(r), http.StatusOK)
}

func (a *API) bookOn(w http.ResponseWriter, r *http.Request) {
	var in struct {
		On             bool `json:"on"`
		tasks.PauseFor      // how long turning them off pauses them
	}
	if !read(w, r, &in) {
		return
	}
	u := from(r).User
	if _, err := a.Tasks.SetBookOn(u, pathID(r), in.On, in.PauseFor); err != nil {
		a.bookError(w, err)
		return
	}
	a.writeBook(w, u, pathID(r), http.StatusOK)
}

func (a *API) importBook(w http.ResponseWriter, r *http.Request) {
	u := from(r).User
	id, err := a.Tasks.ImportBook(u, pathID(r))
	if err != nil {
		a.bookError(w, err)
		return
	}
	a.writeBook(w, u, id, http.StatusCreated)
}

// importFile takes an exported book as the request body.
func (a *API) importFile(w http.ResponseWriter, r *http.Request) {
	var f tasks.BookFile
	if err := json.NewDecoder(io.LimitReader(r.Body, config.BookFileMaxBytes)).Decode(&f); err != nil {
		writeError(w, http.StatusBadRequest, "that isn't a Timewheel task list")
		return
	}
	u := from(r).User
	id, err := a.Tasks.ImportFile(u, f)
	if err != nil {
		a.bookError(w, err)
		return
	}
	a.writeBook(w, u, id, http.StatusCreated)
}

func (a *API) exportBook(w http.ResponseWriter, r *http.Request) {
	u := from(r).User
	f, err := a.Tasks.ExportBook(u, pathID(r))
	if err != nil {
		a.bookError(w, err)
		return
	}
	name := strings.Trim(strings.ToLower(strings.Join(strings.FieldsFunc(f.Name, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9')
	}), "-")), "-")
	if name == "" {
		name = "task-list"
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.timewheel.json"`)
	writeJSON(w, http.StatusOK, f)
}

// ActivityJSON is one activity log entry, in words. TaskID or BookID is
// set when the entry is about a task or book that still exists.
type ActivityJSON struct {
	ID     int64     `json:"id"`
	At     time.Time `json:"at"`
	Who    string    `json:"who"`
	What   string    `json:"what"`
	Detail string    `json:"detail"`
	TaskID *int64    `json:"task_id"`
	BookID *int64    `json:"book_id"`
	// CanUndo: this is a done or skipped of task TaskID that can still be
	// taken back (POST /api/v1/tasks/{id}/undo).
	CanUndo bool `json:"can_undo,omitempty"`
}

// activity lists the caller's family log: ?type= (tasks.ActivityTypes),
// ?before= an id for older entries, ?today=1 for today's only, ?q= a search
// of names, details and who did it.
func (a *API) activity(w http.ResponseWriter, r *http.Request) {
	in := r.URL.Query()
	before, _ := strconv.ParseInt(in.Get("before"), 10, 64)
	list, more, err := a.Tasks.Activity(from(r).User, tasks.ActivityQuery{Type: in.Get("type"), Before: before,
		Today: in.Get("today") == "1", Search: in.Get("q")})
	if err != nil {
		a.serverError(w, err)
		return
	}
	undo, err := a.Tasks.UndoableEntries(from(r).User, list)
	if err != nil {
		a.serverError(w, err)
		return
	}
	out := make([]ActivityJSON, 0, len(list))
	for _, e := range list {
		l := tasks.DescribeActivity(from(r).User, e)
		j := ActivityJSON{ID: e.ID, At: e.At, Who: l.Who, What: l.What, Detail: l.Detail, CanUndo: undo[e.ID]}
		if e.Exists {
			id := e.SubjectID
			if e.SubjectType == store.SubjectTask {
				j.TaskID = &id
			} else if e.SubjectType == store.SubjectBook {
				j.BookID = &id
			}
		}
		out = append(out, j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out, "more": more})
}
