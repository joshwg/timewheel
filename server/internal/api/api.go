// Package api is the JSON API the phone app uses, under /api/v1. The app
// logs in once with a username and password and gets a device token, which
// it sends as "Authorization: Bearer <token>" from then on; the token lasts
// until the user signs the phone out, changes their password, or doesn't
// open the app for config.DeviceIdleExpiry. Errors are {"error": "..."}
// with a fitting status.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"timewheel/internal/apk"
	"timewheel/internal/auth"
	"timewheel/internal/config"
	"timewheel/internal/store"
	"timewheel/internal/tasks"
)

// API serves the app's endpoints.
type API struct {
	Store   *store.Store
	Auth    *auth.Service
	Tasks   *tasks.Service
	Version string
	// App is the Android app to offer; nil for none.
	App *apk.Offer
	// ClientIP finds the address a request came from (behind the proxy).
	ClientIP func(*http.Request) string
	Log      *log.Logger
}

// Register adds the API's routes to mux.
func (a *API) Register(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/health", a.health)
	m.HandleFunc("POST /api/v1/login", a.login)
	m.HandleFunc("POST /api/v1/logout", a.device(a.logout))
	m.HandleFunc("GET /api/v1/me", a.device(a.me))
	m.HandleFunc("PUT /api/v1/me", a.device(a.updateMe))
	m.HandleFunc("PUT /api/v1/push-token", a.device(a.pushToken))
	m.HandleFunc("POST /api/v1/test-notification", a.device(a.testNotification))
	m.HandleFunc("GET /api/v1/tasks", a.device(a.listTasks))
	m.HandleFunc("POST /api/v1/tasks", a.device(a.createTask))
	m.HandleFunc("GET /api/v1/tasks/{id}", a.device(a.getTask))
	m.HandleFunc("PUT /api/v1/tasks/{id}", a.device(a.updateTask))
	m.HandleFunc("DELETE /api/v1/tasks/{id}", a.device(a.deleteTask))
	m.HandleFunc("POST /api/v1/tasks/{id}/complete", a.device(a.completeTask))
	m.HandleFunc("POST /api/v1/tasks/{id}/skip", a.device(a.skipTask))
	m.HandleFunc("POST /api/v1/tasks/{id}/undo", a.device(a.undoTask))
	m.HandleFunc("POST /api/v1/tasks/{id}/postpone", a.device(a.postponeTask))
	m.HandleFunc("POST /api/v1/tasks/{id}/pause", a.device(a.pauseTask))
	m.HandleFunc("GET /api/v1/activity", a.device(a.activity))
	m.HandleFunc("GET /api/v1/books", a.device(a.listBooks))
	m.HandleFunc("POST /api/v1/books", a.device(a.createBook))
	m.HandleFunc("POST /api/v1/books/import", a.device(a.importFile))
	m.HandleFunc("GET /api/v1/books/{id}", a.device(a.getBook))
	m.HandleFunc("PUT /api/v1/books/{id}", a.device(a.updateBook))
	m.HandleFunc("DELETE /api/v1/books/{id}", a.device(a.deleteBook))
	m.HandleFunc("GET /api/v1/books/{id}/export", a.device(a.exportBook))
	m.HandleFunc("POST /api/v1/books/{id}/import", a.device(a.importBook))
	m.HandleFunc("POST /api/v1/books/{id}/on", a.device(a.bookOn))
	m.HandleFunc("POST /api/v1/books/{id}/recipes", a.device(a.addRecipe))
	m.HandleFunc("DELETE /api/v1/books/{id}/recipes/{rid}", a.device(a.removeRecipe))
	m.HandleFunc("POST /api/v1/books/{id}/recipes/{rid}/on", a.device(a.recipeOn))
}

// ---- plumbing ----

type ctxKey struct{}

type caller struct {
	Device store.Device
	User   store.User
}

func from(r *http.Request) caller {
	c, _ := r.Context().Value(ctxKey{}).(caller)
	return c
}

// device wraps a handler for requests with a valid device token.
func (a *API) device(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			writeError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		d, u, err := a.Auth.AuthenticateDevice(strings.TrimSpace(token))
		if errors.Is(err, auth.ErrNoSession) {
			writeError(w, http.StatusUnauthorized, "this phone is signed out; log in again")
			return
		} else if errors.Is(err, auth.ErrDeviceOff) {
			// Signing out still works, so the phone can be handed on.
			if r.URL.Path == "/api/v1/logout" {
				next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, caller{d, u})))
				return
			}
			writeError(w, http.StatusForbidden, upperFirst(err.Error())+".")
			return
		} else if err != nil {
			a.serverError(w, err)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, caller{d, u})))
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

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (a *API) serverError(w http.ResponseWriter, err error) {
	a.Log.Printf("api error: %v", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

// read decodes a JSON body into v, answering 400 when it can't.
func read(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "bad JSON: "+err.Error())
		return false
	}
	return true
}

// taskError answers for an error from the tasks service.
func (a *API) taskError(w http.ResponseWriter, err error) {
	var inv *tasks.InvalidError
	switch {
	case errors.As(err, &inv):
		writeError(w, http.StatusUnprocessableEntity, inv.Msg)
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "no such task")
	case errors.Is(err, tasks.ErrForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, tasks.ErrNothingDue), errors.Is(err, tasks.ErrCantUndo), errors.Is(err, tasks.ErrMovedOn), errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	default:
		a.serverError(w, err)
	}
}

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id
}

// ---- JSON shapes ----

// UserJSON is a user as the app sees them.
type UserJSON struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Phone       string `json:"phone"`
	Timezone    string `json:"timezone"`
	NotifyPush  bool   `json:"notify_push"`
	NotifyEmail bool   `json:"notify_email"`
	Clock24     bool   `json:"clock24"`
	IsAdmin     bool   `json:"is_admin"`
}

func userJSON(u store.User) UserJSON {
	return UserJSON{ID: u.ID, Username: u.Username, Name: u.Name(), DisplayName: u.DisplayName, Email: u.Email,
		Phone: u.Phone, Timezone: u.Timezone, NotifyPush: u.NotifyPush, NotifyEmail: u.NotifyEmail, Clock24: u.Clock24, IsAdmin: u.IsAdmin}
}

// MemberJSON is a family member.
type MemberJSON struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// FamilyJSON is the caller's family.
type FamilyJSON struct {
	ID      int64        `json:"id"`
	Name    string       `json:"name"`
	Members []MemberJSON `json:"members"`
}

// TaskJSON is a task as the app sees it. Times are RFC 3339; Input is
// what the edit form starts from.
type TaskJSON struct {
	ID       int64      `json:"id"`
	Title    string     `json:"title"`
	Notes    string     `json:"notes"`
	Schedule string     `json:"schedule"`
	Status   string     `json:"status"`
	DueAt    *time.Time `json:"due_at"`
	// Horizon is how far off DueAt is, for colour coding (tasks.Horizon).
	Horizon    string     `json:"horizon"`
	NotifiedAt *time.Time `json:"notified_at"`
	// PausedUntil is when a paused task resumes on its own (null: when
	// someone resumes it, or not paused).
	PausedUntil   *time.Time `json:"paused_until"`
	RemindersSent int        `json:"reminders_sent"`
	Timezone      string     `json:"timezone"`
	Shared        bool       `json:"shared"`
	FamilyName    string     `json:"family_name"`
	AssigneeID    *int64     `json:"assignee_id"`
	AssigneeName  string     `json:"assignee_name"`
	OwnerID       int64      `json:"owner_id"`
	OwnerName     string     `json:"owner_name"`
	CanDelete     bool       `json:"can_delete"`
	// CanPostpone: the current occurrence can be put off until tomorrow.
	CanPostpone bool      `json:"can_postpone"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"` // any change, done or skipped included
	// Books are the recipe books u can see that hold the task.
	Books []TaskBookJSON `json:"books"`
	Input tasks.Input    `json:"input"`
	// DoneToday: someone marked it done since midnight in the user's time
	// zone (set by the task list only).
	DoneToday bool `json:"done_today,omitempty"`
	// CanUndo: today's done or skipped can still be taken back (POST
	// .../undo; set by the task list only).
	CanUndo bool `json:"can_undo,omitempty"`
}

// TaskBookJSON is a recipe book holding a task; RecipeID is its copy
// there (to take it out with DELETE /api/v1/books/{id}/recipes/{rid}).
type TaskBookJSON struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	RecipeID int64  `json:"recipe_id"`
	CanEdit  bool   `json:"can_edit"`
}

func taskJSON(u store.User, t store.Task, now time.Time, links []store.BookLink) TaskJSON {
	books := make([]TaskBookJSON, 0, len(links))
	for _, l := range links {
		books = append(books, TaskBookJSON{ID: l.Book.ID, Name: l.Book.Name, RecipeID: l.RecipeID, CanEdit: tasks.CanEditBook(u, l.Book)})
	}
	_, postpone := tasks.PostponeTo(t, now)
	return TaskJSON{ID: t.ID, Title: t.Title, Notes: t.Notes, Schedule: t.Rule.Describe(u.Clock24), Status: tasks.Status(t, now),
		DueAt: t.State.DueAt, Horizon: tasks.Horizon(t, now), NotifiedAt: t.State.NotifiedAt, PausedUntil: t.State.PausedUntil, RemindersSent: t.State.RemindersSent, Timezone: t.Timezone,
		Shared: t.FamilyID != nil, FamilyName: t.FamilyName, AssigneeID: t.AssigneeID, AssigneeName: t.AssigneeName,
		OwnerID: t.OwnerID, OwnerName: t.OwnerName, CanDelete: tasks.CanDelete(u, t), CanPostpone: postpone, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt, Books: books, Input: tasks.InputFor(t)}
}

// EventJSON is one line of a task's history.
type EventJSON struct {
	Kind     string     `json:"kind"`
	UserName string     `json:"user_name"`
	DueAt    *time.Time `json:"due_at"`
	Note     string     `json:"note"`
	At       time.Time  `json:"at"`
}

// ---- handlers ----

func (a *API) health(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.Ping(); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "app": "timewheel", "version": a.Version})
}

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		DeviceName string `json:"device_name"`
		Platform   string `json:"platform"`
	}
	if !read(w, r, &in) {
		return
	}
	ip := a.ClientIP(r)
	u, err := a.Auth.CheckPassword(in.Username, in.Password, ip)
	if err != nil {
		var th *auth.ThrottledError
		switch {
		case errors.As(err, &th):
			w.Header().Set("Retry-After", strconv.Itoa(th.Seconds()))
			writeError(w, http.StatusTooManyRequests, err.Error())
		case errors.Is(err, auth.ErrBadCredentials):
			a.Log.Printf("app login failed: %q from %s", in.Username, ip)
			writeError(w, http.StatusUnauthorized, err.Error())
		default:
			a.serverError(w, err)
		}
		return
	}
	token, _, err := a.Auth.RegisterDevice(u.ID, in.DeviceName, in.Platform)
	if err != nil {
		a.serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "user": userJSON(u)})
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	c := from(r)
	if err := a.Store.DeleteDevice(c.Device.ID, c.User.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		a.serverError(w, err)
		return
	}
	a.Tasks.LogDevice(c.User, c.User.ID, c.Device, "signed out")
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) meJSON(u store.User) (map[string]any, error) {
	out := map[string]any{"user": userJSON(u), "family": nil, "server_version": a.Version, "android_app": nil}
	if f, ok := a.App.Latest(); ok { // served at apk.Path
		out["android_app"] = map[string]any{"version": f.Version, "size": f.Size}
	}
	if u.FamilyID != nil {
		members, err := a.Store.FamilyMembers(*u.FamilyID)
		if err != nil {
			return nil, err
		}
		f := FamilyJSON{ID: *u.FamilyID, Name: u.FamilyName, Members: []MemberJSON{}}
		for _, m := range members {
			f.Members = append(f.Members, MemberJSON{ID: m.ID, Name: m.Name()})
		}
		out["family"] = f
	}
	return out, nil
}

func (a *API) me(w http.ResponseWriter, r *http.Request) {
	out, err := a.meJSON(from(r).User)
	if err != nil {
		a.serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) updateMe(w http.ResponseWriter, r *http.Request) {
	u := from(r).User
	in := store.Profile{DisplayName: u.DisplayName, Email: u.Email, Phone: u.Phone, Timezone: u.Timezone,
		NotifyPush: u.NotifyPush, NotifyEmail: u.NotifyEmail, Clock24: u.Clock24}
	// Only the fields sent change.
	var patch struct {
		DisplayName *string `json:"display_name"`
		Email       *string `json:"email"`
		Phone       *string `json:"phone"`
		Timezone    *string `json:"timezone"`
		NotifyPush  *bool   `json:"notify_push"`
		NotifyEmail *bool   `json:"notify_email"`
		Clock24     *bool   `json:"clock24"`
	}
	if !read(w, r, &patch) {
		return
	}
	set := func(dst *string, src *string) {
		if src != nil {
			*dst = strings.TrimSpace(*src)
		}
	}
	set(&in.DisplayName, patch.DisplayName)
	set(&in.Email, patch.Email)
	set(&in.Phone, patch.Phone)
	set(&in.Timezone, patch.Timezone)
	if patch.NotifyPush != nil {
		in.NotifyPush = *patch.NotifyPush
	}
	if patch.NotifyEmail != nil {
		in.NotifyEmail = *patch.NotifyEmail
	}
	if patch.Clock24 != nil {
		in.Clock24 = *patch.Clock24
	}
	if err := auth.ValidateProfile(in); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := a.Store.UpdateProfile(u.ID, in); err != nil {
		a.serverError(w, err)
		return
	}
	u, err := a.Store.User(u.ID)
	if err != nil {
		a.serverError(w, err)
		return
	}
	out, err := a.meJSON(u)
	if err != nil {
		a.serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) pushToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PushToken string `json:"push_token"`
	}
	if !read(w, r, &in) {
		return
	}
	t := strings.TrimSpace(in.PushToken)
	if t != "" && (len(t) > 200 || !(strings.HasPrefix(t, "ExponentPushToken[") || strings.HasPrefix(t, "ExpoPushToken[")) || !strings.HasSuffix(t, "]")) {
		writeError(w, http.StatusUnprocessableEntity, "that isn't an Expo push token")
		return
	}
	if err := a.Store.SetPushToken(from(r).Device.ID, t); err != nil {
		a.serverError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) testNotification(w http.ResponseWriter, r *http.Request) {
	res, err := a.Tasks.SendTest(r.Context(), from(r).User)
	if err != nil {
		var inv *tasks.InvalidError
		if errors.As(err, &inv) {
			writeError(w, http.StatusTooManyRequests, inv.Msg)
			return
		}
		a.serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"result": res})
}

func (a *API) listTasks(w http.ResponseWriter, r *http.Request) {
	u := from(r).User
	list, err := a.Store.VisibleTasks(u)
	if err != nil {
		a.serverError(w, err)
		return
	}
	ids := make([]int64, len(list))
	for i, t := range list {
		ids[i] = t.ID
	}
	links, err := a.Tasks.BooksOf(u, ids)
	if err != nil {
		a.serverError(w, err)
		return
	}
	done, err := a.Tasks.DoneToday(u)
	if err != nil {
		a.serverError(w, err)
		return
	}
	var doneIDs []int64
	for id := range done {
		doneIDs = append(doneIDs, id)
	}
	undo, err := a.Tasks.Undoable(u, doneIDs)
	if err != nil {
		a.serverError(w, err)
		return
	}
	now := time.Now()
	out := make([]TaskJSON, 0, len(list))
	for _, t := range list {
		j := taskJSON(u, t, now, links[t.ID])
		j.DoneToday = done[t.ID]
		_, j.CanUndo = undo[t.ID]
		out = append(out, j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": out})
}

// writeTask answers with one task and its recent history.
func (a *API) writeTask(w http.ResponseWriter, u store.User, id int64, status int) {
	t, err := a.Tasks.Get(u, id)
	if err != nil {
		a.taskError(w, err)
		return
	}
	events, err := a.Store.Events(id, config.TaskHistoryShown)
	if err != nil {
		a.serverError(w, err)
		return
	}
	evs := make([]EventJSON, 0, len(events))
	for _, e := range events {
		evs = append(evs, EventJSON{Kind: e.Kind, UserName: e.UserName, DueAt: e.DueAt, Note: e.Note, At: e.At})
	}
	links, err := a.Tasks.BooksOf(u, []int64{id})
	if err != nil {
		a.serverError(w, err)
		return
	}
	writeJSON(w, status, map[string]any{"task": taskJSON(u, t, time.Now(), links[id]), "events": evs})
}

func (a *API) getTask(w http.ResponseWriter, r *http.Request) {
	a.writeTask(w, from(r).User, pathID(r), http.StatusOK)
}

func (a *API) createTask(w http.ResponseWriter, r *http.Request) {
	var in tasks.Input
	if !read(w, r, &in) {
		return
	}
	u := from(r).User
	id, err := a.Tasks.Create(u, in)
	if err != nil {
		a.taskError(w, err)
		return
	}
	a.writeTask(w, u, id, http.StatusCreated)
}

func (a *API) updateTask(w http.ResponseWriter, r *http.Request) {
	var in tasks.Input
	if !read(w, r, &in) {
		return
	}
	u := from(r).User
	if err := a.Tasks.Update(u, pathID(r), in); err != nil {
		a.taskError(w, err)
		return
	}
	a.writeTask(w, u, pathID(r), http.StatusOK)
}

func (a *API) deleteTask(w http.ResponseWriter, r *http.Request) {
	if err := a.Tasks.Delete(from(r).User, pathID(r)); err != nil {
		a.taskError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) completeTask(w http.ResponseWriter, r *http.Request) {
	a.finish(w, r, store.EventCompleted, a.Tasks.Complete)
}

func (a *API) skipTask(w http.ResponseWriter, r *http.Request) {
	a.finish(w, r, store.EventSkipped, a.Tasks.Skip)
}

// undoTask takes back today's done or skipped (tasks.Service.Undo).
func (a *API) undoTask(w http.ResponseWriter, r *http.Request) {
	u := from(r).User
	if err := a.Tasks.Undo(u, pathID(r)); err != nil {
		a.taskError(w, err)
		return
	}
	a.writeTask(w, u, pathID(r), http.StatusOK)
}

func (a *API) postponeTask(w http.ResponseWriter, r *http.Request) {
	a.finish(w, r, store.EventPostponed, a.Tasks.Postpone)
}

// finish answers a task's current occurrence with fn; or, when the request
// says which occurrence it means (due_at, from a notification), that one
// only, as kind.
func (a *API) finish(w http.ResponseWriter, r *http.Request, kind string, fn func(store.User, int64, string) error) {
	var in struct {
		Note  string     `json:"note"`
		DueAt *time.Time `json:"due_at"`
	}
	if r.ContentLength != 0 && !read(w, r, &in) {
		return
	}
	u := from(r).User
	if in.DueAt != nil {
		fn = func(u store.User, id int64, note string) error { return a.Tasks.Answer(u, id, kind, note, *in.DueAt) }
	}
	if err := fn(u, pathID(r), in.Note); err != nil {
		a.taskError(w, err)
		return
	}
	a.writeTask(w, u, pathID(r), http.StatusOK)
}

func (a *API) pauseTask(w http.ResponseWriter, r *http.Request) {
	// for and until (tasks.PauseFor) say how long a pause lasts; without
	// them, until it's resumed.
	var in struct {
		Paused bool `json:"paused"`
		tasks.PauseFor
	}
	if !read(w, r, &in) {
		return
	}
	u := from(r).User
	if err := a.Tasks.SetPaused(u, pathID(r), in.Paused, in.PauseFor); err != nil {
		a.taskError(w, err)
		return
	}
	a.writeTask(w, u, pathID(r), http.StatusOK)
}
