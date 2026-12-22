// Package web is the website: the login page, the task pages every user
// has, their account page, and the administrators' user and family pages.
// Pages are server-rendered Go templates; templates and static files are
// embedded in the binary, so nothing on disk is served. Every response
// carries strict security headers, and every form post must come from this
// site's own pages. The app's JSON API (package api) is mounted on the same
// mux.
package web

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"timewheel/internal/apk"
	"timewheel/internal/auth"
	"timewheel/internal/config"
	"timewheel/internal/live"
	"timewheel/internal/schedule"
	"timewheel/internal/store"
	"timewheel/internal/tasks"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Config is what the website needs.
type Config struct {
	Store *store.Store
	Auth  *auth.Service
	Tasks *tasks.Service
	// Live tells open pages when to refresh themselves (GET /events); nil
	// turns that off.
	Live *live.Hub
	// DefaultTimezone is a new user's time zone.
	DefaultTimezone string
	// InsecureCookies drops the Secure flag from the session cookie, for
	// plain-HTTP development. Never in production.
	InsecureCookies bool
	// App is the Android app to offer; nil for none.
	App     *apk.Offer
	Version string
	Log     *log.Logger
}

// Server serves the website.
type Server struct {
	cfg     Config
	pages   [2]map[string]*template.Template // by clock: AM/PM, then 24-hour
	Mux     *http.ServeMux
	started time.Time
}

// pageNames are the templates rendered inside layout.html.
var pageNames = []string{"login", "home", "task", "task_form", "account", "users", "user", "families", "privacy", "health", "books", "book", "activity", "email_link"}

// New builds the website's routes and templates.
func New(cfg Config) (*Server, error) {
	if cfg.Log == nil {
		cfg.Log = log.Default()
	}
	s := &Server{cfg: cfg, Mux: http.NewServeMux(), started: time.Now()}
	for i, h24 := range []bool{false, true} {
		s.pages[i] = map[string]*template.Template{}
		for _, name := range pageNames {
			t, err := template.New("").Funcs(funcs).Funcs(clockFuncs(h24)).
				ParseFS(templateFS, "templates/layout.html", "templates/partials.html", "templates/"+name+".html")
			if err != nil {
				return nil, err
			}
			s.pages[i][name] = t
		}
	}
	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}

	m := s.Mux
	m.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServerFS(static))))
	if _, err := fingerprints(); err != nil {
		return nil, err
	}
	m.HandleFunc("GET /healthz", s.health)
	m.HandleFunc("GET /health", s.healthPage)
	m.HandleFunc("GET /login", s.loginPage)
	m.HandleFunc("POST /login", s.login)
	m.HandleFunc("POST /logout", s.logout)
	m.HandleFunc("GET /privacy", s.privacyPage)
	m.HandleFunc("GET "+apk.Path, s.androidApp)
	m.HandleFunc("GET /email/{token}", s.emailLinkPage)
	m.HandleFunc("POST /email/{token}", s.answerEmailLink)

	m.HandleFunc("GET /{$}", s.user(s.home))
	m.HandleFunc("GET /tasks/new", s.user(s.newTaskPage))
	m.HandleFunc("POST /tasks", s.user(s.createTask))
	m.HandleFunc("GET /tasks/{id}", s.user(s.taskPage))
	m.HandleFunc("GET /tasks/{id}/edit", s.user(s.editTaskPage))
	m.HandleFunc("POST /tasks/{id}", s.user(s.updateTask))
	m.HandleFunc("POST /tasks/{id}/complete", s.user(s.completeTask))
	m.HandleFunc("POST /tasks/{id}/skip", s.user(s.skipTask))
	m.HandleFunc("POST /tasks/{id}/undo", s.user(s.undoTask))
	m.HandleFunc("POST /tasks/{id}/postpone", s.user(s.postponeTask))
	m.HandleFunc("POST /tasks/{id}/pause", s.user(s.pauseTask))
	m.HandleFunc("POST /tasks/{id}/delete", s.user(s.deleteTask))
	m.HandleFunc("POST /tasks/{id}/book", s.user(s.addTaskToBook))
	m.HandleFunc("POST /tasks/{id}/book/remove", s.user(s.removeTaskFromBook))

	m.HandleFunc("GET /books", s.user(s.booksPage))
	m.HandleFunc("POST /books", s.user(s.createBook))
	m.HandleFunc("POST /books/import", s.user(s.importFile))
	m.HandleFunc("GET /books/{id}", s.user(s.bookPage))
	m.HandleFunc("POST /books/{id}", s.user(s.updateBook))
	m.HandleFunc("POST /books/{id}/delete", s.user(s.deleteBook))
	m.HandleFunc("GET /books/{id}/export", s.user(s.exportBook))
	m.HandleFunc("POST /books/{id}/import", s.user(s.importBook))
	m.HandleFunc("POST /books/{id}/on", s.user(s.bookOn))
	m.HandleFunc("POST /books/{id}/recipes", s.user(s.addRecipe))
	m.HandleFunc("POST /books/{id}/recipes/{rid}/delete", s.user(s.removeRecipe))
	m.HandleFunc("POST /books/{id}/recipes/{rid}/on", s.user(s.recipeOn))

	m.HandleFunc("GET /activity", s.user(s.activityPage))
	m.HandleFunc("GET /events", s.events)

	m.HandleFunc("GET /account", s.user(s.accountPage))
	m.HandleFunc("POST /account/profile", s.user(s.saveProfile))
	m.HandleFunc("POST /account/password", s.user(s.changePassword))
	m.HandleFunc("POST /account/devices/{id}/delete", s.user(s.deleteDevice))
	m.HandleFunc("POST /account/devices/{id}/on", s.user(s.deviceOn))
	m.HandleFunc("POST /account/test", s.user(s.testNotification))

	m.HandleFunc("GET /admin/users", s.admin(s.usersPage))
	m.HandleFunc("POST /admin/users", s.admin(s.createUser))
	m.HandleFunc("GET /admin/users/{id}", s.admin(s.userPage))
	m.HandleFunc("POST /admin/users/{id}", s.admin(s.updateUser))
	m.HandleFunc("POST /admin/users/{id}/password", s.admin(s.resetPassword))
	m.HandleFunc("POST /admin/users/{id}/delete", s.admin(s.deleteUser))
	m.HandleFunc("POST /admin/users/{id}/devices/{did}/on", s.admin(s.adminDeviceOn))
	m.HandleFunc("POST /admin/users/{id}/devices/{did}/delete", s.admin(s.adminDeleteDevice))
	m.HandleFunc("GET /admin/families", s.admin(s.familiesPage))
	m.HandleFunc("POST /admin/families", s.admin(s.createFamily))
	m.HandleFunc("POST /admin/families/{id}", s.admin(s.renameFamily))
	m.HandleFunc("POST /admin/families/{id}/delete", s.admin(s.deleteFamily))
	return s, nil
}

// cacheStatic lets browsers keep a fingerprinted static file (?v= its
// current hash, as asset links it) for a year, since a change gives it a
// new URL, and anything else for an hour.
func cacheStatic(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fp, _ := fingerprints()
		if v := r.URL.Query().Get("v"); v != "" && v == fp[r.URL.Path] {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=3600")
		}
		h.ServeHTTP(w, r)
	})
}

// fingerprints maps each static file's name to the first 12 hex digits of
// its SHA-256. The files are built in, so it is worked out once.
var fingerprints = sync.OnceValues(func() (map[string]string, error) {
	out := map[string]string{}
	err := fs.WalkDir(staticFS, "static", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := staticFS.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		out[strings.TrimPrefix(path, "static/")] = hex.EncodeToString(sum[:])[:12]
		return nil
	})
	return out, err
})

// asset is the URL of a static file with its fingerprint: /static/app.js?v=…
func asset(name string) (string, error) {
	fp, err := fingerprints()
	if err != nil {
		return "", err
	}
	v, ok := fp[name]
	if !ok {
		return "", fmt.Errorf("no static file %q", name)
	}
	return "/static/" + name + "?v=" + v, nil
}

// ServeHTTP adds the security headers, caps request bodies, refuses
// cross-site form posts and routes the request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
		"connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
		http.Error(w, "cross-site request refused", http.StatusForbidden)
		return
	}
	limit := int64(config.HTTPMaxBody)
	if r.URL.Path == "/books/import" || r.URL.Path == "/api/v1/books/import" {
		limit = bookImportBodyMax // a task list file
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if r.Method == http.MethodPost {
		ct := r.Header.Get("Content-Type")
		if ct == "" || strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
			if err := r.ParseForm(); err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
					return
				}
			}
		}
	}
	s.Mux.ServeHTTP(w, r)
}

// sameOrigin reports whether a state-changing request came from this
// site's own pages, by Sec-Fetch-Site or, from older browsers, Origin.
// Requests with neither (the app, curl) pass: they carry a bearer token,
// not a cookie, and the SameSite cookie keeps other sites' posts logged out.
func sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
	default:
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Store.Ping(); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok " + s.cfg.Version + "\n"))
}

// healthData is what the /health page shows. It is public, so it holds
// nothing about users or settings.
type healthData struct {
	OK      bool
	Version string
	Started time.Time
	Uptime  string
	DBError bool
}

// healthPage shows the server's version, when it started, and whether the
// database answers; 503 when it doesn't.
func (s *Server) healthPage(w http.ResponseWriter, r *http.Request) {
	d := healthData{OK: true, Version: s.cfg.Version, Started: s.started, Uptime: uptime(time.Since(s.started))}
	status := http.StatusOK
	if err := s.cfg.Store.Ping(); err != nil {
		s.cfg.Log.Printf("health: %v", err)
		d.OK, d.DBError, status = false, true, http.StatusServiceUnavailable
	}
	s.render(w, r, status, "health", page{Title: "Health", Data: d})
}

// uptime formats a duration as "3d 4h 12m", "4h 12m" or "12m 5s".
func uptime(d time.Duration) string {
	days, d := d/(24*time.Hour), d%(24*time.Hour)
	h, d := d/time.Hour, d%time.Hour
	m, sec := d/time.Minute, (d%time.Minute)/time.Second
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh %dm", days, h, m)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	default:
		return fmt.Sprintf("%dm %ds", m, sec)
	}
}

// ---- sessions and access ----

// cookieName is the session cookie's name. The __Host- prefix makes the
// browser refuse it unless it is Secure, for "/" and without a Domain.
func (s *Server) cookieName() string {
	if s.cfg.InsecureCookies {
		return "timewheel_session"
	}
	return "__Host-timewheel_session"
}

// setSessionCookie sends the session cookie, or deletes it when token is "".
func (s *Server) setSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	c := &http.Cookie{Name: s.cookieName(), Value: token, Path: "/", HttpOnly: true,
		Secure: !s.cfg.InsecureCookies, SameSite: http.SameSiteLaxMode}
	if token == "" {
		c.MaxAge = -1
	} else {
		c.Expires = expires
	}
	http.SetCookie(w, c)
}

func (s *Server) sessionToken(r *http.Request) string {
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return ""
	}
	return c.Value
}

type ctxKey struct{}

// currentUser returns the logged-in user that user() put in the context.
func currentUser(r *http.Request) store.User {
	u, _ := r.Context().Value(ctxKey{}).(store.User)
	return u
}

// user wraps a handler for logged-in users only; others go to the login
// page and come back afterwards.
func (s *Server) user(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := s.sessionToken(r)
		// A page refreshing itself (app.js, after GET /events) doesn't
		// count as use: it mustn't keep an unattended browser signed in.
		refresh := isLiveRefresh(r)
		check := s.cfg.Auth.Authenticate
		if refresh {
			check = s.cfg.Auth.Peek
		}
		sess, err := check(token)
		if err != nil {
			if !errors.Is(err, auth.ErrNoSession) {
				s.serverError(w, err)
				return
			}
			if token != "" {
				s.setSessionCookie(w, "", time.Time{})
			}
			if r.Method != http.MethodGet {
				http.Error(w, "not logged in", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		if !refresh {
			s.setSessionCookie(w, token, sess.ExpiresAt)
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess.User)))
	}
}

// admin wraps a handler for logged-in administrators only.
func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return s.user(func(w http.ResponseWriter, r *http.Request) {
		if !currentUser(r).IsAdmin {
			http.Error(w, "administrators only", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

// ClientIP is the address a request came from. X-Forwarded-For is
// believed only from a proxy on this machine (Apache), and only its last
// entry, the one the proxy added.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
			parts := strings.Split(fwd, ",")
			if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
				return last
			}
		}
	}
	return host
}

// pathID reads the {id} path value.
func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// ---- rendering ----

// page is the data every template gets.
type page struct {
	Title string
	Nav   string      // the current top-bar section
	User  *store.User // nil when logged out
	Msg   string      // a success message
	Err   string      // an error message
	Now   time.Time
	// Version is the server's, for the footer.
	Version string
	Data    any // the page's own data
	// Dialog, when set, asks the user to confirm a change (see withDialog).
	Dialog *confirmDialog
}

// confirmDialog asks the user whether to go ahead with a change, by
// posting Fields to Action; Cancel is where "Cancel" goes.
type confirmDialog struct {
	Message, Confirm string
	Action, Cancel   string
	Fields           []param
}

type dialogKey struct{}

// withDialog has the page rendered for r ask d.
func withDialog(r *http.Request, d *confirmDialog) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), dialogKey{}, d))
}

// messages are the success messages a redirect can ask for with ?msg=,
// so a link can't put arbitrary text on the page.
var messages = map[string]string{
	"created":   "Task created.",
	"saved":     "Saved.",
	"completed": "Marked done. On to the next one.",
	"undone":    "Undone: it's waiting to be done again.",
	"skipped":   "Skipped this time.",
	"postponed": "Put off until tomorrow.",
	"paused":    "Paused: no notifications until it resumes.",
	"resumed":   "Resumed.",
	"deleted":   "Deleted.",
	"password":  "Password changed. Your other sessions and phones were signed out.",
	"device":    "That device was removed.",
	"deviceon":  "That device is on again.",
	"deviceoff": "That device is turned off: it can't use the account or get notifications.",
	"user":      "User created.",
	"family":    "Family created.",
	"reset":     "Password set. That user's sessions and phones were signed out.",
	"loggedout": "You're logged out.",
	"book":      "Task list created. Add tasks to it below.",
	"imported":  "Imported. Its tasks are paused: turn them on all at once or one at a time.",
	"added":     "Added to the task list.",
	"unbooked":  "Taken out of the task list. The task stays.",
	"removed":   "Taken out of the list. Its task stays.",
	"turnedon":  "Turned on.",
	"turnedoff": "Paused.",
}

// render executes a page template; status is the HTTP status.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	if p.Nav == "" {
		p.Nav = name
	}
	if p.Msg == "" {
		p.Msg = messages[r.URL.Query().Get("msg")]
	}
	p.Now, p.Version = time.Now(), s.cfg.Version
	if d, ok := r.Context().Value(dialogKey{}).(*confirmDialog); ok && p.Dialog == nil {
		p.Dialog = d
	}
	if u := currentUser(r); u.ID != 0 {
		p.User = &u
	}
	clock := 0 // the AM/PM pages, or with a 24-hour clock 1
	if p.User != nil && p.User.Clock24 {
		clock = 1
	}
	var buf strings.Builder
	if err := s.pages[clock][name].ExecuteTemplate(&buf, "layout", p); err != nil {
		s.serverError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(buf.String()))
}

// redirect sends the browser to path with an optional ?msg= key.
func redirect(w http.ResponseWriter, r *http.Request, path, msg string) {
	if msg != "" {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		path += sep + "msg=" + msg
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// serverError logs err and answers 500 without details.
func (s *Server) serverError(w http.ResponseWriter, err error) {
	s.cfg.Log.Printf("error: %v", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// ---- template helpers ----

// clockFuncs are the helpers that write times of day, on a 24-hour clock
// when h24 is set: each page is parsed once per clock, and the viewer's
// choice (store.User.Clock24) picks which to run.
func clockFuncs(h24 bool) template.FuncMap {
	return template.FuncMap{
		// when formats a time in a zone: "Tue Dec 8, 9:00 AM" (or 09:00),
		// with the year when it isn't this year.
		"when": func(t *time.Time, tz string) string {
			if t == nil {
				return "—"
			}
			return tasks.FormatWhen(*t, tz, h24)
		},
		"describe": func(t store.Task) string { return t.Rule.Describe(h24) },
		// timeChoices are the task form's times of day, every
		// config.TimeChoiceMinutes, with cur ("HH:MM") among them.
		"timeChoices": func(cur string) []timeChoice { return timeChoices(cur, h24) },
	}
}

// pauseMenu is the data of the "pauseMenu" partial.
type pauseMenu struct {
	Action, Field, Value, Back, Label, Min string
	Query                                  string // the Task Admin search to come back to (back "admin")
	Choices                                []tasks.Option
}

// timeChoice is one time of day in the task form's list.
type timeChoice struct {
	Value    string // "18:30"
	Label    string // "6:30 PM", or "18:30" on a 24-hour clock
	Selected bool
}

// timeChoices lists the day's times every config.TimeChoiceMinutes. A
// current time between them (set in the app, or before the list) is
// listed in its place, so editing a task keeps it.
func timeChoices(cur string, h24 bool) []timeChoice {
	at, err := schedule.ParseTimeOfDay(cur)
	if err != nil {
		at = -1
	}
	var out []timeChoice
	add := func(m int) {
		out = append(out, timeChoice{Value: fmt.Sprintf("%02d:%02d", m/60, m%60), Label: schedule.FormatTimeOfDay(m, h24), Selected: m == at})
	}
	for m := 0; m < 24*60; m += config.TimeChoiceMinutes {
		if at > m-config.TimeChoiceMinutes && at < m && at%config.TimeChoiceMinutes != 0 {
			add(at)
		}
		add(m)
	}
	if at > 24*60-config.TimeChoiceMinutes && at%config.TimeChoiceMinutes != 0 {
		add(at)
	}
	return out
}

var funcs = template.FuncMap{
	"asset": asset,
	// pauseMenu sets up the "pauseMenu" partial: a form posting to action
	// with field=value (paused=1, or on=0 on a task list), back (where to
	// go after; may be ""), and label on its button ("Pause", "Pause all");
	// tz is the zone whose tomorrow is the earliest date to pick.
	"pauseMenu": func(action, field, value, back, label, tz string) pauseMenu {
		loc := time.UTC
		if l, err := time.LoadLocation(tz); err == nil {
			loc = l
		}
		return pauseMenu{Action: action, Field: field, Value: value, Back: back, Label: label,
			Min: time.Now().In(loc).AddDate(0, 0, 1).Format("2006-01-02"), Choices: tasks.PauseChoices}
	},
	// withQuery gives a pause menu the Task Admin search to come back to.
	"withQuery": func(m pauseMenu, q string) pauseMenu { m.Query = q; return m },
	// untilDay writes the day a pause ends: "Mon Jan 18".
	"untilDay": func(t *time.Time, tz string) string {
		if t == nil {
			return ""
		}
		return tasks.FormatDay(*t, tz)
	},
	// zoneGroups lays out a time-zone picker (the "zonePicker" partial).
	"zoneGroups": zoneGroups,
	// relative says roughly how long until or since t: "in 3 hours", "2 days ago".
	"relative": func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return relative(time.Until(*t))
	},
	"date":    func(t time.Time) string { return t.Format("2006-01-02") },
	"status":  func(t store.Task, now time.Time) string { return tasks.Status(t, now) },
	"horizon": tasks.Horizon,
	// intervalCount and intervalUnit fill in the task form's time between
	// reminders; intervalText follows "every" ("5 minutes", "day").
	"intervalCount": func(m int) int { n, _ := tasks.SplitInterval(m); return n },
	"intervalUnit":  func(m int) string { _, u := tasks.SplitInterval(m); return u },
	"intervalText":  tasks.IntervalText,
	"canPostpone": func(t store.Task, now time.Time) bool {
		_, ok := tasks.PostponeTo(t, now)
		return ok
	},
	"canEditBook": func(u *store.User, b store.Book) bool {
		return u != nil && tasks.CanEditBook(*u, b)
	},
	"canDelete": func(u *store.User, t store.Task) bool {
		return u != nil && tasks.CanDelete(*u, t)
	},
	"weekdayName": func(i int) string { return time.Weekday(i).String() },
	"monthName":   func(i int) string { return time.Month(i).String() },
	"seq": func(from, to int) []int {
		var out []int
		for i := from; i <= to; i++ {
			out = append(out, i)
		}
		return out
	},
	"has": func(list []int, v int) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	},
	"idEq": func(p *int64, id int64) bool { return p != nil && *p == id },
	"initial": func(s string) string {
		for _, r := range s {
			return strings.ToUpper(string(r))
		}
		return "?"
	},
	"timeOfDay": schedule.FormatTimeOfDay,
	// row bundles a task with the time for the home page's row template.
	"row": func(t store.Task, now time.Time, books map[int64][]store.BookLink) rowData {
		return rowData{T: t, Now: now, Books: books[t.ID]}
	},
	// bookNames lists the books' names: "Yard, Spring".
	"bookNames": func(links []store.BookLink) string {
		names := make([]string, len(links))
		for i, l := range links {
			names[i] = l.Book.Name
		}
		return strings.Join(names, ", ")
	},
	// activityIn bundles activity rows with the zone to show their times in.
	// activityIn bundles activity rows with the time zone to show them in
	// and where their Undo buttons return to ("list" or "activity").
	"activityIn": func(rows []activityRow, tz, back string) activityView {
		return activityView{Rows: rows, TZ: tz, Back: back}
	},
	// devicesAt bundles devices with where their forms post, for the devices template.
	"devicesAt": func(ds []store.Device, base string) devicesView { return devicesView{Devices: ds, Base: base} },
	"ptr":       func(t time.Time) *time.Time { return &t },
	"list":      func(v ...string) []string { return v },
	"title": func(s string) string {
		if s == "" {
			return s
		}
		return strings.ToUpper(s[:1]) + s[1:]
	},
}

// activityView is what the activity template gets.
type activityView struct {
	Rows []activityRow
	TZ   string
	Back string
}

// devicesView is what the devices template gets.
type devicesView struct {
	Devices []store.Device
	Base    string
}

// rowData is what the home page's row template gets.
type rowData struct {
	T     store.Task
	Now   time.Time
	Books []store.BookLink // the task lists holding it
}

// relative says roughly how far away a duration is.
func relative(d time.Duration) string {
	future := d >= 0
	if !future {
		d = -d
	}
	var s string
	switch {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		s = plural(int(d/time.Minute), "minute")
	case d < 48*time.Hour:
		s = plural(int(d/time.Hour), "hour")
	default:
		s = plural(int(d/(24*time.Hour)), "day")
	}
	if future {
		return "in " + s
	}
	return s + " ago"
}

func plural(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}
