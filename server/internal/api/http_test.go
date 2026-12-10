package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"timewheel/internal/api"
	"timewheel/internal/auth"
	"timewheel/internal/notify"
	"timewheel/internal/store"
	"timewheel/internal/tasks"
	"timewheel/internal/web"
)

type env struct {
	t      *testing.T
	srv    *httptest.Server
	st     *store.Store
	auth   *auth.Service
	pushed chan []byte // bodies the fake Expo push service received
	tasks  *tasks.Service
}

const pw = "correct horse battery"

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	quiet := log.New(io.Discard, "", 0)
	e := &env{t: t, st: st, auth: &auth.Service{Store: st}, pushed: make(chan []byte, 10)}
	expo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.pushed <- b
		_, _ = w.Write([]byte(`{"data":[{"status":"ok","id":"x"}]}`))
	}))
	t.Cleanup(expo.Close)
	e.tasks = &tasks.Service{Store: st, Log: quiet, BaseURL: "http://tw.test",
		Notify: &notify.Dispatcher{Log: quiet, Channels: []notify.Channel{&notify.Push{Store: st, URL: expo.URL, Log: quiet}}}}
	site, err := web.New(web.Config{Store: st, Auth: e.auth, Tasks: e.tasks, DefaultTimezone: "America/Denver",
		InsecureCookies: true, Version: "test", Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	(&api.API{Store: st, Auth: e.auth, Tasks: e.tasks, Version: "test", ClientIP: web.ClientIP, Log: quiet}).Register(site.Mux)
	e.srv = httptest.NewServer(site)
	t.Cleanup(e.srv.Close)

	fam, _ := st.CreateFamily("Smiths", time.Now())
	for _, u := range []store.NewUser{
		{Username: "admin", IsAdmin: true},
		{Username: "ann", DisplayName: "Ann", FamilyID: &fam.ID},
		{Username: "bob", DisplayName: "Bob", FamilyID: &fam.ID},
	} {
		u.Timezone = "America/Denver"
		if _, err := web.CreateUser(e.auth, u, pw); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// browser returns a client logged in to the website as username.
func (e *env) browser(username string) *http.Client {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.PostForm(e.srv.URL+"/login", url.Values{"username": {username}, "password": {pw}, "next": {"/"}})
	if err != nil {
		e.t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		e.t.Fatalf("login %s: %s", username, res.Status)
	}
	return c
}

// call makes an API request and decodes the JSON reply into out.
func (e *env) call(method, path, token string, body any, out any) int {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	if out != nil {
		_ = json.NewDecoder(res.Body).Decode(out)
	}
	return res.StatusCode
}

func (e *env) appLogin(username string) string {
	var reply struct{ Token string }
	if code := e.call("POST", "/api/v1/login", "", map[string]string{"username": username, "password": pw,
		"device_name": "Test phone", "platform": "android"}, &reply); code != 200 {
		e.t.Fatalf("app login: %d", code)
	}
	return reply.Token
}

func TestWebsitePages(t *testing.T) {
	e := newEnv(t)
	anon := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, _ := anon.Get(e.srv.URL + "/")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
		t.Fatalf("anonymous home: %s %s", res.Status, res.Header.Get("Location"))
	}

	ann := e.browser("ann")
	res, _ = ann.PostForm(e.srv.URL+"/tasks", url.Values{"title": {"Change filter"}, "repeat": {"monthly"},
		"every": {"3"}, "month_day": {"1"}, "time": {"09:00"}, "start": {"2027-01-01"}, "timezone": {"America/Denver"},
		"shared": {"1"}, "reminder_max": {"2"}, "reminder_hours": {"24"}})
	if res.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("create task: %s %s", res.Status, b)
	}
	taskPath := strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
	for _, p := range []string{"/", taskPath, taskPath + "/edit", "/tasks/new", "/account", "/privacy"} {
		res, _ := ann.Get(e.srv.URL + p)
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 {
			t.Fatalf("GET %s: %s\n%s", p, res.Status, body)
		}
		if p == "/" && !strings.Contains(string(body), "Change filter") {
			t.Fatalf("home doesn't list the task")
		}
	}
	// Bob shares the family, so sees it; the admin pages are closed to him.
	bob := e.browser("bob")
	if res, _ := bob.Get(e.srv.URL + taskPath); res.StatusCode != 200 {
		t.Fatalf("family member GET task: %s", res.Status)
	}
	if res, _ := bob.Get(e.srv.URL + "/admin/users"); res.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin admin page: %s", res.Status)
	}

	admin := e.browser("admin")
	for _, p := range []string{"/admin/users", "/admin/users/2", "/admin/families"} {
		if res, _ := admin.Get(e.srv.URL + p); res.StatusCode != 200 {
			t.Fatalf("admin GET %s: %s", p, res.Status)
		}
	}
	res, _ = admin.PostForm(e.srv.URL+"/admin/families", url.Values{"name": {"Joneses"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("create family: %s", res.Status)
	}
	res, _ = admin.PostForm(e.srv.URL+"/admin/users", url.Values{"username": {"cara"}, "password": {pw}, "family": {"2"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("create user: %s", res.Status)
	}
	if u, _, err := e.st.UserByName("cara"); err != nil || u.FamilyName != "Joneses" {
		t.Fatalf("created user %+v, %v", u, err)
	}
}

// TestHealthAndAssets checks the public /health page and that static
// links carry a fingerprint that earns a long cache lifetime.
func TestHealthAndAssets(t *testing.T) {
	e := newEnv(t)
	res, _ := http.Get(e.srv.URL + "/health")
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !strings.Contains(string(body), "<code>test</code>") || !strings.Contains(string(body), "Uptime") {
		t.Fatalf("GET /health: %s\n%s", res.Status, body)
	}
	m := regexp.MustCompile(`/static/app\.js\?v=[0-9a-f]{12}`).FindString(string(body))
	if m == "" {
		t.Fatalf("no fingerprinted app.js link in\n%s", body)
	}
	res, _ = http.Get(e.srv.URL + m)
	if cc := res.Header.Get("Cache-Control"); res.StatusCode != 200 || !strings.Contains(cc, "immutable") {
		t.Fatalf("GET %s: %s, Cache-Control %q", m, res.Status, cc)
	}
	res, _ = http.Get(e.srv.URL + "/static/app.js?v=stale")
	if cc := res.Header.Get("Cache-Control"); strings.Contains(cc, "immutable") {
		t.Fatalf("a wrong fingerprint is cached for good: %q", cc)
	}
}

func TestCrossSiteFormRefused(t *testing.T) {
	e := newEnv(t)
	ann := e.browser("ann")
	req, _ := http.NewRequest("POST", e.srv.URL+"/tasks", strings.NewReader("title=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	res, err := ann.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site post: %s", res.Status)
	}
}

func TestAppFlow(t *testing.T) {
	e := newEnv(t)
	if code := e.call("POST", "/api/v1/login", "", map[string]string{"username": "ann", "password": "wrong password!"}, nil); code != 401 {
		t.Fatalf("bad login: %d", code)
	}
	if code := e.call("GET", "/api/v1/tasks", "", nil, nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	tok := e.appLogin("ann")
	if code := e.call("PUT", "/api/v1/push-token", tok, map[string]string{"push_token": "ExponentPushToken[abc]"}, nil); code != 204 {
		t.Fatalf("push token: %d", code)
	}

	var me struct {
		Family struct {
			Members []struct{ ID int64 }
		}
	}
	e.call("GET", "/api/v1/me", tok, nil, &me)
	if len(me.Family.Members) != 2 {
		t.Fatalf("family members %+v", me)
	}

	// Due a minute from now, so the reminder loop announces it right away
	// once the clock moves.
	now := time.Now().In(mustLoc(t))
	soon := now.Add(time.Minute)
	in := tasks.Input{Title: "Feed cat", Repeat: "daily", Time: soon.Format("15:04"), Start: soon.Format("2006-01-02")}
	var created struct {
		Task api.TaskJSON
	}
	if code := e.call("POST", "/api/v1/tasks", tok, in, &created); code != 201 {
		t.Fatalf("create: %d", code)
	}
	if created.Task.Status != "upcoming" || created.Task.Schedule == "" {
		t.Fatalf("created %+v", created.Task)
	}

	e.tasks.Now = func() time.Time { return soon.Add(time.Second) }
	e.tasks.Tick(context.Background())
	select {
	case body := <-e.pushed:
		if !strings.Contains(string(body), "ExponentPushToken[abc]") || !strings.Contains(string(body), `"taskId":`) {
			t.Fatalf("push body %s", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no push sent")
	}

	var done struct {
		Task   api.TaskJSON
		Events []api.EventJSON
	}
	if code := e.call("POST", "/api/v1/tasks/"+itoa(created.Task.ID)+"/complete", tok, map[string]string{"note": "fed"}, &done); code != 200 {
		t.Fatalf("complete: %d", code)
	}
	if done.Task.Status != "upcoming" || len(done.Events) < 3 || done.Events[0].Kind != "completed" || done.Events[0].Note != "fed" {
		t.Fatalf("after complete: %+v %+v", done.Task, done.Events)
	}

	// Bob isn't shown Ann's private task.
	bob := e.appLogin("bob")
	if code := e.call("GET", "/api/v1/tasks/"+itoa(created.Task.ID), bob, nil, nil); code != 404 {
		t.Fatalf("other user's private task: %d", code)
	}

	// Signing out kills the token.
	if code := e.call("POST", "/api/v1/logout", tok, nil, nil); code != 204 {
		t.Fatalf("logout: %d", code)
	}
	if code := e.call("GET", "/api/v1/tasks", tok, nil, nil); code != 401 {
		t.Fatalf("after logout: %d", code)
	}
}

func TestPasswordChangeSignsOutPhones(t *testing.T) {
	e := newEnv(t)
	tok := e.appLogin("ann")
	u, _, _ := e.st.UserByName("ann")
	if err := e.auth.SetPassword(u.ID, "another long password"); err != nil {
		t.Fatal(err)
	}
	if code := e.call("GET", "/api/v1/me", tok, nil, nil); code != 401 {
		t.Fatalf("token after password change: %d", code)
	}
}

func mustLoc(t *testing.T) *time.Location {
	loc, err := time.LoadLocation("America/Denver")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
