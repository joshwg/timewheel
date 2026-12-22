package api_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"timewheel/internal/api"
	"timewheel/internal/apk"
	"timewheel/internal/auth"
	"timewheel/internal/live"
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
	appDir string // where the Android app to offer goes
}

const pw = "correct horse battery"

// appContent is the only Android app file the test server may offer.
const appContent = "PK app"

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	quiet := log.New(io.Discard, "", 0)
	e := &env{t: t, st: st, auth: &auth.Service{Store: st}, pushed: make(chan []byte, 10), appDir: t.TempDir()}
	expo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.pushed <- b
		_, _ = w.Write([]byte(`{"data":[{"status":"ok","id":"x"}]}`))
	}))
	t.Cleanup(expo.Close)
	e.tasks = &tasks.Service{Store: st, Log: quiet, BaseURL: "http://tw.test",
		Notify: &notify.Dispatcher{Log: quiet, Channels: []notify.Channel{&notify.Push{Store: st, URL: expo.URL, Log: quiet}}}}
	sum := sha256.Sum256([]byte(appContent))
	app := &apk.Offer{Dir: e.appDir, SHA256: hex.EncodeToString(sum[:]), Log: quiet}
	hub := live.New(st, quiet)
	site, err := web.New(web.Config{Store: st, Auth: e.auth, Tasks: e.tasks, Live: hub, DefaultTimezone: "America/Denver",
		InsecureCookies: true, App: app, Version: "test", Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	(&api.API{Store: st, Auth: e.auth, Tasks: e.tasks, Version: "test", App: app, ClientIP: web.ClientIP, Log: quiet}).Register(site.Mux)
	e.srv = httptest.NewServer(site)
	t.Cleanup(e.srv.Close)
	ctx, cancel := context.WithCancel(context.Background())
	go hub.Run(ctx)
	t.Cleanup(func() { cancel(); hub.Close() }) // runs before srv.Close, which waits for open streams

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
		"shared": {"1"}, "reminder_max": {"2"}, "reminder_every": {"24"}, "reminder_unit": {"hours"}})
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

// TestAccountTestButton checks the test button is disabled, with the
// reason, when nothing could reach the user.
func TestAccountTestButton(t *testing.T) {
	e := newEnv(t)
	res, _ := e.browser("ann").Get(e.srv.URL + "/account")
	body, _ := io.ReadAll(res.Body)
	for _, want := range []string{
		`value="email" data-needs-saved disabled>Send a test email</button>`,
		`value="sms" data-needs-saved disabled>Send a test text</button>`,
		`value="push" data-needs-saved disabled>Send a test notification to the app</button>`,
		"text messages aren&#39;t available yet",
		"no phone set up for app notifications",
	} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("account page lacks %q:\n%s", want, body)
		}
	}
	// A disabled button's channel is refused if posted anyway.
	res, _ = e.browser("ann").PostForm(e.srv.URL+"/account/test", url.Values{"channel": {"push"}})
	body, _ = io.ReadAll(res.Body)
	if !strings.Contains(string(body), "Couldn&#39;t send the test app notification: no phone set up for app notifications.") {
		t.Fatalf("posting a blocked test:\n%s", body)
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

	// Now due: the website's list offers Done, Tomorrow and Skip.
	annWeb := e.browser("ann")
	res, err := annWeb.Get(e.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	for _, want := range []string{"/complete", "/postpone", "/skip"} {
		if !strings.Contains(string(b), fmt.Sprintf(`action="/tasks/%d%s"`, created.Task.ID, want)) {
			t.Fatalf("due task's row lacks %s:\n%s", want, b)
		}
	}

	// Put off until tomorrow, from the app: upcoming again, at tomorrow's time.
	var put struct {
		Task   api.TaskJSON
		Events []api.EventJSON
	}
	if code := e.call("GET", "/api/v1/tasks/"+itoa(created.Task.ID), tok, nil, &put); code != 200 || !put.Task.CanPostpone {
		t.Fatalf("due task: %d can_postpone=%v", code, put.Task.CanPostpone)
	}
	if code := e.call("POST", "/api/v1/tasks/"+itoa(created.Task.ID)+"/postpone", tok, map[string]string{"note": "busy"}, &put); code != 200 {
		t.Fatalf("postpone: %d", code)
	}
	if want := soon.AddDate(0, 0, 1).Format("2006-01-02 15:04"); put.Task.Status != "upcoming" || put.Task.CanPostpone ||
		put.Task.DueAt.In(mustLoc(t)).Format("2006-01-02 15:04") != want || put.Events[0].Kind != "postponed" || put.Events[0].Note != "busy" {
		t.Fatalf("after postpone (want due %s): %+v %+v", want, put.Task, put.Events[0])
	}
	if code := e.call("POST", "/api/v1/tasks/"+itoa(created.Task.ID)+"/postpone", tok, nil, nil); code != 422 {
		t.Fatalf("postponing again: %d", code)
	}
	// And from the website, refused the same way.
	res, err = annWeb.PostForm(e.srv.URL+"/tasks/"+itoa(created.Task.ID)+"/postpone", url.Values{"back": {"list"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("website postponing again: %s", res.Status)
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

// TestRecipeBooks runs a recipe book through the website and the API:
// made and filled on the website, found, imported and turned on by
// someone outside the family in the app, exported and imported as a file.
func TestRecipeBooks(t *testing.T) {
	e := newEnv(t)
	ann := e.browser("ann")
	post := func(c *http.Client, path string, v url.Values) (*http.Response, string) {
		t.Helper()
		res, err := c.PostForm(e.srv.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	res, body := post(ann, "/tasks", url.Values{"title": {"Skim pool"}, "repeat": {"daily"}, "time": {"09:00"},
		"timezone": {"America/Denver"}, "reminder_every": {"24"}, "reminder_unit": {"hours"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("create task: %s %s", res.Status, body)
	}
	taskPath := strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
	res, body = post(ann, "/books", url.Values{"name": {"Pool care"}, "description": {"Summer jobs"}, "public": {"1"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("create book: %s %s", res.Status, body)
	}
	bookPath := strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
	bookID := strings.TrimPrefix(bookPath, "/books/")

	// Added from the task's page; a second time is refused.
	if res, body = post(ann, taskPath+"/book", url.Values{"book": {bookID}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("add to book: %s %s", res.Status, body)
	}
	if res, body = post(ann, taskPath+"/book", url.Values{"book": {bookID}}); res.StatusCode != http.StatusConflict ||
		!strings.Contains(body, `<p class="err" role="alert">“Skim pool” is already in the task list “Pool care”.</p>`) {
		t.Fatalf("add twice: %s %s", res.Status, body)
	}
	// Same name again: refused, with the form refilled.
	if res, body = post(ann, "/books", url.Values{"name": {"pool care"}}); res.StatusCode != http.StatusBadRequest ||
		!strings.Contains(body, "already have a task list") {
		t.Fatalf("duplicate book: %s %s", res.Status, body)
	}
	for _, p := range []string{"/books", "/books?q=pool", bookPath, taskPath} {
		res, _ := ann.Get(e.srv.URL + p)
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 || !strings.Contains(string(b), "Pool care") {
			t.Fatalf("GET %s: %s\n%s", p, res.Status, b)
		}
		if p == "/books" && !strings.Contains(string(b), `<li><a href="`+taskPath+`">Skim pool</a></li>`) {
			t.Fatalf("book tree doesn't list its task:\n%s", b)
		}
	}

	// Carl isn't in the family: in the app the book is public to him.
	if _, err := web.CreateUser(e.auth, store.NewUser{Username: "carl", Timezone: "America/Denver"}, pw); err != nil {
		t.Fatal(err)
	}
	token := e.appLogin("carl")
	var list struct {
		Mine, Public []api.BookJSON
	}
	if code := e.call("GET", "/api/v1/books?q=POOL", token, nil, &list); code != 200 || len(list.Mine) != 0 ||
		len(list.Public) != 1 || !list.Public[0].CanImport || list.Public[0].Recipes[0].Title != "Skim pool" ||
		list.Public[0].Recipes[0].State != "" {
		t.Fatalf("app list: %d %+v", code, list)
	}
	var got struct{ Book api.BookJSON }
	if code := e.call("POST", "/api/v1/books/"+bookID+"/import", token, nil, &got); code != 201 ||
		got.Book.Public || !got.Book.CanEdit || got.Book.Recipes[0].State != "paused" {
		t.Fatalf("app import: %d %+v", code, got)
	}
	mine := strconv.FormatInt(got.Book.ID, 10)
	var dup map[string]string
	if code := e.call("POST", "/api/v1/books/"+bookID+"/import", token, nil, &dup); code != 422 ||
		!strings.Contains(dup["error"], "already have") {
		t.Fatalf("second import: %d %v", code, dup)
	}
	rid := strconv.FormatInt(got.Book.Recipes[0].ID, 10)
	if code := e.call("POST", "/api/v1/books/"+mine+"/recipes/"+rid+"/on", token, map[string]bool{"on": true}, &got); code != 200 ||
		got.Book.Recipes[0].State != "on" {
		t.Fatalf("turn on: %d %+v", code, got)
	}
	if code := e.call("POST", "/api/v1/books/"+mine+"/on", token, map[string]bool{"on": false}, &got); code != 200 ||
		got.Book.Recipes[0].State != "paused" {
		t.Fatalf("book off: %d %+v", code, got)
	}

	// Export from the website, then import the file as Bob: his family
	// already has a "Pool care", so it is refused; renamed, it goes in.
	res, _ = ann.Get(e.srv.URL + bookPath + "/export")
	file, _ := io.ReadAll(res.Body)
	if !strings.Contains(res.Header.Get("Content-Disposition"), `filename="pool-care.timewheel.json"`) ||
		!strings.Contains(string(file), `"format": "timewheel-recipe-book"`) {
		t.Fatalf("export: %s %q\n%s", res.Status, res.Header.Get("Content-Disposition"), file)
	}
	upload := func(c *http.Client, data []byte) (*http.Response, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", "book.json")
		_, _ = fw.Write(data)
		mw.Close()
		res, err := c.Post(e.srv.URL+"/books/import", mw.FormDataContentType(), &buf)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	bob := e.browser("bob")
	if res, body = upload(bob, file); res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "already have a task list") {
		t.Fatalf("bob imports his family's book: %s %s", res.Status, body)
	}
	renamed := bytes.Replace(file, []byte(`"name": "Pool care"`), []byte(`"name": "Pool care 2"`), 1)
	if res, body = upload(bob, renamed); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("bob imports renamed book: %s %s", res.Status, body)
	}
	if res, body = upload(bob, []byte("not json")); res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "isn&#39;t a Timewheel task list") {
		t.Fatalf("bad file: %s %s", res.Status, body)
	}
}

// pushTo registers a push token for an app login, so the fake Expo
// service receives what is sent to that phone.
func (e *env) pushTo(token, push string) {
	e.t.Helper()
	if code := e.call("PUT", "/api/v1/push-token", token, map[string]string{"push_token": push}, nil); code != 204 {
		e.t.Fatalf("push token: %d", code)
	}
}

// pushedTitle waits for one push and returns its title.
func (e *env) pushedTitle() string {
	e.t.Helper()
	select {
	case b := <-e.pushed:
		var msgs []struct{ Title, Body string }
		if err := json.Unmarshal(b, &msgs); err != nil || len(msgs) == 0 {
			e.t.Fatalf("push body %s: %v", b, err)
		}
		return msgs[0].Title + ": " + msgs[0].Body
	case <-time.After(5 * time.Second):
		e.t.Fatal("no push sent")
	}
	return ""
}

// TestDevicesOnOff turns a phone off and on from the website.
func TestDevicesOnOff(t *testing.T) {
	e := newEnv(t)
	phone := e.appLogin("ann")
	tablet := e.appLogin("ann")
	e.pushTo(phone, "ExponentPushToken[phone]")
	e.pushTo(tablet, "ExponentPushToken[tablet]")
	devices, _ := e.st.UserDevices(2)
	if len(devices) != 2 {
		t.Fatalf("devices = %+v", devices)
	}
	var phoneID int64
	for _, d := range devices {
		if d.PushToken == "ExponentPushToken[phone]" {
			phoneID = d.ID
		}
	}
	ann := e.browser("ann")
	off := func(c *http.Client, path string, on string) int {
		res, err := c.PostForm(e.srv.URL+path, url.Values{"on": {on}})
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode
	}
	if code := off(ann, fmt.Sprintf("/account/devices/%d/on", phoneID), "0"); code != http.StatusSeeOther {
		t.Fatalf("turn off: %d", code)
	}
	var out map[string]string
	if code := e.call("GET", "/api/v1/tasks", phone, nil, &out); code != http.StatusForbidden || !strings.Contains(out["error"], "turned off") {
		t.Fatalf("turned-off phone: %d %v", code, out)
	}
	if code := e.call("GET", "/api/v1/tasks", tablet, nil, nil); code != 200 {
		t.Fatalf("tablet: %d", code)
	}
	if toks, _ := e.st.PushTokens(2); len(toks) != 1 || toks[0] != "ExponentPushToken[tablet]" {
		t.Fatalf("push tokens with the phone off = %v", toks)
	}
	res, _ := ann.Get(e.srv.URL + "/account")
	if b, _ := io.ReadAll(res.Body); !strings.Contains(string(b), "Off (device turned off)") {
		t.Fatalf("account page doesn't show the phone off:\n%s", b)
	}
	// Bob can't touch Ann's devices.
	if code := off(e.browser("bob"), fmt.Sprintf("/account/devices/%d/on", phoneID), "1"); code != http.StatusNotFound {
		t.Fatalf("bob turning on ann's phone: %d", code)
	}
	// The administrator turns it back on: Ann is told, on her tablet.
	if code := off(e.browser("admin"), fmt.Sprintf("/admin/users/2/devices/%d/on", phoneID), "1"); code != http.StatusSeeOther {
		t.Fatalf("admin turn on: %d", code)
	}
	if got := e.pushedTitle(); !strings.Contains(got, "An administrator changed your Timewheel") || !strings.Contains(got, "back on") {
		t.Fatalf("ann was told %q", got)
	}
	if code := e.call("GET", "/api/v1/tasks", phone, nil, nil); code != 200 {
		t.Fatalf("phone back on: %d", code)
	}
}

// TestAdminActsForUser has the administrator make, edit and delete a
// user's task and book; the user is told each time, but not of changes
// made by their own family.
func TestAdminActsForUser(t *testing.T) {
	e := newEnv(t)
	phone := e.appLogin("ann")
	e.pushTo(phone, "ExponentPushToken[ann]")
	admin := e.browser("admin")
	post := func(c *http.Client, path string, v url.Values) *http.Response {
		t.Helper()
		res, err := c.PostForm(e.srv.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusSeeOther {
			b, _ := io.ReadAll(res.Body)
			t.Fatalf("POST %s: %s\n%s", path, res.Status, b)
		}
		return res
	}
	for _, p := range []string{"/admin/users/2", "/tasks/new?for=2"} {
		res, _ := admin.Get(e.srv.URL + p)
		if b, _ := io.ReadAll(res.Body); res.StatusCode != 200 || !strings.Contains(string(b), "Ann") {
			t.Fatalf("GET %s: %s", p, res.Status)
		}
	}
	res := post(admin, "/tasks", url.Values{"for": {"2"}, "title": {"Water plants"}, "repeat": {"daily"}, "time": {"08:00"},
		"shared": {"1"}, "reminder_every": {"24"}, "reminder_unit": {"hours"}})
	taskPath := strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
	id, _ := strconv.ParseInt(strings.TrimPrefix(taskPath, "/tasks/"), 10, 64)
	task, _ := e.st.Task(id)
	if task.OwnerID != 2 || task.FamilyName != "Smiths" {
		t.Fatalf("task made for ann = %+v", task)
	}
	if got := e.pushedTitle(); !strings.Contains(got, "created the task “Water plants”") {
		t.Fatalf("ann was told %q", got)
	}
	res, _ = admin.Get(e.srv.URL + taskPath + "/edit")
	if b, _ := io.ReadAll(res.Body); !strings.Contains(string(b), "acting as an administrator") {
		t.Fatalf("edit form doesn't say whose task it is:\n%s", b)
	}
	post(admin, taskPath, url.Values{"title": {"Water the plants"}, "repeat": {"daily"}, "time": {"08:00"}, "shared": {"1"},
		"reminder_every": {"24"}, "reminder_unit": {"hours"}})
	if task, _ = e.st.Task(id); task.Title != "Water the plants" || task.FamilyID == nil {
		t.Fatalf("edited task = %+v", task)
	}
	if got := e.pushedTitle(); !strings.Contains(got, "edited the task") {
		t.Fatalf("ann was told %q", got)
	}

	// A book for Ann, with her task in it.
	res = post(admin, "/books", url.Values{"for": {"2"}, "name": {"Garden"}})
	bookPath := strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
	if got := e.pushedTitle(); !strings.Contains(got, "created the task list “Garden”") {
		t.Fatalf("ann was told %q", got)
	}
	post(admin, bookPath+"/recipes", url.Values{"task": {strconv.FormatInt(id, 10)}})
	if got := e.pushedTitle(); !strings.Contains(got, "added “Water the plants”") {
		t.Fatalf("ann was told %q", got)
	}

	// Bob is family: his changes aren't reported to Ann.
	post(e.browser("bob"), taskPath+"/pause", url.Values{"paused": {"1"}})
	post(admin, taskPath+"/delete", nil)
	if got := e.pushedTitle(); !strings.Contains(got, "deleted the task") {
		t.Fatalf("ann was told %q (bob's pause should not have been reported)", got)
	}
	// Not an administrator: no making things for others.
	res, _ = e.browser("bob").PostForm(e.srv.URL+"/tasks", url.Values{"for": {"2"}, "title": {"x"}, "repeat": {"daily"}, "time": {"08:00"}})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("bob making a task for ann: %s", res.Status)
	}
}

// TestFamilyOfTwo: Ann and Bob share a family. Through the website and
// the app, each sees the other's shared tasks and books but not private
// tasks, search and the upcoming timeframes work for both, and a task
// assigned to Bob shows up for him.
func TestFamilyOfTwo(t *testing.T) {
	e := newEnv(t)
	ann, bob := e.browser("ann"), e.browser("bob")
	annApp, bobApp := e.appLogin("ann"), e.appLogin("bob")
	den, _ := time.LoadLocation("America/Denver")
	tomorrow := time.Now().In(den).AddDate(0, 0, 1).Format("2006-01-02")

	mk := func(token string, in map[string]any) api.TaskJSON {
		t.Helper()
		var out struct{ Task api.TaskJSON }
		if code := e.call("POST", "/api/v1/tasks", token, in, &out); code != 201 {
			t.Fatalf("create %v: %d", in["title"], code)
		}
		return out.Task
	}
	shared := mk(annApp, map[string]any{"title": "Water the plants", "repeat": "once", "time": "09:00", "start": tomorrow,
		"shared": true, "assignee_id": 3, "reminder_interval_hours": 24})
	private := mk(annApp, map[string]any{"title": "Water diary", "repeat": "daily", "time": "21:00", "reminder_interval_hours": 24})
	bobs := mk(bobApp, map[string]any{"title": "Mow lawn", "repeat": "weekly", "time": "10:00", "shared": true, "reminder_interval_hours": 24})

	// Bob's app list: the shared task (assigned to him) and his own, not Ann's private one.
	var list struct{ Tasks []api.TaskJSON }
	e.call("GET", "/api/v1/tasks", bobApp, nil, &list)
	titles := map[string]api.TaskJSON{}
	for _, x := range list.Tasks {
		titles[x.Title] = x
	}
	if len(list.Tasks) != 2 || titles["Water the plants"].AssigneeName != "Bob" || titles["Mow lawn"].ID != bobs.ID {
		t.Fatalf("bob's tasks = %+v", list.Tasks)
	}
	if code := e.call("GET", fmt.Sprintf("/api/v1/tasks/%d", private.ID), bobApp, nil, nil); code != 404 {
		t.Fatalf("bob reading ann's private task: %d", code)
	}
	if res, _ := bob.Get(fmt.Sprintf("%s/tasks/%d", e.srv.URL, private.ID)); res.StatusCode != 404 {
		t.Fatalf("bob's browser on ann's private task: %s", res.Status)
	}

	page := func(c *http.Client, path string) string {
		t.Helper()
		res, err := c.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 {
			t.Fatalf("GET %s: %s", path, res.Status)
		}
		return string(b)
	}
	// The home page's task list, without its Today activity.
	home := func(c *http.Client, path string) string {
		t.Helper()
		b, _, _ := strings.Cut(page(c, path), `<section class="today"`)
		return b
	}
	// Today's activity is the family's: Bob sees Ann's shared task made,
	// but nothing of her private one.
	if b := page(bob, "/"); !strings.Contains(b, `<strong>Ann</strong> <a href="/tasks/1">created the task “Water the plants”</a>`) ||
		strings.Contains(b, "Water diary") || strings.Contains(b, "<strong>Ann</strong> signed in") {
		t.Fatalf("bob's today:\n%s", b)
	}
	// Search (on the Task Admin page): "water" finds both of Ann's for her,
	// only the shared one for Bob.
	admin := func(c *http.Client, path string) string {
		t.Helper()
		b, _, _ := strings.Cut(page(c, path), `class="lists-head"`) // not the task lists
		return b
	}
	if b := admin(ann, "/books?book=any&q=WATER"); !strings.Contains(b, "Water the plants") || !strings.Contains(b, "Water diary") || strings.Contains(b, "Mow lawn") {
		t.Fatalf("ann searching water:\n%s", b)
	}
	if b := admin(bob, "/books?book=any&q=water"); !strings.Contains(b, "Water the plants") || strings.Contains(b, "Water diary") {
		t.Fatalf("bob searching water:\n%s", b)
	}
	if b := admin(bob, "/books?book=any&q=zzz"); !strings.Contains(b, "No task matches “zzz”") {
		t.Fatalf("search with no match:\n%s", b)
	}
	// The Tasks page has no search: tomorrow's plants are just upcoming.
	if b := home(bob, "/"); !strings.Contains(b, "Water the plants") || strings.Contains(b, `type="search"`) {
		t.Fatalf("bob's Tasks page:\n%s", b)
	}

	// Bob edits and completes Ann's shared task; he can't delete it.
	edit := shared.Input
	edit.Title = "Water all the plants"
	var got struct{ Task api.TaskJSON }
	if code := e.call("PUT", fmt.Sprintf("/api/v1/tasks/%d", shared.ID), bobApp, edit, &got); code != 200 ||
		got.Task.Title != "Water all the plants" || got.Task.OwnerName != "Ann" || !got.Task.Shared {
		t.Fatalf("bob editing: %d %+v", code, got.Task)
	}
	if code := e.call("DELETE", fmt.Sprintf("/api/v1/tasks/%d", shared.ID), bobApp, nil, nil); code != 403 {
		t.Fatalf("bob deleting ann's task: %d", code)
	}
	if code := e.call("POST", fmt.Sprintf("/api/v1/tasks/%d/complete", shared.ID), bobApp, map[string]string{"note": "done"}, &got); code != 200 ||
		got.Task.Status != "finished" {
		t.Fatalf("bob completing: %d %+v", code, got.Task)
	}
	if b := page(ann, fmt.Sprintf("/tasks/%d", shared.ID)); !strings.Contains(b, "Bob") || !strings.Contains(b, "done") {
		t.Fatalf("ann's view of the history:\n%s", b)
	}

	// Books are the family's: Bob's book is in Ann's list, and its name is taken for her.
	var book struct{ Book api.BookJSON }
	if code := e.call("POST", "/api/v1/books", bobApp, map[string]any{"name": "Yard"}, &book); code != 201 {
		t.Fatalf("bob's book: %d", code)
	}
	if code := e.call("POST", fmt.Sprintf("/api/v1/books/%d/recipes", book.Book.ID), annApp, map[string]int64{"task_id": bobs.ID}, &book); code != 200 ||
		len(book.Book.Recipes) != 1 || book.Book.Recipes[0].State != "on" || book.Book.CanDelete {
		t.Fatalf("ann adding bob's task to bob's book: %d %+v", code, book.Book)
	}
	var books struct{ Mine, Public []api.BookJSON }
	e.call("GET", "/api/v1/books", annApp, nil, &books)
	if len(books.Mine) != 1 || books.Mine[0].Name != "Yard" || books.Mine[0].CanImport {
		t.Fatalf("ann's books = %+v", books)
	}
	var fail map[string]string
	if code := e.call("POST", "/api/v1/books", annApp, map[string]any{"name": "YARD"}, &fail); code != 422 {
		t.Fatalf("ann reusing the name: %d %v", code, fail)
	}
	if code := e.call("DELETE", fmt.Sprintf("/api/v1/books/%d", book.Book.ID), annApp, nil, nil); code != 403 {
		t.Fatalf("ann deleting bob's book: %d", code)
	}
	select {
	case b := <-e.pushed:
		t.Fatalf("family changes sent a push: %s", b)
	default:
	}

	// The app's activity: the family's, with links to what still exists.
	var log struct {
		Entries []api.ActivityJSON
		More    bool
	}
	if code := e.call("GET", "/api/v1/activity?today=1", annApp, nil, &log); code != 200 || len(log.Entries) == 0 {
		t.Fatalf("activity: %d %+v", code, log)
	}
	var whats []string
	for _, x := range log.Entries {
		whats = append(whats, x.Who+" "+x.What)
	}
	all := strings.Join(whats, "\n")
	for _, want := range []string{"Bob marked “Water all the plants” done", "Bob created the task list “Yard”",
		"Ann added “Mow lawn” to the task list “Yard”", "Ann created the task “Water diary”"} {
		if !strings.Contains(all, want) {
			t.Errorf("ann's activity lacks %q:\n%s", want, all)
		}
	}
	e.call("GET", "/api/v1/activity", bobApp, nil, &log)
	for _, x := range log.Entries {
		if strings.Contains(x.What, "Water diary") {
			t.Errorf("bob sees ann's private task: %+v", x)
		}
	}
}

// TestSearchPage: the Task Admin page's task search shows ten matches,
// and offers all of them once the search is 3 characters or more; it
// lists the tasks in no task list unless asked for others.
func TestSearchPage(t *testing.T) {
	e := newEnv(t)
	token := e.appLogin("ann")
	for i := range 12 {
		e.call("POST", "/api/v1/tasks", token, map[string]any{"title": fmt.Sprintf("Plant bed %d", i+1), "repeat": "daily",
			"time": "09:00", "reminder_interval_hours": 24}, nil)
	}
	ann := e.browser("ann")
	get := func(path string) string {
		t.Helper()
		res, err := ann.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		page, _, _ := strings.Cut(string(b), `class="lists-head"`) // the Tasks section
		return page
	}
	count := func(page string) int { return strings.Count(page, `class="task-main"`) }
	if p := get("/books?q=pl"); count(p) != 10 || !strings.Contains(p, "Showing 10 of 12 matches") ||
		!strings.Contains(p, "Type at least 3 characters") || strings.Contains(p, "all=1") {
		t.Fatalf("short search: %d rows\n%s", count(p), p)
	}
	if p := get("/books?q=pl&all=1"); count(p) != 10 {
		t.Fatalf("short search asking for all: %d rows", count(p))
	}
	p := get("/books?q=plant")
	if count(p) != 10 || !strings.Contains(p, `href="/books?all=1&amp;q=plant">Show all 12</a>`) {
		t.Fatalf("long search: %d rows\n%s", count(p), p)
	}
	if p := get("/books?all=1&q=plant"); count(p) != 12 || !strings.Contains(p, "12 tasks in no task list.") {
		t.Fatalf("show all: %d rows", count(p))
	}
	if p := get("/books"); count(p) != 12 || !strings.Contains(p, `<option value="" selected>In no task list</option>`) {
		t.Fatalf("no search: %d rows\n%s", count(p), p)
	}
	if p := get("/books?q=zzz"); !strings.Contains(p, "No task matches “zzz” among tasks in no task list.") ||
		!strings.Contains(p, `data-live-results="tasks"`) {
		t.Fatalf("no match:\n%s", p)
	}
	// Filters and sort orders: shown in the lists, kept for coming back
	// after an action.
	p = get("/books?sort=name&repeat=daily&q=plant&all=1")
	if count(p) != 12 || !strings.Contains(p, `<option value="name" selected>Name</option>`) ||
		!strings.Contains(p, `<option value="daily" selected>Daily</option>`) ||
		!strings.Contains(p, `name="query" value="q=plant&amp;repeat=daily&amp;sort=name"`) {
		t.Fatalf("filtered and sorted:\n%s", p)
	}
	if i, j := strings.Index(p, ">Plant bed 10<"), strings.Index(p, ">Plant bed 2<"); i < 0 || j < 0 || i < j { // numbers by value: 2 before 10
		t.Fatalf("not sorted by name: %d, %d", i, j)
	}
	if p := get("/books?repeat=weekly"); count(p) != 0 || !strings.Contains(p, "No task matches with these filters among tasks in no task list.") {
		t.Fatalf("no weekly tasks:\n%s", p)
	}
	if p := get("/books?status=bogus&sort=bogus"); count(p) != 12 {
		t.Fatalf("unknown filters are ignored: %d rows", count(p))
	}
	// An action from the list comes back to the search as it was.
	res, _ := ann.PostForm(e.srv.URL+"/tasks/1/pause", url.Values{"paused": {"1"}, "for": {"week"}, "back": {"admin"},
		"query": {"q=plant&sort=name&msg=x"}})
	res.Body.Close()
	if loc := res.Header.Get("Location"); loc != "/books?q=plant&sort=name&msg=paused" {
		t.Fatalf("came back to %s", loc)
	}
	if p := get("/books?book=any&status=paused"); count(p) != 1 || !strings.Contains(p, "Paused until ") {
		t.Fatalf("paused filter:\n%s", p)
	}
}

// TestClock24: a user who picks the 24-hour clock sees 18:30, in the app
// and on the website; others still see 6:30 PM.
func TestClock24(t *testing.T) {
	e := newEnv(t)
	token := e.appLogin("ann")
	e.call("POST", "/api/v1/tasks", token, map[string]any{"title": "Feed the cat", "repeat": "daily",
		"time": "18:30", "reminder_interval_hours": 24}, nil)
	schedule := func() string {
		var list struct{ Tasks []api.TaskJSON }
		e.call("GET", "/api/v1/tasks", token, nil, &list)
		if len(list.Tasks) != 1 {
			t.Fatalf("tasks: %+v", list)
		}
		return list.Tasks[0].Schedule
	}
	ann := e.browser("ann")
	home := func() string {
		t.Helper()
		res, err := ann.Get(e.srv.URL + "/")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	if s, p := schedule(), home(); s != "Every day at 6:30 PM" || !strings.Contains(p, ", 6:30 PM</") {
		t.Fatalf("AM/PM: %q\n%s", s, p)
	}
	// The task form's times: a list every 15 minutes, on the user's clock.
	form := func(path string) string {
		t.Helper()
		res, err := ann.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return string(b)
	}
	if f := form("/tasks/new"); !strings.Contains(f, `<option value="00:00">12:00 AM</option>`) ||
		!strings.Contains(f, `<option value="09:00" selected>9:00 AM</option>`) || !strings.Contains(f, `<option value="23:45">11:45 PM</option>`) ||
		strings.Count(f, "<option value=\"") < 96 {
		t.Fatalf("new task's times:\n%s", f)
	}
	var odd struct{ Task api.TaskJSON }
	e.call("POST", "/api/v1/tasks", token, map[string]any{"title": "Odd time", "repeat": "daily", "time": "10:49"}, &odd)
	// A new task's form remembers its settings in the browser; editing doesn't.
	if f := form("/tasks/new"); !strings.Contains(f, `data-remember="tw-new-task-`) || !strings.Contains(f, "data-restore") {
		t.Fatalf("new task form isn't remembered:\n%s", f)
	}
	if f := form(fmt.Sprintf("/tasks/%d/edit", odd.Task.ID)); strings.Contains(f, "data-remember") {
		t.Fatalf("edit form is remembered:\n%s", f)
	}
	if f := form(fmt.Sprintf("/tasks/%d/edit", odd.Task.ID)); !strings.Contains(f, `<option value="10:45">10:45 AM</option><option value="10:49" selected>10:49 AM</option><option value="11:00">11:00 AM</option>`) {
		t.Fatalf("a time between the steps:\n%s", f)
	}
	e.call("DELETE", fmt.Sprintf("/api/v1/tasks/%d", odd.Task.ID), token, nil, nil)
	var me struct{ User api.UserJSON }
	if code := e.call("PUT", "/api/v1/me", token, map[string]any{"clock24": true}, &me); code != 200 || !me.User.Clock24 {
		t.Fatalf("turning on the 24-hour clock: %d %+v", code, me)
	}
	if s, p := schedule(), home(); s != "Every day at 18:30" || !strings.Contains(p, "Every day at 18:30") ||
		!strings.Contains(p, ", 18:30</") || strings.Contains(p, " PM") {
		t.Fatalf("24-hour: %q\n%s", s, p)
	}
	if f := form("/tasks/new"); !strings.Contains(f, `<option value="18:30">18:30</option>`) || strings.Contains(f, " PM</option>") {
		t.Fatalf("24-hour times:\n%s", f)
	}
}

// TestLiveUpdates: an open page's /events stream says "changed" when
// something it may show happens, and only then.
func TestLiveUpdates(t *testing.T) {
	e := newEnv(t)
	if _, err := web.CreateUser(e.auth, store.NewUser{Username: "carl", Timezone: "America/Denver"}, pw); err != nil {
		t.Fatal(err)
	}
	annApp := e.appLogin("ann")
	// stream opens a page's update stream; its channel gets each event's name.
	stream := func(user string) <-chan string {
		t.Helper()
		res, err := e.browser(user).Get(e.srv.URL + "/events")
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("%s's stream: %s %s", user, res.Status, res.Header.Get("Content-Type"))
		}
		out := make(chan string, 10)
		go func() {
			defer res.Body.Close()
			r := bufio.NewReader(res.Body)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if name, ok := strings.CutPrefix(strings.TrimSpace(line), "event: "); ok {
					out <- name
				}
			}
		}()
		return out
	}
	expect := func(who string, c <-chan string, want bool) {
		t.Helper()
		select {
		case ev := <-c:
			if !want || ev != "changed" {
				t.Fatalf("%s got %q", who, ev)
			}
		case <-time.After(700 * time.Millisecond):
			if want {
				t.Fatalf("%s heard nothing", who)
			}
		}
	}
	bob, carl := stream("bob"), stream("carl")

	e.call("POST", "/api/v1/tasks", annApp, map[string]any{"title": "Water the plants", "repeat": "daily", "time": "09:00",
		"shared": true, "reminder_interval_hours": 24}, nil)
	expect("bob, for ann's shared task", bob, true)
	expect("carl, outside the family", carl, false)
	e.call("POST", "/api/v1/tasks", annApp, map[string]any{"title": "Diary", "repeat": "daily", "time": "21:00",
		"reminder_interval_hours": 24}, nil)
	expect("bob, for ann's private task", bob, false)

	// Signed out: 401, which stops the browser retrying.
	if res, err := http.Get(e.srv.URL + "/events"); err != nil || res.StatusCode != 401 {
		t.Fatalf("signed-out stream: %v %v", res.Status, err)
	}
	// The page's own refreshes don't extend the session.
	req, _ := http.NewRequest("GET", e.srv.URL+"/", nil)
	req.Header.Set("X-Live-Refresh", "1")
	res, err := e.browser("ann").Do(req)
	if err != nil || res.StatusCode != 200 || res.Header.Get("Set-Cookie") != "" {
		t.Fatalf("live refresh: %v %v %q", res.Status, err, res.Header.Get("Set-Cookie"))
	}
	res.Body.Close()
}

// TestTasksInBooks: the Tasks page marks the tasks in recipe books and
// offers the books to drag onto; a task's page adds it only to books it
// isn't in, and takes it out; a book's page adds several at once.
func TestTasksInBooks(t *testing.T) {
	e := newEnv(t)
	ann := e.browser("ann")
	post := func(path string, v url.Values) string {
		t.Helper()
		res, err := ann.PostForm(e.srv.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST %s: %s\n%s", path, res.Status, b)
		}
		return strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
	}
	page := func(path string) string {
		t.Helper()
		res, err := ann.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return string(b)
	}
	task := func(title string) string {
		return post("/tasks", url.Values{"title": {title}, "repeat": {"daily"}, "time": {"09:00"}, "timezone": {"America/Denver"}})
	}
	mow, water, weed := task("Mow"), task("Water"), task("Weed")
	yard := post("/books", url.Values{"name": {"Yard"}})
	spring := post("/books", url.Values{"name": {"Spring"}})
	id := func(path string) string { return path[strings.LastIndex(path, "/")+1:] }

	home := page("/books") // the Task Admin page: drag tasks onto task lists
	if !strings.Contains(home, `data-drop-books`) || !strings.Contains(home, `data-book="`+id(yard)+`" data-name="Yard"`) ||
		!strings.Contains(home, `data-task="`+id(mow)+`"`) || strings.Contains(home, `class="in-books"`) {
		t.Fatalf("Task Admin page before any task is in a book:\n%s", home)
	}

	// From the task's page: only books it isn't in; Add disabled once in all.
	post(mow+"/book", url.Values{"book": {id(yard)}})
	b := page(mow)
	if strings.Contains(b, `<option value="`+id(yard)+`">`) || !strings.Contains(b, `<option value="`+id(spring)+`">`) ||
		!strings.Contains(b, `href="/books/`+id(yard)+`">Yard</a>`) {
		t.Fatalf("task page in Yard:\n%s", b)
	}
	post(mow+"/book", url.Values{"book": {id(spring)}})
	if b := page(mow); !strings.Contains(b, "It's in all your task lists") || !strings.Contains(b, `<button class="ghost" disabled>Add</button>`) {
		t.Fatalf("task page in every book:\n%s", b)
	}
	if b := page("/"); !strings.Contains(b, `title="In task lists: Spring, Yard"`) {
		t.Fatalf("Tasks page doesn't mark Mow:\n%s", b)
	}
	post(mow+"/book/remove", url.Values{"book": {id(yard)}})
	if b := page(mow); !strings.Contains(b, `<option value="`+id(yard)+`">`) {
		t.Fatalf("after taking it out of Yard:\n%s", b)
	}

	// From the book's page: several at once.
	post(yard+"/recipes", url.Values{"task": {id(water), id(weed)}})
	b = page(yard)
	if !strings.Contains(b, ">Water</a>") || !strings.Contains(b, ">Weed</a>") || !strings.Contains(b, `name="task" value="`+id(mow)+`"`) ||
		!strings.Contains(b, `data-track-changes`) || !strings.Contains(b, `data-save>Save`) {
		t.Fatalf("book page after adding two:\n%s", b)
	}

	// Recipes link to their tasks, on the book's page and in the books tree.
	if b := page(yard); !strings.Contains(b, `<a class="title" href="`+water+`">Water</a>`) {
		t.Fatalf("book page doesn't link its tasks:\n%s", b)
	}
	if b := page("/books"); !strings.Contains(b, `<li><a href="`+water+`">Water</a></li>`) {
		t.Fatalf("books tree doesn't link the tasks:\n%s", b)
	}

	// The app sees the same, and adds several at once too.
	app := e.appLogin("ann")
	var bk struct{ Book api.BookJSON }
	if code := e.call("POST", "/api/v1/books/"+id(spring)+"/recipes", app, map[string]any{"task_ids": []json.RawMessage{json.RawMessage(id(water)), json.RawMessage(id(weed))}}, &bk); code != 200 ||
		len(bk.Book.Recipes) != 3 {
		t.Fatalf("app adding two to Spring: %d %+v", code, bk.Book)
	}
	var got struct{ Tasks []api.TaskJSON }
	e.call("GET", "/api/v1/tasks", app, nil, &got)
	in := map[string]string{}
	for _, tk := range got.Tasks {
		var names []string
		for _, bk := range tk.Books {
			names = append(names, bk.Name)
		}
		in[tk.Title] = strings.Join(names, ",")
	}
	if in["Mow"] != "Spring" || in["Water"] != "Spring,Yard" || in["Weed"] != "Spring,Yard" {
		t.Fatalf("app's view of the books: %v", in)
	}
}

// TestPausedOnlyOnTaskAdmin: the Tasks page shows what's due and coming
// up; paused tasks are on the Task Admin page.
func TestPausedOnlyOnTaskAdmin(t *testing.T) {
	e := newEnv(t)
	ann := e.browser("ann")
	get := func(path string) string {
		t.Helper()
		res, err := ann.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		page, _, _ := strings.Cut(string(b), `<section class="today"`) // not today's activity
		page, _, _ = strings.Cut(page, `class="lists-head"`)           // not the task lists
		return page
	}
	for _, title := range []string{"Sweep", "Polish silver"} {
		res, err := ann.PostForm(e.srv.URL+"/tasks", url.Values{"title": {title}, "repeat": {"daily"}, "time": {"09:00"}, "timezone": {"America/Denver"}})
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if title == "Polish silver" {
			path := strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
			res, _ = ann.PostForm(e.srv.URL+path+"/pause", url.Values{"paused": {"1"}})
			res.Body.Close()
		}
	}
	if b := get("/"); !strings.Contains(b, "Sweep") || strings.Contains(b, "Polish silver") {
		t.Fatalf("Tasks page:\n%s", b)
	}
	if b := get("/books"); !strings.Contains(b, "Sweep") || !strings.Contains(b, "Polish silver") || !strings.Contains(b, ">Resume</button>") {
		t.Fatalf("Task Admin page:\n%s", b)
	}
}

// TestTitlesAndEmoji: emoji in task titles, notes, book names and
// descriptions go through the website and the API unchanged; a title
// already in use is refused with a warning; adding a task to a book that
// holds its title for another task asks to number the copy.
func TestTitlesAndEmoji(t *testing.T) {
	e := newEnv(t)
	ann, bob := e.browser("ann"), e.browser("bob")
	post := func(c *http.Client, path string, v url.Values) (*http.Response, string) {
		t.Helper()
		res, err := c.PostForm(e.srv.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	get := func(c *http.Client, path string) string {
		t.Helper()
		res, err := c.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 {
			t.Fatalf("GET %s: %s", path, res.Status)
		}
		return string(b)
	}
	water, notes := "🌱 Water the plants 💧", "Use the 🚿 can 👨‍👩‍👧 👍🏽"
	task := url.Values{"title": {water}, "notes": {notes}, "repeat": {"daily"}, "time": {"09:00"},
		"timezone": {"America/Denver"}, "reminder_every": {"24"}, "reminder_unit": {"hours"}, "shared": {"1"}}
	res, body := post(ann, "/tasks", task)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %s %s", res.Status, body)
	}
	taskPath := strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
	if page := get(ann, taskPath); !strings.Contains(page, water) || !strings.Contains(page, notes) {
		t.Fatalf("task page lacks the emoji:\n%s", page)
	}
	if page := get(ann, "/?q="+url.QueryEscape("💧")); !strings.Contains(page, water) {
		t.Fatalf("search by emoji found nothing")
	}

	// Bob sees Ann's shared task: its title, in any case, is taken for him.
	if form := get(bob, "/tasks/new"); !strings.Contains(form, `data-taken="[&#34;🌱 Water the plants 💧&#34;]"`) ||
		!strings.Contains(form, "data-title-taken hidden") || !strings.Contains(form, "<button data-save-task>Create task</button>") {
		t.Fatalf("new-task form lacks the taken titles:\n%s", form)
	}
	task.Set("title", "🌱 WATER the plants 💧")
	if res, body = post(bob, "/tasks", task); res.StatusCode != http.StatusBadRequest ||
		!strings.Contains(body, "There&#39;s already a task called “🌱 WATER the plants 💧”: give this one a different name.") {
		t.Fatalf("taken title: %s %s", res.Status, body)
	}
	// Editing keeps its own title, which the form doesn't count as taken.
	if form := get(ann, taskPath+"/edit"); !strings.Contains(form, `data-taken="[]"`) || !strings.Contains(form, `data-own="🌱 Water the plants 💧"`) {
		t.Fatalf("edit form:\n%s", form)
	}
	task.Set("title", water)
	if res, body = post(ann, taskPath, task); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save under its own title: %s %s", res.Status, body)
	}

	// A book with emoji, holding the task.
	res, body = post(ann, "/books", url.Values{"name": {"🏡 Garden ✨"}, "description": {"Outdoor jobs 🌻"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("create book: %s %s", res.Status, body)
	}
	bookPath := strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
	bookID := strings.TrimPrefix(bookPath, "/books/")
	if res, body = post(ann, taskPath+"/book", url.Values{"book": {bookID}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("add: %s %s", res.Status, body)
	}
	if page := get(ann, bookPath); !strings.Contains(page, "🏡 Garden ✨") || !strings.Contains(page, "Outdoor jobs 🌻") ||
		!strings.Contains(page, `">`+water+`</a>`) {
		t.Fatalf("book page:\n%s", page)
	}

	// The task goes; its recipe stays. A new task by that title is another
	// task: adding it asks to number its copy, and adds nothing yet.
	if res, body = post(ann, taskPath+"/delete", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete: %s %s", res.Status, body)
	}
	task.Set("title", water)
	res, body = post(ann, "/tasks", task)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("create again: %s %s", res.Status, body)
	}
	again := strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
	res, body = post(ann, again+"/book", url.Values{"book": {bookID}})
	if res.StatusCode != http.StatusConflict ||
		!strings.Contains(body, `<dialog class="confirm" data-modal open`) ||
		!strings.Contains(body, "The task list “🏡 Garden ✨” already has a task called “"+water+"”. Add this one as “"+water+" 2”?") ||
		!strings.Contains(body, `<button autofocus>Add as “`+water+` 2”</button>`) ||
		!strings.Contains(body, `<input type="hidden" name="book" value="`+bookID+`"><input type="hidden" name="renumber" value="1">`) ||
		!strings.Contains(body, `href="`+again+`" data-dialog-cancel>Cancel</a>`) {
		t.Fatalf("clash: %s %s", res.Status, body)
	}
	if res, body = post(ann, again+"/book", url.Values{"book": {bookID}, "renumber": {"1"}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("add numbered: %s %s", res.Status, body)
	}
	if page := get(ann, bookPath); !strings.Contains(page, `">`+water+` 2</a>`) {
		t.Fatalf("book lacks the numbered copy:\n%s", page)
	}
	if page := get(ann, again); !strings.Contains(page, "<h1>"+water) {
		t.Fatalf("the task itself was renamed:\n%s", page)
	}

	// The same through the API, from the book's page (a tick list).
	tok := e.appLogin("ann")
	var created struct{ Task api.TaskJSON }
	in := tasks.Input{Title: water, Notes: notes, Repeat: "daily", Time: "09:00", Shared: true}
	var refused struct{ Error string }
	if code := e.call("POST", "/api/v1/tasks", tok, in, &refused); code != 422 || !strings.Contains(refused.Error, "“"+water+"”") {
		t.Fatalf("API taken title: %d %+v", code, refused)
	}
	in.Title = "🧹 Sweep"
	if code := e.call("POST", "/api/v1/tasks", tok, in, &created); code != 201 || created.Task.Title != "🧹 Sweep" || created.Task.Notes != notes {
		t.Fatalf("API create: %d %+v", code, created.Task)
	}
	if code := e.call("DELETE", "/api/v1/tasks/"+again[len("/tasks/"):], tok, nil, nil); code != 204 {
		t.Fatalf("API delete: %d", code)
	}
	in.Title = water + " 2"
	var second struct{ Task api.TaskJSON }
	if code := e.call("POST", "/api/v1/tasks", tok, in, &second); code != 201 {
		t.Fatalf("API create %q: %d", in.Title, code)
	}
	ids := []int64{created.Task.ID, second.Task.ID}
	var clash struct {
		Error   string
		Renamed []api.RenamedJSON
	}
	if code := e.call("POST", "/api/v1/books/"+bookID+"/recipes", tok, map[string]any{"task_ids": ids}, &clash); code != 409 ||
		len(clash.Renamed) != 1 || clash.Renamed[0].AsNew != water+" 2 2" || // its own number stays: "Week 2" isn't "Week 3" clash.Renamed[0].TaskID != second.Task.ID ||
		!strings.HasPrefix(clash.Error, "The task list “🏡 Garden ✨”") {
		t.Fatalf("API clash: %d %+v", code, clash)
	}
	var book struct{ Book api.BookJSON }
	if code := e.call("POST", "/api/v1/books/"+bookID+"/recipes", tok, map[string]any{"task_ids": ids, "renumber": true}, &book); code != 200 {
		t.Fatalf("API add numbered: %d", code)
	}
	var titles []string
	for _, r := range book.Book.Recipes {
		titles = append(titles, r.Title)
	}
	sort.Strings(titles)
	if got, want := strings.Join(titles, " | "), strings.Join([]string{water, water + " 2", water + " 2 2", "🧹 Sweep"}, " | "); got != want {
		t.Fatalf("API recipes: %s, want %s", got, want)
	}
	if book.Book.Name != "🏡 Garden ✨" || book.Book.Description != "Outdoor jobs 🌻" {
		t.Fatalf("API book: %+v", book.Book)
	}
}

// TestOwnAdminStatus: an administrator can't remove their own
// administrator status or disable themselves; another administrator can.
func TestOwnAdminStatus(t *testing.T) {
	e := newEnv(t)
	admin := e.browser("admin")
	me, _, err := e.st.UserByName("admin")
	if err != nil {
		t.Fatal(err)
	}
	path := "/admin/users/" + itoa(me.ID)
	res, _ := admin.Get(e.srv.URL + path)
	b, _ := io.ReadAll(res.Body)
	if page := string(b); !strings.Contains(page, `<input type="hidden" name="admin" value="1">`) ||
		!strings.Contains(page, "You can't remove your own administrator status") || strings.Contains(page, `name="disabled"`) {
		t.Fatalf("own page:\n%s", page)
	}
	for _, form := range []url.Values{
		{"display_name": {"Boss"}},                                    // Administrator unticked
		{"display_name": {"Boss"}, "admin": {"1"}, "disabled": {"1"}}, // disabled
	} {
		res, err := admin.PostForm(e.srv.URL+path, form)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "Another administrator can.") {
			t.Fatalf("%v: %s\n%s", form, res.Status, b)
		}
	}
	if u, _, _ := e.st.UserByName("admin"); !u.IsAdmin || u.Disabled || u.DisplayName == "Boss" {
		t.Fatalf("admin changed: %+v", u)
	}
	// Other details still save.
	if res, _ := admin.PostForm(e.srv.URL+path, url.Values{"display_name": {"Boss"}, "admin": {"1"}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving own name: %s", res.Status)
	}
	// Another administrator's page has the usual boxes, and can be changed.
	ann, _, _ := e.st.UserByName("ann")
	res, _ = admin.PostForm(e.srv.URL+"/admin/users/"+itoa(ann.ID), url.Values{"display_name": {"Ann"}, "admin": {"1"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("make ann an administrator: %s", res.Status)
	}
	res, _ = e.browser("ann").PostForm(e.srv.URL+path, url.Values{"display_name": {"Boss"}})
	if u, _, _ := e.st.UserByName("admin"); res.StatusCode != http.StatusSeeOther || u.IsAdmin {
		t.Fatalf("ann removing admin's status: %s, %+v", res.Status, u)
	}
}

// TestListEditLink: a task list's page has an edit link by its name, to
// its details, for those who can change it only.
func TestListEditLink(t *testing.T) {
	e := newEnv(t)
	ann := e.browser("ann")
	res, err := ann.PostForm(e.srv.URL+"/books", url.Values{"name": {"Chores"}, "public": {"1"}})
	if err != nil || res.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %v %v", res, err)
	}
	path := strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
	if _, err := web.CreateUser(e.auth, store.NewUser{Username: "carl", Timezone: "America/Denver"}, pw); err != nil {
		t.Fatal(err)
	}
	for who, want := range map[string]bool{"ann": true, "bob": true, "carl": false} {
		res, _ := e.browser(who).Get(e.srv.URL + path)
		b, _ := io.ReadAll(res.Body)
		page := string(b)
		link := strings.Contains(page, `<h1>Chores <a class="edit-link" href="#details" data-edit-details`)
		if link != want || strings.Contains(page, `id="details"`) != want {
			t.Errorf("%s: edit link %v, want %v", who, link, want)
		}
	}
}

// TestPauseMenu: an upcoming task's row and its page offer the pause
// menu; a timed pause shows its end on both and in the API; the API
// refuses a bad length.
func TestPauseMenu(t *testing.T) {
	e := newEnv(t)
	ann := e.browser("ann")
	get := func(path string) string {
		t.Helper()
		res, err := ann.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return string(b)
	}
	res, err := ann.PostForm(e.srv.URL+"/tasks", url.Values{"title": {"Water ferns"}, "repeat": {"daily"},
		"time": {"23:59"}, "timezone": {"America/Denver"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	path := strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
	id := strings.TrimPrefix(path, "/tasks/")
	if b := get("/"); !strings.Contains(b, `action="`+path+`/pause"`) || !strings.Contains(b, `<option value="week">Pause for a week</option>`) {
		t.Fatalf("no pause menu on the upcoming row:\n%s", b)
	}
	res, _ = ann.PostForm(e.srv.URL+path+"/pause", url.Values{"paused": {"1"}, "for": {"date"}, "until": {"2099-01-01"}})
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusConflict || !strings.Contains(string(b), "at most 5 years") {
		t.Fatalf("a pause past the limit: %d\n%s", res.StatusCode, b)
	}
	res, _ = ann.PostForm(e.srv.URL+path+"/pause", url.Values{"paused": {"1"}, "for": {"week"}, "back": {"list"}})
	res.Body.Close()
	if b, _, _ := strings.Cut(get("/"), `<section class="today"`); strings.Contains(b, "Water ferns") {
		t.Fatalf("a paused task is on the Tasks page:\n%s", b)
	}
	if b := get("/books"); !strings.Contains(b, "Paused until ") {
		t.Fatalf("the Task Admin row doesn't show the end:\n%s", b)
	}
	if b := get(path); !strings.Contains(b, "paused until ") {
		t.Fatalf("the page doesn't show the end:\n%s", b)
	}

	token := e.appLogin("ann")
	var got struct {
		Task struct {
			Status      string     `json:"status"`
			PausedUntil *time.Time `json:"paused_until"`
		} `json:"task"`
	}
	if code := e.call("GET", "/api/v1/tasks/"+id, token, nil, &got); code != 200 || got.Task.Status != "paused" || got.Task.PausedUntil == nil {
		t.Fatalf("API: %d %+v", code, got.Task)
	}
	if code := e.call("POST", "/api/v1/tasks/"+id+"/pause", token, map[string]any{"paused": true, "for": "fortnight"}, nil); code != 422 {
		t.Fatalf("bad length: %d", code)
	}
	if code := e.call("POST", "/api/v1/tasks/"+id+"/pause", token, map[string]any{"paused": true}, &got); code != 200 || got.Task.PausedUntil != nil {
		t.Fatalf("open pause: %d %+v", code, got.Task)
	}
}
