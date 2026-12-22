package api_test

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"timewheel/internal/config"
	"timewheel/internal/notify"
	"timewheel/internal/store"
	"timewheel/internal/tasks"
)

// mailEnv is an env whose email goes to a fake Resend, with a clock the
// test moves and one daily task of ann's, due at the next Tick.
type mailEnv struct {
	*env
	mail  chan string // HTML bodies the fake Resend received
	clock time.Time
	ann   store.User
	task  int64
}

func newMailEnv(t *testing.T) *mailEnv {
	t.Helper()
	m := &mailEnv{env: newEnv(t), mail: make(chan string, 10)}
	resend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b struct{ HTML, Text string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		if strings.Contains(b.HTML, "do=done") != strings.Contains(b.Text, "do=done") {
			t.Errorf("the text and HTML parts disagree on links:\n%s\n%s", b.Text, b.HTML)
		}
		m.mail <- b.HTML
	}))
	t.Cleanup(resend.Close)
	m.tasks.Notify.Channels = append(m.tasks.Notify.Channels, &notify.Email{APIKey: "k", From: "f", URL: resend.URL})
	m.tasks.BaseURL = m.srv.URL
	m.clock = time.Now().Truncate(time.Second)
	m.tasks.Now = func() time.Time { return m.clock }
	m.setEmail("ann@x.test")
	due := m.clock.Add(time.Hour).UTC()
	var err error
	m.task, err = m.tasks.Create(m.ann, tasks.Input{Title: "Water <b>plants</b>", Repeat: "daily", Time: due.Format("15:04"),
		Start: due.Format("2006-01-02"), Timezone: "UTC", ReminderMax: 2, ReminderHrs: 1})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *mailEnv) setEmail(addr string) {
	m.t.Helper()
	u, _, err := m.st.UserByName("ann")
	if err != nil {
		m.t.Fatal(err)
	}
	if err := m.st.UpdateProfile(u.ID, store.Profile{DisplayName: "Ann", Email: addr, Timezone: "UTC", NotifyEmail: true}); err != nil {
		m.t.Fatal(err)
	}
	if m.ann, err = m.st.User(u.ID); err != nil {
		m.t.Fatal(err)
	}
}

var linkRE = regexp.MustCompile(`href="([^"]*/email/[^"]*do=(done|skip))"`)

// links ticks after d and returns the Done and Skip links in the email.
func (m *mailEnv) links(d time.Duration) (done, skip string) {
	m.t.Helper()
	m.clock = m.clock.Add(d)
	m.tasks.Tick(context.Background())
	select {
	case body := <-m.mail:
		got := linkRE.FindAllStringSubmatch(body, -1)
		if len(got) != 2 || got[0][2] != "done" || got[1][2] != "skip" {
			m.t.Fatalf("links %v in\n%s", got, body)
		}
		return html.UnescapeString(got[0][1]), html.UnescapeString(got[1][1])
	case <-time.After(5 * time.Second):
		m.t.Fatal("no email sent")
	}
	return "", ""
}

func (m *mailEnv) get(link string) (int, string) {
	m.t.Helper()
	res, err := http.Get(link)
	if err != nil {
		m.t.Fatal(err)
	}
	defer res.Body.Close()
	if len(res.Cookies()) > 0 {
		m.t.Errorf("an emailed link set a cookie")
	}
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func (m *mailEnv) post(link, do string) int {
	m.t.Helper()
	res, err := http.PostForm(strings.SplitN(link, "?", 2)[0], url.Values{"do": {do}})
	if err != nil {
		m.t.Fatal(err)
	}
	defer res.Body.Close()
	if len(res.Cookies()) > 0 {
		m.t.Errorf("an emailed link set a cookie")
	}
	return res.StatusCode
}

// answers are the task's done and skipped events, newest first.
func (m *mailEnv) answers() []store.Event {
	m.t.Helper()
	evs, err := m.st.Events(m.task, 100)
	if err != nil {
		m.t.Fatal(err)
	}
	var out []store.Event
	for _, e := range evs {
		if e.Kind == store.EventCompleted || e.Kind == store.EventSkipped {
			out = append(out, e)
		}
	}
	return out
}

func TestEmailLinkAnswers(t *testing.T) {
	m := newMailEnv(t)
	done, _ := m.links(time.Hour)
	_, skip2 := m.links(time.Hour) // the follow-up for the same occurrence

	// Opening the link, as a mail scanner would, changes nothing.
	for range 2 {
		code, body := m.get(done)
		if code != 200 || !strings.Contains(body, "Water &lt;b&gt;plants&lt;/b&gt;") || !strings.Contains(body, "Answering as Ann") {
			t.Fatalf("confirm page: %d\n%s", code, body)
		}
	}
	if a := m.answers(); len(a) != 0 {
		t.Fatalf("opening the link answered: %+v", a)
	}
	if code := m.post(done, "delete"); code != http.StatusBadRequest {
		t.Fatalf("unknown action: %d", code)
	}
	req, _ := http.NewRequest("POST", done, strings.NewReader("do=done"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site post: %v %v", res, err)
	}

	if code := m.post(done, "done"); code != 200 {
		t.Fatalf("done: %d", code)
	}
	a := m.answers()
	if len(a) != 1 || a[0].Kind != store.EventCompleted || a[0].UserID == nil || *a[0].UserID != m.ann.ID || a[0].Note != "from an email" {
		t.Fatalf("answers %+v", a)
	}
	// It is spent, and the other email's link can't touch the next occurrence.
	if code := m.post(done, "done"); code != http.StatusGone {
		t.Fatalf("used link: %d", code)
	}
	if code, _ := m.get(skip2); code != http.StatusConflict {
		t.Fatalf("opening the other email's link: %d", code)
	}
	if code := m.post(skip2, "skip"); code != http.StatusConflict {
		t.Fatalf("the other email's link: %d", code)
	}
	if a := m.answers(); len(a) != 1 {
		t.Fatalf("answered twice: %+v", a)
	}

	// The next day's email can skip.
	_, skip := m.links(23 * time.Hour)
	if code := m.post(skip, "skip"); code != 200 {
		t.Fatalf("skip: %d", code)
	}
	if a := m.answers(); len(a) != 2 || a[0].Kind != store.EventSkipped {
		t.Fatalf("answers %+v", a)
	}
}

func TestEmailLinkEnds(t *testing.T) {
	m := newMailEnv(t)
	link, _ := m.links(time.Hour)
	gone := func(what string) {
		t.Helper()
		if code, body := m.get(link); code != http.StatusGone || strings.Contains(body, "plants") {
			t.Errorf("%s: GET %d\n%s", what, code, body)
		}
		if code := m.post(link, "done"); code != http.StatusGone {
			t.Errorf("%s: POST %d", what, code)
		}
	}
	good := func(what string) {
		t.Helper()
		if code, _ := m.get(link); code != 200 {
			t.Fatalf("%s: GET %d", what, code)
		}
	}
	good("fresh")

	real := link
	link = m.srv.URL + "/email/" + strings.Repeat("A", 43)
	gone("made-up token")
	link = real

	at := m.clock
	m.clock = at.Add(config.EmailLinkLife)
	gone("expired")
	m.clock = at
	good("clock back")

	m.setEmail("new@x.test")
	gone("address changed")
	m.setEmail("ann@x.test")
	good("address back")

	if err := m.auth.SetPassword(m.ann.ID, pw+"2"); err != nil {
		t.Fatal(err)
	}
	gone("password changed")
	if a := m.answers(); len(a) != 0 {
		t.Fatalf("answers %+v", a)
	}

	// Putting the occurrence off ends its link too.
	link, _ = m.links(time.Hour)
	if err := m.tasks.Postpone(m.ann, m.task, ""); err != nil {
		t.Fatal(err)
	}
	if code := m.post(link, "done"); code != http.StatusConflict {
		t.Fatalf("put off: %d", code)
	}
}

// TestEmailLinkLosesAccess: a link to a shared task stops working when its
// reader leaves the family.
func TestEmailLinkLosesAccess(t *testing.T) {
	m := newMailEnv(t)
	bob, _, err := m.st.UserByName("bob")
	if err != nil {
		t.Fatal(err)
	}
	due := m.clock.Add(time.Hour).UTC()
	if err := m.tasks.Delete(m.ann, m.task); err != nil {
		t.Fatal(err)
	}
	m.task, err = m.tasks.Create(bob, tasks.Input{Title: "Shared", Repeat: "daily", Time: due.Format("15:04"),
		Start: due.Format("2006-01-02"), Timezone: "UTC", Shared: true, AssigneeID: m.ann.ID})
	if err != nil {
		t.Fatal(err)
	}
	link, _ := m.links(time.Hour)
	if code, _ := m.get(link); code != 200 {
		t.Fatalf("in the family: %d", code)
	}
	admin := m.browser("admin")
	res, err := admin.PostForm(m.srv.URL+"/admin/users/"+itoa(m.ann.ID), url.Values{"display_name": {"Ann"}, "email": {"ann@x.test"}, "family": {"0"}})
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := m.st.User(m.ann.ID); u.FamilyID != nil {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("ann is still in the family: %s\n%s", res.Status, b)
	}
	if code := m.post(link, "done"); code != http.StatusGone {
		t.Fatalf("out of the family: %d", code)
	}
}
