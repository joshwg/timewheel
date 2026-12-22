package api_test

import (
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"timewheel/internal/tasks"
)

// TestDoneTodayAndUndo marks a task done on the website and checks it is
// struck through under Today Activities, listed in Things I Did Today and
// on the Activity page with an Undo button, and that Undo takes it all back.
func TestDoneTodayAndUndo(t *testing.T) {
	e := newEnv(t)
	ann := e.browser("ann")
	get := func(p string) string {
		t.Helper()
		res, err := ann.Get(e.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 {
			t.Fatalf("GET %s: %s", p, res.Status)
		}
		return string(b)
	}
	res, _ := ann.PostForm(e.srv.URL+"/tasks", url.Values{"title": {"Mom am pills"}, "repeat": {"daily"}, "every": {"1"},
		"time": {"09:00"}, "timezone": {"America/Denver"}, "shared": {"1"}, "reminder_max": {"0"}, "reminder_every": {"1"}, "reminder_unit": {"hours"}})
	if res.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("create: %s %s", res.Status, b)
	}
	taskPath := strings.SplitN(res.Header.Get("Location"), "?", 2)[0]
	res, _ = ann.PostForm(e.srv.URL+taskPath+"/complete", url.Values{"back": {"list"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("complete: %s", res.Status)
	}

	home := get("/")
	today := home[strings.Index(home, `class="today"`):]
	switch {
	case !strings.Contains(home, `class="task done-today"`):
		t.Fatal("not struck through under Today Activities")
	case !strings.Contains(today, "marked") || !strings.Contains(today, "Mom am pills"):
		t.Fatalf("not in Things I Did Today:\n%s", today)
	case !strings.Contains(today, taskPath+"/undo"):
		t.Fatal("no Undo in Things I Did Today")
	}
	if act := get("/activity"); !strings.Contains(act, "marked") || !strings.Contains(act, taskPath+"/undo") {
		t.Fatal("not on the Activity page with Undo")
	}

	res, _ = ann.PostForm(e.srv.URL+taskPath+"/undo", url.Values{"back": {"list"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("undo: %s", res.Status)
	}
	home = get("/")
	if strings.Contains(home, `class="task done-today"`) || strings.Contains(home[strings.Index(home, `class="today"`):], "marked") {
		t.Fatal("still done after Undo")
	}
}

// TestHorizonAndVersion checks tasks are coded by how far off they are, on
// the website and in the API, and that the footer has the version.
func TestHorizonAndVersion(t *testing.T) {
	e := newEnv(t)
	ann, _, err := e.st.UserByName("ann")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := e.tasks.Create(ann, tasks.Input{Title: "Far one", Repeat: "once", Time: "09:00",
		Start: now.AddDate(0, 6, 0).Format("2006-01-02"), Timezone: "UTC"}); err != nil {
		t.Fatal(err)
	}
	c := e.browser("ann")
	for _, p := range []string{"/", "/books"} {
		res, err := c.Get(e.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		for _, want := range []string{`class="task upcoming in-far"`, "Timewheel test</span></footer>"} {
			if !strings.Contains(string(b), want) {
				t.Errorf("%s lacks %s", p, want)
			}
		}
	}
	var list struct {
		Tasks []struct{ Horizon string }
	}
	if code := e.call("GET", "/api/v1/tasks", e.appLogin("ann"), nil, &list); code != 200 || len(list.Tasks) != 1 || list.Tasks[0].Horizon != "far" {
		t.Errorf("API: %d %+v", code, list)
	}
}

// TestReminderInterval saves reminders minutes, hours and days apart from
// the website and through the API, as this app and older ones send them.
func TestReminderInterval(t *testing.T) {
	e := newEnv(t)
	ann := e.browser("ann")
	for i, c := range []struct{ every, unit, says string }{
		{"5", "minutes", "every 5 minutes,"}, {"200", "hours", "every 200 hours,"}, {"365", "days", "every 365 days,"},
		{"7", "minutes", ""}, {"505", "minutes", ""}, {"201", "hours", ""}, {"366", "days", ""}, {"5", "weeks?", "every day,"},
	} {
		res, err := ann.PostForm(e.srv.URL+"/tasks", url.Values{"title": {"Pills " + string(rune('A'+i))}, "repeat": {"yearly"}, "every": {"100"},
			"time": {"09:00"}, "timezone": {"America/Denver"}, "reminder_max": {"10"}, "reminder_every": {c.every}, "reminder_unit": {c.unit}})
		if err != nil {
			t.Fatal(err)
		}
		if c.says == "" {
			if b, _ := io.ReadAll(res.Body); res.StatusCode == http.StatusSeeOther || !strings.Contains(string(b), "time between reminders must be") {
				t.Errorf("%s %s: %s", c.every, c.unit, res.Status)
			}
			continue
		}
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("%s %s: %s", c.every, c.unit, res.Status)
		}
		page, _ := ann.Get(e.srv.URL + strings.SplitN(res.Header.Get("Location"), "?", 2)[0])
		if b, _ := io.ReadAll(page.Body); !strings.Contains(string(b), "Up to 10 more, "+c.says) {
			t.Errorf("%s %s: the task page lacks %q", c.every, c.unit, c.says)
		}
	}

	token := e.appLogin("ann")
	type detail struct {
		Task struct {
			ID    int64          `json:"id"`
			Input map[string]any `json:"input"`
		} `json:"task"`
	}
	var d detail
	e.call("POST", "/api/v1/tasks", token, map[string]any{"title": "Drops", "repeat": "daily", "time": "09:00",
		"reminder_max": 10, "reminder_interval_minutes": 5}, &d)
	if d.Task.Input["reminder_interval_minutes"] != 5.0 || d.Task.Input["reminder_interval_hours"] != 1.0 {
		t.Fatalf("saved %v", d.Task.Input)
	}
	path := "/api/v1/tasks/" + strconv.FormatInt(d.Task.ID, 10)
	// An older app sends back what it got, with its own changes.
	d.Task.Input["notes"] = "left eye"
	e.call("PUT", path, token, d.Task.Input, &d)
	if d.Task.Input["reminder_interval_minutes"] != 5.0 || d.Task.Input["notes"] != "left eye" {
		t.Fatalf("an older app's edit of the notes: %v", d.Task.Input)
	}
	d.Task.Input["reminder_interval_hours"] = 2
	e.call("PUT", path, token, d.Task.Input, &d)
	if d.Task.Input["reminder_interval_minutes"] != 120.0 {
		t.Fatalf("an older app's 2 hours: %v", d.Task.Input)
	}
}
