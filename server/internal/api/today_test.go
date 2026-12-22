package api_test

import (
	"io"
	"net/http"
	"net/url"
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
		"time": {"09:00"}, "timezone": {"America/Denver"}, "shared": {"1"}, "reminder_max": {"0"}, "reminder_hours": {"1"}})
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
		for _, want := range []string{`class="task upcoming in-far"`, `<span class="hz hz-far">Far away</span>`, "Timewheel test</span></footer>"} {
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
