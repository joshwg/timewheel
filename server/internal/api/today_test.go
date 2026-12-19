package api_test

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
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
