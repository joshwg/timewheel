package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"timewheel/internal/store"
	"timewheel/internal/tasks"
)

// TestAndroidApp checks the app is offered, to the phone and on the Account
// page, only once there is one.
func TestAndroidApp(t *testing.T) {
	e := newEnv(t)
	token := e.appLogin("ann")
	ann := e.browser("ann")
	type me struct {
		App *struct {
			Version string
			Size    int64
		} `json:"android_app"`
	}
	look := func() (me, int, string, http.Header, string) {
		t.Helper()
		var m me
		if code := e.call("GET", "/api/v1/me", token, nil, &m); code != 200 {
			t.Fatalf("me: %d", code)
		}
		res, err := http.Get(e.srv.URL + "/app/timewheel.apk") // no login
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		acc, err := ann.Get(e.srv.URL + "/account")
		if err != nil {
			t.Fatal(err)
		}
		defer acc.Body.Close()
		page, _ := io.ReadAll(acc.Body)
		return m, res.StatusCode, string(b), res.Header, string(page)
	}
	if m, code, _, _, page := look(); m.App != nil || code != 404 || strings.Contains(page, "Android app") {
		t.Fatalf("with no app: %+v %d", m, code)
	}
	// A later one that isn't the one that was checked isn't offered.
	if err := os.WriteFile(filepath.Join(e.appDir, "timewheel-1.2.4.apk"), []byte("PK bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m, code, _, _, page := look(); m.App != nil || code != 404 || strings.Contains(page, "Android app") {
		t.Fatalf("with the wrong app: %+v %d", m, code)
	}
	if err := os.WriteFile(filepath.Join(e.appDir, "timewheel-1.2.3.apk"), []byte(appContent), 0o600); err != nil {
		t.Fatal(err)
	}
	m, code, body, h, page := look()
	if m.App == nil || m.App.Version != "1.2.3" || m.App.Size != 6 || code != 200 || body != "PK app" || !strings.Contains(page, "Version 1.2.3") {
		t.Fatalf("with an app: %+v %d %q", m, code, body)
	}
	if h.Get("Content-Type") != "application/vnd.android.package-archive" || !strings.Contains(h.Get("Content-Disposition"), "timewheel-1.2.3.apk") {
		t.Fatalf("headers %v", h)
	}
}

// TestOldNotificationButtons checks a notification's buttons answer only
// the occurrence it was about, and that a "missed" one has no buttons.
func TestOldNotificationButtons(t *testing.T) {
	e := newEnv(t)
	token := e.appLogin("ann")
	e.pushTo(token, "ExponentPushToken[abc]")
	ann, _, err := e.st.UserByName("ann")
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now().Truncate(time.Second)
	e.tasks.Now = func() time.Time { return clock }
	due := clock.Add(time.Hour).UTC()
	id, err := e.tasks.Create(ann, tasks.Input{Title: "Check in", Repeat: "daily", Time: due.Format("15:04"),
		Start: due.Format("2006-01-02"), Timezone: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	type push struct {
		Title      string
		CategoryID string `json:"categoryId"`
		Data       struct {
			TaskID int64  `json:"taskId"`
			DueAt  string `json:"dueAt"`
		}
	}
	next := func() push {
		t.Helper()
		select {
		case b := <-e.pushed:
			var msgs []push
			if err := json.Unmarshal(b, &msgs); err != nil || len(msgs) != 1 {
				t.Fatalf("push %s: %v", b, err)
			}
			return msgs[0]
		case <-time.After(5 * time.Second):
			t.Fatal("no push sent")
		}
		return push{}
	}
	clock = clock.Add(time.Hour)
	e.tasks.Tick(context.Background())
	old := next()
	if old.CategoryID != "task" || old.Data.TaskID != id || old.Data.DueAt == "" {
		t.Fatalf("reminder %+v", old)
	}
	clock = clock.Add(24 * time.Hour) // the next one comes round
	e.tasks.Tick(context.Background())
	if m := next(); !strings.HasPrefix(m.Title, "Missed") || m.CategoryID != "" || m.Data.TaskID != id {
		t.Fatalf("missed notice %+v", m)
	}
	current := next()

	press := func(what, dueAt string) int {
		return e.call("POST", "/api/v1/tasks/"+itoa(id)+"/"+what, token, map[string]string{"due_at": dueAt}, nil)
	}
	before, err := e.st.Task(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, what := range []string{"complete", "skip", "postpone"} {
		if code := press(what, old.Data.DueAt); code != http.StatusConflict {
			t.Errorf("%s on the old notification: %d", what, code)
		}
	}
	if now, _ := e.st.Task(id); !now.State.Equal(before.State) {
		t.Fatalf("an old notification changed the task: %+v", now.State)
	}
	if code := press("complete", current.Data.DueAt); code != 200 {
		t.Fatalf("done on the current notification: %d", code)
	}
	if code := press("complete", current.Data.DueAt); code != http.StatusConflict { // pressed on a second phone
		t.Fatalf("done twice: %d", code)
	}
	evs, _ := e.st.Events(id, 50)
	n := 0
	for _, x := range evs {
		if x.Kind == store.EventCompleted {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d completions, want 1", n)
	}
}
