package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"timewheel/internal/apk"
	"timewheel/internal/auth"
	"timewheel/internal/notify"
	"timewheel/internal/store"
	"timewheel/internal/tasks"
)

// ---- login ----

type loginData struct {
	Next     string
	Username string
	Wait     int // seconds of throttling left, for the countdown
}

// safeNext keeps a post-login redirect on this site.
func safeNext(next string) string {
	u, err := url.Parse(next)
	if err != nil || next == "" || u.IsAbs() || u.Host != "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		return "/"
	}
	return next
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, err := s.cfg.Auth.Authenticate(s.sessionToken(r)); err == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "login", page{Title: "Log in", Data: loginData{Next: safeNext(r.URL.Query().Get("next"))}})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	username, password := r.PostFormValue("username"), r.PostFormValue("password")
	data := loginData{Next: safeNext(r.PostFormValue("next")), Username: username}
	u, err := s.cfg.Auth.CheckPassword(username, password, ClientIP(r))
	if err != nil {
		var th *auth.ThrottledError
		switch {
		case errors.As(err, &th):
			data.Wait = th.Seconds()
			s.cfg.Log.Printf("login throttled: %q from %s", username, ClientIP(r))
		case errors.Is(err, auth.ErrBadCredentials):
			s.cfg.Log.Printf("login failed: %q from %s", username, ClientIP(r))
		default:
			s.serverError(w, err)
			return
		}
		s.render(w, r, http.StatusUnauthorized, "login", page{Title: "Log in", Err: err.Error(), Data: data})
		return
	}
	token, expires, err := s.cfg.Auth.StartSession(u.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.setSessionCookie(w, token, expires)
	http.Redirect(w, r, data.Next, http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Auth.Logout(s.sessionToken(r)); err != nil {
		s.serverError(w, err)
		return
	}
	s.setSessionCookie(w, "", time.Time{})
	redirect(w, r, "/login", "loggedout")
}

func (s *Server) privacyPage(w http.ResponseWriter, r *http.Request) {
	if sess, err := s.cfg.Auth.Authenticate(s.sessionToken(r)); err == nil {
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess.User))
	}
	s.render(w, r, http.StatusOK, "privacy", page{Title: "Privacy"})
}

// ---- account ----

type accountData struct {
	Profile store.Profile
	Devices []store.Device
	Members []store.User
	App     *apk.File // the Android app on offer, nil for none
	// Tests are the "send a test" buttons, one per channel.
	Tests []testButton
	// Unsaved is set when the profile form shows a failed save's values.
	Unsaved bool
}

func (s *Server) accountData(u store.User) (accountData, error) {
	d := accountData{Profile: store.Profile{DisplayName: u.DisplayName, Email: u.Email, Phone: u.Phone,
		Timezone: u.Timezone, NotifyPush: u.NotifyPush, NotifyEmail: u.NotifyEmail, Clock24: u.Clock24}}
	for _, t := range testKinds {
		t.Blocked = s.cfg.Tasks.TestBlocked(u, t.Kind)
		d.Tests = append(d.Tests, t)
	}
	if a, ok := s.cfg.App.Latest(); ok {
		d.App = &a
	}
	var err error
	if d.Devices, err = s.cfg.Store.UserDevices(u.ID); err != nil {
		return d, err
	}
	if u.FamilyID != nil {
		d.Members, err = s.cfg.Store.FamilyMembers(*u.FamilyID)
	}
	return d, err
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	s.renderAccount(w, r, http.StatusOK, "", nil)
}

// renderAccount shows the account page, with an error and the profile the
// user tried to save when there is one.
func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, status int, errMsg string, tried *store.Profile) {
	d, err := s.accountData(currentUser(r))
	if err != nil {
		s.serverError(w, err)
		return
	}
	if tried != nil {
		d.Profile, d.Unsaved = *tried, true
	}
	s.render(w, r, status, "account", page{Title: "Account", Err: errMsg, Data: d})
}

func (s *Server) saveProfile(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	p := store.Profile{
		DisplayName: strings.TrimSpace(r.PostFormValue("display_name")),
		Email:       strings.TrimSpace(r.PostFormValue("email")),
		Phone:       strings.TrimSpace(r.PostFormValue("phone")),
		Timezone:    strings.TrimSpace(r.PostFormValue("timezone")),
		NotifyPush:  r.PostFormValue("notify_push") == "1",
		NotifyEmail: r.PostFormValue("notify_email") == "1",
		Clock24:     r.PostFormValue("clock24") == "1",
	}
	if err := auth.ValidateProfile(p); err != nil {
		s.renderAccount(w, r, http.StatusBadRequest, err.Error(), &p)
		return
	}
	if err := s.cfg.Store.UpdateProfile(u.ID, p); err != nil {
		s.serverError(w, err)
		return
	}
	redirect(w, r, "/account", "saved")
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	current, pw, again := r.PostFormValue("current"), r.PostFormValue("password"), r.PostFormValue("again")
	if pw != again {
		s.renderAccount(w, r, http.StatusBadRequest, "The new passwords don't match.", nil)
		return
	}
	if err := s.cfg.Auth.ChangePassword(u.ID, current, pw); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.serverError(w, err)
			return
		}
		s.renderAccount(w, r, http.StatusBadRequest, err.Error(), nil)
		return
	}
	// Every session ended with the change; start this browser a new one.
	token, expires, err := s.cfg.Auth.StartSession(u.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.setSessionCookie(w, token, expires)
	redirect(w, r, "/account", "password")
}

func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request) {
	id, _ := pathID(r)
	u := currentUser(r)
	if err := s.cfg.Tasks.RemoveDevice(u, u.ID, id); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, err)
		return
	}
	redirect(w, r, "/account", "device")
}

// deviceOn turns one of the user's devices off or back on.
func (s *Server) deviceOn(w http.ResponseWriter, r *http.Request) {
	id, _ := pathID(r)
	u := currentUser(r)
	on := r.PostFormValue("on") == "1"
	if err := s.cfg.Tasks.SetDeviceOn(u, u.ID, id, on); errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		s.serverError(w, err)
		return
	}
	if on {
		redirect(w, r, "/account", "deviceon")
	} else {
		redirect(w, r, "/account", "deviceoff")
	}
}

// testButton is one "send a test" button on the account page.
type testButton struct {
	Kind    string // notify.KindEmail, ...
	Label   string // the button's text
	Noun    string // what it sends, for messages: "test email"
	Blocked string // why it can't send, "" if it can
}

var testKinds = []testButton{
	{Kind: notify.KindEmail, Label: "Send a test email", Noun: "test email"},
	{Kind: notify.KindSMS, Label: "Send a test text", Noun: "test text"},
	{Kind: notify.KindPush, Label: "Send a test notification to the app", Noun: "test app notification"},
}

// testNotification sends a test on the channel the button names.
func (s *Server) testNotification(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var t *testButton
	for i := range testKinds {
		if testKinds[i].Kind == r.PostFormValue("channel") {
			t = &testKinds[i]
		}
	}
	var msg, errMsg string
	switch n, err := 0, error(nil); {
	case t == nil:
		errMsg = "Pick what to send a test to."
	default:
		n, err = s.cfg.Tasks.SendTestVia(r.Context(), u, t.Kind)
		var inv *tasks.InvalidError
		switch {
		case errors.As(err, &inv):
			errMsg = fmt.Sprintf("Couldn't send the %s: %s.", t.Noun, inv.Msg)
		case err != nil:
			s.cfg.Log.Printf("test %s for %s: %v", t.Kind, u.Username, err)
			errMsg = fmt.Sprintf("Couldn't send the %s.", t.Noun)
		case n == 0:
			errMsg = fmt.Sprintf("No %s was sent.", t.Noun)
		case n == 1:
			msg = fmt.Sprintf("Sent a %s.", t.Noun)
		default:
			msg = fmt.Sprintf("Sent a %s to %d phones.", t.Noun, n)
		}
	}
	d, err := s.accountData(u)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.render(w, r, http.StatusOK, "account", page{Title: "Account", Msg: msg, Err: errMsg, Data: d})
}
