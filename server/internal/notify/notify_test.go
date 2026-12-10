package notify

import (
	"context"
	"io"
	"log"
	"strings"
	"testing"

	"timewheel/internal/store"
)

// TestNothingSentSaysWhy checks the summary explains a user nobody reached.
func TestNothingSentSaysWhy(t *testing.T) {
	quiet := log.New(io.Discard, "", 0)
	email := &LogChannel{Label: "email", Log: quiet,
		Want: func(u store.User) bool { return EmailWhyNot(u) == "" }, Why: EmailWhyNot}
	d := &Dispatcher{Channels: []Channel{email}, Log: quiet}
	for _, c := range []struct {
		u    store.User
		want string
	}{
		{store.User{Username: "ann", NotifyEmail: true}, "nothing sent (no email address to send to)"},
		{store.User{Username: "ann", Email: "a@x.test"}, "nothing sent (email reminders are turned off)"},
		{store.User{Username: "ann", Email: "a@x.test", NotifyEmail: true}, "email (log only)"},
	} {
		if got := d.Send(context.Background(), []store.User{c.u}, Message{Title: "t"}); !strings.HasSuffix(got, ": "+c.want) {
			t.Errorf("%+v: got %q, want …%q", c.u, got, c.want)
		}
	}
}

// TestDispatcherWhyNotVia checks the reason one channel can't reach a
// user, including channels the server doesn't have or only logs.
func TestDispatcherWhyNotVia(t *testing.T) {
	quiet := log.New(io.Discard, "", 0)
	d := &Dispatcher{Channels: []Channel{&Email{APIKey: "k", From: "f"}}, Log: quiet}
	for _, c := range []struct {
		u    store.User
		kind string
		want string
	}{
		{store.User{}, KindEmail, "no email address to send to"},
		{store.User{Email: "a@x.test"}, KindEmail, "email reminders are turned off"},
		{store.User{Email: "a@x.test", NotifyEmail: true}, KindEmail, ""},
		{store.User{}, KindSMS, "text messages aren't available yet"},
		{store.User{}, KindPush, "not set up on this server"},
	} {
		if got := d.WhyNotVia(c.u, c.kind); got != c.want {
			t.Errorf("%s %+v: got %q, want %q", c.kind, c.u, got, c.want)
		}
	}
	logOnly := &Dispatcher{Channels: []Channel{&LogChannel{Label: KindEmail, Log: quiet,
		Want: func(store.User) bool { return true }}}, Log: quiet}
	if got := logOnly.WhyNotVia(store.User{Email: "a@x.test", NotifyEmail: true}, KindEmail); got != "email isn't set up on this server yet" {
		t.Errorf("log-only email: %q", got)
	}
}
