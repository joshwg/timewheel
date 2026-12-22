// Package notify delivers task notifications to people: push to their
// phones through the Expo push service, and email through Resend. Each
// channel is a Channel; SMS will be one more. A Dispatcher sends one
// message to a set of users over every channel each of them has turned on.
package notify

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"timewheel/internal/store"
)

// Message is one notification.
type Message struct {
	Title string
	Body  string
	// TaskID, when set, lets the app open the task.
	TaskID int64
	// DueAt, when set, is the occurrence it is about: the app then offers
	// Done, Tomorrow and Skip, which answer only that one.
	DueAt *time.Time
	// URL is the task's page on the website, for email.
	URL string
	// DoneURL and SkipURL, when set, are the email's Done and Skip links.
	// They work without a login, so they go only in this user's email:
	// never log them or send them on another channel.
	DoneURL, SkipURL string
}

// Channel is a way of reaching a person.
type Channel interface {
	// Name is the channel's name in history notes ("push", "email").
	Name() string
	// Wants reports whether u should get messages on this channel.
	Wants(u store.User) bool
	// Send delivers m to u and returns how many deliveries it made (push
	// sends one per phone).
	Send(ctx context.Context, u store.User, m Message) (int, error)
}

// Explainer is a Channel that can say why it doesn't reach a user (it
// doesn't want them, or delivered nothing), for "nothing sent" notes.
type Explainer interface {
	WhyNot(u store.User) string
}

// EmailWhyNot says why email can't reach u, or "" if it can.
func EmailWhyNot(u store.User) string {
	switch {
	case u.Email == "":
		return "no email address to send to"
	case !u.NotifyEmail:
		return "email reminders are turned off"
	}
	return ""
}

// Dispatcher sends messages over a set of channels.
type Dispatcher struct {
	Channels []Channel
	Log      *log.Logger
}

// Channel kinds, for sending on one channel only (test messages).
const (
	KindPush  = "push"
	KindEmail = "email"
	KindSMS   = "sms"
)

// kind is a channel's kind: its name, or for a LogChannel the label of the
// channel it stands in for.
func kind(c Channel) string {
	if l, ok := c.(*LogChannel); ok {
		return l.Label
	}
	return c.Name()
}

// WhyNotVia says why the channel of kind k can't reach u, or "" if it can.
func (d *Dispatcher) WhyNotVia(u store.User, k string) string {
	for _, c := range d.Channels {
		if kind(c) != k {
			continue
		}
		if _, logOnly := c.(*LogChannel); logOnly {
			return k + " isn't set up on this server yet"
		}
		if e, ok := c.(Explainer); ok {
			if r := e.WhyNot(u); r != "" {
				return r
			}
		}
		if !c.Wants(u) {
			return "turned off"
		}
		return ""
	}
	if k == KindSMS {
		return "text messages aren't available yet"
	}
	return "not set up on this server"
}

// SendVia delivers m to u on the channel of kind k only, and returns how
// many deliveries it made. Check WhyNotVia first.
func (d *Dispatcher) SendVia(ctx context.Context, u store.User, k string, m Message) (int, error) {
	for _, c := range d.Channels {
		if kind(c) == k {
			n, err := c.Send(ctx, u, m)
			if err != nil {
				d.Log.Printf("notify %s via %s: %v", u.Username, c.Name(), err)
			}
			return n, err
		}
	}
	return 0, fmt.Errorf("no %s channel", k)
}

// Send delivers m to each user over each channel they want, and returns a
// short summary for the task's history, such as "push ×2, email to Ann".
// A failed channel is logged and noted, not fatal: the others still go.
func (d *Dispatcher) Send(ctx context.Context, users []store.User, m Message) string {
	return d.SendEach(ctx, users, func(store.User) Message { return m })
}

// SendEach is Send with a message made for each user (in their own
// clock, say).
func (d *Dispatcher) SendEach(ctx context.Context, users []store.User, msg func(store.User) Message) string {
	var parts []string
	for _, u := range users {
		m := msg(u)
		var got, why []string
		explain := func(c Channel) {
			if e, ok := c.(Explainer); ok {
				if r := e.WhyNot(u); r != "" {
					why = append(why, r)
				}
			}
		}
		for _, c := range d.Channels {
			if !c.Wants(u) {
				explain(c)
				continue
			}
			n, err := c.Send(ctx, u, m)
			if err == nil && n == 0 {
				explain(c)
			}
			switch {
			case err != nil:
				d.Log.Printf("notify %s via %s: %v", u.Username, c.Name(), err)
				got = append(got, c.Name()+" failed")
			case n > 1:
				got = append(got, fmt.Sprintf("%s ×%d", c.Name(), n))
			case n == 1:
				got = append(got, c.Name())
			}
		}
		if len(got) == 0 {
			got = []string{"nothing sent"}
			if len(why) > 0 {
				got[0] += " (" + strings.Join(why, "; ") + ")"
			}
		}
		parts = append(parts, u.Name()+": "+strings.Join(got, ", "))
	}
	return strings.Join(parts, "; ")
}

// LogChannel only logs messages; the server uses it for email when Resend
// isn't configured, so development works without an account.
type LogChannel struct {
	Label string
	Log   *log.Logger
	// Want picks the users this channel stands in for.
	Want func(store.User) bool
	// Why, if set, says why it skips a user (see Explainer).
	Why func(store.User) string
}

func (c *LogChannel) WhyNot(u store.User) string {
	if c.Why == nil {
		return ""
	}
	return c.Why(u)
}

func (c *LogChannel) Name() string            { return c.Label + " (log only)" }
func (c *LogChannel) Wants(u store.User) bool { return c.Want(u) }
func (c *LogChannel) Send(_ context.Context, u store.User, m Message) (int, error) {
	c.Log.Printf("[%s → %s] %s: %s", c.Label, u.Username, m.Title, m.Body)
	return 1, nil
}
