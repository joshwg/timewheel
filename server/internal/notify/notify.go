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

	"timewheel/internal/store"
)

// Message is one notification.
type Message struct {
	Title string
	Body  string
	// TaskID, when set, lets the app open the task and offer Done.
	TaskID int64
	// URL is the task's page on the website, for email.
	URL string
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

// Dispatcher sends messages over a set of channels.
type Dispatcher struct {
	Channels []Channel
	Log      *log.Logger
}

// Send delivers m to each user over each channel they want, and returns a
// short summary for the task's history, such as "push ×2, email to Ann".
// A failed channel is logged and noted, not fatal: the others still go.
func (d *Dispatcher) Send(ctx context.Context, users []store.User, m Message) string {
	var parts []string
	for _, u := range users {
		var got []string
		for _, c := range d.Channels {
			if !c.Wants(u) {
				continue
			}
			n, err := c.Send(ctx, u, m)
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
			got = []string{"no channel"}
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
}

func (c *LogChannel) Name() string            { return c.Label + " (log only)" }
func (c *LogChannel) Wants(u store.User) bool { return c.Want(u) }
func (c *LogChannel) Send(_ context.Context, u store.User, m Message) (int, error) {
	c.Log.Printf("[%s → %s] %s: %s", c.Label, u.Username, m.Title, m.Body)
	return 1, nil
}
