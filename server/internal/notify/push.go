package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"timewheel/internal/config"
	"timewheel/internal/store"
)

// ExpoPushURL is the Expo push service's send endpoint.
const ExpoPushURL = "https://exp.host/--/api/v2/push/send"

// PushCategory is the notification category the app registers, which
// gives task notifications Done, Tomorrow and Skip buttons.
const PushCategory = "task"

// PushChannelID is the Android notification channel the app creates.
const PushChannelID = "reminders"

// Push sends to the phones a user is signed in on, through Expo's push
// service (which forwards to FCM on Android and APNs on iOS).
type Push struct {
	Store *store.Store
	// AccessToken is the optional Expo access token, needed only when
	// "enhanced push security" is on for the Expo project.
	AccessToken string
	// URL overrides ExpoPushURL (tests).
	URL    string
	Client *http.Client
	Log    *log.Logger
}

func (p *Push) Name() string            { return "push" }
func (p *Push) Wants(u store.User) bool { return u.NotifyPush }

// WhyNot says why push can't reach u, or "" if it can.
func (p *Push) WhyNot(u store.User) string {
	if !u.NotifyPush {
		return "app notifications are turned off"
	}
	if tokens, err := p.Store.PushTokens(u.ID); err != nil || len(tokens) == 0 {
		return "no phone set up for app notifications"
	}
	return ""
}

type expoMessage struct {
	To         []string       `json:"to"`
	Title      string         `json:"title"`
	Body       string         `json:"body"`
	Sound      string         `json:"sound"`
	Priority   string         `json:"priority"`
	ChannelID  string         `json:"channelId"`
	CategoryID string         `json:"categoryId,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
}

type expoTicket struct {
	Status  string `json:"status"`
	Message string `json:"message"`
	Details struct {
		Error string `json:"error"`
	} `json:"details"`
}

// Send pushes m to every phone u is signed in on. Phones Expo says are no
// longer registered (the app was uninstalled) lose their push token.
func (p *Push) Send(ctx context.Context, u store.User, m Message) (int, error) {
	tokens, err := p.Store.PushTokens(u.ID)
	if err != nil || len(tokens) == 0 {
		return 0, err
	}
	msg := expoMessage{To: tokens, Title: m.Title, Body: m.Body, Sound: "default", Priority: "high", ChannelID: PushChannelID}
	if m.TaskID != 0 {
		msg.Data = map[string]any{"taskId": m.TaskID}
		if m.DueAt != nil {
			msg.CategoryID = PushCategory
			msg.Data["dueAt"] = m.DueAt.UTC().Format(time.RFC3339Nano)
		}
	}
	body, err := json.Marshal([]expoMessage{msg})
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, config.NotifySendTimeout)
	defer cancel()
	url := p.URL
	if url == "" {
		url = ExpoPushURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if p.AccessToken != "" {
		req.Header.Set("Authorization", "Bearer "+p.AccessToken)
	}
	client := p.Client
	if client == nil {
		client = http.DefaultClient
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return 0, err
	}
	if res.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 4096 {
			msg = msg[:4096]
		}
		return 0, fmt.Errorf("expo push: %s: %s", res.Status, msg)
	}
	var reply struct {
		Data []expoTicket `json:"data"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return 0, fmt.Errorf("expo push reply: %w", err)
	}
	sent := 0
	var errs []error
	for i, t := range reply.Data {
		if t.Status == "ok" {
			sent++
			continue
		}
		if t.Details.Error == "DeviceNotRegistered" && i < len(tokens) {
			if err := p.Store.ClearPushToken(tokens[i]); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		errs = append(errs, fmt.Errorf("expo push: %s %s", t.Details.Error, t.Message))
	}
	if sent == 0 && len(errs) > 0 {
		return 0, errors.Join(errs...)
	}
	for _, e := range errs {
		p.Log.Printf("push to %s: %v", u.Username, e)
	}
	return sent, nil
}
