package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"

	"timewheel/internal/config"
	"timewheel/internal/store"
)

// ResendURL is Resend's send-email endpoint.
const ResendURL = "https://api.resend.com/emails"

// Email sends through Resend (resend.com).
type Email struct {
	APIKey string
	// From is the sender, on a domain verified in Resend, such as
	// "Timewheel <reminders@example.com>".
	From string
	// URL overrides ResendURL (tests).
	URL    string
	Client *http.Client
}

func (e *Email) Name() string { return "email" }

func (e *Email) Wants(u store.User) bool { return EmailWhyNot(u) == "" }

func (e *Email) WhyNot(u store.User) string { return EmailWhyNot(u) }

var emailHTML = template.Must(template.New("email").Parse(`<!doctype html>
<html><body style="font-family:system-ui,sans-serif;color:#1d2433;line-height:1.5">
<h2 style="margin:0 0 8px">{{.Title}}</h2>
<p style="white-space:pre-wrap;margin:0 0 16px">{{.Body}}</p>
{{if .DoneURL}}<p><a href="{{.DoneURL}}" style="display:inline-block;padding:8px 16px;margin-right:8px;background:#0f766e;color:#fff;border:1px solid #0f766e;border-radius:6px;text-decoration:none">Done</a>
<a href="{{.SkipURL}}" style="display:inline-block;padding:8px 16px;color:#0f766e;border:1px solid #0f766e;border-radius:6px;text-decoration:none">Skip</a></p>
{{with .URL}}<p><a href="{{.}}" style="color:#0f766e">Open in Timewheel</a></p>{{end}}
<p style="color:#6b7280;font-size:13px">Done and Skip work without logging in, so don't forward this email.</p>
{{else}}{{with .URL}}<p><a href="{{.}}" style="display:inline-block;padding:8px 16px;background:#0f766e;color:#fff;border-radius:6px;text-decoration:none">Open in Timewheel</a></p>{{end}}{{end}}
<p style="color:#6b7280;font-size:13px">You get these because email reminders are on in your Timewheel account settings.</p>
</body></html>`))

// Send emails m to u.
func (e *Email) Send(ctx context.Context, u store.User, m Message) (int, error) {
	var html bytes.Buffer
	if err := emailHTML.Execute(&html, m); err != nil {
		return 0, err
	}
	text := m.Body
	if m.DoneURL != "" {
		text += "\n\nDone: " + m.DoneURL + "\nSkip: " + m.SkipURL +
			"\n(These work without logging in, so don't forward this email.)"
	}
	if m.URL != "" {
		text += "\n\n" + m.URL
	}
	body, err := json.Marshal(map[string]any{
		"from":    e.From,
		"to":      []string{u.Email},
		"subject": m.Title,
		"text":    text,
		"html":    html.String(),
	})
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, config.NotifySendTimeout)
	defer cancel()
	url := e.URL
	if url == "" {
		url = ResendURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.APIKey)
	client := e.Client
	if client == nil {
		client = http.DefaultClient
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		raw, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return 0, fmt.Errorf("resend: %s: %s", res.Status, strings.TrimSpace(string(raw)))
	}
	return 1, nil
}
