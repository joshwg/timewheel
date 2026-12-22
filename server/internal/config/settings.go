package config

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Server is the deployment settings: where the server listens, where its
// data lives, and the provider secrets. Load fills it from the environment,
// which systemd reads from /etc/timewheel/timewheel.env (EnvironmentFile=)
// and run.sh from ./.env. Command-line flags override the first five.
type Server struct {
	DataDir         string // TIMEWHEEL_DATA: directory of timewheel.db, outside the binary's directory
	Addr            string // TIMEWHEEL_ADDR: listen address
	AppDir          string // TIMEWHEEL_APP_DIR: directory of the Android app to offer (timewheel-X.Y.Z.apk); "" for none
	AppSHA256       string // TIMEWHEEL_APP_SHA256: SHA-256 of the one app file to offer, from app/publish-apk.sh
	BaseURL         string // TIMEWHEEL_BASE_URL: the site's public address, for links in emails
	DefaultTimezone string // TIMEWHEEL_DEFAULT_TZ: time zone of new users
	InsecureCookies bool   // TIMEWHEEL_INSECURE_COOKIES=1: session cookie over plain HTTP (development only)

	ResendAPIKey    string // RESEND_API_KEY: email through Resend (with EmailFrom)
	EmailFrom       string // EMAIL_FROM: sender on a domain verified in Resend
	ExpoAccessToken string // EXPO_ACCESS_TOKEN: only if Expo "enhanced push security" is on

	// Overrides lists the TIMEWHEEL_* tunables set in the environment, as
	// NAME=value, for the startup log.
	Overrides []string
}

// durationSetting is a tunable duration and the range Load accepts for it.
type durationSetting struct {
	env      string
	target   *time.Duration
	min, max time.Duration
}

// intSetting is a tunable count and the range Load accepts for it.
type intSetting struct {
	env      string
	target   *int
	min, max int
}

const day = 24 * time.Hour

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func durations() []durationSetting {
	return []durationSetting{
		{"TIMEWHEEL_SESSION_IDLE", &SessionIdle, 5 * time.Minute, 30 * day},
		{"TIMEWHEEL_SESSION_MAX_AGE", &SessionMaxAge, 5 * time.Minute, 365 * day},
		{"TIMEWHEEL_CLEANUP_EVERY", &CleanupEvery, time.Minute, day},
		{"TIMEWHEEL_DEVICE_IDLE_EXPIRY", &DeviceIdleExpiry, day, 3650 * day},
		{"TIMEWHEEL_LOGIN_SOFT_WINDOW", &LoginSoftWindow, time.Second, time.Hour},
		{"TIMEWHEEL_LOGIN_HARD_WINDOW", &LoginHardWindow, time.Second, day},
		{"TIMEWHEEL_LOGIN_ATTEMPT_RETENTION", &LoginAttemptRetention, time.Hour, 3650 * day},
		{"TIMEWHEEL_TASK_EVENT_RETENTION", &TaskEventRetention, 30 * day, 36500 * day},
		{"TIMEWHEEL_ACTIVITY_RETENTION", &ActivityRetention, day, 36500 * day},
		{"TIMEWHEEL_REMINDER_TICK", &ReminderTick, 5 * time.Second, 10 * time.Minute},
		{"TIMEWHEEL_EMAIL_LINK_LIFE", &EmailLinkLife, time.Hour, 90 * day},
		{"TIMEWHEEL_NOTIFY_SEND_TIMEOUT", &NotifySendTimeout, time.Second, 2 * time.Minute},
		{"TIMEWHEEL_HTTP_READ_HEADER_TIMEOUT", &HTTPReadHeaderTimeout, time.Second, 10 * time.Minute},
		{"TIMEWHEEL_HTTP_READ_TIMEOUT", &HTTPReadTimeout, time.Second, 10 * time.Minute},
		{"TIMEWHEEL_HTTP_WRITE_TIMEOUT", &HTTPWriteTimeout, time.Second, 10 * time.Minute},
		{"TIMEWHEEL_HTTP_IDLE_TIMEOUT", &HTTPIdleTimeout, time.Second, 10 * time.Minute},
		{"TIMEWHEEL_DB_BUSY_TIMEOUT", &DBBusyTimeout, 100 * time.Millisecond, time.Minute},
	}
}

func ints() []intSetting {
	return []intSetting{
		{"TIMEWHEEL_LOGIN_SOFT_ATTEMPTS", &LoginSoftAttempts, 1, 100},
		{"TIMEWHEEL_LOGIN_HARD_ATTEMPTS", &LoginHardAttempts, 1, 100},
		{"TIMEWHEEL_ACTIVITY_KEEP_PER_FAMILY", &ActivityKeepPerFamily, 10, 1000000},
	}
}

// Load reads the settings from getenv (os.Getenv in the server), sets the
// tunables in this package, and returns the deployment settings. It reports
// every bad value at once; the server must not start if it returns an error.
func Load(getenv func(string) string) (Server, error) {
	s := Server{
		DataDir:         getenv("TIMEWHEEL_DATA"),
		Addr:            or(getenv("TIMEWHEEL_ADDR"), "127.0.0.1:7001"),
		AppDir:          getenv("TIMEWHEEL_APP_DIR"),
		AppSHA256:       strings.ToLower(getenv("TIMEWHEEL_APP_SHA256")),
		BaseURL:         or(getenv("TIMEWHEEL_BASE_URL"), "http://localhost:7001"),
		DefaultTimezone: or(getenv("TIMEWHEEL_DEFAULT_TZ"), "America/Denver"),
		ResendAPIKey:    getenv("RESEND_API_KEY"),
		EmailFrom:       getenv("EMAIL_FROM"),
		ExpoAccessToken: getenv("EXPO_ACCESS_TOKEN"),
	}
	var errs []error
	switch v := getenv("TIMEWHEEL_INSECURE_COOKIES"); v {
	case "", "0", "false":
	case "1", "true":
		s.InsecureCookies = true
	default:
		errs = append(errs, fmt.Errorf("TIMEWHEEL_INSECURE_COOKIES must be 1 or 0, got %q", v))
	}

	for _, d := range durations() {
		raw := getenv(d.env)
		if raw == "" {
			continue
		}
		v, err := ParseDuration(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", d.env, err))
			continue
		}
		if v < d.min || v > d.max {
			errs = append(errs, fmt.Errorf("%s must be between %s and %s, got %s", d.env, d.min, d.max, v))
			continue
		}
		*d.target = v
		s.Overrides = append(s.Overrides, d.env+"="+raw)
	}
	for _, n := range ints() {
		raw := getenv(n.env)
		if raw == "" {
			continue
		}
		v, err := strconv.Atoi(raw)
		if err != nil || v < n.min || v > n.max {
			errs = append(errs, fmt.Errorf("%s must be a whole number from %d to %d, got %q", n.env, n.min, n.max, raw))
			continue
		}
		*n.target = v
		s.Overrides = append(s.Overrides, n.env+"="+raw)
	}

	// Settings that must agree with each other.
	if s.AppSHA256 != "" && !sha256RE.MatchString(s.AppSHA256) {
		errs = append(errs, fmt.Errorf("TIMEWHEEL_APP_SHA256 must be 64 hex digits, got %q", s.AppSHA256))
	}
	if (s.AppDir == "") != (s.AppSHA256 == "") {
		errs = append(errs, errors.New("set both TIMEWHEEL_APP_DIR and TIMEWHEEL_APP_SHA256 to offer the Android app, or neither"))
	}
	if SessionMaxAge < SessionIdle {
		errs = append(errs, fmt.Errorf("TIMEWHEEL_SESSION_MAX_AGE (%s) must be at least TIMEWHEEL_SESSION_IDLE (%s)", SessionMaxAge, SessionIdle))
	}
	if LoginHardAttempts <= LoginSoftAttempts {
		errs = append(errs, fmt.Errorf("TIMEWHEEL_LOGIN_HARD_ATTEMPTS (%d) must be more than TIMEWHEEL_LOGIN_SOFT_ATTEMPTS (%d)", LoginHardAttempts, LoginSoftAttempts))
	}
	if LoginHardWindow < LoginSoftWindow {
		errs = append(errs, fmt.Errorf("TIMEWHEEL_LOGIN_HARD_WINDOW (%s) must be at least TIMEWHEEL_LOGIN_SOFT_WINDOW (%s)", LoginHardWindow, LoginSoftWindow))
	}
	if LoginAttemptRetention < LoginHardWindow {
		errs = append(errs, fmt.Errorf("TIMEWHEEL_LOGIN_ATTEMPT_RETENTION (%s) must be at least TIMEWHEEL_LOGIN_HARD_WINDOW (%s)", LoginAttemptRetention, LoginHardWindow))
	}
	return s, errors.Join(errs...)
}

// ParseDuration is time.ParseDuration plus a whole-day form, "180d".
func ParseDuration(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("want a duration like 90m, 2h or 30d, got %q", s)
		}
		return time.Duration(n) * day, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("want a duration like 90m, 2h or 30d, got %q", s)
	}
	return d, nil
}

func or(v, def string) string {
	if v != "" {
		return v
	}
	return def
}
