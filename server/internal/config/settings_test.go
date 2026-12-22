package config

import (
	"strings"
	"testing"
	"time"
)

// keepDefaults restores the tunables Load changes when the test ends.
func keepDefaults(t *testing.T) {
	var ds []time.Duration
	for _, d := range durations() {
		ds = append(ds, *d.target)
	}
	var ns []int
	for _, n := range ints() {
		ns = append(ns, *n.target)
	}
	t.Cleanup(func() {
		for i, d := range durations() {
			*d.target = ds[i]
		}
		for i, n := range ints() {
			*n.target = ns[i]
		}
	})
}

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadDefaults(t *testing.T) {
	keepDefaults(t)
	s, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if s.Addr != "127.0.0.1:7001" || s.DefaultTimezone != "America/Denver" || s.InsecureCookies || len(s.Overrides) != 0 {
		t.Fatalf("defaults: %+v", s)
	}
	if SessionIdle != 2*time.Hour {
		t.Fatalf("SessionIdle = %s", SessionIdle)
	}
}

func TestLoadOverrides(t *testing.T) {
	keepDefaults(t)
	s, err := Load(env(map[string]string{
		"TIMEWHEEL_DATA":                "/var/lib/timewheel/data",
		"TIMEWHEEL_INSECURE_COOKIES":    "1",
		"TIMEWHEEL_SESSION_IDLE":        "8h",
		"TIMEWHEEL_DEVICE_IDLE_EXPIRY":  "90d",
		"TIMEWHEEL_LOGIN_HARD_ATTEMPTS": "10",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if s.DataDir != "/var/lib/timewheel/data" || !s.InsecureCookies || len(s.Overrides) != 3 {
		t.Fatalf("settings: %+v", s)
	}
	if SessionIdle != 8*time.Hour || DeviceIdleExpiry != 90*24*time.Hour || LoginHardAttempts != 10 {
		t.Fatalf("tunables: %s %s %d", SessionIdle, DeviceIdleExpiry, LoginHardAttempts)
	}
}

func TestLoadRejects(t *testing.T) {
	keepDefaults(t)
	_, err := Load(env(map[string]string{
		"TIMEWHEEL_SESSION_IDLE":        "1m",   // below the minimum
		"TIMEWHEEL_REMINDER_TICK":       "soon", // not a duration
		"TIMEWHEEL_LOGIN_SOFT_ATTEMPTS": "x",    // not a number
		"TIMEWHEEL_SESSION_MAX_AGE":     "1h",   // shorter than the 2h idle default
		"TIMEWHEEL_INSECURE_COOKIES":    "yes",  // not 1 or 0
	}))
	if err == nil {
		t.Fatal("bad settings accepted")
	}
	for _, name := range []string{"SESSION_IDLE", "REMINDER_TICK", "LOGIN_SOFT_ATTEMPTS", "SESSION_MAX_AGE", "INSECURE_COOKIES"} {
		if !strings.Contains(err.Error(), "TIMEWHEEL_"+name) {
			t.Errorf("error doesn't mention %s: %v", name, err)
		}
	}
}

func TestLoadAppNeedsItsHash(t *testing.T) {
	keepDefaults(t)
	sum := strings.Repeat("AB", 32)
	for _, c := range []struct {
		dir, sum string
		ok       bool
	}{{"", "", true}, {"/a", sum, true}, {"/a", "", false}, {"", sum, false}, {"/a", "abc", false}} {
		s, err := Load(env(map[string]string{"TIMEWHEEL_APP_DIR": c.dir, "TIMEWHEEL_APP_SHA256": c.sum}))
		if (err == nil) != c.ok {
			t.Errorf("%q %q: %v", c.dir, c.sum, err)
		}
		if c.ok && s.AppSHA256 != strings.ToLower(c.sum) {
			t.Errorf("hash %q", s.AppSHA256)
		}
	}
}
