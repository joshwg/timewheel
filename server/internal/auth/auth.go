// Package auth checks credentials and keeps logins: bcrypt password
// hashes, login throttling per username, browser sessions (sliding idle
// timeout, maximum age) and app device tokens (long-lived, revocable).
// The database keeps only the SHA-256 of session and device tokens.
// Accounts are made only by administrators; there is no sign-up.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"timewheel/internal/config"
	"timewheel/internal/store"
)

// Errors shown to the user.
var (
	// ErrBadCredentials doesn't say whether the username or password was wrong.
	ErrBadCredentials = errors.New("invalid username or password")
	// ErrNoSession is returned for a missing, unknown or expired session or device.
	ErrNoSession = errors.New("not logged in")
)

// ThrottledError is returned by Login while a username is throttled.
type ThrottledError struct {
	Wait time.Duration
}

func (e *ThrottledError) Error() string {
	secs := e.Seconds()
	if secs >= 60 {
		return fmt.Sprintf("Too many failed login attempts. Please wait %d min %d s before trying again.", secs/60, secs%60)
	}
	return fmt.Sprintf("Too many failed login attempts. Please wait %d seconds before trying again.", secs)
}

// Seconds is the wait in whole seconds, rounded up.
func (e *ThrottledError) Seconds() int {
	return int((e.Wait + time.Second - 1) / time.Second)
}

type userLock struct {
	mu   sync.Mutex
	refs int
}

// Service checks logins, sessions and devices against a store.
type Service struct {
	Store *store.Store
	// Now is the clock; nil uses time.Now (tests set it).
	Now       func() time.Time
	loginMu   sync.Mutex
	userLocks map[string]*userLock
}

// lockUser serializes login attempts for one username without blocking
// bcrypt for other usernames.
func (s *Service) lockUser(username string) func() {
	s.loginMu.Lock()
	if s.userLocks == nil {
		s.userLocks = map[string]*userLock{}
	}
	ul := s.userLocks[username]
	if ul == nil {
		ul = &userLock{}
		s.userLocks[username] = ul
	}
	ul.refs++
	s.loginMu.Unlock()

	ul.mu.Lock()
	return func() {
		ul.mu.Unlock()
		s.loginMu.Lock()
		ul.refs--
		if ul.refs == 0 {
			delete(s.userLocks, username)
		}
		s.loginMu.Unlock()
	}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// dummyHash is compared against when the username doesn't exist, so a
// wrong name takes as long as a wrong password.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("timewheel-no-such-user"), config.PasswordHashCost)

// HashPassword returns the bcrypt hash of a validated password.
func HashPassword(password string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(password), config.PasswordHashCost)
	return string(h), err
}

// ValidatePassword returns why a password isn't acceptable, or nil.
func ValidatePassword(password string) error {
	if utf8.RuneCountInString(password) < config.PasswordMinLength {
		return fmt.Errorf("password must have at least %d characters", config.PasswordMinLength)
	}
	if len(password) > config.PasswordMaxBytes {
		return fmt.Errorf("password must be at most %d bytes", config.PasswordMaxBytes)
	}
	return nil
}

// ValidateUsername returns why a username isn't acceptable, or nil:
// 2–40 ASCII letters, digits, '.', '_' or '-', starting with a letter or
// digit.
func ValidateUsername(name string) error {
	if len(name) < 2 || len(name) > config.UsernameMaxLength {
		return fmt.Errorf("username must have 2 to %d characters", config.UsernameMaxLength)
	}
	for i, c := range name {
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || !strings.ContainsRune("._-", c)) {
			return errors.New("username may only have letters, digits, '.', '_' and '-', starting with a letter or digit")
		}
	}
	return nil
}

// NewToken returns a new random token and its hash.
func NewToken() (token, hash string, err error) {
	b := make([]byte, config.TokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, HashToken(token), nil
}

// HashToken is the database key of a token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// SetPassword validates and sets a password, ending the user's sessions
// and devices.
func (s *Service) SetPassword(userID int64, password string) error {
	if err := ValidatePassword(password); err != nil {
		return err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	return s.Store.SetPasswordHash(userID, hash)
}

// ChangePassword sets a user's own password after checking the current
// one. All their sessions and devices end, so the caller starts a new
// session.
func (s *Service) ChangePassword(userID int64, current, password string) error {
	hash, err := s.Store.PasswordHash(userID)
	if err != nil {
		return err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(current)) != nil {
		return errors.New("current password is wrong")
	}
	return s.SetPassword(userID, password)
}

// CheckPassword checks a username and password from ip, with throttling,
// and returns the user. It starts nothing: the caller starts a web
// session or registers a device.
func (s *Service) CheckPassword(username, password, ip string) (store.User, error) {
	username = strings.TrimSpace(username)
	unlock := s.lockUser(username)
	defer unlock()
	now := s.now()
	if wait, err := s.throttle(username, now); err != nil {
		return store.User{}, err
	} else if wait > 0 {
		// An attempt while throttled counts as a failure: it restarts the
		// wait, so guessing through the cooldown doesn't pay.
		if err := s.Store.RecordLoginAttempt(username, ip, false, now); err != nil {
			return store.User{}, err
		}
		if wait, err = s.throttle(username, now); err != nil {
			return store.User{}, err
		}
		return store.User{}, &ThrottledError{Wait: wait}
	}
	user, hash, err := s.Store.UserByName(username)
	var ok bool
	switch {
	case errors.Is(err, store.ErrNotFound):
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password)) // same timing as a wrong password
	case err != nil:
		return store.User{}, err
	default:
		cmp := []byte(hash)
		if user.Disabled {
			cmp = dummyHash // same timing as an active account
		}
		ok = bcrypt.CompareHashAndPassword(cmp, []byte(password)) == nil && !user.Disabled
	}
	if err := s.Store.RecordLoginAttempt(username, ip, ok, now); err != nil {
		return store.User{}, err
	}
	if !ok {
		return store.User{}, ErrBadCredentials
	}
	return user, nil
}

// throttle returns how long username must wait before its next attempt.
func (s *Service) throttle(username string, now time.Time) (time.Duration, error) {
	n, last, err := s.Store.FailedLogins(username, now.Add(-config.LoginHardWindow))
	if err != nil {
		return 0, err
	}
	if n >= config.LoginHardAttempts {
		return last.Add(config.LoginHardWindow).Sub(now), nil
	}
	n, last, err = s.Store.FailedLogins(username, now.Add(-config.LoginSoftWindow))
	if err != nil {
		return 0, err
	}
	if n >= config.LoginSoftAttempts {
		return last.Add(config.LoginSoftWindow).Sub(now), nil
	}
	return 0, nil
}

// ---- web sessions ----

// StartSession starts a browser session and returns its token.
func (s *Service) StartSession(userID int64) (string, time.Time, error) {
	token, hash, err := NewToken()
	if err != nil {
		return "", time.Time{}, err
	}
	now := s.now()
	expires := now.Add(config.SessionIdle)
	return token, expires, s.Store.CreateSession(hash, userID, now, expires)
}

// Authenticate returns the session for token, its end moved SessionIdle
// ahead (but not past SessionMaxAge from its start).
// Peek checks a web session like Authenticate but doesn't extend it: for
// requests the page makes by itself (live updates), which mustn't keep an
// unattended browser signed in.
func (s *Service) Peek(token string) (store.Session, error) {
	if token == "" {
		return store.Session{}, ErrNoSession
	}
	now := s.now()
	sess, err := s.Store.SessionByHash(HashToken(token), now)
	if errors.Is(err, store.ErrNotFound) || err == nil && !now.Before(sess.CreatedAt.Add(config.SessionMaxAge)) {
		return store.Session{}, ErrNoSession
	}
	return sess, err
}

func (s *Service) Authenticate(token string) (store.Session, error) {
	if token == "" {
		return store.Session{}, ErrNoSession
	}
	hash := HashToken(token)
	now := s.now()
	sess, err := s.Store.SessionByHash(hash, now)
	if errors.Is(err, store.ErrNotFound) {
		return store.Session{}, ErrNoSession
	} else if err != nil {
		return store.Session{}, err
	}
	end := sess.CreatedAt.Add(config.SessionMaxAge)
	if !now.Before(end) {
		return store.Session{}, errors.Join(ErrNoSession, s.Store.DeleteSession(hash))
	}
	expires := now.Add(config.SessionIdle)
	if expires.After(end) {
		expires = end
	}
	if expires.Sub(sess.ExpiresAt) > time.Minute { // don't write on every request
		if err := s.Store.ExtendSession(hash, expires); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return store.Session{}, ErrNoSession
			}
			return store.Session{}, err
		}
		sess.ExpiresAt = expires
	}
	return sess, nil
}

// Logout ends the session for token.
func (s *Service) Logout(token string) error {
	if token == "" {
		return nil
	}
	return s.Store.DeleteSession(HashToken(token))
}

// ---- app devices ----

// RegisterDevice records a newly signed-in phone and returns its token,
// which the app keeps and sends as a bearer token.
func (s *Service) RegisterDevice(userID int64, name, platform string) (string, store.Device, error) {
	token, hash, err := NewToken()
	if err != nil {
		return "", store.Device{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Phone"
	}
	if utf8.RuneCountInString(name) > config.DeviceNameMaxLength {
		name = string([]rune(name)[:config.DeviceNameMaxLength])
	}
	switch platform {
	case "ios", "android":
	default:
		platform = "other"
	}
	d, err := s.Store.CreateDevice(hash, userID, name, platform, s.now())
	if err != nil {
		return "", d, err
	}
	// The activity log shows each new device: private to its owner.
	if err := s.Store.LogActivity(store.Activity{At: s.now(), OwnerID: &userID, Private: true, ActorID: &userID,
		SubjectType: store.SubjectDevice, SubjectID: d.ID, Kind: "signed in", Subject: d.Name, Detail: platform}); err != nil {
		return "", d, err
	}
	return token, d, nil
}

// ErrDeviceOff: the device was turned off from the website.
var ErrDeviceOff = errors.New("this device is turned off for your account: turn it back on from Account on the website")

// AuthenticateDevice returns the device and user for a bearer token;
// ErrDeviceOff, with both, when the device is turned off.
func (s *Service) AuthenticateDevice(token string) (store.Device, store.User, error) {
	if token == "" {
		return store.Device{}, store.User{}, ErrNoSession
	}
	now := s.now()
	d, u, err := s.Store.DeviceByHash(HashToken(token), now.Add(-config.DeviceIdleExpiry), now)
	if errors.Is(err, store.ErrNotFound) {
		return store.Device{}, store.User{}, ErrNoSession
	}
	if err == nil && d.Disabled {
		return d, u, ErrDeviceOff
	}
	return d, u, err
}

// Cleanup deletes expired sessions, stale devices, old login attempts and
// old task history.
func (s *Service) Cleanup() error {
	now := s.now()
	return s.Store.Cleanup(now, now.Add(-config.DeviceIdleExpiry), now.Add(-config.LoginAttemptRetention),
		now.Add(-config.TaskEventRetention), now.Add(-config.ActivityRetention), config.ActivityKeepPerFamily)
}

// ---- profile ----

// ValidateProfile returns why a profile can't be saved, or nil.
func ValidateProfile(p store.Profile) error {
	if utf8.RuneCountInString(p.DisplayName) > config.DisplayNameMaxLength {
		return errors.New("name is too long")
	}
	if err := ValidateEmail(p.Email); err != nil {
		return err
	}
	if p.Phone != "" && !validPhone(p.Phone) {
		return errors.New("phone number should look like +1 555 123 4567")
	}
	if !ValidTimezone(p.Timezone) {
		return errors.New("choose a time zone from the list")
	}
	return nil
}

// ValidateEmail returns why an address isn't acceptable ("" is), or nil.
func ValidateEmail(e string) error {
	if e == "" {
		return nil
	}
	at := strings.LastIndexByte(e, '@')
	if len(e) > config.EmailMaxLength || at < 1 || at == len(e)-1 || strings.ContainsAny(e, " \t\r\n<>,;") ||
		!strings.Contains(e[at:], ".") {
		return errors.New("that doesn't look like an email address")
	}
	return nil
}

func validPhone(p string) bool {
	digits := 0
	for _, c := range p {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case strings.ContainsRune("+-() .", c):
		default:
			return false
		}
	}
	return digits >= 10 && digits <= 15
}

// ValidTimezone reports whether name is a usable IANA zone name.
func ValidTimezone(name string) bool {
	if name == "" || name == "Local" {
		return false
	}
	_, err := time.LoadLocation(name)
	return err == nil
}
