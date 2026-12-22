// Web sessions, app devices and login attempts. Sessions and devices are
// found by the SHA-256 of their token, so a copy of the database holds no
// usable credential.

package store

import (
	"database/sql"
	"time"
)

// Session is a logged-in browser.
type Session struct {
	User      User
	CreatedAt time.Time
	ExpiresAt time.Time
}

// CreateSession records a session for user userID.
func (s *Store) CreateSession(tokenHash string, userID int64, created, expires time.Time) error {
	_, err := s.db.Exec("INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
		tokenHash, userID, ms(created), ms(expires))
	return err
}

// SessionByHash finds the unexpired session with this token hash, with its
// (enabled) user.
func (s *Store) SessionByHash(tokenHash string, now time.Time) (Session, error) {
	var sess Session
	var created, expires int64
	u, err := scanUser(s.db.QueryRow("SELECT "+userCols+", s.created_at, s.expires_at"+userFrom+
		"JOIN sessions s ON s.user_id = u.id WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled = 0",
		tokenHash, ms(now)), &created, &expires)
	if err != nil {
		return Session{}, err
	}
	sess.User, sess.CreatedAt, sess.ExpiresAt = u, fromMS(created), fromMS(expires)
	return sess, nil
}

// ExtendSession moves a session's end to expires.
func (s *Store) ExtendSession(tokenHash string, expires time.Time) error {
	return affected(s.db.Exec("UPDATE sessions SET expires_at = ? WHERE token_hash = ?", ms(expires), tokenHash))
}

// DeleteSession ends one session.
func (s *Store) DeleteSession(tokenHash string) error {
	_, err := s.db.Exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash)
	return err
}

// ---- devices ----

// Device is a phone signed in to the app.
type Device struct {
	ID        int64
	UserID    int64
	Name      string
	Platform  string // "ios", "android" or "other"
	PushToken string // Expo push token, "" until the app registers one
	// Disabled devices were turned off from the website: they can't use
	// the account and get no notifications.
	Disabled   bool
	CreatedAt  time.Time
	LastSeenAt time.Time
}

const deviceCols = "d.id, d.user_id, d.name, d.platform, d.push_token, d.disabled, d.created_at, d.last_seen_at"

func scanDevice(row scanner, extra ...any) (Device, error) {
	var d Device
	var created, seen int64
	if err := row.Scan(append([]any{&d.ID, &d.UserID, &d.Name, &d.Platform, &d.PushToken, &d.Disabled, &created, &seen}, extra...)...); err != nil {
		return Device{}, notFound(err)
	}
	d.CreatedAt, d.LastSeenAt = fromMS(created), fromMS(seen)
	return d, nil
}

// CreateDevice records a newly signed-in device.
func (s *Store) CreateDevice(tokenHash string, userID int64, name, platform string, now time.Time) (Device, error) {
	res, err := s.db.Exec(`INSERT INTO devices (token_hash, user_id, name, platform, created_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?)`, tokenHash, userID, name, platform, ms(now), ms(now))
	if err != nil {
		return Device{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Device{}, err
	}
	return scanDevice(s.db.QueryRow("SELECT "+deviceCols+" FROM devices d WHERE d.id = ?", id))
}

// DeviceByHash finds the device with this token hash that has been seen
// since `since`, with its (enabled) user, and marks it seen at now. The
// device may be turned off (Disabled): the caller decides.
func (s *Store) DeviceByHash(tokenHash string, since, now time.Time) (Device, User, error) {
	var d Device
	var created, seen int64
	u, err := scanUser(s.db.QueryRow("SELECT "+userCols+", d.id, d.name, d.platform, d.push_token, d.disabled, d.created_at, d.last_seen_at"+userFrom+
		"JOIN devices d ON d.user_id = u.id WHERE d.token_hash = ? AND d.last_seen_at > ? AND u.disabled = 0",
		tokenHash, ms(since)), &d.ID, &d.Name, &d.Platform, &d.PushToken, &d.Disabled, &created, &seen)
	if err != nil {
		return Device{}, User{}, err
	}
	lastSeen := fromMS(seen)
	d.UserID, d.CreatedAt, d.LastSeenAt = u.ID, fromMS(created), lastSeen
	if !d.Disabled && now.Sub(lastSeen) >= time.Minute {
		if _, err := s.db.Exec("UPDATE devices SET last_seen_at = ? WHERE id = ?", ms(now), d.ID); err != nil {
			return Device{}, User{}, err
		}
		d.LastSeenAt = now
	}
	return d, u, nil
}

// UserDevices returns a user's devices, most recently seen first.
func (s *Store) UserDevices(userID int64) ([]Device, error) {
	rows, err := s.db.Query("SELECT "+deviceCols+" FROM devices d WHERE d.user_id = ? ORDER BY d.last_seen_at DESC", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// PushTokens returns the push tokens of a user's devices that are on.
func (s *Store) PushTokens(userID int64) ([]string, error) {
	rows, err := s.db.Query("SELECT push_token FROM devices WHERE user_id = ? AND push_token != '' AND disabled = 0", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// SetPushToken records a device's push token. The same token on another
// device record (the app reinstalled, or another account on the phone) is
// cleared, so a phone gets each notification once and only for whoever is
// signed in on it now.
func (s *Store) SetPushToken(deviceID int64, token string) error {
	return s.tx(func(tx *sql.Tx) error {
		if token != "" {
			if _, err := tx.Exec("UPDATE devices SET push_token = '' WHERE push_token = ? AND id != ?", token, deviceID); err != nil {
				return err
			}
		}
		return affected(tx.Exec("UPDATE devices SET push_token = ? WHERE id = ?", token, deviceID))
	})
}

// ClearPushToken forgets a push token the push service says is no longer
// registered.
func (s *Store) ClearPushToken(token string) error {
	_, err := s.db.Exec("UPDATE devices SET push_token = '' WHERE push_token = ?", token)
	return err
}

// SetDeviceDisabled turns a device off or back on. userID must own it.
func (s *Store) SetDeviceDisabled(id, userID int64, disabled bool) error {
	return affected(s.db.Exec("UPDATE devices SET disabled = ? WHERE id = ? AND user_id = ?", disabled, id, userID))
}

// DeleteDevice signs a device out. userID must own it.
func (s *Store) DeleteDevice(id, userID int64) error {
	return affected(s.db.Exec("DELETE FROM devices WHERE id = ? AND user_id = ?", id, userID))
}

// ---- login attempts and cleanup ----

// RecordLoginAttempt records a login attempt for throttling and auditing.
func (s *Store) RecordLoginAttempt(username, ip string, ok bool, at time.Time) error {
	_, err := s.db.Exec("INSERT INTO login_attempts (username, ip, ok, attempted_at) VALUES (?, ?, ?, ?)",
		username, ip, ok, ms(at))
	return err
}

// FailedLogins returns how many failed logins username had after since,
// and when the last one was (zero when none).
func (s *Store) FailedLogins(username string, since time.Time) (int, time.Time, error) {
	var n int
	var last sql.NullInt64
	err := s.db.QueryRow(`SELECT COUNT(*), MAX(attempted_at) FROM login_attempts
		WHERE username = ? AND ok = 0 AND attempted_at > ?`, username, ms(since)).Scan(&n, &last)
	if err != nil || !last.Valid {
		return 0, time.Time{}, err
	}
	return n, fromMS(last.Int64), nil
}

// Cleanup deletes expired sessions and email links, devices unused since deviceSince,
// login attempts before attemptsBefore, task history before eventsBefore,
// and activity entries before activityBefore beyond each family's newest
// activityKeep.
func (s *Store) Cleanup(now, deviceSince, attemptsBefore, eventsBefore, activityBefore time.Time, activityKeep int) error {
	for _, q := range []struct {
		sql string
		arg time.Time
	}{
		{"DELETE FROM sessions WHERE expires_at <= ?", now},
		{"DELETE FROM email_links WHERE expires_at <= ?", now},
		{"DELETE FROM devices WHERE last_seen_at <= ?", deviceSince},
		{"DELETE FROM login_attempts WHERE attempted_at < ?", attemptsBefore},
		{"DELETE FROM task_events WHERE at < ?", eventsBefore},
	} {
		if _, err := s.db.Exec(q.sql, ms(q.arg)); err != nil {
			return err
		}
	}
	return pruneActivity(s.db, activityBefore, activityKeep)
}
