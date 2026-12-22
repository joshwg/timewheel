// The Done and Skip links in reminder emails. Like sessions, they are
// found by the SHA-256 of their token.

package store

import "time"

// EmailLink is what one emailed link may do: answer one occurrence of one
// task, as one user.
type EmailLink struct {
	User   User
	TaskID int64
	DueAt  time.Time // the occurrence it answers
}

// CreateEmailLink records a link sent to u (at their current address) for
// the occurrence of task taskID due at due.
func (s *Store) CreateEmailLink(tokenHash string, u User, taskID int64, due, created, expires time.Time) error {
	_, err := s.db.Exec(`INSERT INTO email_links (token_hash, user_id, email, task_id, due_at, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, tokenHash, u.ID, u.Email, taskID, ms(due), ms(created), ms(expires))
	return err
}

// EmailLinkByHash finds the unexpired link with this token hash. The user
// must be enabled and still have the address it was sent to.
func (s *Store) EmailLinkByHash(tokenHash string, now time.Time) (EmailLink, error) {
	var l EmailLink
	var due int64
	u, err := scanUser(s.db.QueryRow("SELECT "+userCols+", l.task_id, l.due_at"+userFrom+
		"JOIN email_links l ON l.user_id = u.id WHERE l.token_hash = ? AND l.expires_at > ? AND l.email = u.email AND u.disabled = 0",
		tokenHash, ms(now)), &l.TaskID, &due)
	if err != nil {
		return EmailLink{}, err
	}
	l.User, l.DueAt = u, fromMS(due)
	return l, nil
}

// DeleteEmailLink ends one link.
func (s *Store) DeleteEmailLink(tokenHash string) error {
	_, err := s.db.Exec("DELETE FROM email_links WHERE token_hash = ?", tokenHash)
	return err
}
