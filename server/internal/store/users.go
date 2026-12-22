// Users and families.

package store

import (
	"database/sql"
	"strings"
	"time"
)

// User is an account. The password hash is read only by PasswordHash and
// UserByName, so it isn't carried around.
type User struct {
	ID          int64
	Username    string
	DisplayName string
	Email       string
	Phone       string
	SMSOptInAt  *time.Time
	IsAdmin     bool
	Disabled    bool
	FamilyID    *int64
	FamilyName  string // "" without a family
	Timezone    string
	NotifyPush  bool
	NotifyEmail bool
	Clock24     bool // shows times as 18:30 rather than 6:30 PM
	CreatedAt   time.Time
}

// Name is how the user is shown: the display name, else the username.
func (u User) Name() string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.Username
}

// InFamily reports whether the user belongs to family id.
func (u User) InFamily(id *int64) bool {
	return id != nil && u.FamilyID != nil && *u.FamilyID == *id
}

// userCols are the columns scanUser reads, with the users table as u and
// families joined as f.
const userCols = `u.id, u.username, u.display_name, u.email, u.phone, u.sms_opt_in_at, u.is_admin, u.disabled,
	u.family_id, COALESCE(f.name, ''), u.timezone, u.notify_push, u.notify_email, u.clock24, u.created_at`

const userFrom = ` FROM users u LEFT JOIN families f ON f.id = u.family_id `

type scanner interface{ Scan(...any) error }

func scanUser(row scanner, extra ...any) (User, error) {
	var u User
	var optIn, family sql.NullInt64
	var created int64
	dest := append([]any{&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Phone, &optIn, &u.IsAdmin, &u.Disabled,
		&family, &u.FamilyName, &u.Timezone, &u.NotifyPush, &u.NotifyEmail, &u.Clock24, &created}, extra...)
	if err := row.Scan(dest...); err != nil {
		return User{}, notFound(err)
	}
	u.SMSOptInAt = fromNull(optIn)
	u.FamilyID = idFromNull(family)
	u.CreatedAt = fromMS(created)
	return u, nil
}

// NewUser is what CreateUser needs.
type NewUser struct {
	Username     string
	DisplayName  string
	Email        string
	PasswordHash string
	IsAdmin      bool
	FamilyID     *int64
	Timezone     string
}

// CreateUser adds an account.
func (s *Store) CreateUser(n NewUser, now time.Time) (User, error) {
	res, err := s.db.Exec(`INSERT INTO users (username, display_name, email, password_hash, is_admin, family_id, timezone, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		n.Username, n.DisplayName, n.Email, n.PasswordHash, n.IsAdmin, idPtr(n.FamilyID), n.Timezone, ms(now))
	if err != nil {
		if isUnique(err) {
			return User{}, ErrUsernameTaken
		}
		return User{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, err
	}
	return s.User(id)
}

// isUnique reports whether err is a UNIQUE constraint failure.
func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// User returns the user with this id.
func (s *Store) User(id int64) (User, error) {
	return scanUser(s.db.QueryRow("SELECT "+userCols+userFrom+"WHERE u.id = ?", id))
}

// UserByName returns the user with this username (ignoring case) and its
// password hash.
func (s *Store) UserByName(username string) (User, string, error) {
	var hash string
	u, err := scanUser(s.db.QueryRow("SELECT "+userCols+", u.password_hash"+userFrom+"WHERE u.username = ?", username), &hash)
	return u, hash, err
}

// PasswordHash returns a user's password hash.
func (s *Store) PasswordHash(id int64) (string, error) {
	var hash string
	err := s.db.QueryRow("SELECT password_hash FROM users WHERE id = ?", id).Scan(&hash)
	return hash, notFound(err)
}

// Users returns every user, by family then name.
func (s *Store) Users() ([]User, error) {
	return s.queryUsers("SELECT " + userCols + userFrom + "ORDER BY f.name IS NULL, f.name, u.display_name, u.username")
}

// FamilyMembers returns the enabled users of a family, by name.
func (s *Store) FamilyMembers(familyID int64) ([]User, error) {
	return s.queryUsers("SELECT "+userCols+userFrom+"WHERE u.family_id = ? AND u.disabled = 0 ORDER BY u.display_name, u.username", familyID)
}

func (s *Store) queryUsers(query string, args ...any) ([]User, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// Profile is what a user may change about themselves.
type Profile struct {
	DisplayName string
	Email       string
	Phone       string
	Timezone    string
	NotifyPush  bool
	NotifyEmail bool
	Clock24     bool
}

// UpdateProfile saves a user's own settings.
func (s *Store) UpdateProfile(id int64, p Profile) error {
	return affected(s.db.Exec(`UPDATE users SET display_name = ?, email = ?, phone = ?, timezone = ?, notify_push = ?, notify_email = ?,
		clock24 = ? WHERE id = ?`, p.DisplayName, p.Email, p.Phone, p.Timezone, p.NotifyPush, p.NotifyEmail, p.Clock24, id))
}

// AdminUpdate is what an administrator may change about a user.
type AdminUpdate struct {
	DisplayName string
	Email       string
	FamilyID    *int64
	IsAdmin     bool
	Disabled    bool
}

// AdminUpdateUser saves an administrator's changes, refusing to leave no
// enabled administrator. Disabling a user ends their sessions and devices.
func (s *Store) AdminUpdateUser(id int64, a AdminUpdate) error {
	return s.tx(func(tx *sql.Tx) error {
		if !a.IsAdmin || a.Disabled {
			var others int
			if err := tx.QueryRow("SELECT COUNT(*) FROM users WHERE is_admin = 1 AND disabled = 0 AND id != ?", id).Scan(&others); err != nil {
				return err
			}
			var wasAdmin bool
			if err := tx.QueryRow("SELECT is_admin AND NOT disabled FROM users WHERE id = ?", id).Scan(&wasAdmin); err != nil {
				return notFound(err)
			}
			if wasAdmin && others == 0 {
				return ErrLastAdmin
			}
		}
		if err := affected(tx.Exec(`UPDATE users SET display_name = ?, email = ?, family_id = ?, is_admin = ?, disabled = ? WHERE id = ?`,
			a.DisplayName, a.Email, idPtr(a.FamilyID), a.IsAdmin, a.Disabled, id)); err != nil {
			return err
		}
		// Unassign the user from shared tasks in families they no longer belong to.
		if a.FamilyID == nil {
			if _, err := tx.Exec(`UPDATE tasks SET assignee_id = NULL WHERE assignee_id = ? AND family_id IS NOT NULL`, id); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(`UPDATE tasks SET assignee_id = NULL WHERE assignee_id = ? AND family_id IS NOT NULL AND family_id != ?`, id, *a.FamilyID); err != nil {
				return err
			}
		}
		if a.Disabled {
			return endAccess(tx, id)
		}
		return nil
	})
}

// endAccess deletes a user's web sessions, app devices and emailed links.
func endAccess(tx *sql.Tx, userID int64) error {
	if _, err := tx.Exec("DELETE FROM email_links WHERE user_id = ?", userID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM sessions WHERE user_id = ?", userID); err != nil {
		return err
	}
	_, err := tx.Exec("DELETE FROM devices WHERE user_id = ?", userID)
	return err
}

// SetPasswordHash sets a user's password hash and ends all their web
// sessions, app devices and emailed links.
func (s *Store) SetPasswordHash(id int64, hash string) error {
	return s.tx(func(tx *sql.Tx) error {
		if err := affected(tx.Exec("UPDATE users SET password_hash = ? WHERE id = ?", hash, id)); err != nil {
			return err
		}
		return endAccess(tx, id)
	})
}

// DeleteUser deletes a user, their sessions, devices and the tasks they
// own, refusing to delete the last enabled administrator.
func (s *Store) DeleteUser(id int64) error {
	return s.tx(func(tx *sql.Tx) error {
		var admins int
		if err := tx.QueryRow("SELECT COUNT(*) FROM users WHERE is_admin = 1 AND disabled = 0 AND id != ?", id).Scan(&admins); err != nil {
			return err
		}
		var isAdmin bool
		if err := tx.QueryRow("SELECT is_admin AND NOT disabled FROM users WHERE id = ?", id).Scan(&isAdmin); err != nil {
			return notFound(err)
		}
		if isAdmin && admins == 0 {
			return ErrLastAdmin
		}
		_, err := tx.Exec("DELETE FROM users WHERE id = ?", id)
		return err
	})
}

// CountUsers returns how many users there are.
func (s *Store) CountUsers() (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n)
	return n, err
}

// ---- families ----

// Family is a household: its members see and share each other's family
// tasks.
type Family struct {
	ID        int64
	Name      string
	Members   int
	Tasks     int
	CreatedAt time.Time
}

// CreateFamily adds a family.
func (s *Store) CreateFamily(name string, now time.Time) (Family, error) {
	res, err := s.db.Exec("INSERT INTO families (name, created_at) VALUES (?, ?)", name, ms(now))
	if err != nil {
		if isUnique(err) {
			return Family{}, ErrFamilyTaken
		}
		return Family{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Family{}, err
	}
	return s.Family(id)
}

const familyCols = `f.id, f.name, f.created_at,
	(SELECT COUNT(*) FROM users u WHERE u.family_id = f.id),
	(SELECT COUNT(*) FROM tasks t WHERE t.family_id = f.id)`

func scanFamily(row scanner) (Family, error) {
	var f Family
	var created int64
	if err := row.Scan(&f.ID, &f.Name, &created, &f.Members, &f.Tasks); err != nil {
		return Family{}, notFound(err)
	}
	f.CreatedAt = fromMS(created)
	return f, nil
}

// Family returns the family with this id.
func (s *Store) Family(id int64) (Family, error) {
	return scanFamily(s.db.QueryRow("SELECT "+familyCols+" FROM families f WHERE f.id = ?", id))
}

// Families returns every family, by name.
func (s *Store) Families() ([]Family, error) {
	rows, err := s.db.Query("SELECT " + familyCols + " FROM families f ORDER BY f.name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Family
	for rows.Next() {
		f, err := scanFamily(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// RenameFamily changes a family's name.
func (s *Store) RenameFamily(id int64, name string) error {
	err := affected(s.db.Exec("UPDATE families SET name = ? WHERE id = ?", name, id))
	if isUnique(err) {
		return ErrFamilyTaken
	}
	return err
}

// DeleteFamily deletes a family and its shared tasks; its members stay,
// without a family.
func (s *Store) DeleteFamily(id int64) error {
	return affected(s.db.Exec("DELETE FROM families WHERE id = ?", id))
}
