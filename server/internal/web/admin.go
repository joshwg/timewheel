package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"timewheel/internal/auth"
	"timewheel/internal/config"
	"timewheel/internal/store"
)

// ---- users ----

type usersData struct {
	Users    []store.User
	Families []store.Family
	Tasks    map[int64]int // tasks owned, by user id
	New      newUserForm
}

type newUserForm struct {
	Username    string
	DisplayName string
	Email       string
	FamilyID    int64
	Admin       bool
}

func (s *Server) renderUsers(w http.ResponseWriter, r *http.Request, status int, form newUserForm, errMsg string) {
	var d usersData
	var err error
	if d.Users, err = s.cfg.Store.Users(); err != nil {
		s.serverError(w, err)
		return
	}
	if d.Families, err = s.cfg.Store.Families(); err != nil {
		s.serverError(w, err)
		return
	}
	if d.Tasks, err = s.cfg.Store.TaskCountsByOwner(); err != nil {
		s.serverError(w, err)
		return
	}
	d.New = form
	s.render(w, r, status, "users", page{Title: "Users", Err: errMsg, Data: d})
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request) {
	s.renderUsers(w, r, http.StatusOK, newUserForm{}, "")
}

// familyFromForm reads a family select: "" or "0" is no family.
func (s *Server) familyFromForm(r *http.Request) (*int64, error) {
	id, _ := strconv.ParseInt(r.PostFormValue("family"), 10, 64)
	if id == 0 {
		return nil, nil
	}
	if _, err := s.cfg.Store.Family(id); err != nil {
		return nil, errors.New("that family doesn't exist")
	}
	return &id, nil
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	form := newUserForm{
		Username:    strings.TrimSpace(r.PostFormValue("username")),
		DisplayName: strings.TrimSpace(r.PostFormValue("display_name")),
		Email:       strings.TrimSpace(r.PostFormValue("email")),
		Admin:       r.PostFormValue("admin") == "1",
	}
	fail := func(err error) { s.renderUsers(w, r, http.StatusBadRequest, form, err.Error()) }
	family, err := s.familyFromForm(r)
	if err != nil {
		fail(err)
		return
	}
	if family != nil {
		form.FamilyID = *family
	}
	u, err := CreateUser(s.cfg.Auth, store.NewUser{Username: form.Username, DisplayName: form.DisplayName,
		Email: form.Email, IsAdmin: form.Admin, FamilyID: family, Timezone: s.cfg.DefaultTimezone}, r.PostFormValue("password"))
	if err != nil {
		if errors.Is(err, store.ErrUsernameTaken) || isInputError(err) {
			fail(err)
			return
		}
		s.serverError(w, err)
		return
	}
	s.cfg.Log.Printf("admin %s created user %s", currentUser(r).Username, u.Username)
	redirect(w, r, "/admin/users", "user")
}

// inputError is a problem with what an administrator entered.
type inputError struct{ error }

func isInputError(err error) bool {
	var ie inputError
	return errors.As(err, &ie)
}

// CreateUser validates and adds an account (the admin page's and the
// command line's).
func CreateUser(a *auth.Service, n store.NewUser, password string) (store.User, error) {
	if err := auth.ValidateUsername(n.Username); err != nil {
		return store.User{}, inputError{err}
	}
	if err := auth.ValidatePassword(password); err != nil {
		return store.User{}, inputError{err}
	}
	if utf8.RuneCountInString(n.DisplayName) > config.DisplayNameMaxLength {
		return store.User{}, inputError{errors.New("name is too long")}
	}
	if err := auth.ValidateEmail(n.Email); err != nil {
		return store.User{}, inputError{err}
	}
	if n.DisplayName == "" {
		n.DisplayName = n.Username
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return store.User{}, err
	}
	n.PasswordHash = hash
	return a.Store.CreateUser(n, time.Now())
}

type userData struct {
	Edit     store.User
	Families []store.Family
	Devices  []store.Device
	Tasks    int
	// Their tasks (own and family's) and recipe books, for an
	// administrator to open and change for them.
	TaskList []store.Task
	Books    []store.Book
}

func (s *Server) renderUser(w http.ResponseWriter, r *http.Request, status int, u store.User, errMsg string) {
	d := userData{Edit: u}
	var err error
	if d.Families, err = s.cfg.Store.Families(); err != nil {
		s.serverError(w, err)
		return
	}
	if d.Devices, err = s.cfg.Store.UserDevices(u.ID); err != nil {
		s.serverError(w, err)
		return
	}
	counts, err := s.cfg.Store.TaskCountsByOwner()
	if err != nil {
		s.serverError(w, err)
		return
	}
	d.Tasks = counts[u.ID]
	if d.TaskList, err = s.cfg.Store.VisibleTasks(u); err != nil {
		s.serverError(w, err)
		return
	}
	if d.Books, err = s.cfg.Store.Books(u, "", false, config.BookSearchResults); err != nil {
		s.serverError(w, err)
		return
	}
	s.render(w, r, status, "user", page{Title: u.Name(), Nav: "users", Err: errMsg, Data: d})
}

// loadUser finds the {id} user, answering 404 otherwise.
func (s *Server) loadUser(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return store.User{}, false
	}
	u, err := s.cfg.Store.User(id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return store.User{}, false
	} else if err != nil {
		s.serverError(w, err)
		return store.User{}, false
	}
	return u, true
}

func (s *Server) userPage(w http.ResponseWriter, r *http.Request) {
	if u, ok := s.loadUser(w, r); ok {
		s.renderUser(w, r, http.StatusOK, u, "")
	}
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	u, ok := s.loadUser(w, r)
	if !ok {
		return
	}
	a := store.AdminUpdate{
		DisplayName: strings.TrimSpace(r.PostFormValue("display_name")),
		Email:       strings.TrimSpace(r.PostFormValue("email")),
		IsAdmin:     r.PostFormValue("admin") == "1",
		Disabled:    r.PostFormValue("disabled") == "1",
	}
	fail := func(err error) {
		u.DisplayName, u.Email, u.IsAdmin, u.Disabled = a.DisplayName, a.Email, a.IsAdmin, a.Disabled
		s.renderUser(w, r, http.StatusBadRequest, u, err.Error())
	}
	var err error
	if a.FamilyID, err = s.familyFromForm(r); err != nil {
		fail(err)
		return
	}
	if a.DisplayName == "" {
		a.DisplayName = u.Username
	}
	if utf8.RuneCountInString(a.DisplayName) > config.DisplayNameMaxLength {
		fail(errors.New("name is too long"))
		return
	}
	if err := auth.ValidateEmail(a.Email); err != nil {
		fail(err)
		return
	}
	if err := s.cfg.Store.AdminUpdateUser(u.ID, a); err != nil {
		if errors.Is(err, store.ErrLastAdmin) {
			fail(err)
			return
		}
		s.serverError(w, err)
		return
	}
	s.cfg.Log.Printf("admin %s updated user %s (admin=%v disabled=%v)", currentUser(r).Username, u.Username, a.IsAdmin, a.Disabled)
	redirect(w, r, fmt.Sprintf("/admin/users/%d", u.ID), "saved")
}

func (s *Server) resetPassword(w http.ResponseWriter, r *http.Request) {
	u, ok := s.loadUser(w, r)
	if !ok {
		return
	}
	if err := s.cfg.Auth.SetPassword(u.ID, r.PostFormValue("password")); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.serverError(w, err)
			return
		}
		s.renderUser(w, r, http.StatusBadRequest, u, err.Error())
		return
	}
	s.cfg.Log.Printf("admin %s set the password of %s", currentUser(r).Username, u.Username)
	if u.ID == currentUser(r).ID { // their own sessions ended too
		token, expires, err := s.cfg.Auth.StartSession(u.ID)
		if err != nil {
			s.serverError(w, err)
			return
		}
		s.setSessionCookie(w, token, expires)
	}
	redirect(w, r, fmt.Sprintf("/admin/users/%d", u.ID), "reset")
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	u, ok := s.loadUser(w, r)
	if !ok {
		return
	}
	if u.ID == currentUser(r).ID {
		s.renderUser(w, r, http.StatusBadRequest, u, "You can't delete your own account.")
		return
	}
	if err := s.cfg.Store.DeleteUser(u.ID); err != nil {
		if errors.Is(err, store.ErrLastAdmin) {
			s.renderUser(w, r, http.StatusBadRequest, u, err.Error())
			return
		}
		s.serverError(w, err)
		return
	}
	s.cfg.Log.Printf("admin %s deleted user %s", currentUser(r).Username, u.Username)
	redirect(w, r, "/admin/users", "deleted")
}

// ---- families ----

type familiesData struct {
	Families []store.Family
	Members  map[int64][]store.User
	NewName  string
}

func (s *Server) renderFamilies(w http.ResponseWriter, r *http.Request, status int, newName, errMsg string) {
	d := familiesData{NewName: newName, Members: map[int64][]store.User{}}
	var err error
	if d.Families, err = s.cfg.Store.Families(); err != nil {
		s.serverError(w, err)
		return
	}
	users, err := s.cfg.Store.Users()
	if err != nil {
		s.serverError(w, err)
		return
	}
	for _, u := range users {
		if u.FamilyID != nil {
			d.Members[*u.FamilyID] = append(d.Members[*u.FamilyID], u)
		}
	}
	s.render(w, r, status, "families", page{Title: "Families", Err: errMsg, Data: d})
}

func (s *Server) familiesPage(w http.ResponseWriter, r *http.Request) {
	s.renderFamilies(w, r, http.StatusOK, "", "")
}

func validFamilyName(name string) error {
	if name == "" {
		return errors.New("a family needs a name")
	}
	if utf8.RuneCountInString(name) > config.FamilyNameMaxLength {
		return fmt.Errorf("family name must be at most %d characters", config.FamilyNameMaxLength)
	}
	return nil
}

func (s *Server) createFamily(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	if err := validFamilyName(name); err != nil {
		s.renderFamilies(w, r, http.StatusBadRequest, name, err.Error())
		return
	}
	if _, err := s.cfg.Store.CreateFamily(name, time.Now()); err != nil {
		if errors.Is(err, store.ErrFamilyTaken) {
			s.renderFamilies(w, r, http.StatusBadRequest, name, err.Error())
			return
		}
		s.serverError(w, err)
		return
	}
	redirect(w, r, "/admin/families", "family")
}

func (s *Server) renameFamily(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if err := validFamilyName(name); err != nil {
		s.renderFamilies(w, r, http.StatusBadRequest, "", err.Error())
		return
	}
	if err := s.cfg.Store.RenameFamily(id, name); err != nil {
		switch {
		case errors.Is(err, store.ErrFamilyTaken):
			s.renderFamilies(w, r, http.StatusBadRequest, "", err.Error())
		case errors.Is(err, store.ErrNotFound):
			http.NotFound(w, r)
		default:
			s.serverError(w, err)
		}
		return
	}
	redirect(w, r, "/admin/families", "saved")
}

func (s *Server) deleteFamily(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := s.cfg.Store.DeleteFamily(id); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, err)
		return
	}
	s.cfg.Log.Printf("admin %s deleted family %d", currentUser(r).Username, id)
	redirect(w, r, "/admin/families", "deleted")
}

// ---- a user's devices ----

// adminDevice runs a change to the {did} device of the {id} user and
// tells them; what describes it given the device's name in quotes
// ("turned off your device %s").
func (s *Server) adminDevice(w http.ResponseWriter, r *http.Request, msg, what string, fn func(userID, deviceID int64) error) {
	u, ok := s.loadUser(w, r)
	if !ok {
		return
	}
	did, _ := strconv.ParseInt(r.PathValue("did"), 10, 64)
	devices, err := s.cfg.Store.UserDevices(u.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	name := ""
	for _, d := range devices {
		if d.ID == did {
			name = d.Name
		}
	}
	if name == "" {
		http.NotFound(w, r)
		return
	}
	if err := fn(u.ID, did); err != nil {
		s.serverError(w, err)
		return
	}
	s.cfg.Tasks.TellOwner(currentUser(r), u.ID, u.FamilyID, fmt.Sprintf(what, "“"+name+"”"), "/account")
	redirect(w, r, fmt.Sprintf("/admin/users/%d", u.ID), msg)
}

func (s *Server) adminDeviceOn(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("on") == "1"
	msg, what := "deviceoff", "turned off your device %s"
	if on {
		msg, what = "deviceon", "turned your device %s back on"
	}
	s.adminDevice(w, r, msg, what, func(userID, deviceID int64) error {
		return s.cfg.Store.SetDeviceDisabled(deviceID, userID, !on)
	})
}

func (s *Server) adminDeleteDevice(w http.ResponseWriter, r *http.Request) {
	s.adminDevice(w, r, "device", "removed your device %s", func(userID, deviceID int64) error {
		return s.cfg.Store.DeleteDevice(deviceID, userID)
	})
}
