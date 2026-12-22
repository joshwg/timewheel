// Recipe books: named sets of task recipes. Anyone can make one and add
// copies of tasks they can see to it. A task can be in any number of
// books: each holds its own copy, linked to the task. A book belongs to its owner and
// their family, who may change it; a public one can also be found and
// imported by everyone else. Importing (a public book, or an exported
// file) makes the importer's own copy of the book and a task from every
// recipe in it, all paused: they turn the book on as a whole or one recipe
// at a time.

package tasks

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"timewheel/internal/config"
	"timewheel/internal/schedule"
	"timewheel/internal/store"
)

// ErrBookForbidden: the user may see the book but not change it.
var ErrBookForbidden = errors.New("you can't change that task list")

// ---- access ----

// CanSeeBook reports whether u may see b: their own or their family's
// book, or a public one.
func CanSeeBook(u store.User, b store.Book) bool { return CanEditBook(u, b) || b.Public }

// CanEditBook reports whether u may change b and turn its tasks on and
// off: its owner or their family, or an administrator.
func CanEditBook(u store.User, b store.Book) bool { return ownBook(u, b) || u.IsAdmin }

// ownBook reports whether b is u's or their family's.
func ownBook(u store.User, b store.Book) bool { return b.OwnerID == u.ID || u.InFamily(b.FamilyID) }

// CanDeleteBook reports whether u may delete b: its owner, or an
// administrator.
func CanDeleteBook(u store.User, b store.Book) bool { return b.OwnerID == u.ID || u.IsAdmin }

// CanImportBook reports whether u may import b: someone else's public
// book (not their own or their family's).
func CanImportBook(u store.User, b store.Book) bool { return b.Public && !ownBook(u, b) }

// GetBook returns a book u may see.
func (s *Service) GetBook(u store.User, id int64) (store.Book, error) {
	b, err := s.Store.Book(id)
	if err != nil {
		return store.Book{}, err
	}
	if !CanSeeBook(u, b) {
		return store.Book{}, store.ErrNotFound
	}
	return b, nil
}

func (s *Service) editableBook(u store.User, id int64) (store.Book, error) {
	b, err := s.GetBook(u, id)
	if err != nil {
		return store.Book{}, err
	}
	if !CanEditBook(u, b) {
		return store.Book{}, ErrBookForbidden
	}
	return b, nil
}

// ---- listing ----

// Books returns, by name, the books u owns or shares with their family
// and other people's public books, each whose name contains q (case
// ignored; all when q is "").
func (s *Service) Books(u store.User, q string) (mine, public []store.Book, err error) {
	if mine, err = s.Store.Books(u, q, false, config.BookSearchResults); err != nil {
		return nil, nil, err
	}
	public, err = s.Store.Books(u, q, true, config.BookSearchResults)
	return mine, public, err
}

// RecipeState says where a recipe's task stands for u: "on", "paused",
// "finished" (a one-time task done), or "none" when it has no task u can
// see (turning it on makes one).
func RecipeState(u store.User, r store.Recipe) string {
	switch {
	case r.TaskID == nil || !CanSee(u, store.Task{OwnerID: r.TaskOwnerID, FamilyID: r.TaskFamilyID}):
		return "none"
	case r.TaskPaused:
		return "paused"
	case r.TaskFinished:
		return "finished"
	}
	return "on"
}

// RecipeTask returns the id of a recipe's task when u may open it, else 0.
func RecipeTask(u store.User, r store.Recipe) int64 {
	if r.TaskID == nil || !CanSee(u, store.Task{OwnerID: r.TaskOwnerID, FamilyID: r.TaskFamilyID}) {
		return 0
	}
	return *r.TaskID
}

// DescribeRecipe says a recipe's schedule in words, with h24 on a 24-hour
// clock. A one-time recipe has no date: it is scheduled from the day it is
// made into a task.
func DescribeRecipe(r store.Recipe, h24 bool) string {
	if r.Rule.Repeat == schedule.Once {
		return "Once at " + schedule.FormatTimeOfDay(r.Rule.TimeOfDay, h24)
	}
	return r.Rule.Describe(h24)
}

// ---- changing books ----

// BookInput is a book's own fields as a person enters them.
type BookInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Public      bool   `json:"public"`
}

// checkBook trims and checks in.
func checkBook(in BookInput) (BookInput, error) {
	in.Name = strings.Join(strings.Fields(in.Name), " ")
	in.Description = strings.TrimSpace(strings.ReplaceAll(in.Description, "\r\n", "\n"))
	if in.Name == "" {
		return in, invalid("a name is required")
	}
	if utf8.RuneCountInString(in.Name) > config.BookNameMaxLength {
		return in, invalid("name must be at most %d characters", config.BookNameMaxLength)
	}
	if utf8.RuneCountInString(in.Description) > config.BookDescriptionMaxLength {
		return in, invalid("description must be at most %d characters", config.BookDescriptionMaxLength)
	}
	return in, nil
}

// bookError turns the store's expected book errors into messages for the user.
func bookError(err error, name string) error {
	switch {
	case errors.Is(err, store.ErrBookNameTaken):
		return invalid("you or your family already have a task list called %s", quote(name))
	case errors.Is(err, store.ErrBookFull):
		return invalid("a task list can hold at most %d tasks", config.BookRecipesMax)
	}
	return err
}

// CreateBook makes an empty book owned by u (and their family).
func (s *Service) CreateBook(u store.User, in BookInput) (int64, error) {
	return s.CreateBookFor(u, 0, in)
}

// CreateBookFor makes an empty book owned by ownerID (0: u) and their
// family, which only an administrator may do for someone else.
func (s *Service) CreateBookFor(u store.User, ownerID int64, in BookInput) (int64, error) {
	owner, err := s.forUser(u, ownerID)
	if err != nil {
		return 0, err
	}
	if in, err = checkBook(in); err != nil {
		return 0, err
	}
	id, err := s.Store.CreateBook(store.Book{OwnerID: owner.ID, FamilyID: owner.FamilyID, Name: in.Name,
		Description: in.Description, Public: in.Public}, s.now())
	if err != nil {
		return 0, bookError(err, in.Name)
	}
	b := store.Book{ID: id, OwnerID: owner.ID, FamilyID: owner.FamilyID, Name: in.Name}
	s.logBook(u, b, "created", "")
	s.tellBook(u, b, "created the task list "+quote(in.Name))
	return id, nil
}

// tellBook tells b's owner what an administrator did to it.
func (s *Service) tellBook(u store.User, b store.Book, what string) {
	s.TellOwner(u, b.OwnerID, b.FamilyID, what, fmt.Sprintf("/books/%d", b.ID))
}

// UpdateBook changes a book's name, description and public flag.
func (s *Service) UpdateBook(u store.User, id int64, in BookInput) error {
	b, err := s.editableBook(u, id)
	if err != nil {
		return err
	}
	if in, err = checkBook(in); err != nil {
		return err
	}
	old := b.Name
	b.Name, b.Description, b.Public = in.Name, in.Description, in.Public
	if err := s.Store.UpdateBook(b, s.now()); err != nil {
		return bookError(err, in.Name)
	}
	detail := ""
	if old != b.Name {
		detail = "was " + quote(old)
	}
	s.logBook(u, b, "edited", detail)
	s.tellBook(u, b, "edited the task list "+quote(old))
	return nil
}

// DeleteBook deletes a book; the tasks made from it stay.
func (s *Service) DeleteBook(u store.User, id int64) error {
	b, err := s.GetBook(u, id)
	if err != nil {
		return err
	}
	if !CanDeleteBook(u, b) {
		return ErrBookForbidden
	}
	if err := s.Store.DeleteBook(id); err != nil {
		return err
	}
	s.logBook(u, b, "deleted", "")
	s.TellOwner(u, b.OwnerID, b.FamilyID, "deleted the task list "+quote(b.Name), "/books")
	return nil
}

// recipeFrom copies a task's definition into a recipe for book.
func recipeFrom(t store.Task, book int64) store.Recipe {
	rule := t.Rule
	rule.Start = schedule.Date{}
	return store.Recipe{BookID: book, Title: t.Title, Notes: t.Notes, Rule: rule,
		ReminderMax: t.ReminderMax, ReminderIntervalMinutes: t.ReminderIntervalMinutes}
}

// AddTask copies a task u can see into a book u can change, linked to
// the task (see AddTasks).
func (s *Service) AddTask(u store.User, bookID, taskID int64) error {
	_, err := s.AddTasks(u, bookID, []int64{taskID}, false)
	return err
}

// Renamed is a task whose title the book already holds for another
// task, and the numbered title its copy would get ("Mow lawn 2").
type Renamed struct {
	TaskID       int64
	Title, AsNew string
}

// TitlesTakenError says the book already holds the titles of some of the
// tasks being added (for other tasks): add them again with renumber set
// to number their copies.
type TitlesTakenError struct {
	Book    string
	Renamed []Renamed
}

func (e *TitlesTakenError) Error() string {
	if len(e.Renamed) == 1 {
		r := e.Renamed[0]
		return fmt.Sprintf("the task list %s already has a task called %s. Add this one as %s?", quote(e.Book), quote(r.Title), quote(r.AsNew))
	}
	var was, as []string
	for _, r := range e.Renamed {
		was, as = append(was, quote(r.Title)), append(as, quote(r.AsNew))
	}
	return fmt.Sprintf("the task list %s already has tasks called %s. Add these as %s?", quote(e.Book),
		strings.Join(was, ", "), strings.Join(as, ", "))
}

// AddTasks copies tasks u can see into a book u can change, each linked
// to its task, and returns how many it added. A book holds each title
// once: a task already in it is refused, and one whose title another of
// its tasks has gets a *TitlesTakenError, before anything is added,
// unless renumber is set, which adds its copy as "Title 2" (or the next
// free number).
func (s *Service) AddTasks(u store.User, bookID int64, taskIDs []int64, renumber bool) (int, error) {
	if len(taskIDs) == 0 {
		return 0, invalid("choose a task to add")
	}
	b, err := s.editableBook(u, bookID)
	if err != nil {
		return 0, err
	}
	rs, err := s.Store.Recipes(b.ID)
	if err != nil {
		return 0, err
	}
	taken := map[string]bool{}
	linked := map[int64]bool{}
	for _, r := range rs {
		taken[titleKey(r.Title)] = true
		if r.TaskID != nil {
			linked[*r.TaskID] = true
		}
	}
	// Check them all first: the copies, numbered where needed.
	var copies []store.Recipe
	clash := &TitlesTakenError{Book: b.Name}
	for _, id := range taskIDs {
		t, err := s.Get(u, id)
		if err != nil {
			return 0, err
		}
		if linked[t.ID] {
			return 0, invalid("%s is already in the task list %s", quote(t.Title), quote(b.Name))
		}
		linked[t.ID] = true
		r := recipeFrom(t, b.ID)
		r.TaskID = &t.ID
		if taken[titleKey(r.Title)] {
			r.Title = NumberedTitle(r.Title, taken)
			clash.Renamed = append(clash.Renamed, Renamed{TaskID: t.ID, Title: t.Title, AsNew: r.Title})
		}
		taken[titleKey(r.Title)] = true
		copies = append(copies, r)
	}
	if len(clash.Renamed) > 0 && !renumber {
		return 0, clash
	}
	if err := s.Store.AddRecipes(b.ID, copies, s.now()); err != nil {
		if errors.Is(err, store.ErrRecipeExists) { // added meanwhile
			return 0, invalid("one of those tasks is already in the task list %s", quote(b.Name))
		}
		return 0, bookError(err, b.Name)
	}
	for _, r := range copies {
		s.logBook(u, b, "added", r.Title)
	}
	if len(copies) == 1 {
		s.tellBook(u, b, "added "+quote(copies[0].Title)+" to the task list "+quote(b.Name))
	} else {
		s.tellBook(u, b, fmt.Sprintf("added %d tasks to the task list %s", len(copies), quote(b.Name)))
	}
	return len(copies), nil
}

// BooksOf returns, for each of the tasks in a recipe book, the books u
// can see that hold it.
func (s *Service) BooksOf(u store.User, taskIDs []int64) (map[int64][]store.BookLink, error) {
	all, err := s.Store.BookLinks(taskIDs)
	if err != nil {
		return nil, err
	}
	out := map[int64][]store.BookLink{}
	for id, links := range all {
		for _, l := range links {
			if CanSeeBook(u, l.Book) {
				out[id] = append(out[id], l)
			}
		}
	}
	return out, nil
}

// RemoveRecipe takes a recipe out of a book; its task stays.
func (s *Service) RemoveRecipe(u store.User, bookID, recipeID int64) error {
	b, err := s.editableBook(u, bookID)
	if err != nil {
		return err
	}
	r, err := s.Store.Recipe(bookID, recipeID)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteRecipe(bookID, recipeID); err != nil {
		return err
	}
	s.logBook(u, b, "removed", r.Title)
	s.tellBook(u, b, "took "+quote(r.Title)+" out of the task list "+quote(b.Name))
	return nil
}

// RemoveTaskFromBook takes a task out of a book (see RemoveRecipe):
// store.ErrNotFound when the book doesn't hold it.
func (s *Service) RemoveTaskFromBook(u store.User, bookID, taskID int64) error {
	if _, err := s.editableBook(u, bookID); err != nil {
		return err
	}
	rs, err := s.Store.Recipes(bookID)
	if err != nil {
		return err
	}
	for _, r := range rs {
		if r.TaskID != nil && *r.TaskID == taskID {
			return s.RemoveRecipe(u, bookID, r.ID)
		}
	}
	return store.ErrNotFound
}

// ---- turning tasks on and off ----

// SetRecipeOn turns a recipe's task on (resumed, or made from the recipe
// when there is none u can see) or off (paused for the length p says; a
// paused one gets its new end).
func (s *Service) SetRecipeOn(u store.User, bookID, recipeID int64, on bool, p PauseFor) error {
	b, err := s.editableBook(u, bookID)
	if err != nil {
		return err
	}
	r, err := s.Store.Recipe(bookID, recipeID)
	if err != nil {
		return err
	}
	changed, err := s.setRecipeOn(u, b, r, on, p)
	if err == nil && changed {
		s.logBook(u, b, onWords(on, p), r.Title)
		s.tellBook(u, b, onWords(on, p)+" "+quote(r.Title)+" in the task list "+quote(b.Name))
	}
	return err
}

// onWords says what turning tasks on or off did: "turned on", "paused",
// or "paused for a week" and so on.
func onWords(on bool, p PauseFor) string {
	switch {
	case on:
		return "turned on"
	case p.For == "date":
		return "paused until " + p.Until
	case p.For != "" && p.For != "forever":
		return "paused for a " + p.For
	}
	return "paused"
}

// setRecipeOn does SetRecipeOn for one recipe of b and reports whether
// it changed anything. A task it makes is the book owner's when an
// administrator turns it on for them.
func (s *Service) setRecipeOn(u store.User, b store.Book, r store.Recipe, on bool, p PauseFor) (bool, error) {
	state := RecipeState(u, r)
	switch {
	case state == "none" && on:
		owner, err := s.actor(u, b.OwnerID, b.FamilyID)
		if err != nil {
			return false, err
		}
		t, err := s.taskFromRecipe(owner, r, false)
		if err != nil {
			return false, err
		}
		taken, err := s.TakenTitles(owner, 0)
		if err != nil {
			return false, err
		}
		t.Title = NumberedTitle(t.Title, taken)
		_, err = s.Store.CreateTaskForRecipe(t, r.ID, u.ID, s.now())
		return err == nil, err
	case state == "none", state == "finished", state == "on" && on:
		return false, nil
	}
	_, changed, err := s.setPaused(u, *r.TaskID, !on, p) // a paused one may get a new end
	return changed, err
}

// SetBookOn turns every recipe in a book on or off (paused for the length
// p says), and returns how many it changed.
func (s *Service) SetBookOn(u store.User, bookID int64, on bool, p PauseFor) (int, error) {
	b, err := s.editableBook(u, bookID)
	if err != nil {
		return 0, err
	}
	recipes, err := s.Store.Recipes(bookID)
	if err != nil {
		return 0, err
	}
	n := 0
	defer func() {
		if n > 0 {
			s.logBook(u, b, onWords(on, p), fmt.Sprintf("%d task(s)", n))
			s.tellBook(u, b, fmt.Sprintf("%s %d task(s) in the task list %s", onWords(on, p), n, quote(b.Name)))
		}
	}()
	for _, r := range recipes {
		changed, err := s.setRecipeOn(u, b, r, on, p)
		if err != nil {
			return n, fmt.Errorf("%s: %w", r.Title, err)
		}
		if changed {
			n++
		}
	}
	return n, nil
}

// taskFromRecipe builds u's task from a recipe: in their time zone,
// shared with their family as a new task is by default, starting today
// (a one-time task whose time has passed today, tomorrow).
func (s *Service) taskFromRecipe(u store.User, r store.Recipe, paused bool) (store.Task, error) {
	in := recipeInput(r)
	in.Timezone, in.Shared, in.Paused = u.Timezone, u.FamilyID != nil, paused
	now := s.now()
	loc := loadLocation(u.Timezone)
	start := schedule.DateOf(now.In(loc))
	if r.Rule.Repeat == schedule.Once && !r.Rule.At(start, loc).After(now) {
		start = schedule.DateOf(now.In(loc).AddDate(0, 0, 1))
	}
	in.Start = start.String()
	t := store.Task{OwnerID: u.ID}
	if err := s.build(u, in, &t); err != nil {
		return store.Task{}, fmt.Errorf("%s: %w", r.Title, err)
	}
	var err error
	if t.State, err = firstState(t, paused, now); err != nil {
		return store.Task{}, fmt.Errorf("%s: %w", r.Title, err)
	}
	return t, nil
}

// recipeInput is the task input a recipe stands for, without a start
// date, time zone or sharing.
func recipeInput(r store.Recipe) Input {
	in := Input{Title: r.Title, Notes: r.Notes, Repeat: string(r.Rule.Repeat), Every: r.Rule.Every,
		MonthDay: r.Rule.MonthDay, Month: int(r.Rule.Month), Time: fmt.Sprintf("%02d:%02d", r.Rule.TimeOfDay/60, r.Rule.TimeOfDay%60),
		ReminderMax: r.ReminderMax, ReminderMins: r.ReminderIntervalMinutes, ReminderHrs: hoursUp(r.ReminderIntervalMinutes)}
	for d := range 7 {
		if r.Rule.Weekdays&(1<<d) != 0 {
			in.Weekdays = append(in.Weekdays, d)
		}
	}
	return in
}

// ---- export and import ----

// BookFileFormat names the format of an exported recipe book.
const BookFileFormat = "timewheel-recipe-book"

// BookFile is an exported recipe book.
type BookFile struct {
	Format      string       `json:"format"`
	Version     int          `json:"version"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Recipes     []RecipeFile `json:"recipes"`
}

// RecipeFile is one recipe in an exported book: a task's input without
// a start date, time zone or sharing.
type RecipeFile struct {
	Title       string `json:"title"`
	Notes       string `json:"notes"`
	Repeat      string `json:"repeat"`
	Every       int    `json:"every"`
	Weekdays    []int  `json:"weekdays"`
	MonthDay    int    `json:"month_day"`
	Month       int    `json:"month"`
	Time        string `json:"time"`
	ReminderMax int    `json:"reminder_max"`
	// The time between reminders, as in Input: files from before 0.3.1 have
	// only the hours, and servers from before it read only those.
	ReminderMins int `json:"reminder_interval_minutes"`
	ReminderHrs  int `json:"reminder_interval_hours"`
}

// ExportBook returns a book u can see, with all its recipes, as a file.
func (s *Service) ExportBook(u store.User, id int64) (BookFile, error) {
	b, err := s.GetBook(u, id)
	if err != nil {
		return BookFile{}, err
	}
	recipes, err := s.Store.Recipes(b.ID)
	if err != nil {
		return BookFile{}, err
	}
	f := BookFile{Format: BookFileFormat, Version: 1, Name: b.Name, Description: b.Description, Recipes: []RecipeFile{}}
	for _, r := range recipes {
		in := recipeInput(r)
		if in.Weekdays == nil {
			in.Weekdays = []int{}
		}
		f.Recipes = append(f.Recipes, RecipeFile{Title: in.Title, Notes: in.Notes, Repeat: in.Repeat, Every: in.Every,
			Weekdays: in.Weekdays, MonthDay: in.MonthDay, Month: in.Month, Time: in.Time,
			ReminderMax: in.ReminderMax, ReminderMins: in.ReminderMins, ReminderHrs: in.ReminderHrs})
	}
	return f, nil
}

// ImportFile makes u's own private copy of an exported book, with a
// paused task from every recipe (numbered when u has a task by that title
// already: see NumberedTitle). It refuses a book whose name u or their
// family already use, and a book with the same title twice.
func (s *Service) ImportFile(u store.User, f BookFile) (int64, error) {
	if f.Format != BookFileFormat {
		return 0, invalid("that isn't a Timewheel task list")
	}
	if f.Version != 1 {
		return 0, invalid("that task list is from a newer Timewheel (format version %d)", f.Version)
	}
	in, err := checkBook(BookInput{Name: f.Name, Description: f.Description})
	if err != nil {
		return 0, err
	}
	if len(f.Recipes) > config.BookRecipesMax {
		return 0, invalid("a task list can hold at most %d tasks", config.BookRecipesMax)
	}
	seen := map[string]bool{}
	var recipes []store.Recipe
	var tasks []store.Task
	taken, err := s.TakenTitles(u, 0) // tasks it makes are numbered past these
	if err != nil {
		return 0, err
	}
	for i, rf := range f.Recipes {
		// Check and normalise the recipe as a task: the same rules apply.
		probe := Input{Title: rf.Title, Notes: rf.Notes, Repeat: rf.Repeat, Every: rf.Every, Weekdays: rf.Weekdays,
			MonthDay: rf.MonthDay, Month: rf.Month, Time: rf.Time, ReminderMax: rf.ReminderMax, ReminderMins: rf.ReminderMins, ReminderHrs: rf.ReminderHrs,
			Timezone: u.Timezone}
		var t store.Task
		if err := s.build(u, probe, &t); err != nil {
			return 0, invalid("task %d (%s): %v", i+1, quote(strings.TrimSpace(rf.Title)), err)
		}
		key := titleKey(t.Title)
		if seen[key] {
			return 0, invalid("the task list has %s more than once", quote(t.Title))
		}
		seen[key] = true
		r := recipeFrom(t, 0)
		if t, err = s.taskFromRecipe(u, r, true); err != nil {
			return 0, err
		}
		t.Title = NumberedTitle(t.Title, taken)
		taken[titleKey(t.Title)] = true
		recipes, tasks = append(recipes, r), append(tasks, t)
	}
	book := store.Book{OwnerID: u.ID, FamilyID: u.FamilyID, Name: in.Name, Description: in.Description}
	id, err := s.Store.ImportBook(book, recipes, tasks, u.ID, s.now())
	if errors.Is(err, store.ErrRecipeExists) { // can't happen: the map holds titleKeys
		return 0, invalid("the task list has a task more than once")
	}
	if err != nil {
		return 0, bookError(err, in.Name)
	}
	book.ID = id
	s.logBook(u, book, "imported", fmt.Sprintf("%d task(s), all paused", len(recipes)))
	return id, nil
}

// ImportBook makes u's own copy of someone else's public book, as
// ImportFile does.
func (s *Service) ImportBook(u store.User, id int64) (int64, error) {
	b, err := s.GetBook(u, id)
	if err != nil {
		return 0, err
	}
	if !CanImportBook(u, b) {
		return 0, invalid("%s is already yours", b.Name)
	}
	f, err := s.ExportBook(u, id)
	if err != nil {
		return 0, err
	}
	return s.ImportFile(u, f)
}
