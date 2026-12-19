package tasks

import (
	"errors"
	"strings"
	"testing"

	"timewheel/internal/store"
)

// bookWith makes a book owned by u holding a new task for each title.
func (f *fixture) bookWith(u store.User, in BookInput, titles ...string) int64 {
	f.t.Helper()
	id, err := f.svc.CreateBook(u, in)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, title := range titles {
		tid, err := f.svc.Create(u, daily(title))
		if err != nil {
			f.t.Fatal(err)
		}
		if err := f.svc.AddTask(u, id, tid); err != nil {
			f.t.Fatal(err)
		}
	}
	return id
}

func (f *fixture) recipes(book int64) []store.Recipe {
	f.t.Helper()
	rs, err := f.st.Recipes(book)
	if err != nil {
		f.t.Fatal(err)
	}
	return rs
}

func isInvalid(err error, want string) bool {
	var inv *InvalidError
	return errors.As(err, &inv) && strings.Contains(inv.Msg, want)
}

func TestBookNamesAndRecipesAreUnique(t *testing.T) {
	f := newFixture(t)
	book := f.bookWith(f.ann, BookInput{Name: "  Pool   care "}, "Skim pool")
	b, _ := f.svc.GetBook(f.ann, book)
	if b.Name != "Pool care" {
		t.Errorf("name = %q, want spaces tidied", b.Name)
	}
	// Bob is in Ann's family: the name is taken for him too, case ignored.
	if _, err := f.svc.CreateBook(f.bob, BookInput{Name: "POOL CARE"}); !isInvalid(err, "already have a task list") {
		t.Errorf("family duplicate: err = %v", err)
	}
	// Carl isn't: he may use it.
	if _, err := f.svc.CreateBook(f.carl, BookInput{Name: "Pool care"}); err != nil {
		t.Errorf("other family: %v", err)
	}
	// The same task, or another with its title, can't go in twice.
	tid := *f.recipes(book)[0].TaskID
	if err := f.svc.AddTask(f.ann, book, tid); !isInvalid(err, "already in the task list “Pool care”") {
		t.Errorf("same task twice: err = %v", err)
	}
	// Bob's private task of that title (Ann can't see it) can go in, as
	// "skim POOL 2", once he agrees.
	other, err := f.svc.Create(f.bob, daily("skim POOL"))
	if err != nil {
		t.Fatal(err)
	}
	var clash *TitlesTakenError
	if err := f.svc.AddTask(f.bob, book, other); !errors.As(err, &clash) || len(clash.Renamed) != 1 ||
		clash.Renamed[0].AsNew != "skim POOL 2" || len(f.recipes(book)) != 1 {
		t.Errorf("same title twice: err = %v", err)
	}
	if n, err := f.svc.AddTasks(f.bob, book, []int64{other}, true); err != nil || n != 1 {
		t.Errorf("renumbered: %d, %v", n, err)
	}
	if rs := f.recipes(book); len(rs) != 2 || rs[1].Title != "skim POOL 2" || *rs[1].TaskID != other {
		t.Errorf("recipes after renumbering: %+v", rs)
	}
	if got := f.task(other).Title; got != "skim POOL" {
		t.Errorf("the task itself was renamed to %q", got)
	}
	// Renaming onto another of the family's books is refused too.
	second := f.bookWith(f.bob, BookInput{Name: "Garden"})
	if err := f.svc.UpdateBook(f.bob, second, BookInput{Name: "pool care"}); !isInvalid(err, "already have") {
		t.Errorf("rename to a taken name: err = %v", err)
	}
	if err := f.svc.UpdateBook(f.bob, second, BookInput{Name: "Garden", Description: "Weeds"}); err != nil {
		t.Errorf("keeping its own name: %v", err)
	}
}

func TestBookVisibilityAndSearch(t *testing.T) {
	f := newFixture(t)
	private := f.bookWith(f.ann, BookInput{Name: "Family chores"}, "Trash")
	public := f.bookWith(f.ann, BookInput{Name: "Pool care", Public: true}, "Skim pool")

	if _, err := f.svc.GetBook(f.carl, private); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("carl sees a private book: %v", err)
	}
	if _, err := f.svc.GetBook(f.bob, private); err != nil {
		t.Errorf("bob can't see his family's book: %v", err)
	}
	if err := f.svc.UpdateBook(f.carl, public, BookInput{Name: "Mine now"}); !errors.Is(err, ErrBookForbidden) {
		t.Errorf("carl changed a public book: %v", err)
	}
	if err := f.svc.DeleteBook(f.bob, public); !errors.Is(err, ErrBookForbidden) {
		t.Errorf("bob deleted ann's book: %v", err)
	}

	mine, pub, err := f.svc.Books(f.carl, "")
	if err != nil || len(mine) != 0 || len(pub) != 1 || pub[0].ID != public || pub[0].RecipeCount != 1 {
		t.Fatalf("carl's lists = %+v %+v %v", mine, pub, err)
	}
	mine, pub, _ = f.svc.Books(f.bob, "CHORE")
	if len(mine) != 1 || mine[0].ID != private || len(pub) != 0 {
		t.Errorf("bob searching chore = %+v %+v; his family's public book isn't listed as public", mine, pub)
	}
	if _, pub, _ = f.svc.Books(f.carl, "100%"); len(pub) != 0 {
		t.Errorf("%% is matched literally, got %+v", pub)
	}
}

func TestImportStartsPausedAndTurnsOn(t *testing.T) {
	f := newFixture(t)
	public := f.bookWith(f.ann, BookInput{Name: "Pool care", Description: "Summer", Public: true}, "Skim pool", "Test water")
	if _, err := f.svc.ImportBook(f.bob, public); !isInvalid(err, "already yours") {
		t.Errorf("bob importing his family's book: %v", err)
	}

	id, err := f.svc.ImportBook(f.carl, public)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := f.svc.GetBook(f.carl, id)
	if b.OwnerID != f.carl.ID || b.Public || b.Description != "Summer" || b.RecipeCount != 2 {
		t.Errorf("imported book = %+v", b)
	}
	rs := f.recipes(id)
	for _, r := range rs {
		if got := RecipeState(f.carl, r); got != "paused" {
			t.Errorf("%s: state %q, want paused", r.Title, got)
		}
		if task := f.task(*r.TaskID); task.OwnerID != f.carl.ID || task.Timezone != "America/Denver" {
			t.Errorf("%s: task = %+v", r.Title, task)
		}
	}
	// Ann can't see Carl's tasks: to her his recipes have none.
	if got := RecipeState(f.ann, rs[0]); got != "none" {
		t.Errorf("ann sees carl's task state %q", got)
	}

	if _, err := f.svc.ImportBook(f.carl, public); !isInvalid(err, "already have a task list called “Pool care”") {
		t.Errorf("second import: %v", err)
	}

	// One recipe at a time, then the whole book.
	if err := f.svc.SetRecipeOn(f.carl, id, rs[0].ID, true, PauseFor{}); err != nil {
		t.Fatal(err)
	}
	rs = f.recipes(id)
	if RecipeState(f.carl, rs[0]) != "on" || RecipeState(f.carl, rs[1]) != "paused" {
		t.Errorf("after one: %q %q", RecipeState(f.carl, rs[0]), RecipeState(f.carl, rs[1]))
	}
	if n, err := f.svc.SetBookOn(f.carl, id, true, PauseFor{}); err != nil || n != 1 {
		t.Errorf("book on: n = %d, err = %v", n, err)
	}
	if n, err := f.svc.SetBookOn(f.carl, id, false, PauseFor{}); err != nil || n != 2 {
		t.Errorf("book off: n = %d, err = %v", n, err)
	}
	if _, err := f.svc.SetBookOn(f.ann, id, true, PauseFor{}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("ann turning on carl's private book: %v", err)
	}

	// A deleted task leaves its recipe without one; turning it on makes a new task.
	if err := f.svc.Delete(f.carl, *rs[0].TaskID); err != nil {
		t.Fatal(err)
	}
	rs = f.recipes(id)
	if rs[0].TaskID != nil || RecipeState(f.carl, rs[0]) != "none" {
		t.Fatalf("after deleting its task: %+v", rs[0])
	}
	if err := f.svc.SetRecipeOn(f.carl, id, rs[0].ID, true, PauseFor{}); err != nil {
		t.Fatal(err)
	}
	if rs = f.recipes(id); RecipeState(f.carl, rs[0]) != "on" {
		t.Errorf("remade task state %q", RecipeState(f.carl, rs[0]))
	}
}

func TestExportImportFile(t *testing.T) {
	f := newFixture(t)
	book := f.bookWith(f.ann, BookInput{Name: "Pool care"})
	weekly := Input{Title: "Backwash", Notes: "Valve to waste", Repeat: "weekly", Every: 2, Weekdays: []int{1, 4},
		Time: "18:30", ReminderMax: 1, ReminderHrs: 12}
	once := Input{Title: "Open pool", Repeat: "once", Time: "07:00"} // 07:00 has passed on the fixture's clock
	for _, in := range []Input{weekly, once} {
		tid, err := f.svc.Create(f.ann, Input{Title: in.Title, Notes: in.Notes, Repeat: in.Repeat, Every: in.Every,
			Weekdays: in.Weekdays, Time: in.Time, Start: "2026-12-09", ReminderMax: in.ReminderMax, ReminderHrs: in.ReminderHrs})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.svc.AddTask(f.ann, book, tid); err != nil {
			t.Fatal(err)
		}
	}
	file, err := f.svc.ExportBook(f.ann, book)
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Recipes) != 2 || file.Recipes[0].Time != "18:30" || len(file.Recipes[0].Weekdays) != 2 || file.Recipes[0].Every != 2 {
		t.Fatalf("export = %+v", file)
	}

	if _, err := f.svc.ImportFile(f.ann, file); !isInvalid(err, "already have") {
		t.Errorf("importing her own export: %v", err)
	}
	id, err := f.svc.ImportFile(f.carl, file)
	if err != nil {
		t.Fatal(err)
	}
	rs := f.recipes(id)
	if DescribeRecipe(rs[0], false) != "Every 2 weeks on Mon, Thu at 6:30 PM" || DescribeRecipe(rs[1], false) != "Once at 7:00 AM" {
		t.Errorf("recipes = %q, %q", DescribeRecipe(rs[0], false), DescribeRecipe(rs[1], false))
	}
	if due := f.task(*rs[1].TaskID).State.DueAt; due == nil || due.In(f.clock.Location()).Day() != 9 {
		t.Errorf("one-time task whose time passed today: due %v, want tomorrow", due)
	}

	bad := file
	bad.Name = "Other"
	bad.Recipes = append([]RecipeFile{}, file.Recipes...)
	bad.Recipes[1].Title = "BACKWASH"
	if _, err := f.svc.ImportFile(f.carl, bad); !isInvalid(err, "more than once") {
		t.Errorf("duplicate titles: %v", err)
	}
	bad.Recipes[1].Title, bad.Recipes[1].Repeat = "Fine", "hourly"
	if _, err := f.svc.ImportFile(f.carl, bad); !isInvalid(err, "task 2 (“Fine”)") {
		t.Errorf("bad repeat: %v", err)
	}
	bad.Format = "something"
	if _, err := f.svc.ImportFile(f.carl, bad); !isInvalid(err, "isn't a Timewheel task list") {
		t.Errorf("bad format: %v", err)
	}
	if mine, _, _ := f.svc.Books(f.carl, ""); len(mine) != 1 {
		t.Errorf("failed imports left books behind: %+v", mine)
	}
}

// TestCaseFolding: titles and book names keep the case they were typed
// in, but compare with case ignored beyond A to Z too (SQLite's NOCASE and
// LIKE alone would let "École" and "école" both through).
func TestCaseFolding(t *testing.T) {
	f := newFixture(t)
	book, err := f.svc.CreateBook(f.ann, BookInput{Name: "École", Description: "Jobs for SCHOOL Days"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateBook(f.bob, BookInput{Name: "école"}); !isInvalid(err, "already have a task list called “école”") {
		t.Errorf("book name, other case: %v", err)
	}
	if err := f.svc.UpdateBook(f.ann, book, BookInput{Name: "ÉCOLE", Description: "Jobs for SCHOOL Days"}); err != nil {
		t.Errorf("renaming a book to its own name in capitals: %v", err)
	}
	if b, _ := f.svc.GetBook(f.ann, book); b.Name != "ÉCOLE" || b.Description != "Jobs for SCHOOL Days" {
		t.Errorf("book kept %q / %q", b.Name, b.Description)
	}
	for _, q := range []string{"école", "COLE", "É"} {
		if mine, _, err := f.svc.Books(f.bob, q); err != nil || len(mine) != 1 {
			t.Errorf("book search %q: %d, %v", q, len(mine), err)
		}
	}

	// Task titles.
	street, err := f.svc.Create(f.ann, daily("Sweep the Straße"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Create(f.ann, daily("SWEEP THE STRASSE")); !isInvalid(err, "already a task called") {
		t.Errorf("title, folded: %v", err)
	}
	if err := f.svc.Update(f.ann, street, daily("sweep the straße")); err != nil {
		t.Errorf("a task's own title in other case: %v", err)
	}
	if got := f.task(street).Title; got != "sweep the straße" {
		t.Errorf("title kept as %q", got)
	}
	list, _ := f.st.VisibleTasks(f.ann)
	if shown, _ := Search(f.ann, list, Filter{Q: "STRASSE"}, nil, f.clock); len(shown) != 1 {
		t.Errorf("search STRASSE found %d", len(shown))
	}

	// Recipe titles in a book: Bob's private "SWEEP THE STRASSE" (Ann
	// can't see it) clashes with Ann's copy, and goes in numbered.
	if err := f.svc.AddTask(f.ann, book, street); err != nil {
		t.Fatal(err)
	}
	bobs, err := f.svc.Create(f.bob, daily("SWEEP THE STRASSE"))
	if err != nil {
		t.Fatal(err)
	}
	var clash *TitlesTakenError
	if err := f.svc.AddTask(f.bob, book, bobs); !errors.As(err, &clash) || clash.Renamed[0].AsNew != "SWEEP THE STRASSE 2" {
		t.Errorf("recipe title, folded: %v", err)
	}
	// And the store refuses it on its own too.
	r := f.recipes(book)[0]
	r.ID, r.Title = 0, "SWEEP THE STRASSE"
	if _, err := f.st.AddRecipe(r, f.clock); !errors.Is(err, store.ErrRecipeExists) {
		t.Errorf("store recipe, folded: %v", err)
	}
}
