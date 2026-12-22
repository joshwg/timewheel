// Recipe books: named sets of task recipes that can be shared publicly,
// exported and imported.

package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"
	"timewheel/internal/fold"

	"timewheel/internal/config"
	"timewheel/internal/schedule"
)

// ErrBookFull is returned when a book already holds config.BookRecipesMax recipes.
var ErrBookFull = errors.New("that task list is full")

// Book is a recipe book. It belongs to its owner and, when they are in
// one, their family; Public lets everyone else find and import it.
type Book struct {
	ID          int64
	OwnerID     int64
	FamilyID    *int64
	Name        string
	Description string
	Public      bool
	CreatedAt   time.Time
	UpdatedAt   time.Time

	// Joined for display.
	OwnerName   string
	FamilyName  string
	RecipeCount int
}

// Recipe is a copy of a task's definition in a book: everything but its
// start date, time zone, sharing and state.
type Recipe struct {
	ID       int64
	BookID   int64
	Position int
	Title    string
	Notes    string
	// Rule has no Start.
	Rule                    schedule.Rule
	ReminderMax             int
	ReminderIntervalMinutes int
	// TaskID is the task this recipe was copied from or made into; nil
	// when there is none (never made, or deleted since).
	TaskID *int64

	// The linked task, when TaskID is set: who may see it, and its state.
	TaskOwnerID  int64
	TaskFamilyID *int64
	TaskPaused   bool
	// TaskPausedUntil is when its paused task resumes on its own (nil:
	// when someone resumes it), in the task's zone TaskTimezone.
	TaskPausedUntil *time.Time
	TaskTimezone    string
	TaskFinished    bool // no occurrence left
}

const bookCols = `b.id, b.owner_id, b.family_id, b.name, b.description, b.public, b.created_at, b.updated_at,
	COALESCE(NULLIF(o.display_name, ''), o.username), COALESCE(f.name, ''),
	(SELECT COUNT(*) FROM recipes r WHERE r.book_id = b.id)`

const bookFrom = ` FROM books b JOIN users o ON o.id = b.owner_id LEFT JOIN families f ON f.id = b.family_id `

// scanBook reads bookCols, after the columns that first fill (if any).
func scanBook(row scanner, first ...any) (Book, error) {
	var b Book
	var family sql.NullInt64
	var created, updated int64
	err := row.Scan(append(first, &b.ID, &b.OwnerID, &family, &b.Name, &b.Description, &b.Public, &created, &updated,
		&b.OwnerName, &b.FamilyName, &b.RecipeCount)...)
	if err != nil {
		return Book{}, notFound(err)
	}
	b.FamilyID, b.CreatedAt, b.UpdatedAt = idFromNull(family), fromMS(created), fromMS(updated)
	return b, nil
}

// Book returns the book with this id.
func (s *Store) Book(id int64) (Book, error) {
	return scanBook(s.db.QueryRow("SELECT "+bookCols+bookFrom+"WHERE b.id = ?", id))
}

// familyKey is a family id for comparing with COALESCE(family_id, -1):
// 0 when there is none, which matches no row.
func familyKey(id *int64) int64 {
	if id == nil {
		return 0
	}
	return *id
}

// Books returns, by name, up to limit books whose name contains q (all
// when q is ""): with public false, u's own and their family's; with
// public true, other people's public books.
func (s *Store) Books(u User, q string, public bool, limit int) ([]Book, error) {
	where := "(b.owner_id = ? OR COALESCE(b.family_id, -1) = ?)"
	if public {
		where = "b.public = 1 AND NOT " + where
	}
	rows, err := s.db.Query("SELECT "+bookCols+bookFrom+"WHERE "+where+
		` AND instr(fold(b.name), ?) > 0 ORDER BY fold(b.name), b.id LIMIT ?`,
		u.ID, familyKey(u.FamilyID), fold.Key(q), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Book
	for rows.Next() {
		b, err := scanBook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// nameTaken reports whether the owner or their family already has a book
// called name (case ignored), other than book except.
func nameTaken(tx *sql.Tx, ownerID int64, familyID *int64, name string, except int64) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT COUNT(*) FROM books WHERE (owner_id = ? OR COALESCE(family_id, -1) = ?)
		AND fold(name) = ? AND id != ?`, ownerID, familyKey(familyID), fold.Key(name), except).Scan(&n)
	return n > 0, err
}

func insertBook(tx *sql.Tx, b Book, now time.Time) (int64, error) {
	taken, err := nameTaken(tx, b.OwnerID, b.FamilyID, b.Name, 0)
	if err != nil {
		return 0, err
	}
	if taken {
		return 0, ErrBookNameTaken
	}
	res, err := tx.Exec(`INSERT INTO books (owner_id, family_id, name, description, public, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, b.OwnerID, idPtr(b.FamilyID), b.Name, b.Description, b.Public, ms(now), ms(now))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// CreateBook adds an empty book; ErrBookNameTaken if its owner or their
// family already has one by that name.
func (s *Store) CreateBook(b Book, now time.Time) (int64, error) {
	var id int64
	err := s.tx(func(tx *sql.Tx) error {
		var err error
		id, err = insertBook(tx, b, now)
		return err
	})
	return id, err
}

// UpdateBook saves a book's name, description and public flag.
func (s *Store) UpdateBook(b Book, now time.Time) error {
	return s.tx(func(tx *sql.Tx) error {
		taken, err := nameTaken(tx, b.OwnerID, b.FamilyID, b.Name, b.ID)
		if err != nil {
			return err
		}
		if taken {
			return ErrBookNameTaken
		}
		return affected(tx.Exec("UPDATE books SET name = ?, description = ?, public = ?, updated_at = ? WHERE id = ?",
			b.Name, b.Description, b.Public, ms(now), b.ID))
	})
}

// DeleteBook deletes a book and its recipes; tasks made from them stay.
func (s *Store) DeleteBook(id int64) error {
	return affected(s.db.Exec("DELETE FROM books WHERE id = ?", id))
}

const recipeCols = `r.id, r.book_id, r.position, r.title, r.notes, r.repeat, r.every, r.weekdays, r.month_day, r.month,
	r.time_of_day, r.reminder_max, r.reminder_interval_minutes, t.id, COALESCE(t.owner_id, 0), t.family_id,
	COALESCE(t.paused, 0), t.id IS NOT NULL AND t.due_at IS NULL, t.paused_until, COALESCE(t.timezone, '')`

const recipeFrom = ` FROM recipes r LEFT JOIN tasks t ON t.id = r.task_id `

func scanRecipe(row scanner) (Recipe, error) {
	var r Recipe
	var repeat string
	var month int
	var task, family, pausedUntil sql.NullInt64
	err := row.Scan(&r.ID, &r.BookID, &r.Position, &r.Title, &r.Notes, &repeat, &r.Rule.Every, &r.Rule.Weekdays,
		&r.Rule.MonthDay, &month, &r.Rule.TimeOfDay, &r.ReminderMax, &r.ReminderIntervalMinutes,
		&task, &r.TaskOwnerID, &family, &r.TaskPaused, &r.TaskFinished, &pausedUntil, &r.TaskTimezone)
	if err != nil {
		return Recipe{}, notFound(err)
	}
	r.Rule.Repeat, r.Rule.Month = schedule.Repeat(repeat), time.Month(month)
	r.TaskPausedUntil = fromNull(pausedUntil)
	r.TaskID, r.TaskFamilyID = idFromNull(task), idFromNull(family)
	return r, nil
}

// Recipes returns a book's recipes in the order they were added.
func (s *Store) Recipes(bookID int64) ([]Recipe, error) {
	rows, err := s.db.Query("SELECT "+recipeCols+recipeFrom+"WHERE r.book_id = ? ORDER BY r.position, r.id", bookID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Recipe
	for rows.Next() {
		r, err := scanRecipe(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Recipe returns one recipe of a book.
func (s *Store) Recipe(bookID, id int64) (Recipe, error) {
	return scanRecipe(s.db.QueryRow("SELECT "+recipeCols+recipeFrom+"WHERE r.book_id = ? AND r.id = ?", bookID, id))
}

// insertRecipe adds r at the end of its book: ErrRecipeExists when the
// book has one with the same title (case ignored), ErrBookFull when it
// has no room.
func insertRecipe(tx *sql.Tx, r Recipe, now time.Time) (int64, error) {
	var n, last int
	if err := tx.QueryRow("SELECT COUNT(*), COALESCE(MAX(position), 0) FROM recipes WHERE book_id = ?", r.BookID).Scan(&n, &last); err != nil {
		return 0, err
	}
	if n >= config.BookRecipesMax {
		return 0, ErrBookFull
	}
	var same int
	if err := tx.QueryRow("SELECT COUNT(*) FROM recipes WHERE book_id = ? AND fold(title) = ?", r.BookID, fold.Key(r.Title)).Scan(&same); err != nil {
		return 0, err
	}
	if same > 0 {
		return 0, ErrRecipeExists
	}
	res, err := tx.Exec(`INSERT INTO recipes (book_id, task_id, position, title, notes, repeat, every, weekdays, month_day,
		month, time_of_day, reminder_max, reminder_interval_minutes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.BookID, idPtr(r.TaskID), last+1, r.Title, r.Notes, string(r.Rule.Repeat), r.Rule.Every, r.Rule.Weekdays,
		r.Rule.MonthDay, int(r.Rule.Month), r.Rule.TimeOfDay, r.ReminderMax, r.ReminderIntervalMinutes, ms(now))
	if isUnique(err) {
		return 0, ErrRecipeExists
	}
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec("UPDATE books SET updated_at = ? WHERE id = ?", ms(now), r.BookID); err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// AddRecipe adds a recipe to the end of its book.
func (s *Store) AddRecipe(r Recipe, now time.Time) (int64, error) {
	var id int64
	err := s.tx(func(tx *sql.Tx) error {
		var err error
		id, err = insertRecipe(tx, r, now)
		return err
	})
	return id, err
}

// AddRecipes adds a batch of recipes to one book atomically, refusing the
// whole batch if it would exceed BookRecipesMax, link the same task twice,
// or reuse a title.
func (s *Store) AddRecipes(bookID int64, rs []Recipe, now time.Time) error {
	return s.tx(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow("SELECT COUNT(*) FROM recipes WHERE book_id = ?", bookID).Scan(&n); err != nil {
			return err
		}
		if n+len(rs) > config.BookRecipesMax {
			return ErrBookFull
		}
		for _, r := range rs {
			if r.TaskID != nil {
				var linked int
				if err := tx.QueryRow("SELECT COUNT(*) FROM recipes WHERE book_id = ? AND task_id = ?", bookID, *r.TaskID).Scan(&linked); err != nil {
					return err
				}
				if linked > 0 {
					return ErrRecipeExists
				}
			}
			if _, err := insertRecipe(tx, r, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteRecipe takes a recipe out of its book; its task stays.
func (s *Store) DeleteRecipe(bookID, id int64) error {
	return affected(s.db.Exec("DELETE FROM recipes WHERE book_id = ? AND id = ?", bookID, id))
}

// CreateTaskForRecipe makes a task from a recipe and links the recipe to it.
func (s *Store) CreateTaskForRecipe(t Task, recipeID, by int64, now time.Time) (int64, error) {
	var id int64
	err := s.tx(func(tx *sql.Tx) error {
		var err error
		if id, err = insertTask(tx, t, by, now); err != nil {
			return err
		}
		return affected(tx.Exec("UPDATE recipes SET task_id = ? WHERE id = ?", id, recipeID))
	})
	return id, err
}

// ImportBook adds a book with its recipes and, for each recipe, the task
// made from it (recipes[i] is linked to tasks[i]), all at once: if any
// part fails, nothing is added.
func (s *Store) ImportBook(b Book, recipes []Recipe, tasks []Task, by int64, now time.Time) (int64, error) {
	if len(recipes) != len(tasks) {
		return 0, errors.New("import: recipes and tasks differ in number")
	}
	var id int64
	err := s.tx(func(tx *sql.Tx) error {
		var err error
		if id, err = insertBook(tx, b, now); err != nil {
			return err
		}
		for i, r := range recipes {
			taskID, err := insertTask(tx, tasks[i], by, now)
			if err != nil {
				return err
			}
			r.BookID, r.TaskID = id, &taskID
			if _, err := insertRecipe(tx, r, now); err != nil {
				return err
			}
		}
		return nil
	})
	return id, err
}

// BookLink says a book holds a task: through which recipe.
type BookLink struct {
	TaskID   int64
	RecipeID int64
	Book     Book
}

// BookLinks returns, for each of the tasks that are in a recipe book,
// the books that hold it, by name.
func (s *Store) BookLinks(taskIDs []int64) (map[int64][]BookLink, error) {
	out := map[int64][]BookLink{}
	const chunk = 500
	for len(taskIDs) > 0 {
		ids := taskIDs[:min(chunk, len(taskIDs))]
		taskIDs = taskIDs[len(ids):]
		args := make([]any, len(ids))
		for i, id := range ids {
			args[i] = id
		}
		rows, err := s.db.Query("SELECT r.task_id, r.id, "+bookCols+bookFrom+
			"JOIN recipes r ON r.book_id = b.id WHERE r.task_id IN (?"+strings.Repeat(", ?", len(ids)-1)+
			") ORDER BY fold(b.name), b.id", args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var l BookLink
			var err error
			if l.Book, err = scanBook(rows, &l.TaskID, &l.RecipeID); err != nil {
				rows.Close()
				return nil, err
			}
			out[l.TaskID] = append(out[l.TaskID], l)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return out, nil
}
