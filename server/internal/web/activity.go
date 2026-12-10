package web

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"timewheel/internal/store"
	"timewheel/internal/tasks"
)

// activityRow is one activity log entry as the pages show it.
type activityRow struct {
	At time.Time
	tasks.ActivityLine
}

func activityRows(list []store.Activity) []activityRow {
	out := make([]activityRow, 0, len(list))
	for _, a := range list {
		out = append(out, activityRow{At: a.At, ActivityLine: tasks.DescribeActivity(a)})
	}
	return out
}

type activityData struct {
	Rows     []activityRow
	Types    []frameLink // the filters
	OlderURL string      // the next page, "" when there is none
	// An administrator's choice of log: All, one family, or one person.
	IsAdmin  bool
	Families []store.Family
	FamilyID int64
	All      bool
	User     *store.User
	Type     string
}

func (s *Server) activityPage(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	in := r.URL.Query()
	num := func(name string) int64 {
		n, _ := strconv.ParseInt(in.Get(name), 10, 64)
		return n
	}
	q := tasks.ActivityQuery{Type: in.Get("type"), FamilyID: num("family"), UserID: num("user"),
		All: in.Get("family") == "all", Before: num("before")}
	list, more, err := s.cfg.Tasks.Activity(u, q)
	if errors.Is(err, tasks.ErrAdminOnly) {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	} else if err != nil {
		s.serverError(w, err)
		return
	}
	d := activityData{Rows: activityRows(list), IsAdmin: u.IsAdmin, FamilyID: q.FamilyID, All: q.All, Type: q.Type}
	if q.UserID != 0 {
		who, err := s.cfg.Store.User(q.UserID)
		if err == nil {
			d.User = &who
		}
	}
	if u.IsAdmin {
		if d.Families, err = s.cfg.Store.Families(); err != nil {
			s.serverError(w, err)
			return
		}
	}
	// Links keep the view (family, person) and change the rest.
	link := func(typ string, before int64) string {
		v := url.Values{}
		for _, k := range []string{"family", "user"} {
			if x := in.Get(k); x != "" {
				v.Set(k, x)
			}
		}
		if typ != "" {
			v.Set("type", typ)
		}
		if before > 0 {
			v.Set("before", strconv.FormatInt(before, 10))
		}
		if len(v) == 0 {
			return "/activity"
		}
		return "/activity?" + v.Encode()
	}
	for _, t := range tasks.ActivityTypes {
		d.Types = append(d.Types, frameLink{Label: t.Label, URL: link(t.Key, 0), On: t.Key == q.Type})
	}
	if more && len(list) > 0 {
		d.OlderURL = link(q.Type, list[len(list)-1].ID)
	}
	s.render(w, r, http.StatusOK, "activity", page{Title: "Activity", Data: d})
}
