package web

import (
	"net/http"
	"time"

	"timewheel/internal/config"
)

// androidApp serves the Android app. It needs no login: a new phone gets
// the app before anyone has signed in on it, and it holds no one's data.
func (s *Server) androidApp(w http.ResponseWriter, r *http.Request) {
	f, a, ok := s.cfg.App.Open()
	if !ok {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	// A big file on a slow phone takes longer than a page may.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(config.AppDownloadTimeout))
	h := w.Header()
	h.Set("Content-Type", "application/vnd.android.package-archive")
	h.Set("Content-Disposition", `attachment; filename="`+a.Name+`"`)
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Robots-Tag", "noindex")
	http.ServeContent(w, r, a.Name, a.ModTime, f)
}
