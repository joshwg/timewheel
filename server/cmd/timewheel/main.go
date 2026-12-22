// Command timewheel is the Timewheel server: the website, the app's JSON
// API and the reminder loop, in one binary with its pages built in.
//
//	timewheel -data /var/lib/timewheel/data -addr 127.0.0.1:7001 -base-url https://timewheel.example.com
//	timewheel -data /var/lib/timewheel/data -create-admin NAME
//
// The data directory holds the database and nothing else the web can
// reach: the server refuses one inside the directory its own binary is in.
// Settings and secrets come from the environment, which systemd loads from
// /etc/timewheel/timewheel.env (see deploy/timewheel.env.example and
// internal/config/settings.go); flags override the deployment settings.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // time zones work on hosts without tzdata

	"golang.org/x/term"

	"timewheel/internal/api"
	"timewheel/internal/apk"
	"timewheel/internal/auth"
	"timewheel/internal/config"
	"timewheel/internal/live"
	"timewheel/internal/notify"
	"timewheel/internal/store"
	"timewheel/internal/tasks"
	"timewheel/internal/web"
)

// version is set at build time: -ldflags "-X main.version=$(cat VERSION)".
var version = "dev"

func main() {
	logger := log.New(os.Stderr, "", log.LstdFlags)
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		logger.Fatalf("invalid settings, refusing to start:\n%v", err)
	}
	var (
		createAdmin = flag.String("create-admin", "", "create an administrator with this username (asks for the password) and exit")
		showVersion = flag.Bool("version", false, "print the version and exit")
	)
	flag.StringVar(&cfg.DataDir, "data", cfg.DataDir, "data directory (database); must be outside the binary's directory [TIMEWHEEL_DATA]")
	flag.StringVar(&cfg.Addr, "addr", cfg.Addr, "listen address [TIMEWHEEL_ADDR]")
	flag.StringVar(&cfg.BaseURL, "base-url", cfg.BaseURL, "the site's public address, for links in emails [TIMEWHEEL_BASE_URL]")
	flag.StringVar(&cfg.DefaultTimezone, "default-tz", cfg.DefaultTimezone, "time zone of new users [TIMEWHEEL_DEFAULT_TZ]")
	flag.BoolVar(&cfg.InsecureCookies, "insecure-cookies", cfg.InsecureCookies, "send the session cookie over plain HTTP, development only [TIMEWHEEL_INSECURE_COOKIES]")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if err := run(logger, cfg, *createAdmin); err != nil {
		logger.Fatal(err)
	}
}

// resolveExisting resolves symlinks on the nearest existing ancestor of
// path and appends the remaining segments, so overlap can be checked before
// creating the directory.
func resolveExisting(path string) (string, error) {
	cur := filepath.Clean(path)
	var tail []string
	for {
		real, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				real = filepath.Join(real, tail[i])
			}
			return real, nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// checkDataDir makes sure the data directory exists and isn't inside the
// directory of the server's binary (or the binary's inside it).
func checkDataDir(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("TIMEWHEEL_DATA or -data is required (for example /var/lib/timewheel/data)")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			real, err := resolveExisting(abs)
			if err != nil {
				return "", err
			}
			exeDir := filepath.Dir(exe)
			if within(real, exeDir) || within(exeDir, real) {
				return "", fmt.Errorf("data directory %s overlaps the server's own directory %s; keep them apart", real, exeDir)
			}
		}
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return "", err
	}
	return abs, nil
}

// checkAppDir makes sure the directory of the downloadable Android app, if
// one is set, is apart from the data directory: one is public, the other
// never is.
func checkAppDir(appDir, dataDir string) error {
	if appDir == "" {
		return nil
	}
	abs, err := filepath.Abs(appDir)
	if err != nil {
		return err
	}
	app, err := resolveExisting(abs)
	if err != nil {
		return err
	}
	data, err := resolveExisting(dataDir)
	if err != nil {
		return err
	}
	if within(app, data) || within(data, app) {
		return fmt.Errorf("TIMEWHEEL_APP_DIR %s overlaps the data directory %s; keep them apart", app, data)
	}
	return nil
}

// within reports whether path is dir or inside it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func run(logger *log.Logger, cfg config.Server, createAdmin string) error {
	defaultTZ := cfg.DefaultTimezone
	if !auth.ValidTimezone(defaultTZ) {
		return fmt.Errorf("unknown default time zone %q", defaultTZ)
	}
	dir, err := checkDataDir(cfg.DataDir)
	if err != nil {
		return err
	}
	if err := checkAppDir(cfg.AppDir, dir); err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(dir, "timewheel.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	authSvc := &auth.Service{Store: st}

	if createAdmin != "" {
		return makeAdmin(authSvc, createAdmin, defaultTZ)
	}
	if n, err := st.CountUsers(); err != nil {
		return err
	} else if n == 0 {
		logger.Printf("no users yet: create the first administrator with  timewheel -data %s -create-admin NAME", dir)
	}

	for _, o := range cfg.Overrides {
		logger.Printf("setting %s", o)
	}
	channels := []notify.Channel{&notify.Push{Store: st, AccessToken: cfg.ExpoAccessToken, Log: logger}}
	if key, from := cfg.ResendAPIKey, cfg.EmailFrom; key != "" && from != "" {
		channels = append(channels, &notify.Email{APIKey: key, From: from})
	} else {
		logger.Printf("RESEND_API_KEY or EMAIL_FROM not set: emails are only logged")
		channels = append(channels, &notify.LogChannel{Label: "email", Log: logger,
			Want: func(u store.User) bool { return notify.EmailWhyNot(u) == "" }, Why: notify.EmailWhyNot})
	}
	taskSvc := &tasks.Service{Store: st, Notify: &notify.Dispatcher{Channels: channels, Log: logger}, BaseURL: cfg.BaseURL, Log: logger}

	var app *apk.Offer
	if cfg.AppDir != "" {
		app = &apk.Offer{Dir: cfg.AppDir, SHA256: cfg.AppSHA256, Log: logger}
	}

	hub := live.New(st, logger)
	site, err := web.New(web.Config{Store: st, Auth: authSvc, Tasks: taskSvc, Live: hub, DefaultTimezone: defaultTZ,
		InsecureCookies: cfg.InsecureCookies, App: app, Version: version, Log: logger})
	if err != nil {
		return err
	}
	(&api.API{Store: st, Auth: authSvc, Tasks: taskSvc, Version: version, App: app, ClientIP: web.ClientIP, Log: logger}).Register(site.Mux)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var wg sync.WaitGroup
	defer func() {
		stop()
		wg.Wait()
	}()
	start := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}
	start(func() { taskSvc.Run(ctx) })
	start(func() { hub.Run(ctx) })
	start(func() { // checks the app now, not on someone's first request
		if _, ok := app.Latest(); app != nil && !ok {
			logger.Printf("android app: none to offer in %s", cfg.AppDir)
		}
	})
	start(func() { cleanup(ctx, authSvc, logger) })

	srv := &http.Server{Addr: cfg.Addr, Handler: site, ErrorLog: logger,
		ReadHeaderTimeout: config.HTTPReadHeaderTimeout, ReadTimeout: config.HTTPReadTimeout,
		WriteTimeout: config.HTTPWriteTimeout, IdleTimeout: config.HTTPIdleTimeout}
	srv.RegisterOnShutdown(hub.Close) // open pages' update streams would hold up the shutdown
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	logger.Printf("timewheel %s listening on http://%s (data in %s)", version, cfg.Addr, dir)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	logger.Printf("shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutCtx)
}

// cleanup deletes expired sessions and old records every CleanupEvery.
func cleanup(ctx context.Context, a *auth.Service, logger *log.Logger) {
	t := time.NewTicker(config.CleanupEvery)
	defer t.Stop()
	for {
		if err := a.Cleanup(); err != nil {
			logger.Printf("cleanup: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// makeAdmin creates an administrator, asking for the password twice.
func makeAdmin(a *auth.Service, username, tz string) error {
	password, err := readPassword("Password for " + username + ": ")
	if err != nil {
		return err
	}
	again, err := readPassword("Again: ")
	if err != nil {
		return err
	}
	if password != again {
		return errors.New("the passwords don't match")
	}
	u, err := web.CreateUser(a, store.NewUser{Username: username, IsAdmin: true, Timezone: tz}, password)
	if err != nil {
		return err
	}
	fmt.Printf("Created administrator %s (id %d).\n", u.Username, u.ID)
	return nil
}

// stdin reads piped input; one reader for every line, since it buffers.
var stdin = bufio.NewReader(os.Stdin)

// readPassword reads a password without echo from a terminal, or a line
// from piped input.
func readPassword(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
