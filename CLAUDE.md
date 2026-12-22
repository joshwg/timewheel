# Timewheel: notes for Claude

These come on top of `~/projects/CLAUDE.md`. The README gives the overview.

## Layout

- `server/` is one Go module (`timewheel`). The binary is `cmd/timewheel`. The packages are under `internal/`:
  - `config`: every limit and tunable, in one place. Fixed rules are `const`s in `limits.go`. Operational settings are `var`s that `settings.go` overrides from `TIMEWHEEL_*` env vars, checking ranges. A new setting gets an entry there and a line in `deploy/timewheel.env.example`.
  - `schedule`: recurrence math only, with no database
  - `fold`: how text is compared with case ignored (full Unicode case folding). Titles, names and descriptions are stored as typed and compared only through `fold.Key`, or the `fold()` SQL function the store registers. SQLite's `NOCASE` and `LIKE` handle only A to Z, so don't use them for these comparisons. `app.js` and `app/src/filters.ts` each have a matching `fold`.
  - `store`: SQLite schema and queries
  - `auth`: passwords, throttling, web sessions, device tokens, and profile validation
  - `tasks`: task rules (access, input, complete/postpone/skip/pause, search and timeframes), task lists (`books.go`; called recipe books until Dec 2026, and still "book" and "recipe" in code, URLs, the API and the export format), administrators acting for users (`admin.go`), the Done and Skip links in emails (`emaillinks.go`; opening one must never change anything, only its page's form may), the activity log and device actions (`activity.go`; task events reach the log from `store.addEvent`), and the reminder loop. The website and the API both call it.
  - `live`: tells open web pages to refresh. Every committed write pokes it, and it signals the subscribers who may see the new activity entries. `web/live.go` serves the `GET /events` stream, and `app.js` swaps in the page's `data-live` parts.
  - `notify`: Expo push, Resend email, and a log-only fallback
  - `apk`: finds the Android app offered for download (`TIMEWHEEL_APP_DIR`, and only with the SHA-256 in `TIMEWHEEL_APP_SHA256`; `app/publish-apk.sh` checks a build and prints it), the one file on disk the server hands out
  - `web`: website pages, with templates and static files embedded. `templates/partials.html` holds pieces shared by several pages.
  - `api`: the app's JSON API, mounted on the website's mux
- `app/` is Expo SDK 57. **Read the v57 docs** before using an Expo API. Check the installed `.d.ts` files, and run `npx tsc --noEmit`, `npx expo export` and `npx expo-doctor`.

## Rules

- **Schema changes:** the server holds only the current schema (`schema` and `schemaVersion` in `store/store.go`), creates it in a new database, and never changes an existing one: it refuses any other version. Changes to existing databases go in `server/deploy/update-db.sh`, which Josh runs with the server stopped. For each change: edit `schema`, raise `schemaVersion`, and add a `step_N` to the script and raise its `TARGET`. Never edit a step that has shipped. `TestUpdateScript` checks that an updated database matches a new one.
- **Data location:** data and secrets must never sit under the server's directory or be reachable from the web.
  - Deploy paths: binary in /var/lib/timewheel/server (root-owned), data in /var/lib/timewheel/data (the only path the service may write), secrets in /etc/timewheel.
  - Development: `./data`.
  - `main.go` refuses a data directory that overlaps the binary's directory.
- **Task rules belong in `internal/tasks`,** not in the web or api handlers, so the website and the app behave the same.
- **API changes:** keep `app/src/api.ts` types in step with `internal/api` JSON (`TaskJSON`, `tasks.Input`).
- **Tests:** `./test.sh`. The HTTP test in `internal/api/http_test.go` runs the whole website and API against a fake Expo push server.
