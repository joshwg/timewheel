// Package config holds every limit and tunable of the server in one place.
// Each name starts with the area that owns it (Session…, Device…, Login…,
// Password…, Username…, Task…, Reminder…, HTTP…).
//
// The constants are fixed rules (field lengths, hashing) that the app and
// the stored data depend on. The variables are operational settings: they
// hold the defaults below until Load (settings.go) overrides them from
// TIMEWHEEL_* environment variables at startup, and are read-only after
// that.
package config

import "time"

// ---- web sessions (browser cookies) ----

var (
	// SessionIdle is how long a web session lasts without a request; each
	// request moves its end this far ahead (up to SessionMaxAge).
	// TIMEWHEEL_SESSION_IDLE.
	SessionIdle = 2 * time.Hour

	// SessionMaxAge is the most a web session lasts however busy it is.
	// TIMEWHEEL_SESSION_MAX_AGE.
	SessionMaxAge = 7 * 24 * time.Hour

	// CleanupEvery is how often expired sessions, stale devices and old
	// login attempts are deleted. TIMEWHEEL_CLEANUP_EVERY.
	CleanupEvery = 10 * time.Minute
)

const (
	// TokenBytes is the number of random bytes in a session or device
	// token (256 bits). The database keeps only the token's SHA-256.
	TokenBytes = 32
)

// ---- app devices (bearer tokens) ----

var (
	// DeviceIdleExpiry is how long an app device token survives without
	// being used. Phones that haven't opened the app in this long log in
	// again with their password. TIMEWHEEL_DEVICE_IDLE_EXPIRY.
	DeviceIdleExpiry = 180 * 24 * time.Hour
)

const (
	// DeviceNameMaxLength is the most characters a device name may have.
	DeviceNameMaxLength = 80
)

// ---- login throttling (per username) ----

var (
	// LoginSoftAttempts failed logins within LoginSoftWindow make the
	// next one wait until LoginSoftWindow has passed since the last.
	// TIMEWHEEL_LOGIN_SOFT_ATTEMPTS, TIMEWHEEL_LOGIN_SOFT_WINDOW.
	LoginSoftAttempts = 3
	LoginSoftWindow   = 30 * time.Second

	// LoginHardAttempts failed logins within LoginHardWindow make the
	// next one wait until LoginHardWindow has passed since the last.
	// TIMEWHEEL_LOGIN_HARD_ATTEMPTS, TIMEWHEEL_LOGIN_HARD_WINDOW.
	LoginHardAttempts = 6
	LoginHardWindow   = 5 * time.Minute

	// LoginAttemptRetention is how long login attempts are kept.
	// TIMEWHEEL_LOGIN_ATTEMPT_RETENTION.
	LoginAttemptRetention = 7 * 24 * time.Hour
)

// ---- credentials and profile ----

const (
	// PasswordMinLength is the fewest characters a password may have.
	PasswordMinLength = 10

	// PasswordMaxBytes is the most bytes a password may have: bcrypt
	// ignores everything past 72, so longer ones are refused.
	PasswordMaxBytes = 72

	// PasswordHashCost is the bcrypt cost of stored password hashes.
	PasswordHashCost = 12

	// UsernameMaxLength is the most characters a username may have.
	UsernameMaxLength = 40

	// DisplayNameMaxLength is the most characters a display name may have.
	DisplayNameMaxLength = 60

	// FamilyNameMaxLength is the most characters a family name may have.
	FamilyNameMaxLength = 60

	// EmailMaxLength is the most characters an email address may have.
	EmailMaxLength = 254
)

// ---- tasks ----

const (
	// TaskTitleMaxLength and TaskNotesMaxLength cap a task's text.
	TaskTitleMaxLength = 120
	TaskNotesMaxLength = 2000

	// TaskRepeatEveryMax is the largest "every N days/weeks/months/years".
	TaskRepeatEveryMax = 100

	// TaskEventNoteMaxLength caps the note on a completion or skip.
	TaskEventNoteMaxLength = 500

	// TaskHistoryShown is how many events a task's page shows.
	TaskHistoryShown = 50

	// TaskSearchShown is how many tasks a search shows at first. Showing
	// every match takes a search of at least TaskSearchAllMinChars
	// characters, so a letter or two can't list everything.
	TaskSearchShown       = 10
	TaskSearchAllMinChars = 3
)

var (
	// TaskEventRetention is how long task history is kept.
	// TIMEWHEEL_TASK_EVENT_RETENTION.
	TaskEventRetention = 3 * 365 * 24 * time.Hour

	// ActivityRetention and ActivityKeepPerFamily bound the activity log.
	// A family keeps whichever is more: its entries from the last
	// ActivityRetention, or its newest ActivityKeepPerFamily (someone
	// without a family counts as their own). An entry goes only when it is
	// both. TIMEWHEEL_ACTIVITY_RETENTION, TIMEWHEEL_ACTIVITY_KEEP_PER_FAMILY.
	ActivityRetention     = 365 * 24 * time.Hour
	ActivityKeepPerFamily = 1000
)

const (
	// AppDownloadTimeout bounds one download of the Android app.
	AppDownloadTimeout = 30 * time.Minute

	// LivePing is how often an open page's update stream gets a keep-alive
	// (under Apache's 60 s proxy timeout), and when it checks the session
	// is still good. LiveScanEvery is how often the hub looks for new
	// activity without being told. LiveStreamsPerUser caps one person's
	// open streams (tabs).
	LivePing           = 25 * time.Second
	LiveScanEvery      = 10 * time.Second
	LiveStreamsPerUser = 20

	// ActivityShown is how many activity log entries one page shows;
	// ActivityTodayShown how many of today's the Tasks page shows.
	ActivityShown      = 100
	ActivityTodayShown = 15

	// TimeChoiceMinutes is the step of the task form's list of times of
	// day (00:00, 00:15, ... 23:45).
	TimeChoiceMinutes = 15
)

// ---- recipe books ----

const (
	// BookNameMaxLength and BookDescriptionMaxLength cap a recipe book's text.
	BookNameMaxLength        = 80
	BookDescriptionMaxLength = 1000

	// BookRecipesMax is the most tasks one recipe book may hold.
	BookRecipesMax = 200

	// BookSearchResults caps how many books one list or search shows.
	BookSearchResults = 100

	// BookFileMaxBytes caps an imported recipe book file. It is larger
	// than HTTPMaxBody: a full book of long notes runs past 64 KiB.
	BookFileMaxBytes = 1 << 20
)

// ---- reminders ----

const (
	// ReminderMaxCount is the most follow-up reminders one occurrence may
	// get after its first notification.
	ReminderMaxCount = 10

	// The time between follow-up reminders is a number of minutes (from
	// ReminderMinutesStep to ReminderMinutesMax, in steps of
	// ReminderMinutesStep), hours (1 to ReminderHoursMax) or days (1 to
	// ReminderDaysMax). app.js and app/src/reminders.ts have the same limits.
	ReminderMinutesStep = 5
	ReminderMinutesMax  = 500
	ReminderHoursMax    = 200
	ReminderDaysMax     = 365

	// PauseMaxDays is the furthest ahead a pause may be set to end on a
	// chosen date (longer than that: pause until resumed).
	PauseMaxDays = 5 * 366
)

var (
	// ReminderTick is how often the reminder loop looks for due tasks.
	// TIMEWHEEL_REMINDER_TICK.
	ReminderTick = 30 * time.Second

	// EmailLinkLife is how long the Done and Skip links in an email work.
	// They stop sooner when the occurrence is answered or missed.
	// TIMEWHEEL_EMAIL_LINK_LIFE.
	EmailLinkLife = 7 * 24 * time.Hour

	// NotifySendTimeout bounds one call to a push or email provider.
	// TIMEWHEEL_NOTIFY_SEND_TIMEOUT.
	NotifySendTimeout = 15 * time.Second
)

// ---- HTTP and database ----

var (
	// TIMEWHEEL_HTTP_READ_HEADER_TIMEOUT, TIMEWHEEL_HTTP_READ_TIMEOUT,
	// TIMEWHEEL_HTTP_WRITE_TIMEOUT, TIMEWHEEL_HTTP_IDLE_TIMEOUT.
	HTTPReadHeaderTimeout = 10 * time.Second
	HTTPReadTimeout       = 30 * time.Second
	HTTPWriteTimeout      = 60 * time.Second
	HTTPIdleTimeout       = 120 * time.Second

	// DBBusyTimeout is how long SQLite waits on a locked database.
	// TIMEWHEEL_DB_BUSY_TIMEOUT.
	DBBusyTimeout = 5 * time.Second
)

const (
	// HTTPMaxBody caps form and JSON request bodies.
	HTTPMaxBody = 64 << 10
)
