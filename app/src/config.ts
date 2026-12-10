// Tunables of the app, in one place.

// How long a request to the server may take before the app gives up.
export const REQUEST_TIMEOUT_MS = 15_000;

// The app locks (PIN or biometrics) after being in the background this long.
export const LOCK_AFTER_MS = 60_000;

// PIN length, and how many wrong PINs sign the phone out (the password is
// then needed again).
export const PIN_LENGTH = 4;
export const PIN_MAX_ATTEMPTS = 5;

// How often the open task list refreshes itself.
export const REFRESH_EVERY_MS = 60_000;

// How many of today's activity entries the task list shows (as the website).
export const TODAY_SHOWN = 15;

// The Android notification channel and the category with the Done,
// Tomorrow and Skip buttons;
// the server sends pushes with these ids (server/internal/notify/push.go).
export const NOTIFICATION_CHANNEL = 'reminders';
export const NOTIFICATION_CATEGORY = 'task';
export const ACTION_DONE = 'done';
export const ACTION_POSTPONE = 'postpone';
export const ACTION_SKIP = 'skip';

// The step of the task form's list of times of day (as the website's,
// server/internal/config TimeChoiceMinutes).
export const TIME_STEP_MINUTES = 15;
