# Timewheel

Recurring reminders for families: "change the furnace filter every 3 months",
"trash out Tuesdays and Fridays at 7:30". When a task comes due, the people
it's for get a push notification and an email. Reminders repeat until someone
marks the task **Done** (or **Skip**s it), up to a limit, and each step goes
into the task's history.

| Part | What | Where |
|---|---|---|
| Server | Go, standard library `net/http`, SQLite (pure-Go `modernc.org/sqlite`, no CGO) | `server/` |
| Website | Server-rendered pages built into the binary. Everyone: tasks and account. Admins: users and families | `server/internal/web/` |
| REST API | JSON at `/api/v1`, bearer device tokens, for the app | `server/internal/api/` |
| App | Expo SDK 57 / React Native, one codebase for Android and iOS, EAS builds | `app/` |

## People and access

- **Accounts.** An administrator creates every account on the website
  (**Users**), and puts people into **families** (**Families**, then each
  user's page). There is no sign-up. Make the first administrator with
  `./run.sh admin NAME`.
- **Private and shared tasks.** A task is private to its owner, or shared
  with the owner's family.
  - Family members can see, edit, complete and pause shared tasks.
  - Only the owner (or an admin) can delete one.
- **Who gets notified.** A shared task notifies the whole family, or only its
  assignee if it has one.
- **Website login.** Username and password. The session cookie is hashed in
  the database, logins are throttled per username, and cross-site form posts
  are refused.
- **App login.**
  - The app logs in once with the username and password, and the server
    issues a **device token**, kept in the phone's secure store.
  - After that the app unlocks with a **PIN** or biometrics. Five wrong PINs
    sign the phone out.
  - Changing the password, an admin resetting it, disabling the user, or
    **Remove** under Account → Phones and tablets all revoke the token.
- **Devices.** Each app login is its own device: a second phone or an iPad
  just logs in, and gets notifications once the app has registered its
  push token (which it does on every unlock). Account → Phones and tablets
  lists them. **Turn off** stops a device using the account and getting
  notifications until it is turned back on; **Remove** signs it out.
- **Administrators** can open, make, change and delete anyone's tasks and
  recipe books, and manage their devices, from that user's page. The user
  is notified of each such change. Changes made by family members aren't
  reported.

## Recipe books

A recipe book is a named set of tasks. Anyone can make one (**Recipe
books**), and add copies of their tasks to it, each title once.

- A book belongs to its owner and their family, who can both change it. Book
  names are unique within a family.
- A **public** book can be found by everyone. Search is by part of the name,
  and each book opens like a tree to show its tasks.
- **Export** downloads a book as a `.timewheel.json` file. **Import** takes
  such a file, or someone else's public book, and makes your own copy with a
  task for every recipe, all **paused**. Turn the book on all at once or one
  recipe at a time. A book whose name you already use can't be imported.
- A recipe keeps a link to its task, so turning it on resumes that task, or
  makes a new one if the task was deleted.

## Activity

The **Activity** page shows what has happened in your family: tasks created, edited, done, skipped, missed, paused and deleted; every reminder sent, with who got it and how; recipe-book changes and imports; and devices signed in, turned off or removed. Other people's private tasks and devices are left out. Entries stay after the task or book they describe is deleted. The Tasks page (and the app's task list) ends with today's entries. Administrators can view one family, every family, or one person (from their user page). Changes an administrator makes for someone are marked "(administrator)".

Open web pages keep themselves up to date. When something someone may see is logged (a task done, a reminder sent, a book changed, a device added), the server tells their open pages over a Server-Sent Events stream (`GET /events`). Each page fetches itself and swaps in the parts that changed. It leaves alone anything being typed in, and only tabs on screen keep a stream open. These refreshes don't count as activity, so a tab left open still signs out after the idle timeout.

Each family keeps whichever is larger: its last year of entries or its newest 1000. Change this with `TIMEWHEEL_ACTIVITY_RETENTION` and `TIMEWHEEL_ACTIVITY_KEEP_PER_FAMILY`.

## Schedules

`once`, or every N `days`, `weeks` (on chosen weekdays), `months` (on a day,
or the last day) or `years`, at a time of day in a time zone.

Times show on a 12-hour clock (6:30 PM) unless the user picks the
**24-hour clock** (18:30) under Account on the website or Settings in the
app. That choice applies to the website, the app, and the reminders they're sent.

- **Anchoring.** Repeats are anchored on the start date: "every 2 weeks"
  means the start week and every other week after it.
- **Short months.** A day a month lacks falls on its last day, so the 31st
  becomes Feb 28.
- **Late completion.** Marking a task done takes it to the next occurrence
  after now.
- **Missed occurrences.** If the next occurrence arrives while the current
  one is still undone, the current one is logged as missed.

The recurrence math is in `server/internal/schedule`, and the occurrence
life-cycle and reminder loop are in `server/internal/tasks`. Both are heavily
tested.

## Development

```bash
./run.sh admin josh     # first time: create an administrator
./run.sh                # build and serve http://localhost:7001 (LAN-visible), data in ./data
./stop.sh               # stop it from another terminal
./test.sh               # go vet + go test, and the app's type check
```

- **Data location.** Data lives in `./data/` and the binary in `./bin/`,
  both gitignored and both outside `server/`. The server refuses a data
  directory that overlaps its own.
- **Settings.** All server settings (data directory, listen address, idle
  timeouts, login throttling, retention, HTTP timeouts) are environment
  variables read at startup: `./.env` in development (copy `.env.example`),
  `/etc/timewheel/timewheel.env` in production.
  `server/deploy/timewheel.env.example` lists each one with its default and
  allowed range. The server refuses to start on a bad value. Without a
  Resend key, emails are only logged.

### App

```bash
cd app
npm install
npx expo start          # needs a development build for push; see below
./build.sh --android    # EAS preview APK  (--ios, --testflight as in HoneyWhereRU)
```

On first run the login screen asks for the server address. To pre-fill it,
build with `TIMEWHEEL_SERVER_URL=https://…`.

## One-time setup still to do

1. **EAS project.** Run `cd app && npx eas init`. This fills
   `extra.eas.projectId` in `app.json`, which push tokens need.
2. **Android push.** Create a Firebase project and add an Android app with
   package `com.joshwg.timewheel`. Then upload the FCM V1 service-account key
   with `eas credentials` (Android → Push Notifications).
3. **iOS push.** EAS creates the APNs key the first time you run
   `eas build --platform ios`.
4. **Email.** In Resend, verify the sending domain. Then set `RESEND_API_KEY`
   and `EMAIL_FROM` in `.env`, or in `/etc/timewheel/timewheel.env` in
   production.
5. **Deploy.** Follow [server/deploy/INSTALL.md](server/deploy/INSTALL.md):
   the binary goes in `/var/lib/timewheel/server`, data in `/var/lib/timewheel/data`, secrets
   in `/etc/timewheel`, and Apache proxies only.

## SMS (not built yet)

Notifications go through a pluggable `notify.Channel`, so SMS will be one
more channel. The groundwork is already in place:
- a phone number on each account
- an `sms_opt_in_at` column
- a public `/privacy` page with the opt-in and STOP/HELP wording carriers
  want to see

The likely route is Twilio toll-free verification.
