# Timewheel

Recurring reminders for families: "change the furnace filter every 3 months",
"trash out Tuesdays and Fridays at 7:30". When a task comes due, the people
it's for get a push notification and an email. Reminders repeat until someone
responds, up to a limit, and each step goes into the task's history.

When a task is due there are three answers, on the Tasks list, the task's
page, the app, and the phone notification's buttons (an email has Done and
Skip):

The buttons on a notification or in an email answer only the occurrence it was
about: on an old one they are refused, rather than marking the next one done.

- **Done**: it was done. On to the next occurrence.
- **Tomorrow** ("Do tomorrow" on the task's page): put this occurrence off
  until tomorrow at the same time. It is announced again then, and its
  reminders start over. An occurrence of a daily task that falls in between
  is folded into it, not counted as missed. Only for an occurrence due
  today or earlier.
- **Skip**: not doing it this time. The occurrence closes as *skipped*, not
  done, and the task moves on to the next one.

If nobody answers, the occurrence is logged as *missed* when the next one
comes round.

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
- **Done and Skip in emails** work without logging in.
  - Each email to each person has its own random link, stored only as a
    hash. It can only answer that one occurrence of that one task, as the
    person it was sent to; it doesn't log anyone in.
  - The link opens a page that asks to confirm, and the button there does it.
    Mail scanners that open links by themselves change nothing.
  - It stops working once that occurrence is answered, put off or missed,
    after 7 days (`TIMEWHEEL_EMAIL_LINK_LIFE`), or when the person changes
    their password or email address, is disabled, or can't see the task any more.
  - Anyone holding the email can use it, so don't forward one. Leave click
    tracking off in Resend: it would route the links through Resend.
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
  task lists, and manage their devices, from that user's page. The user
  is notified of each such change. Changes made by family members aren't
  reported.

## The Tasks page

The Tasks page is for today: **Today Activities** (what's due, and what's
been done today, struck through with an **Undo**), **Upcoming** (everything
coming up, soonest first, with a **Pause…** menu on each), and **Things I
Did Today**. Paused and finished tasks aren't on it.

Tasks are colour-coded by how far off they are, here, on Task Admin and in
the app, by the row's background: **today** amber (overdue too), **tomorrow**
pink, **this week** (the next 7 days) light blue, and **far away** (more than 3
months) light purple. The rest are plain, with a teal edge if they are within a
month.

## The Task Admin page

**Task Admin** is where you look after your tasks and task lists: create,
open, edit, pause or resume, and delete them.

Its **Tasks** section starts with the tasks that aren't in any task list.
Pick another task list (or **Any task list**) to see others. Search by name
or notes, and narrow the list by status (due now, upcoming, paused,
finished), schedule (once, daily, weekly...), and, in a family, whose it is
(created by me, private, shared, assigned to me). **Sort by** orders it by
next due (the default), name (numbers in order: "Plant bed 2" before
"Plant bed 10"), newest, or recently changed. The search lives in the page's
address, so it can be bookmarked, and an action on a task comes back to it.
On a computer, drag a task onto a task list to add it. In the app the
filters are under **Filter and sort**.

Below it are your task lists and the public ones, with their own search, and
forms to create or import one.

No two tasks you can see share a title, so you can tell them apart. Titles,
notes, and task list names and descriptions keep the case you type, but every
comparison (duplicates, search, sorting) ignores case, in any language:
"École" matches "école", and "Straße" matches "STRASSE". The task form warns as you type a title already in use, and Create
or Save stays off until you change it. Titles, notes and list names may hold
emoji. Importing a task list whose titles you already use numbers the new
tasks ("Mow lawn 2").

## Task lists

A task list is a named set of tasks. (Older versions called them recipe
books; the code, URLs and API still say "book".) Anyone can make one (**Task
lists**), and add copies of their tasks to it, each title once. When a list
already holds a task's title for a different task (say, a family member's
private task of that name, or one since deleted), adding it asks first, then
adds the copy numbered: "Mow lawn 2", "Mow lawn 3"... The task keeps its own
name; only the list's copy is numbered.

- A list belongs to its owner and their family, who can both change it. List
  names are unique within a family.
- A **public** list can be found by everyone. Search is by part of the name,
  and each list opens like a tree to show its tasks.
- **Export** downloads a list as a `.timewheel.json` file. **Import** takes
  such a file, or someone else's public list, and makes your own copy with a
  task for every entry, all **paused**. Turn the list on all at once or one
  task at a time. A list whose name you already use can't be imported.
- Each entry keeps a link to its task, so turning it on resumes that task,
  or makes a new one if the task was deleted.
- A task can be in any number of lists, each with its own copy. Taking it
  out of one leaves the others alone, but the lists share the one task:
  pausing it from one list pauses it everywhere.
- Ways to add tasks:
  - On the Tasks page, drag a task onto one of the lists in the strip above
    the tasks. The strip appears only with a mouse, since drag and drop
    doesn't work on touch screens.
  - On a list's page, tick any number of tasks and add them together.
  - On a task's page, pick a list it isn't in yet.
- Tasks in lists show a book mark with the lists' names, on the Tasks page
  and in the app. A task's page lists its task lists, and the × beside each
  one takes it out.

## Activity

The **Activity** page shows what has happened in your family: tasks created, edited, done, put off until tomorrow, skipped, missed, paused and deleted; every reminder sent, with who got it and how; task list changes and imports; and devices signed in, turned off or removed. Other people's private tasks and devices are left out. Entries stay after the task or task list they describe is deleted. The Tasks page (and the app's task list) ends with today's entries. An entry about an occurrence says when that occurrence was due. **Undo** is on a task's latest done or skipped of today; with two in one day, undo the newer first and the older one gets its Undo. Administrators can view one family, every family, or one person (from their user page). Changes an administrator makes for someone are marked "(administrator)".

Open web pages keep themselves up to date. When something someone may see is logged (a task done, a reminder sent, a task list changed, a device added), the server tells their open pages over a Server-Sent Events stream (`GET /events`). Each page fetches itself and swaps in the parts that changed. It leaves alone anything being typed in, and only tabs on screen keep a stream open. These refreshes don't count as activity, so a tab left open still signs out after the idle timeout.

Each family keeps whichever is larger: its last year of entries or its newest 1000. Change this with `TIMEWHEEL_ACTIVITY_RETENTION` and `TIMEWHEEL_ACTIVITY_KEEP_PER_FAMILY`.

## Schedules

`once`, or every N `days`, `weeks` (on chosen weekdays), `months` (on a day,
or the last day) or `years`, at a time of day in a time zone.

A new task's form starts from the schedule (all but the start date),
reminder and paused settings you last used. They are remembered as you
change them, per person, in that browser or on that phone.

If nobody marks a due task done, up to 10 more reminders follow, 5 to 500
minutes apart (in steps of 5), 1 to 200 hours, or 1 to 365 days. For a
repeating task, only as many as fit before it comes round again.

The time of day is chosen from a list in 15-minute steps (00:00 to 23:45).
A time between the steps, such as one set through the API, stays listed for
that task.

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

**Settings → About Timewheel** shows the app's and the server's versions.
When there is a later `VERSION` than the app's, the app says so once per
version. Builds of the same `VERSION` count as equal, so raise it when a
release needs a new app. On Android, if the server has the new APK
(checked with `app/publish-apk.sh`, see [INSTALL.md](server/deploy/INSTALL.md)), the notice and
the About page have an **Update app** button that downloads it, and the
website's Account page links to it.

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
