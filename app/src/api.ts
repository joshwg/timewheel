// The server's JSON API (server/internal/api): types and calls. Every call
// but login sends the device token; a 401 means the phone was signed out
// on the server (password changed, signed out from the website, or unused
// too long), which the app handles by going back to the login screen.
import { REQUEST_TIMEOUT_MS } from './config';

export type User = {
  id: number;
  username: string;
  name: string;
  display_name: string;
  email: string;
  phone: string;
  timezone: string;
  notify_push: boolean;
  notify_email: boolean;
  clock24: boolean; // show times as 18:30 rather than 6:30 PM
  is_admin: boolean;
};

export type Family = {
  id: number;
  name: string;
  members: { id: number; name: string }[];
};

export type Me = {
  user: User;
  family: Family | null;
  server_version: string;
  // The Android app the server offers, if any (absent from older servers).
  android_app?: { version: string; size: number } | null;
};

export type Repeat = 'once' | 'daily' | 'weekly' | 'monthly' | 'yearly';

// A task as the edit form holds it; the same shape the server takes.
export type TaskInput = {
  title: string;
  notes: string;
  repeat: Repeat;
  every: number;
  weekdays: number[] | null; // 0 = Sunday
  month_day: number; // -1 = last day, 0 = start date's
  month: number; // 0 = start date's
  time: string; // HH:MM
  start: string; // YYYY-MM-DD
  timezone: string;
  shared: boolean;
  assignee_id: number;
  reminder_max: number;
  reminder_interval_minutes: number; // see reminders.ts for what is allowed
  paused: boolean;
};

export type TaskStatus = 'upcoming' | 'due' | 'overdue' | 'paused' | 'finished';

export type Task = {
  id: number;
  title: string;
  notes: string;
  schedule: string;
  status: TaskStatus;
  due_at: string | null;
  // How far off due_at is: '' when paused or finished (absent from older servers).
  horizon?: Horizon | '';
  notified_at: string | null;
  // When a paused task resumes on its own (null: when someone resumes it;
  // absent from older servers).
  paused_until?: string | null;
  reminders_sent: number;
  timezone: string;
  shared: boolean;
  family_name: string;
  assignee_id: number | null;
  assignee_name: string;
  owner_id: number;
  owner_name: string;
  can_delete: boolean;
  // The current occurrence can be put off until tomorrow.
  can_postpone: boolean;
  created_at?: string;
  updated_at?: string; // any change, done or skipped included (absent from older servers)
  // The recipe books holding it (absent from older servers).
  books?: TaskBook[];
  input: TaskInput;
  // Someone marked it done today (task list only; absent from older servers).
  done_today?: boolean;
  // Today's done or skipped can still be undone (task list only).
  can_undo?: boolean;
};

export type Horizon = 'today' | 'tomorrow' | 'week' | 'month' | 'later' | 'far';

export type TaskEvent = {
  kind: string;
  user_name: string;
  due_at: string | null;
  note: string;
  at: string;
};

export type TaskDetail = { task: Task; events: TaskEvent[] };

// A recipe book: a set of task recipes (copies of tasks' definitions).
// State says where a recipe's task stands, for those who can change the
// book ("" for others): "none" means it has no task yet.
export type RecipeState = 'on' | 'paused' | 'finished' | 'none' | '';

export type Recipe = {
  id: number;
  title: string;
  notes: string;
  schedule: string;
  state: RecipeState;
  task_id: number | null;
  // When its paused task resumes on its own (state "paused" only).
  paused_until?: string;
};

// How long a pause lasts (tasks.PauseFor): for a week, a month or a year
// from today, until a date (YYYY-MM-DD), or until someone resumes it.
export type PauseFor = { for: 'week' | 'month' | 'year' | 'forever' } | { for: 'date'; until: string };

export type Book = {
  id: number;
  name: string;
  description: string;
  public: boolean;
  owner_name: string;
  family_name: string;
  recipe_count: number;
  can_edit: boolean;
  can_delete: boolean;
  can_import: boolean;
  recipes: Recipe[];
};

// A recipe book holding a task: recipe_id is the task's copy there.
export type TaskBook = { id: number; name: string; recipe_id: number; can_edit: boolean };

export type BookInput = { name: string; description: string; public: boolean };

// An activity log entry, in words: Who did What. task_id or book_id is
// set when it is about a task or book that still exists.
export type Activity = {
  id: number;
  at: string;
  who: string;
  what: string;
  detail: string;
  task_id: number | null;
  book_id: number | null;
  // A done or skipped of task_id that can still be undone (absent from older servers).
  can_undo?: boolean;
};

export type ActivityType = '' | 'task' | 'notified' | 'book' | 'device';

// SignedOutError is thrown when the server no longer accepts the token.
export class SignedOutError extends Error {}

// ApiError is a refusal from the server: its status and JSON body (null
// when it had none) come with the message.
export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly body: unknown
  ) {
    super(message);
  }
}

// A task whose title the recipe book already holds for another task, and
// the title its copy would get (a 409 from adding to a book).
export type Renamed = { task_id: number; title: string; as_new: string };

// renamedIn reads the numbered titles from a refused add to a book, or
// null when it was refused for another reason.
export function renamedIn(err: unknown): Renamed[] | null {
  if (!(err instanceof ApiError) || err.status !== 409) return null;
  const list = (err.body as { renamed?: Renamed[] } | null)?.renamed;
  return Array.isArray(list) && list.length > 0 ? list : null;
}

export function normalizeUrl(url: string): string {
  let u = url.trim().replace(/\/+$/, '');
  if (u && !/^https?:\/\//i.test(u)) u = `https://${u}`;
  return u;
}

// Turns an HTTP failure into a message a person can act on, using the
// server's {"error": "..."} body when it sent one.
async function describeFailure(res: Response): Promise<{ message: string; body: unknown }> {
  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    // not JSON (an Apache error page, say)
  }
  const detail = (body as { error?: unknown } | null)?.error;
  if (typeof detail === 'string' && detail) return { message: detail, body };
  switch (res.status) {
    case 404:
      return { message: "That address doesn't look like a Timewheel server (404).", body };
    case 502:
    case 503:
      return { message: `The server isn't running behind that address (${res.status}).`, body };
    default:
      return { message: `The server answered ${res.status}.`, body };
  }
}

async function request<T>(server: string, path: string, init: RequestInit & { token?: string } = {}): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (init.body) headers['Content-Type'] = 'application/json';
  if (init.token) headers.Authorization = `Bearer ${init.token}`;
  try {
    let res: Response;
    try {
      res = await fetch(`${normalizeUrl(server)}${path}`, { ...init, headers, signal: controller.signal });
    } catch (err) {
      if ((err as Error).name === 'AbortError') {
        throw new Error(`No reply from the server after ${REQUEST_TIMEOUT_MS / 1000} s. Check your connection.`);
      }
      throw new Error("Couldn't reach the server. Check your connection and the server address.");
    }
    if (res.status === 401 && init.token) {
      throw new SignedOutError((await describeFailure(res)).message);
    }
    if (!res.ok) {
      const { message, body } = await describeFailure(res);
      throw new ApiError(message, res.status, body);
    }
    if (res.status === 204) return undefined as T;
    return (await res.json()) as T;
  } finally {
    clearTimeout(timer);
  }
}

// Logs in with a password and returns the new device token.
export async function login(
  server: string,
  username: string,
  password: string,
  deviceName: string,
  platform: string
): Promise<{ token: string; user: User }> {
  const res = await request<{ token: string; user: User }>(server, '/api/v1/login', {
    method: 'POST',
    body: JSON.stringify({ username, password, device_name: deviceName, platform }),
  });
  return res;
}

// Api makes the signed-in calls.
export class Api {
  constructor(
    readonly server: string,
    private readonly token: string
  ) {}

  private call<T>(method: string, path: string, body?: unknown): Promise<T> {
    return request<T>(this.server, path, {
      method,
      token: this.token,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }

  logout = () => this.call<void>('POST', '/api/v1/logout');
  me = () => this.call<Me>('GET', '/api/v1/me');
  updateMe = (patch: Partial<Pick<User, 'display_name' | 'email' | 'phone' | 'timezone' | 'notify_push' | 'notify_email' | 'clock24'>>) =>
    this.call<Me>('PUT', '/api/v1/me', patch);
  setPushToken = (pushToken: string) => this.call<void>('PUT', '/api/v1/push-token', { push_token: pushToken });
  testNotification = () => this.call<{ result: string }>('POST', '/api/v1/test-notification');

  tasks = async () => (await this.call<{ tasks: Task[] }>('GET', '/api/v1/tasks')).tasks;
  task = (id: number) => this.call<TaskDetail>('GET', `/api/v1/tasks/${id}`);
  createTask = (input: TaskInput) => this.call<TaskDetail>('POST', '/api/v1/tasks', input);
  updateTask = (id: number, input: TaskInput) => this.call<TaskDetail>('PUT', `/api/v1/tasks/${id}`, input);
  deleteTask = (id: number) => this.call<void>('DELETE', `/api/v1/tasks/${id}`);
  // complete, skip and postpone answer the current occurrence; with dueAt,
  // only if that is when it is due (the server refuses otherwise).
  complete = (id: number, note = '', dueAt?: string) =>
    this.call<TaskDetail>('POST', `/api/v1/tasks/${id}/complete`, { note, due_at: dueAt });
  skip = (id: number, note = '', dueAt?: string) =>
    this.call<TaskDetail>('POST', `/api/v1/tasks/${id}/skip`, { note, due_at: dueAt });
  // undo takes back today's done or skipped: the task is due again, the
  // done comes off the log, and the people it's for are told.
  undo = (id: number) => this.call<TaskDetail>('POST', `/api/v1/tasks/${id}/undo`);
  // postpone puts the current occurrence off until tomorrow, same time.
  postpone = (id: number, note = '', dueAt?: string) =>
    this.call<TaskDetail>('POST', `/api/v1/tasks/${id}/postpone`, { note, due_at: dueAt });
  // setPaused resumes a task, or pauses it for as long as pause says
  // (until resumed when left out); pausing a paused one sets its new end.
  setPaused = (id: number, paused: boolean, pause?: PauseFor) =>
    this.call<TaskDetail>('POST', `/api/v1/tasks/${id}/pause`, { paused, ...pause });

  // q searches names, details and who did it (ignored by older servers).
  activity = (opts: { type?: ActivityType; before?: number; today?: boolean; q?: string } = {}) => {
    const p = new URLSearchParams();
    if (opts.q?.trim()) p.set('q', opts.q.trim());
    if (opts.type) p.set('type', opts.type);
    if (opts.before) p.set('before', String(opts.before));
    if (opts.today) p.set('today', '1');
    return this.call<{ entries: Activity[]; more: boolean }>('GET', `/api/v1/activity?${p}`);
  };

  books = (q = '') => this.call<{ mine: Book[]; public: Book[] }>('GET', `/api/v1/books?q=${encodeURIComponent(q)}`);
  book = async (id: number) => (await this.call<{ book: Book }>('GET', `/api/v1/books/${id}`)).book;
  createBook = async (input: BookInput) => (await this.call<{ book: Book }>('POST', '/api/v1/books', input)).book;
  updateBook = async (id: number, input: BookInput) => (await this.call<{ book: Book }>('PUT', `/api/v1/books/${id}`, input)).book;
  deleteBook = (id: number) => this.call<void>('DELETE', `/api/v1/books/${id}`);
  addToBook = async (id: number, taskId: number) =>
    (await this.call<{ book: Book }>('POST', `/api/v1/books/${id}/recipes`, { task_id: taskId })).book;
  // addManyToBook adds tasks to a book; with renumber, ones whose titles
  // it holds for other tasks go in numbered (see renamedIn).
  addManyToBook = async (id: number, taskIds: number[], renumber = false) =>
    (await this.call<{ book: Book }>('POST', `/api/v1/books/${id}/recipes`, { task_ids: taskIds, renumber })).book;
  removeRecipe = async (id: number, recipeId: number) =>
    (await this.call<{ book: Book }>('DELETE', `/api/v1/books/${id}/recipes/${recipeId}`)).book;
  // setRecipeOn and setBookOn turn tasks on, or off for as long as pause
  // says.
  setRecipeOn = async (id: number, recipeId: number, on: boolean, pause?: PauseFor) =>
    (await this.call<{ book: Book }>('POST', `/api/v1/books/${id}/recipes/${recipeId}/on`, { on, ...pause })).book;
  setBookOn = async (id: number, on: boolean, pause?: PauseFor) =>
    (await this.call<{ book: Book }>('POST', `/api/v1/books/${id}/on`, { on, ...pause })).book;
  importBook = async (id: number) => (await this.call<{ book: Book }>('POST', `/api/v1/books/${id}/import`)).book;
  exportBook = (id: number) => this.call<unknown>('GET', `/api/v1/books/${id}/export`);
}
