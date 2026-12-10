// Narrowing and ordering the task list, as the website does
// (server/internal/tasks/filter.go): a search of titles and notes, the
// upcoming tasks by when they next come due (by the phone's calendar),
// status, schedule, whose task it is, recipe book, and a sort order. A
// search shows the first SEARCH_SHOWN matches; all of them only when
// asked and the search is at least SEARCH_ALL_MIN_CHARS long.
import type { Task } from './api';

export const SEARCH_SHOWN = 10;
export const SEARCH_ALL_MIN_CHARS = 3;

export type Option<K extends string> = { key: K; label: string };

export type Timeframe = '' | 'today' | 'tomorrow' | 'week';
export const TIMEFRAMES: Option<Timeframe>[] = [
  { key: '', label: 'All' },
  { key: 'today', label: 'Today' },
  { key: 'tomorrow', label: 'Tomorrow' },
  { key: 'week', label: 'Next 7 days' },
];

export type StatusFilter = '' | 'due' | 'upcoming' | 'paused' | 'finished';
export const STATUSES: Option<StatusFilter>[] = [
  { key: '', label: 'Any status' },
  { key: 'due', label: 'Due now' },
  { key: 'upcoming', label: 'Upcoming' },
  { key: 'paused', label: 'Paused' },
  { key: 'finished', label: 'Finished' },
];

export type RepeatFilter = '' | 'once' | 'daily' | 'weekly' | 'monthly' | 'yearly';
export const REPEATS: Option<RepeatFilter>[] = [
  { key: '', label: 'Any schedule' },
  { key: 'once', label: 'Once' },
  { key: 'daily', label: 'Daily' },
  { key: 'weekly', label: 'Weekly' },
  { key: 'monthly', label: 'Monthly' },
  { key: 'yearly', label: 'Yearly' },
];

export type WhoFilter = '' | 'mine' | 'private' | 'shared' | 'assigned';
export const WHOS: Option<WhoFilter>[] = [
  { key: '', label: "Anyone's" },
  { key: 'mine', label: 'Created by me' },
  { key: 'private', label: 'Private' },
  { key: 'shared', label: 'Shared' },
  { key: 'assigned', label: 'Assigned to me' },
];

export type SortOrder = '' | 'name' | 'newest' | 'changed';
export const SORTS: Option<SortOrder>[] = [
  { key: '', label: 'Next due' },
  { key: 'name', label: 'Name' },
  { key: 'newest', label: 'Newest' },
  { key: 'changed', label: 'Recently changed' },
];

// NO_BOOK is Filter.book for tasks in no recipe book.
export const NO_BOOK = -1;

export type Filter = {
  q: string;
  all: boolean;
  frame: Timeframe;
  status: StatusFilter;
  repeat: RepeatFilter;
  who: WhoFilter;
  book: number; // 0: any; NO_BOOK: in none; else that book's id
  sort: SortOrder;
};

export const NO_FILTER: Filter = { q: '', all: false, frame: '', status: '', repeat: '', who: '', book: 0, sort: '' };

// narrowed reports whether f narrows or reorders the list beyond the
// search and timeframe.
export const narrowed = (f: Filter) => f.status !== '' || f.repeat !== '' || f.who !== '' || f.book !== 0 || f.sort !== '';

// fold is text as it's compared, case ignored: trimmed, composed, and
// upper- then lower-cased, which folds "ß" to "ss" as the server does
// (server/internal/fold). Text itself is always kept as typed.
export function fold(s: string): string {
  let t = s.trim();
  if (typeof t.normalize === 'function') t = t.normalize('NFC');
  return t.toUpperCase().toLowerCase().replace(/[ßẞ]/g, 'ss').replace(/ς/g, 'σ');
}

// matches reports whether the task's title or notes contain q, case ignored.
export function matches(task: Task, q: string): boolean {
  const s = fold(q);
  return s === '' || fold(task.title).includes(s) || fold(task.notes ?? '').includes(s);
}

// within reports whether the task next comes due in the timeframe: today
// until midnight, tomorrow, or today and the six days after.
export function within(task: Task, frame: Timeframe, now = new Date()): boolean {
  if (frame === '') return true;
  if (!task.due_at) return false;
  const due = new Date(task.due_at).getTime();
  const day = (n: number) => new Date(now.getFullYear(), now.getMonth(), now.getDate() + n).getTime();
  const [from, to] = frame === 'today' ? [day(0), day(1)] : frame === 'tomorrow' ? [day(1), day(2)] : [day(0), day(7)];
  return due >= from && due < to;
}

// keep reports whether the task passes f's filters for the user me.
export function keep(task: Task, f: Filter, me: number, now = new Date()): boolean {
  if (!matches(task, f.q) || (task.status === 'upcoming' && !within(task, f.frame, now))) return false;
  if (f.status === 'due' && task.status !== 'due' && task.status !== 'overdue') return false;
  if (f.status !== '' && f.status !== 'due' && task.status !== f.status) return false;
  if (f.repeat !== '' && task.input.repeat !== f.repeat) return false;
  if (f.who === 'mine' && task.owner_id !== me) return false;
  if (f.who === 'private' && task.shared) return false;
  if (f.who === 'shared' && !task.shared) return false;
  if (f.who === 'assigned' && task.assignee_id !== me) return false;
  const books = task.books ?? [];
  if (f.book === NO_BOOK) return books.length === 0;
  if (f.book > 0) return books.some((b) => b.id === f.book);
  return true;
}

const time = (s?: string) => (s ? new Date(s).getTime() : 0);

// order sorts tasks (a copy) by a sort order; '' keeps the next-due order
// the server sends.
export function order(list: Task[], by: SortOrder): Task[] {
  const out = [...list];
  // Numbers in order: "Plant bed 2" before "Plant bed 10".
  if (by === 'name') out.sort((a, b) => a.title.localeCompare(b.title, undefined, { numeric: true, sensitivity: 'base' }));
  if (by === 'newest') out.sort((a, b) => time(b.created_at) - time(a.created_at));
  if (by === 'changed') out.sort((a, b) => time(b.updated_at) - time(a.updated_at));
  return out;
}

export const canSearchAll = (q: string) => q.trim().length >= SEARCH_ALL_MIN_CHARS;

// search returns the tasks to show, in f's order, and how many matched.
export function search(list: Task[], f: Filter, me: number, now = new Date()): { shown: Task[]; total: number } {
  const found = order(
    list.filter((x) => keep(x, f, me, now)),
    f.sort
  );
  const limit = f.q.trim() !== '' && !(f.all && canSearchAll(f.q)) ? SEARCH_SHOWN : found.length;
  return { shown: found.slice(0, limit), total: found.length };
}
