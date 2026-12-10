// Narrowing the task list, as the website does (server/internal/tasks:
// Matches, Within and Search): by a part of the title, and the upcoming
// tasks by when they next come due, by the phone's calendar. A search
// shows the first SEARCH_SHOWN matches; all of them only when asked and
// the search is at least SEARCH_ALL_MIN_CHARS long.

export const SEARCH_SHOWN = 10;
export const SEARCH_ALL_MIN_CHARS = 3;
import type { Task } from './api';

export type Timeframe = '' | 'today' | 'tomorrow' | 'week';

export const TIMEFRAMES: { key: Timeframe; label: string }[] = [
  { key: '', label: 'All' },
  { key: 'today', label: 'Today' },
  { key: 'tomorrow', label: 'Tomorrow' },
  { key: 'week', label: 'Next 7 days' },
];

// matches reports whether the task's title contains q, case ignored.
export function matches(task: Task, q: string): boolean {
  const s = q.trim().toLowerCase();
  return s === '' || task.title.toLowerCase().includes(s);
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

export const canSearchAll = (q: string) => q.trim().length >= SEARCH_ALL_MIN_CHARS;

// search returns the tasks to show, in list order, and how many matched.
export function search(list: Task[], q: string, all: boolean, frame: Timeframe, now = new Date()): { shown: Task[]; total: number } {
  const found = list.filter((x) => matches(x, q) && (x.status !== 'upcoming' || within(x, frame, now)));
  const limit = q.trim() !== '' && !(all && canSearchAll(q)) ? SEARCH_SHOWN : found.length;
  return { shown: found.slice(0, limit), total: found.length };
}
