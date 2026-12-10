// Narrowing the task list, as the website does (server/internal/tasks:
// Matches and Within): by a part of the title, and the upcoming tasks by
// when they next come due, by the phone's calendar.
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
