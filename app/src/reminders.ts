// How many follow-up reminders fit before a task comes round again: all of
// them within the shortest gap between occurrences less an hour, so a
// daily task can be reminded 3 times every 6 hours but not 4. The server's
// tasks.MaxReminders works it out the same way (and has the last word).
import type { TaskInput } from './api';

export const REMINDER_MAX_COUNT = 10;

// gapHours is the least time between two occurrences, in calendar hours;
// 0 for a one-time task, which doesn't repeat.
export function gapHours(f: Pick<TaskInput, 'repeat' | 'every' | 'weekdays'>): number {
  const every = Math.max(1, f.every || 1);
  switch (f.repeat) {
    case 'daily':
      return 24 * every;
    case 'weekly': {
      const days = [...(f.weekdays ?? [])].sort((a, b) => a - b);
      if (days.length === 0) return 24 * 7 * every;
      let gap = 7 * every - (days[days.length - 1] - days[0]);
      for (let i = 1; i < days.length; i++) gap = Math.min(gap, days[i] - days[i - 1]);
      return 24 * gap;
    }
    case 'monthly':
      return 24 * 28 * every;
    case 'yearly':
      return 24 * 365 * every;
  }
  return 0;
}

// maxReminders is the most follow-ups, hours apart, that fit.
export function maxReminders(gap: number, hours: number): number {
  if (!gap || hours <= 0) return REMINDER_MAX_COUNT;
  return Math.min(REMINDER_MAX_COUNT, Math.floor(Math.max(gap - 1, 0) / hours));
}

// spanText says a gap in words: "a day", "3 days", "2 weeks", "36 hours".
export function spanText(h: number): string {
  if (h % 24) return `${h} hours`;
  const d = h / 24;
  if (d === 1) return 'a day';
  if (d % 7 === 0) return d === 7 ? 'a week' : `${d / 7} weeks`;
  return `${d} days`;
}

// cutNote explains a count cut from want to fits.
export function cutNote(want: number, fits: number, hours: number, gap: number): string {
  if (fits === 0) {
    return `Cut to no reminders: it comes round again in ${spanText(gap)}, so a reminder every ${hours} hours wouldn't come before the next one. Use fewer hours between reminders to get some.`;
  }
  return `Cut from ${want} to ${fits} reminder${fits === 1 ? '' : 's'}: ${fits} every ${hours} hours is all that fits before it comes round again (in ${spanText(gap)}).`;
}
