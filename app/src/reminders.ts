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

// The time between reminders is a count of a unit, within these limits
// (the server's tasks.ValidInterval).
export type IntervalUnit = 'minutes' | 'hours' | 'days';
export type Interval = { count: number; unit: IntervalUnit };
export const UNITS: IntervalUnit[] = ['minutes', 'hours', 'days'];
export const LIMITS: Record<IntervalUnit, { min: number; max: number; step: number }> = {
  minutes: { min: 5, max: 500, step: 5 },
  hours: { min: 1, max: 200, step: 1 },
  days: { min: 1, max: 365, step: 1 },
};
const UNIT_MINUTES: Record<IntervalUnit, number> = { minutes: 1, hours: 60, days: 1440 };

// splitInterval writes minutes in the largest unit that holds it whole.
export function splitInterval(minutes: number): Interval {
  if (minutes > 0 && minutes % 1440 === 0) return { count: minutes / 1440, unit: 'days' };
  if (minutes > 0 && minutes % 60 === 0) return { count: minutes / 60, unit: 'hours' };
  return { count: minutes, unit: 'minutes' };
}

// intervalMinutes is the reverse, or 0 when the count isn't allowed.
export function intervalMinutes({ count, unit }: Interval): number {
  const l = LIMITS[unit];
  return count >= l.min && count <= l.max && count % l.step === 0 ? count * UNIT_MINUTES[unit] : 0;
}

// stepInterval is the next allowed count up (dir 1) or down (-1), held to
// the unit's least and most.
export function stepInterval({ count, unit }: Interval, dir: 1 | -1): Interval {
  const l = LIMITS[unit];
  const next = dir > 0 ? (Math.floor(count / l.step) + 1) * l.step : (Math.ceil(count / l.step) - 1) * l.step;
  return { unit, count: Math.min(l.max, Math.max(l.min, next)) };
}

// toUnit keeps the count in another unit, moved to the nearest it allows.
export function toUnit({ count }: Interval, unit: IntervalUnit): Interval {
  const l = LIMITS[unit];
  return { unit, count: Math.min(l.max, Math.max(l.min, Math.round(count / l.step) * l.step)) };
}

// intervalText follows "every": "5 minutes", "hour", "2 days".
export function intervalText(minutes: number): string {
  const { count, unit } = splitInterval(minutes);
  return count === 1 ? unit.slice(0, -1) : `${count} ${unit}`;
}

// maxReminders is the most follow-ups, minutes apart, that fit.
export function maxReminders(gap: number, minutes: number): number {
  if (!gap || minutes <= 0) return REMINDER_MAX_COUNT;
  return Math.min(REMINDER_MAX_COUNT, Math.floor((Math.max(gap - 1, 0) * 60) / minutes));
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
export function cutNote(want: number, fits: number, minutes: number, gap: number): string {
  if (fits === 0) {
    return `Cut to no reminders: it comes round again in ${spanText(gap)}, so a reminder every ${intervalText(minutes)} wouldn't come before the next one. Use less time between reminders to get some.`;
  }
  return `Cut from ${want} to ${fits} reminder${fits === 1 ? '' : 's'}: ${fits} every ${intervalText(minutes)} is all that fits before it comes round again (in ${spanText(gap)}).`;
}
