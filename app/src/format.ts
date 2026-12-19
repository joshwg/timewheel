// Formatting dates for display.

// The signed-in user's choice of a 24-hour clock (User.clock24); App sets
// it whenever the profile loads or changes.
let h24 = false;
export function setClock24(on: boolean) {
  h24 = on;
}
export function clock24(): boolean {
  return h24;
}

// The Intl options for a time of day on the user's clock: "7:30 AM" or "07:30".
function clockOpts(): Intl.DateTimeFormatOptions {
  return h24 ? { hour: '2-digit', minute: '2-digit', hour12: false } : { hour: 'numeric', minute: '2-digit', hour12: true };
}

// "7:30 AM" (or "07:30") from a Date, in the phone's zone.
export function clockTime(d: Date): string {
  return d.toLocaleTimeString(undefined, clockOpts());
}

// "in 3 hours", "2 days ago", "now".
export function relative(iso: string | null, now = Date.now()): string {
  if (!iso) return '';
  let ms = new Date(iso).getTime() - now;
  const future = ms >= 0;
  ms = Math.abs(ms);
  const min = Math.floor(ms / 60_000);
  let s: string;
  if (min < 1) return 'now';
  if (min < 60) s = plural(min, 'minute');
  else if (min < 48 * 60) s = plural(Math.floor(min / 60), 'hour');
  else s = plural(Math.floor(min / 1440), 'day');
  return future ? `in ${s}` : `${s} ago`;
}

function plural(n: number, unit: string): string {
  return n === 1 ? `1 ${unit}` : `${n} ${unit}s`;
}

// "Fri Dec 11, 7:30 AM" (or "07:30") in the task's time zone.
export function when(iso: string | null, timeZone?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  const opts: Intl.DateTimeFormatOptions = {
    weekday: 'short',
    month: 'short',
    day: 'numeric',
    ...clockOpts(),
  };
  if (d.getFullYear() !== new Date().getFullYear()) opts.year = 'numeric';
  try {
    return d.toLocaleString(undefined, { ...opts, timeZone });
  } catch {
    return d.toLocaleString(undefined, opts); // an unknown zone on this phone
  }
}

// "Mon Jan 18" (with the year when it isn't this year): the day a pause
// ends, in the task's time zone.
export function day(iso: string, timeZone?: string): string {
  const d = new Date(iso);
  const opts: Intl.DateTimeFormatOptions = { weekday: 'short', month: 'short', day: 'numeric' };
  if (d.getFullYear() !== new Date().getFullYear()) opts.year = 'numeric';
  try {
    return d.toLocaleDateString(undefined, { ...opts, timeZone });
  } catch {
    return d.toLocaleDateString(undefined, opts);
  }
}

// pausedText says how a task is paused: "Paused" or "Paused until Mon Jan 18".
export function pausedText(until: string | null | undefined, timeZone?: string): string {
  return until ? `Paused until ${day(until, timeZone)}` : 'Paused';
}

// The phone's own time zone, for new tasks and settings.
export function deviceTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  } catch {
    return 'UTC';
  }
}

// YYYY-MM-DD of a Date, in local time.
export function isoDate(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

// A Date from YYYY-MM-DD and HH:MM, in local time.
export function fromParts(date: string, time: string): Date {
  const [y, m, d] = date.split('-').map(Number);
  const [hh, mm] = time.split(':').map(Number);
  return new Date(y || 2000, (m || 1) - 1, d || 1, hh || 0, mm || 0);
}

// "7:30 AM" (or "07:30") from HH:MM.
export function prettyTime(time: string): string {
  return clockTime(fromParts('2000-01-01', time));
}

// "Tue, Dec 8, 2026" from YYYY-MM-DD.
export function prettyDate(date: string): string {
  return fromParts(date, '00:00').toLocaleDateString(undefined, {
    weekday: 'short',
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}
