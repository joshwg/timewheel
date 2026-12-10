// Formatting dates for display.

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

// "Fri Dec 11, 7:30 AM" in the task's time zone.
export function when(iso: string | null, timeZone?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  const opts: Intl.DateTimeFormatOptions = {
    weekday: 'short',
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  };
  if (d.getFullYear() !== new Date().getFullYear()) opts.year = 'numeric';
  try {
    return d.toLocaleString(undefined, { ...opts, timeZone });
  } catch {
    return d.toLocaleString(undefined, opts); // an unknown zone on this phone
  }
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

// HH:MM of a Date, in local time.
export function isoTime(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}`;
}

// A Date from YYYY-MM-DD and HH:MM, in local time.
export function fromParts(date: string, time: string): Date {
  const [y, m, d] = date.split('-').map(Number);
  const [hh, mm] = time.split(':').map(Number);
  return new Date(y || 2000, (m || 1) - 1, d || 1, hh || 0, mm || 0);
}

// "7:30 AM" from HH:MM.
export function prettyTime(time: string): string {
  return fromParts('2000-01-01', time).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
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
