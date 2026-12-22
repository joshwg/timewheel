// The app's version against the server's. Both come from the repo's VERSION
// file; the server's adds what it was built from ("0.2.3+81104d5",
// "0.2.3-dev"), which doesn't count here.

// parts reads the leading "1.2.3" of a version, or null.
function parts(v: string): number[] | null {
  const m = /^v?(\d+)\.(\d+)(?:\.(\d+))?/.exec(v.trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3] ?? 0)] : null;
}

// isNewer reports whether version a is later than b; false if either can't
// be read.
export function isNewer(a: string, b: string): boolean {
  const x = parts(a);
  const y = parts(b);
  if (!x || !y) return false;
  for (let i = 0; i < 3; i++) {
    if (x[i] !== y[i]) return x[i] > y[i];
  }
  return false;
}

// releaseOf is the version without what it was built from: "0.2.3".
export function releaseOf(v: string): string {
  return parts(v)?.join('.') ?? v;
}
