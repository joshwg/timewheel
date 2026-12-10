// What the app keeps on the phone, all in the secure store (Keychain on
// iOS, Keystore-backed storage on Android): the server address, the device
// token from logging in, the PIN's salted hash, and the settings a new
// task's form starts from.
import * as Crypto from 'expo-crypto';
import * as SecureStore from 'expo-secure-store';

const KEYS = {
  server: 'tw.server',
  token: 'tw.token',
  username: 'tw.username',
  pinHash: 'tw.pinHash',
  pinSalt: 'tw.pinSalt',
  pinFails: 'tw.pinFails',
  biometric: 'tw.biometric',
} as const;

const opts: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY,
};

async function get(key: string): Promise<string | null> {
  return SecureStore.getItemAsync(key, opts);
}

async function set(key: string, value: string): Promise<void> {
  await SecureStore.setItemAsync(key, value, opts);
}

async function del(key: string): Promise<void> {
  await SecureStore.deleteItemAsync(key, opts);
}

export type Session = {
  server: string;
  token: string;
  username: string;
};

// The signed-in session, or null when the phone is signed out.
export async function loadSession(): Promise<Session | null> {
  const [server, token, username] = await Promise.all([get(KEYS.server), get(KEYS.token), get(KEYS.username)]);
  return server && token ? { server, token, username: username ?? '' } : null;
}

export async function saveSession(s: Session): Promise<void> {
  await Promise.all([set(KEYS.server, s.server), set(KEYS.token, s.token), set(KEYS.username, s.username)]);
}

// The last server address used, to fill in the login screen.
export async function lastServer(): Promise<string | null> {
  return get(KEYS.server);
}

// Signs the phone out: forgets the token and the PIN (the server address
// and username stay, to make logging in again easy).
export async function clearSession(): Promise<void> {
  await Promise.all([del(KEYS.token), del(KEYS.pinHash), del(KEYS.pinSalt), del(KEYS.pinFails), del(KEYS.biometric)]);
}

const PIN_ROUNDS = 200;

async function hashPinV1(pin: string, salt: string): Promise<string> {
  return Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256, `${salt}:${pin}`);
}

async function hashPin(pin: string, salt: string): Promise<string> {
  let h = `${salt}:${pin}`;
  for (let i = 0; i < PIN_ROUNDS; i++) {
    h = await Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256, `${salt}:${i}:${h}`);
  }
  return `v2:${h}`;
}

export async function hasPin(): Promise<boolean> {
  return (await get(KEYS.pinHash)) != null;
}

export async function setPin(pin: string): Promise<void> {
  const salt = Crypto.randomUUID();
  await set(KEYS.pinSalt, salt);
  await set(KEYS.pinHash, await hashPin(pin, salt));
  await del(KEYS.pinFails);
}

// Checks a PIN; returns how many tries are left after a wrong one (0 means
// the caller must sign out), or null when it was right.
export async function checkPin(pin: string, maxAttempts: number): Promise<number | null> {
  const [hash, salt, failsText] = await Promise.all([get(KEYS.pinHash), get(KEYS.pinSalt), get(KEYS.pinFails)]);
  const matched =
    !!hash &&
    !!salt &&
    (hash.startsWith('v2:') ? (await hashPin(pin, salt)) === hash : (await hashPinV1(pin, salt)) === hash);
  if (matched) {
    if (!hash.startsWith('v2:')) {
      await set(KEYS.pinHash, await hashPin(pin, salt));
    }
    await del(KEYS.pinFails);
    return null;
  }
  const fails = (parseInt(failsText ?? '0', 10) || 0) + 1;
  await set(KEYS.pinFails, String(fails));
  return Math.max(0, maxAttempts - fails);
}

export async function biometricEnabled(): Promise<boolean> {
  return (await get(KEYS.biometric)) === '1';
}

export async function setBiometricEnabled(on: boolean): Promise<void> {
  if (on) await set(KEYS.biometric, '1');
  else await del(KEYS.biometric);
}

// ---- the new-task form's settings ----

// NewTaskPrefs are the settings a new task's form starts from: the last
// ones used, per person on this phone.
export type NewTaskPrefs = {
  repeat?: string;
  every?: number;
  weekdays?: number[];
  month_day?: number;
  month?: number;
  time?: string;
  timezone?: string;
  reminder_max?: number;
  reminder_interval_hours?: number;
  paused?: boolean;
};

// Secure-store keys allow letters, digits, ".", "-" and "_".
const prefsKey = (username: string) => `tw.newTask.${username.replace(/[^A-Za-z0-9._-]/g, '_')}`;

export async function loadNewTaskPrefs(username: string): Promise<NewTaskPrefs | null> {
  try {
    const raw = await get(prefsKey(username));
    return raw ? (JSON.parse(raw) as NewTaskPrefs) : null;
  } catch {
    return null;
  }
}

export async function saveNewTaskPrefs(username: string, prefs: NewTaskPrefs): Promise<void> {
  await set(prefsKey(username), JSON.stringify(prefs));
}

// ---- the task list's timeframe ----

// The Tasks screen's timeframe for upcoming tasks ('' for all), as last
// chosen, per person on this phone.
const frameKey = (username: string) => `tw.timeframe.${username.replace(/[^A-Za-z0-9._-]/g, '_')}`;

export async function loadTimeframe(username: string): Promise<string> {
  try {
    return (await get(frameKey(username))) ?? '';
  } catch {
    return '';
  }
}

export async function saveTimeframe(username: string, frame: string): Promise<void> {
  await set(frameKey(username), frame);
}
