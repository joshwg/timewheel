// Updating the app: what the phone could move to, and getting it. On
// Android the server may offer the app itself; the browser downloads it and
// Android installs it over this one (only if it is signed with the same
// key). iPhones update through TestFlight.
import { Linking, Platform } from 'react-native';

import { type Me, normalizeUrl } from './api';
import { APP_VERSION } from './appVersion';
import { isNewer, releaseOf } from './version';

export type Update = {
  version: string;
  canDownload: boolean; // the server has it for this phone
};

// updateFor returns the newer version there is, or null when this app is
// up to date (or its version isn't known).
export function updateFor(me: Me | null): Update | null {
  if (!me || !APP_VERSION) return null;
  const offered = Platform.OS === 'android' ? me.android_app?.version : undefined;
  if (offered && isNewer(offered, APP_VERSION)) return { version: offered, canDownload: true };
  if (isNewer(me.server_version, APP_VERSION)) return { version: releaseOf(me.server_version), canDownload: false };
  return null;
}

// downloadUpdate opens the download in the browser, always from the server
// this phone is signed in to (the path is server/internal/apk Path).
export async function downloadUpdate(server: string): Promise<void> {
  await Linking.openURL(`${normalizeUrl(server)}/app/timewheel.apk`);
}
