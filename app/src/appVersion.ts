// This build of the app: its version (the repo's VERSION file, through
// app.config.js) and the store's build number.
import * as Application from 'expo-application';
import Constants from 'expo-constants';

export const APP_VERSION = Constants.expoConfig?.version ?? Application.nativeApplicationVersion ?? '';
export const APP_BUILD = Application.nativeBuildVersion ?? '';
