// Dynamic Expo config: everything comes from app.json except
//  - the version, read from the repo-root VERSION file shared with the server;
//  - the server address the login screen starts with, from
//    TIMEWHEEL_SERVER_URL at build time (users can still change it there);
//  - Android push: the Firebase config google-services.json, when this
//    deployment has one beside this file. Without it the app builds and
//    runs, but Android phones can't get push notifications.
const fs = require('fs');
const path = require('path');

const version = fs.readFileSync(path.join(__dirname, '..', 'VERSION'), 'utf8').trim();
const googleServices = './google-services.json';
const hasGoogleServices = fs.existsSync(path.join(__dirname, googleServices));

module.exports = ({ config }) => ({
  ...config,
  version,
  android: {
    ...config.android,
    ...(hasGoogleServices ? { googleServicesFile: googleServices } : {}),
  },
  extra: {
    ...config.extra,
    defaultServerUrl: process.env.TIMEWHEEL_SERVER_URL || '',
  },
});
