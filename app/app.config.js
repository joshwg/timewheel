// Dynamic Expo config: everything comes from app.json except
//  - the version, read from the repo-root VERSION file shared with the server;
//  - the server address the login screen starts with, from
//    TIMEWHEEL_SERVER_URL at build time (users can still change it there).
const fs = require('fs');
const path = require('path');

const version = fs.readFileSync(path.join(__dirname, '..', 'VERSION'), 'utf8').trim();

module.exports = ({ config }) => ({
  ...config,
  version,
  extra: {
    ...config.extra,
    defaultServerUrl: process.env.TIMEWHEEL_SERVER_URL || '',
  },
});
