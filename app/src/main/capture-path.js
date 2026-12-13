// Capture-only is a disposable runner acceptance path, not a public file
// exporter. Never pass an environment-derived pathname to a filesystem sink.
const fs = require('fs');
const os = require('os');
const path = require('path');

function ownedCaptureLocation({platform = process.platform, home = os.userInfo().homedir} = {}) {
  const api = platform === 'win32' ? path.win32 : path.posix;
  if (typeof home !== 'string' || !api.isAbsolute(home) || home !== api.normalize(home)) {
    throw new Error('Native capture owner home is unavailable.');
  }
  const relative = platform === 'win32'
    ? ['AppData', 'Local', 'OpenInternetGateway', 'Captures']
    : ['.local', 'share', 'OpenInternetGateway', 'Captures'];
  const root = api.join(home, ...relative);
  return {api, home, relative, root, file: api.join(root, 'dashboard.png')};
}

function trustedCapturePath(raw, options = {}) {
  const target = ownedCaptureLocation(options);
  if (typeof raw !== 'string' || !target.api.isAbsolute(raw) ||
      raw !== target.api.normalize(raw) ||
      (options.platform === 'win32' || (!options.platform && process.platform === 'win32')
        ? raw.toLowerCase() !== target.file.toLowerCase()
        : raw !== target.file)) {
    throw new Error('OIG_CAPTURE_PATH must target the native per-user capture-only dashboard.png.');
  }
  // The destination is reconstructed from the OS-native account, never from
  // the caller's environment variable.
  return target.file;
}

function writeOwnedCapturePng(raw, bytes, options = {}) {
  const target = ownedCaptureLocation(options);
  const dest = trustedCapturePath(raw, options);
  let cursor = target.home;
  for (const item of [null, ...target.relative]) {
    if (item !== null) {
      cursor = target.api.join(cursor, item);
      try { fs.mkdirSync(cursor, { mode: 0o700 }); }
      catch (error) { if (error.code !== 'EEXIST') throw error; }
    }
    const stat = fs.lstatSync(cursor);
    if (!stat.isDirectory() || stat.isSymbolicLink()) {
      throw new Error('Capture owner directory is not an ordinary unlinked directory.');
    }
  }
  // Exclusive creation rejects an existing file or symbolic link and cannot
  // clobber the owner's documents even when a capture is requested repeatedly.
  fs.writeFileSync(dest, bytes, { flag: 'wx', mode: 0o600 });
  return dest;
}

module.exports = { ownedCaptureLocation, trustedCapturePath, writeOwnedCapturePng };
