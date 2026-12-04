'use strict';

// Linux screenshot QA must never share the installed user's backend or browser profile.
const fs = require('node:fs');
const path = require('node:path');

function requirePrivateQaRoot(raw) {
  const value = String(raw || '');
  if (!path.isAbsolute(value)) {
    throw new Error('Linux capture-only QA requires a private absolute OIG_CAPTURE_ROOT.');
  }
  const root = path.resolve(value);
  if (root === path.parse(root).root) {
    throw new Error('Linux capture-only QA cannot use a filesystem root.');
  }
  const stat = fs.lstatSync(root);
  if (!stat.isDirectory() || stat.isSymbolicLink() ||
      fs.realpathSync.native(root) !== root ||
      stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0) {
    throw new Error('Linux capture-only QA requires an owned private non-symlink root.');
  }
  return root;
}

module.exports = { requirePrivateQaRoot };
