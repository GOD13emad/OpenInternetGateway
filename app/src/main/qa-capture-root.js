'use strict';

// Screenshot QA must never share the installed user's backend or browser profile.
const fs = require('node:fs');
const path = require('node:path');

function requirePrivateQaRoot(raw) {
  const value = String(raw || '');
  const windows = process.platform === 'win32';
  if (!path.isAbsolute(value) || (windows && !/^[A-Za-z]:\\/u.test(value))) {
    throw new Error('Linux capture-only QA requires a private absolute OIG_CAPTURE_ROOT.');
  }
  const root = path.resolve(value);
  if (root === path.parse(root).root) {
    throw new Error('Linux capture-only QA cannot use a filesystem root.');
  }
  if (windows && value !== root) {
    throw new Error('Windows capture-only QA requires a canonical absolute root.');
  }
  const stat = fs.lstatSync(root);
  if (!stat.isDirectory() || stat.isSymbolicLink() ||
      fs.realpathSync.native(root) !== root ||
      (!windows && (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0))) {
    throw new Error(windows
      ? 'Windows capture-only QA requires an existing canonical non-reparse root.'
      : 'Linux capture-only QA requires an owned private non-symlink root.');
  }
  return root;
}

// A capture invocation must exclusively allocate its own fixed private children.
function createFreshPrivateQaChild(rawRoot, childName) {
  const root = requirePrivateQaRoot(rawRoot);
  if (!['electron-user-data', 'electron-session-data', 'backend-linux', 'backend-windows'].includes(childName)) {
    throw new Error('Linux capture-only QA requires a known private child name.');
  }
  const child = path.join(root, childName);
  // No recursive mkdir: every pre-existing entry, including a symlink, is refused.
  // This is a path-based guard, not proof of Windows ACLs or concurrent same-user isolation.
  fs.mkdirSync(child, { mode: 0o700 });
  requirePrivateQaRoot(root);
  return requirePrivateQaRoot(child);
}

module.exports = { requirePrivateQaRoot, createFreshPrivateQaChild };
