'use strict';

// Build-time defense in depth for the legacy glob dependency. This does not
// patch glob or establish that arbitrary caller-supplied patterns are safe.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

function requireSafePath(value, label) {
  const fail = code => { throw new Error(code + ': ' + label); };
  if (typeof value !== 'string' || !value) fail('OIG_BUILD_PATH_INVALID');
  const rejectBraces = p => { if (/[{}]/.test(p)) fail('OIG_BUILD_PATH_BRACES_REFUSED'); };
  rejectBraces(value);
  // Reject ambiguous traversal before lexical normalization can hide a native
  // symlink/junction parent. Standard supported paths do not need this form.
  const components = process.platform === 'win32' ? value.split(/[\\/]/u) : value.split('/');
  if (components.includes('..')) fail('OIG_BUILD_PATH_NONCANONICAL_REFUSED');
  let current = path.resolve(value);
  rejectBraces(current);
  // A directory such as dist may not exist yet. Resolve its nearest existing
  // ancestor, including junctions/symlinks, rather than assuming it is safe.
  while (true) {
    try {
      fs.lstatSync(current);
    } catch (error) {
      if (error.code !== 'ENOENT') fail('OIG_BUILD_PATH_UNRESOLVED');
      const parent = path.dirname(current);
      if (parent === current) fail('OIG_BUILD_PATH_UNRESOLVED');
      current = parent;
      continue;
    }
    let real;
    try { real = fs.realpathSync.native(current); }
    catch { fail('OIG_BUILD_PATH_UNRESOLVED'); }
    rejectBraces(real);
    return;
  }
}

function checkBuildPaths({
  root = path.resolve(__dirname, '..'),
  cwd = process.cwd(),
  temp = os.tmpdir(),
  home = os.homedir(),
  env = process.env
} = {}) {
  for (const [label, value] of [
    ['project', root], ['cwd', cwd], ['temp', temp], ['home', home],
    ['output', path.join(root, 'dist')],
    ['dependencies', path.join(root, 'node_modules')],
    ['vendor', path.join(root, 'vendor')]
  ]) requireSafePath(value, label);
  for (const name of ['ELECTRON_CACHE', 'ELECTRON_BUILDER_CACHE',
    'XDG_CACHE_HOME', 'LOCALAPPDATA', 'APPDATA', 'npm_config_cache']) {
    if (env[name]) requireSafePath(env[name], name);
  }
}

if (require.main === module) {
  try {
    checkBuildPaths();
    console.log('OIG_BUILD_PATH_PREFLIGHT_PASS');
  } catch (error) {
    // Do not emit path names or underlying filesystem error messages.
    console.error(error.message.startsWith('OIG_BUILD_PATH_')
      ? error.message : 'OIG_BUILD_PATH_INVALID');
    process.exitCode = 1;
  }
}

module.exports = { checkBuildPaths };
