const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const crypto = require('crypto');

function run(command, args) {
  const result = spawnSync(command, args, { encoding: 'utf8' });
  if (result.status !== 0) {
    throw new Error(command + ' ' + args.join(' ') + ' failed: ' + (result.stderr || result.stdout || '').trim());
  }
  return String(result.stdout || '');
}

function fixDebDesktopMode(debPath) {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'oig-deb-mode-'));
  const root = path.join(temp, 'root');
  const rebuilt = path.join(temp, path.basename(debPath));
  try {
    run('dpkg-deb', ['--raw-extract', debPath, root]);
    fs.chmodSync(root, 0o755);
    const appRun = path.join(root, 'opt', 'open-internet-gateway', 'AppRun');
    // AppRun is an AppImage-only root entrypoint; Debian launches the packaged
    // executable directly and uses its installed root-owned chrome-sandbox.
    if (fs.existsSync(appRun)) fs.rmSync(appRun);
    if (fs.existsSync(appRun)) throw new Error('AppImage-only AppRun leaked into Debian payload');

    const controlDir = path.join(root, 'DEBIAN');
    if (!fs.existsSync(controlDir)) throw new Error('Debian control directory missing after raw extract');
    fs.chmodSync(controlDir, 0o755);
    // electron-builder's generated postrm still targets the product-name
    // directory with spaces, whereas our Debian payload installs under the
    // canonical lowercase executable directory.  A stale alternatives path
    // cannot unregister the installed launcher on package removal.
    const postRemove = path.join(controlDir, 'postrm');
    const legacyAlternative = "update-alternatives --remove 'open-internet-gateway' '/opt/Open Internet Gateway/open-internet-gateway'";
    const correctAlternative = "update-alternatives --remove 'open-internet-gateway' '/opt/open-internet-gateway/open-internet-gateway'";
    if (fs.existsSync(postRemove)) {
      const source = fs.readFileSync(postRemove, 'utf8');
      if (source.includes(legacyAlternative)) {
        fs.writeFileSync(postRemove, source.replace(legacyAlternative, correctAlternative));
      } else if (source.includes("update-alternatives --remove 'open-internet-gateway'") &&
                 !source.includes(correctAlternative)) {
        throw new Error('Debian postrm contains an unexpected alternatives target');
      }
    }
    const desktop = path.join(root, 'usr', 'share', 'applications', 'OpenInternetGateway.desktop');
    const icon = path.join(root, 'usr', 'share', 'icons', 'hicolor', '512x512', 'apps', 'open-internet-gateway.png');
    if (!fs.existsSync(desktop)) throw new Error('Linux desktop entry missing from Debian artifact');
    if (!fs.existsSync(icon)) throw new Error('Linux application icon missing from Debian artifact');
    fs.chmodSync(desktop, 0o644);
    fs.chmodSync(icon, 0o644);
    // The original xz repack can exceed the automated packaging watchdog on
    // large Electron payloads. gzip level 1 is broadly supported by dpkg and
    // restores correct desktop/icon permissions within a bounded build time.
    run('dpkg-deb', ['--root-owner-group', '-Zgzip', '-z1', '--build', root, rebuilt]);
    const listing = run('dpkg-deb', ['--contents', rebuilt]);
    const lines = listing.split(/\r?\n/);
    const desktopLine = lines.find(line => line.includes('./usr/share/applications/OpenInternetGateway.desktop'));
    const iconLine = lines.find(line => line.includes('./usr/share/icons/hicolor/512x512/apps/open-internet-gateway.png'));
    if (!desktopLine || !desktopLine.startsWith('-rw-r--r--')) {
      throw new Error('Debian desktop entry mode is not 0644 after repack');
    }
    if (!iconLine || !iconLine.startsWith('-rw-r--r--')) {
      throw new Error('Debian application icon mode is not 0644 after repack');
    }
    if (fs.existsSync(postRemove)) {
      const checkControl = path.join(temp, 'verified-control');
      run('dpkg-deb', ['--control', rebuilt, checkControl]);
      const postrm = fs.readFileSync(path.join(checkControl, 'postrm'), 'utf8');
      if (postrm.includes(legacyAlternative) ||
          (postrm.includes("update-alternatives --remove 'open-internet-gateway'") &&
           !postrm.includes(correctAlternative))) {
        throw new Error('Debian postrm alternatives target was not corrected');
      }
    }
    fs.copyFileSync(rebuilt, debPath);
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
}

function buildLinuxOneClick(debPath) {
  const name = path.basename(debPath);
  if (!/^OpenInternetGateway-[0-9]+\.[0-9]+\.[0-9]+-amd64\.deb$/.test(name)) {
    throw new Error('One-file installer requires the known OIG Debian AMD64 artifact name');
  }
  const field = fieldName => run('dpkg-deb', ['-f', debPath, fieldName]).trim();
  if (field('Package') !== 'open-internet-gateway' || field('Architecture') !== 'amd64') {
    throw new Error('One-file installer refuses an unrelated or non-amd64 Debian package');
  }
  const version = field('Version');
  if (!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(version) || !name.includes('-' + version + '-')) {
    throw new Error('One-file installer package version and filename mismatch');
  }
  const templatePath = path.join(__dirname, '..', 'build', 'linux-oneclick-installer.sh');
  const template = fs.readFileSync(templatePath, 'utf8');
  if (!template.endsWith('exit 0\n')) throw new Error('One-file installer header is not shell-terminated');
  const inputFd = fs.openSync(debPath, 'r');
  const digest = crypto.createHash('sha256');
  const buffer = Buffer.alloc(1024 * 1024);
  let size = 0;
  try {
    let read;
    while ((read = fs.readSync(inputFd, buffer, 0, buffer.length, null)) > 0) {
      digest.update(buffer.subarray(0, read));
      size += read;
    }
  } finally { fs.closeSync(inputFd); }
  if (size < 1024 || size !== fs.statSync(debPath).size) {
    throw new Error('One-file installer Debian artifact changed during checksum read');
  }
  const substitutions = {
    '@PACKAGE@': name, '@VERSION@': version, '@ARCH@': 'amd64',
    '@PAYLOAD_BYTES@': String(size), '@PAYLOAD_SHA256@': digest.digest('hex')
  };
  let header = template;
  for (const [key, value] of Object.entries(substitutions)) {
    if (header.split(key).length !== 2) throw new Error('One-file installer placeholder missing or duplicated: ' + key);
    header = header.replace(key, value);
  }
  const result = path.join(path.dirname(debPath), 'OpenInternetGateway-Linux-Setup-' + version + '-amd64.run');
  const temporary = result + '.building-' + process.pid;
  let fd;
  try {
    fd = fs.openSync(temporary, 'wx', 0o700);
    fs.writeSync(fd, Buffer.from(header, 'utf8'));
    const src = fs.openSync(debPath, 'r');
    try {
      let bytesRead;
      while ((bytesRead = fs.readSync(src, buffer, 0, buffer.length, null)) > 0) {
        let written = 0;
        while (written < bytesRead) written += fs.writeSync(fd, buffer, written, bytesRead - written);
      }
    } finally { fs.closeSync(src); }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.chmodSync(temporary, 0o755);
    fs.renameSync(temporary, result);
    return result;
  } finally {
    if (fd !== null && fd !== undefined) fs.closeSync(fd);
    if (fs.existsSync(temporary)) fs.unlinkSync(temporary);
  }
}


// A DEB is repacked after electron-builder has computed its update metadata.
// Rehash only the exact DEB entry; leave AppImage metadata byte-for-byte intact.
// Do not silently invalidate a signed manifest or accept an unexpected schema.
async function reconcileDebUpdateInfo(debPath) {
  const updatePath = path.join(path.dirname(debPath), 'latest-linux.yml');
  if (!fs.existsSync(updatePath)) return;
  const meta = fs.lstatSync(updatePath);
  if (!meta.isFile() || meta.isSymbolicLink() || meta.size > 64 * 1024) {
    throw new Error('Linux update metadata is not a bounded regular file');
  }
  const original = fs.readFileSync(updatePath, 'utf8');
  const filename = path.basename(debPath);
  const escaped = filename.replace(/\./g, '\\.');
  const entry = new RegExp('(^  - url: ' + escaped +
    '\\r?\\n)    sha512: [^\\r\\n]+\\r?\\n    size: [0-9]+', 'gm');
  const found = [...original.matchAll(entry)];
  if (found.length === 0) {
    if (original.includes(filename)) {
      throw new Error('Unexpected Debian update metadata format');
    }
    return; // AppImage-only metadata remains untouched.
  }
  if (found.length !== 1) throw new Error('Duplicate Debian update metadata entry');
  const before = fs.statSync(debPath);
  const digest = crypto.createHash('sha512');
  for await (const chunk of fs.createReadStream(debPath)) digest.update(chunk);
  const after = fs.statSync(debPath);
  if (before.size !== after.size || before.mtimeMs !== after.mtimeMs) {
    throw new Error('Debian artifact changed while hashing update metadata');
  }
  const sha512 = digest.digest('base64');
  const newline = original.includes('\r\n') ? '\r\n' : '\n';
  let corrected = original.replace(entry, (_match, prefix) =>
    prefix + '    sha512: ' + sha512 + newline + '    size: ' + after.size);
  const legacyPath = new RegExp('^path: ' + escaped + '$', 'm');
  if (legacyPath.test(original)) {
    const legacySha = new RegExp('(^path: ' + escaped +
      '\\r?\\nsha512: )[^\\r\\n]+', 'm');
    if (!legacySha.test(original)) {
      throw new Error('Unexpected legacy Debian update metadata format');
    }
    corrected = corrected.replace(legacySha, (_match, prefix) => prefix + sha512);
  }
  if (corrected === original) return;
  if (fs.existsSync(updatePath + '.sig') || /^signature:/m.test(original)) {
    throw new Error('Signed Linux update metadata requires publisher re-signing');
  }
  const temporary = updatePath + '.oig-rehash-' + process.pid;
  let created = false;
  try {
    fs.writeFileSync(temporary, corrected, { flag: 'wx', mode: meta.mode & 0o777 });
    created = true;
    fs.renameSync(temporary, updatePath);
    created = false;
  } finally {
    if (created && fs.existsSync(temporary)) fs.unlinkSync(temporary);
  }
  if (fs.readFileSync(updatePath, 'utf8') !== corrected) {
    throw new Error('Final Linux update metadata did not persist correctly');
  }
}

module.exports = async function afterAllArtifactBuild(result) {
  if (process.platform !== 'linux') return [];
  const debs = (result.artifactPaths || []).filter(file => /\.deb$/i.test(file));
  const oneClick = [];
  for (const deb of debs) {
    fixDebDesktopMode(deb);
    oneClick.push(buildLinuxOneClick(deb));
    await reconcileDebUpdateInfo(deb);
  }
  return oneClick;
};
