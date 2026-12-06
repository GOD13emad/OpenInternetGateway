const fs = require('fs');
const path = require('path');

function normalizeLinuxPayload(root) {
  fs.chmodSync(root, 0o755);
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const full = path.join(root, entry.name);
    if (entry.isDirectory()) {
      normalizeLinuxPayload(full);
      continue;
    }
    if (entry.isFile()) {
      const mode = fs.statSync(full).mode;
      // Do not inherit group/world writes or special bits from the build host.
      // Only the explicitly handled Chromium helper below may be setuid.
      fs.chmodSync(full, (mode & 0o111) !== 0 ? 0o755 : 0o644);
    }
  }
}

module.exports = async function afterPack(context) {
  if (context.electronPlatformName !== 'linux') return;

  // FPM uses appInfo.sanitizedProductName as the /opt install directory. Chromium's Linux
  // setuid sandbox cannot safely launch when that path contains spaces, so keep the public
  // product name but force only the Linux package install directory to a no-space name.
  context.packager.appInfo.sanitizedProductName = 'open-internet-gateway';

  // Build hosts can supply either restrictive or permissive source modes.
  // Make root-owned packaged files readable/executable as appropriate, never
  // group/world writable, independently of the source checkout umask.
  normalizeLinuxPayload(context.appOutDir);

  const mainExe = path.join(context.appOutDir, 'open-internet-gateway');
  const crashpad = path.join(context.appOutDir, 'chrome_crashpad_handler');
  const sandbox = path.join(context.appOutDir, 'chrome-sandbox');

  if (!fs.existsSync(mainExe)) throw new Error('Linux main executable missing from package');
  if (!fs.existsSync(sandbox)) throw new Error('chrome-sandbox missing from Linux package');

  fs.chmodSync(mainExe, 0o755);
  if (fs.existsSync(crashpad)) fs.chmodSync(crashpad, 0o755);
  fs.chmodSync(sandbox, 0o4755);

  // AppImage's generated AppRun otherwise adds --no-sandbox when user namespaces
  // are disabled. Copy our fail-closed launcher into appOutDir; AppImageTarget
  // copies appOutDir over its generated AppRun when assembling the SquashFS.
  const customAppRun = path.join(__dirname, '..', 'build', 'linux', 'AppRun');
  if (!fs.existsSync(customAppRun)) throw new Error('Custom Linux AppImage AppRun is missing');
  const appRun = path.join(context.appOutDir, 'AppRun');
  fs.copyFileSync(customAppRun, appRun);
  fs.chmodSync(appRun, 0o755);
};
