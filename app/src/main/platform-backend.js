const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');
const https = require('https');
const crypto = require('crypto');
const net = require('net');

const WINDOWS_OPENVPN_CONNECT = Object.freeze({
  version: '3.9.0.5008',
  fileName: 'openvpn-connect-3.9.0.5008_signed.msi',
  url: 'https://swupdate.openvpn.net/downloads/connect/openvpn-connect-3.9.0.5008_signed.msi',
  sha256: '31347812dd37dbbb69bc47de842eb179827266e9dfb45e7f6ce10c5d71a5bad6'
});

function stripAnsi(value) {
  return String(value || '').replace(/\x1B\[[0-?]*[ -\/]*[@-~]/g, '');
}

function run(file, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(file, args, {
      cwd: options.cwd,
      windowsHide: true,
      shell: false,
      stdio: options.closeStdin ? ['ignore','pipe','pipe'] : ['pipe','pipe','pipe'],
      env: { ...process.env, ...(options.env || {}) }
    });
    if (options.input !== undefined && !options.closeStdin) {
      // Suppress EPIPE when a rejected child exits before consuming stdin.
      // The secret never enters the process argv/environment/logging path.
      child.stdin?.on('error', () => {});
      child.stdin?.end(options.input);
    }
    let stdout = '';
    let stderr = '';
    child.stdout?.on('data', d => stdout += d.toString());
    child.stderr?.on('data', d => stderr += d.toString());
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error('Command timed out: ' + file));
    }, options.timeout || 120000);
    child.on('error', err => { clearTimeout(timer); reject(err); });
    child.on('close', code => {
      clearTimeout(timer);
      const result = { code, stdout: stripAnsi(stdout).trim(), stderr: stripAnsi(stderr).trim() };
      if (code === 0 || options.allowFailure) resolve(result);
      else reject(Object.assign(new Error(result.stderr || result.stdout || ('Command failed (' + code + ')')), { result }));
    });
  });
}

function copyDir(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const item of fs.readdirSync(src, { withFileTypes: true })) {
    const from = path.join(src, item.name);
    const to = path.join(dst, item.name);
    if (item.isDirectory()) copyDir(from, to);
    else fs.copyFileSync(from, to);
  }
}

class Backend {
  constructor({ version, resourcesPath, appPath, userData, emit }) {
    this.version = version || '';
    this.resourcesPath = resourcesPath;
    this.appPath = appPath;
    this.userData = userData;
    this.emit = emit || (() => {});
    this.platform = process.platform;
    this.backendRoot = null;
    this.sandboxHardening = null;
    this.operatorTrialBusy = false;
    this.operatorProfileTaskBusy = false;
    this.operatorUpdateBusy = false;
    this.gatewayActionCount = 0;
    this.windowsPrerequisiteTask = null;
  }

  async _hardenLinuxChromiumSandbox() {
    const base = {
      supported: false,
      hardened: false,
      changed: false,
      currentProcessNoSandbox: false,
      processArgvVerified: false,
      runtimeRoot: '',
      helper: '',
      method: '',
      reason: 'Native packaged Linux runtime is unavailable.'
    };
    let currentProcessNoSandbox = false;
    let processArgvVerified = false;
    try {
      const argv = fs.readFileSync('/proc/' + String(process.pid) + '/cmdline', 'utf8').split('\0').filter(Boolean);
      currentProcessNoSandbox = argv.includes('--no-sandbox');
      processArgvVerified = true;
    } catch {}
    if (process.platform !== 'linux' || !this.backendRoot) {
      return { ...base, currentProcessNoSandbox, processArgvVerified };
    }
    const runtimeRoot = path.dirname(process.execPath || '');
    const appRun = path.join(runtimeRoot, 'AppRun');
    const localSandbox = path.join(runtimeRoot, 'chrome-sandbox');
    const helperScript = path.join(this.backendRoot, 'linux', 'harden_sandbox.py');
    if (!runtimeRoot || !fs.existsSync(helperScript) ||
        (!fs.existsSync(appRun) && !fs.existsSync(localSandbox))) {
      return { ...base, runtimeRoot, currentProcessNoSandbox, processArgvVerified };
    }
    try {
      const r = await run('python3', [helperScript, runtimeRoot], { timeout: 10000 });
      const parsed = JSON.parse(String(r.stdout || '{}').trim() || '{}');
      const result = {
        ...base,
        ...parsed,
        runtimeRoot: parsed.runtimeRoot || runtimeRoot,
        currentProcessNoSandbox,
        processArgvVerified,
        version: this.version,
        at: new Date().toISOString()
      };
      try { this._writeJson(path.join(this.backendRoot, 'evidence', 'linux-sandbox-hardening.json'), result); } catch {}
      return result;
    } catch (error) {
      const result = {
        ...base,
        runtimeRoot,
        currentProcessNoSandbox,
        processArgvVerified,
        reason: 'Sandbox verification failed safely: ' + String(error?.message || error),
        version: this.version,
        at: new Date().toISOString()
      };
      try { this._writeJson(path.join(this.backendRoot, 'evidence', 'linux-sandbox-hardening.json'), result); } catch {}
      return result;
    }
  }

  async initialize() {
    if (this.platform === 'win32') {
      // Passive packaged-app QA must never replace the real user's backend.
      // Require an explicit absolute scratch root and fail closed otherwise.
      const captureOnly = process.env.OIG_CAPTURE_ONLY === '1';
      const captureRoot = String(process.env.OIG_CAPTURE_ROOT || '');
      if (captureOnly && (!path.isAbsolute(captureRoot) ||
          path.parse(captureRoot).root === path.resolve(captureRoot))) {
        throw new Error('Windows capture-only QA requires an isolated absolute OIG_CAPTURE_ROOT.');
      }
      const installed = captureOnly
        ? require('./qa-capture-root').createFreshPrivateQaChild(captureRoot, 'backend-windows')
        : path.join(process.env.LOCALAPPDATA || os.homedir(), 'OpenInternetGateway');
      const packaged = path.join(this.resourcesPath, 'backend', 'windows');
      const development = path.join(this.appPath, 'backend', 'windows');
      const resource = fs.existsSync(packaged) ? packaged : development;
      if (fs.existsSync(resource)) {
        if (!captureOnly) fs.mkdirSync(installed, { recursive: true });
        // Upgrade executable control code on every app release while preserving machine-specific runtime/state/evidence.
        for (const file of ['OpenInternetGateway.ps1','OpenInternetGateway-Menu.ps1','Install.ps1','README.md']) {
          const src = path.join(resource, file);
          if (fs.existsSync(src)) fs.copyFileSync(src, path.join(installed, file));
        }
        const scriptsSrc = path.join(resource, 'scripts');
        if (fs.existsSync(scriptsSrc)) copyDir(scriptsSrc, path.join(installed, 'scripts'));
        const installedIndex = path.join(installed, 'runtime', 'udp-cache', 'index.json');
        if (!fs.existsSync(installedIndex)) {
          const seedRuntime = path.join(resource, 'runtime', 'udp-cache');
          if (fs.existsSync(seedRuntime)) copyDir(seedRuntime, path.join(installed, 'runtime', 'udp-cache'));
        }
        const installedMirror = path.join(installed, 'evidence', 'vpngate-mirror-api.csv');
        const seedMirror = path.join(resource, 'evidence', 'vpngate-mirror-api.csv');
        if (!fs.existsSync(installedMirror) && fs.existsSync(seedMirror)) {
          fs.mkdirSync(path.dirname(installedMirror), { recursive: true });
          fs.copyFileSync(seedMirror, installedMirror);
        }
      }
      if (captureOnly && !fs.existsSync(path.join(installed, 'OpenInternetGateway.ps1'))) {
        throw new Error('Windows capture-only QA requires an isolated copied backend.');
      }
      this.backendRoot = fs.existsSync(path.join(installed, 'OpenInternetGateway.ps1')) ? installed : resource;
    } else {
      const captureOnly = process.env.OIG_CAPTURE_ONLY === '1';
      // Load QA-only validation only when explicitly capturing, preserving
      // synthetic legacy backend tests and normal platform startup.
      const stable = captureOnly
        ? require('./qa-capture-root').createFreshPrivateQaChild(process.env.OIG_CAPTURE_ROOT, 'backend-linux')
        : path.join(os.homedir(), '.local', 'share', 'OpenInternetGateway');
      const packagedLinux = path.join(this.resourcesPath, 'backend', 'linux');
      const packagedCommon = path.join(this.resourcesPath, 'backend', 'common');
      const resourceLinux = fs.existsSync(packagedLinux) ? packagedLinux : path.join(this.appPath, 'backend', 'linux');
      const resourceCommon = fs.existsSync(packagedCommon) ? packagedCommon : path.join(this.appPath, 'common');
      if (!captureOnly) fs.mkdirSync(stable, { recursive: true });
      if (fs.existsSync(resourceLinux)) copyDir(resourceLinux, path.join(stable, 'linux'));
      const stableIndex = path.join(stable, 'common', 'runtime', 'udp-cache', 'index.json');
      if (!fs.existsSync(stableIndex) && fs.existsSync(resourceCommon)) {
        copyDir(resourceCommon, path.join(stable, 'common'));
      } else if (fs.existsSync(resourceCommon)) {
        const shippedMirror = path.join(resourceCommon, 'evidence', 'vpngate-mirror-api.csv');
        const stableMirror = path.join(stable, 'common', 'evidence', 'vpngate-mirror-api.csv');
        if (!fs.existsSync(stableMirror) && fs.existsSync(shippedMirror)) {
          fs.mkdirSync(path.dirname(stableMirror), { recursive: true });
          fs.copyFileSync(shippedMirror, stableMirror);
        }
      }
      this.backendRoot = stable;
      for (const file of ['oig-linux.sh', 'watch-parent.sh']) {
        try { fs.chmodSync(path.join(stable, 'linux', file), 0o755); } catch {}
      }
      // v2.5.3 and older could leave this Windows-era coordination file behind
      // on Linux even though oig-linux.sh receives the SHA as an argument.
      try { fs.unlinkSync(path.join(stable, 'state', 'exact-profile.request')); } catch {}

      // Repair legacy per-user desktop overrides that shadow the packaged system
      // desktop entry. Older OIG builds created such an override without the
      // desktop Quit action, so GNOME Dock would never expose Quit+disconnect.
      const systemDesktop = '/usr/share/applications/OpenInternetGateway.desktop';
      const userDesktop = path.join(os.homedir(), '.local', 'share', 'applications', 'OpenInternetGateway.desktop');
      try {
        if (!captureOnly && fs.existsSync(systemDesktop) && fs.existsSync(userDesktop)) {
          const current = fs.readFileSync(userDesktop, 'utf8');
          const legacyOig = /Name=Open Internet Gateway/.test(current)
            && /Exec=.*(?:open-internet-gateway|OpenInternetGateway)/i.test(current);
          const lacksQuitAction = !/\[Desktop Action Quit\]/.test(current);
          if (legacyOig && lacksQuitAction) {
            fs.copyFileSync(systemDesktop, userDesktop);
            fs.chmodSync(userDesktop, 0o644);
          }
        }
      } catch {}
      this.sandboxHardening = await this._hardenLinuxChromiumSandbox();
    }
    return { sandboxHardening: this.sandboxHardening };
  }

  // An offline user-selected import. Never register with the live relay pool,
  // activate NetworkManager, or mark an untested connection as protected.
  operatorProfileStatus() {
    if (this.platform !== 'linux' || !this.backendRoot) {
      return { supported: false, staged: false, readyForAutomaticConnection: false };
    }
    const file = path.join(this.backendRoot, 'common', 'operator-profiles', 'current.json');
    try {
      const meta = this._readJson(file, {}) || {};
      if (meta.provider !== 'VPNBook' || meta.profilePolicyValidated !== true ||
          !/^[a-f0-9]{64}$/.test(String(meta.profileSha256 || '')) ||
          !/^[a-f0-9]{64}$/.test(String(meta.caDerSha256 || ''))) {
        return { supported: true, staged: false, readyForAutomaticConnection: false };
      }
      const dir = path.dirname(file);
      const name = String(meta.profile || '');
      if (name !== meta.profileSha256 + '.ovpn') {
        return { supported: true, staged: false, readyForAutomaticConnection: false };
      }
      const input = path.join(dir, name);
      const indexStat = fs.lstatSync(file);
      const directoryStat = fs.lstatSync(dir);
      const profileStat = fs.lstatSync(input);
      if (!indexStat.isFile() || indexStat.isSymbolicLink() || indexStat.nlink !== 1 ||
          !directoryStat.isDirectory() || directoryStat.isSymbolicLink() ||
          !profileStat.isFile() || profileStat.isSymbolicLink() || profileStat.nlink !== 1 ||
          (indexStat.mode & 0o077) !== 0 || (profileStat.mode & 0o077) !== 0 ||
          (directoryStat.mode & 0o077) !== 0 || profileStat.size > 256 * 1024) {
        return { supported: true, staged: false, readyForAutomaticConnection: false };
      }
      const actual = crypto.createHash('sha256').update(fs.readFileSync(input)).digest('hex');
      if (actual !== meta.profileSha256) {
        return { supported: true, staged: false, readyForAutomaticConnection: false };
      }
      // Status reports structural staging only; it does not transfer trust to
      // an active tunnel (the current VPNGate backend remains independent).
      return {
        supported: true, staged: true, provider: 'VPNBook',
        remoteHost: String(meta.remoteHost || ''), remotePort: Number(meta.remotePort || 0),
        profileSha256: meta.profileSha256,
        profilePolicyValidated: true,
        liveTlsVerified: false, connected: false, readyForAutomaticConnection: false
      };
    } catch {
      return { supported: true, staged: false, readyForAutomaticConnection: false };
    }
  }

  // Windows offline-only: inspect an operator-selected certificate AUTLOGIN
  // file against independent pins. Never import, connect, persist a private
  // key or promote a real TLS server-identity claim.
  async inspectWindowsPinnedAutologinProfile(profilePath, options = {}) {
    if (this.platform !== 'win32' || !this.backendRoot) {
      throw new Error('Offline pinned AUTLOGIN inspection is Windows-only.');
    }
    if (this.operatorTrialBusy || this.operatorProfileTaskBusy ||
        this.operatorUpdateBusy || this.gatewayActionCount > 0) {
      throw new Error('Another gateway or profile task is active.');
    }
    const ca = String(options.caSha256 || '').replace(/:/g, '').toLowerCase();
    const cn = String(options.peerCN || '');
    const host = String(options.host || '');
    const port = Number(options.port);
    const protocol = String(options.protocol || '');
    if (!/^[0-9a-f]{64}$/.test(ca) || !/^[A-Za-z0-9._-]{1,128}$/.test(cn) ||
        !/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/.test(host) ||
        !Number.isSafeInteger(port) || port < 1 || port > 65535 ||
        !['udp', 'tcp'].includes(protocol)) {
      throw new Error('Independently authenticated CA, CN, endpoint and protocol are required.');
    }
    // Windows UNC/device paths can trigger network or device access even in
    // an "offline" inspection. Accept only conventional local drive paths.
    if (typeof profilePath !== 'string' || !/^[A-Za-z]:\\/.test(profilePath) ||
        !path.win32.isAbsolute(profilePath) ||
        !/\.ovpn$/i.test(profilePath) || profilePath.includes('\0')) {
      throw new Error('Select a local .ovpn through the native chooser.');
    }
    const source = path.join(this.backendRoot, 'scripts', 'Operator-PinnedProfile.ps1');
    if (!fs.existsSync(source)) throw new Error('Offline Windows policy helper is missing.');
    const inspected = fs.lstatSync(profilePath);
    if (!inspected.isFile() || inspected.isSymbolicLink() ||
        inspected.size < 1 || inspected.size > 131072) {
      throw new Error('The selected profile is not a bounded regular file.');
    }
    this.operatorProfileTaskBusy = true;
    try {
      // Hold the descriptor and read at most 128KiB. Windows lacks Node's
      // O_NOFOLLOW flag: verify same on-disk object as the earlier lstat.
      const sameFile = (a, b) => a.isFile() && b.isFile() &&
        a.dev === b.dev && a.ino === b.ino &&
        a.size === b.size && a.mtimeMs === b.mtimeMs;
      const fd = fs.openSync(profilePath, 'r');
      let bytes;
      try {
        const stat = fs.fstatSync(fd);
        if (!sameFile(inspected, stat) ||
            stat.size < 1 || stat.size > 131072) {
          throw new Error('Profile file identity or size changed before inspection.');
        }
        const chunk = Buffer.alloc(stat.size);
        let n = 0;
        while (n < chunk.length) {
          const got = fs.readSync(fd, chunk, n, chunk.length - n, null);
          if (!got) break;
          n += got;
        }
        const trailing = Buffer.alloc(1);
        if (n !== chunk.length || fs.readSync(fd, trailing, 0, 1, null) !== 0 ||
            !sameFile(stat, fs.fstatSync(fd)) ||
            !sameFile(stat, fs.lstatSync(profilePath))) {
          throw new Error('The selected profile changed during inspection.');
        }
        bytes = chunk;
      } finally { fs.closeSync(fd); }
      // Never normalize malformed UTF-8 to replacement characters before
      // validating the pinned certificate and key.
      const profileText = bytes.toString('utf8');
      if (!Buffer.from(profileText, 'utf8').equals(bytes)) {
        throw new Error('Profile is not valid UTF-8.');
      }
      const profileSha256 = crypto.createHash('sha256').update(bytes).digest('hex');
      const payload = JSON.stringify({
        text: profileText, caSha256: ca, peerCN: cn, host, port, protocol
      });
      // Only this constant script enters PowerShell argv. The profile (with
      // private key) passes on stdin, never argv, environment or diagnostic log.
      const script = [
        "$ErrorActionPreference='Stop'",
        ". $env:OIG_PINNED_POLICY_PATH",
        "try {",
        " $i=([Console]::In.ReadToEnd() | ConvertFrom-Json -ErrorAction Stop)",
        " $v=Test-OigPinnedAutologinProfile -Text ([string]$i.text) -ExpectedHost ([string]$i.host) -ExpectedPort ([int]$i.port) -ExpectedProtocol ([string]$i.protocol) -PinnedCaSha256 ([string]$i.caSha256) -ExpectedPeerCN ([string]$i.peerCN)",
        " $v | ConvertTo-Json -Compress -Depth 3",
        "} catch {",
        " '{\"valid\":false,\"pinnedConstraintsMatch\":false,\"transportAttempted\":false,\"serverIdentityVerified\":false,\"readyForAutomaticConnection\":false}'",
        "}"
      ].join('\n');
      let result;
      try {
        result = await run(this._requireWindowsPwsh(),
          ['-NoProfile', '-NonInteractive', '-Command', script], {
            timeout: 12000, input: payload, env: { OIG_PINNED_POLICY_PATH: source }
          });
      } catch {
        throw new Error('Offline Windows profile inspection did not complete.');
      }
      let parsed;
      try { parsed = JSON.parse(String(result.stdout || '')); } catch {
        throw new Error('Offline Windows profile inspection returned no valid result.');
      }
      if (parsed?.valid !== true || parsed?.pinnedConstraintsMatch !== true ||
          parsed?.transportAttempted !== false || parsed?.serverIdentityVerified !== false ||
          parsed?.readyForAutomaticConnection !== false ||
          parsed?.caDerSha256 !== ca || parsed?.expectedPeerCN !== cn ||
          parsed?.host !== host || parsed?.port !== port || parsed?.protocol !== protocol) {
        throw new Error('Profile rejected: independent pin or AUTLOGIN policy did not match.');
      }
      return {
        inspectedOffline: true, valid: true, pinnedConstraintsMatch: true,
        host, port, protocol, caDerSha256: ca, expectedPeerCN: cn, profileSha256,
        transportAttempted: false, serverIdentityVerified: false,
        readyForAutomaticConnection: false, profilePersisted: false
      };
    } finally { this.operatorProfileTaskBusy = false; }
  }

  async stageOperatorProfile(profilePath, caSha256, peerCN) {
    if (this.operatorTrialBusy) throw new Error('Cannot replace the operator profile while its trial is active.');
    if (this.operatorProfileTaskBusy) throw new Error('Another operator-profile task is still running.');
    if (this.operatorUpdateBusy) throw new Error('Cannot operate on profiles while an update is pending.');
    if (this.platform !== 'linux' || !this.backendRoot) {
      throw new Error('Operator profile import is available only on Linux.');
    }
    const sha = String(caSha256 || '').trim().replace(/:/g, '').toLowerCase();
    const cn = String(peerCN || '').trim();
    if (!/^[a-f0-9]{64}$/.test(sha) || !/^[A-Za-z0-9._-]{1,128}$/.test(cn)) {
      throw new Error('An independently authenticated CA SHA-256 and exact server CN are required.');
    }
    if (typeof profilePath !== 'string' || !path.isAbsolute(profilePath) ||
        !/\.ovpn$/i.test(profilePath) || profilePath.includes('\0')) {
      throw new Error('Select a local .ovpn file through the native file chooser.');
    }
    const helper = path.join(this.backendRoot, 'linux', 'operator_profile.py');
    if (!fs.existsSync(helper)) throw new Error('Linux operator-profile policy helper is not installed.');
    this.operatorProfileTaskBusy = true;
    try {
      const result = await run('python3', [
        '-B', helper, 'stage', '--profile', profilePath, '--ca-sha256', sha,
        '--peer-cn', cn, '--common', path.join(this.backendRoot, 'common')
      ], { cwd: this.backendRoot, timeout: 12000 });
      const response = JSON.parse(result.stdout || '{}');
      if (response.ok !== true || response.readyForAutomaticConnection !== false) {
        throw new Error('Offline operator-profile validation did not complete safely.');
      }
      return { ...this.operatorProfileStatus(), imported: true };
    } finally {
      this.operatorProfileTaskBusy = false;
    }
  }

  async checkOperatorNativeCompatibility() {
    if (this.operatorTrialBusy) throw new Error('Cannot import the operator profile while its trial is active.');
    if (this.operatorProfileTaskBusy) throw new Error('Another operator-profile task is still running.');
    if (this.operatorUpdateBusy) throw new Error('Cannot operate on profiles while an update is pending.');
    if (this.platform !== 'linux' || !this.backendRoot) {
      throw new Error('Native operator-profile compatibility check is Linux-only.');
    }
    if (this.operatorProfileStatus().staged !== true) {
      throw new Error('No verified, unchanged private operator profile is staged.');
    }
    const dir = path.join(this.backendRoot, 'common', 'operator-profiles');
    const meta = this._readJson(path.join(dir, 'current.json'), {}) || {};
    if (!/^[0-9a-f]{64}$/.test(String(meta.caDerSha256 || '')) ||
        !/^[A-Za-z0-9._-]{1,128}$/.test(String(meta.expectedPeerCN || ''))) {
      throw new Error('Stored operator identity constraint is invalid.');
    }
    const helper = path.join(this.backendRoot, 'linux', 'operator_profile.py');
    if (!fs.existsSync(helper)) throw new Error('Operator-profile checker is missing.');
    this.operatorProfileTaskBusy = true;
    try {
      const result = await run('python3', [
        '-B', helper, 'native-check',
        '--profile', path.join(dir, meta.profile),
        '--ca-sha256', meta.caDerSha256,
        '--peer-cn', meta.expectedPeerCN
      ], { cwd: this.backendRoot, timeout: 20000 });
      const response = JSON.parse(result.stdout || '{}');
      if (response.ok !== true || response.nativeImportCompatible !== true ||
          response.trustConstraintsPreserved !== true ||
          response.temporaryProfileRemoved !== true ||
          response.certificateArtifactsRemoved !== true ||
          response.connectionActivated !== false ||
          response.readyForAutomaticConnection !== false) {
        throw new Error('Temporary NetworkManager import did not preserve peer trust or finish cleanup.');
      }
      return {
        nativeImportCompatible: true, trustConstraintsPreserved: true,
        temporaryProfileRemoved: true, certificateArtifactsRemoved: true,
        connectionActivated: false, readyForAutomaticConnection: false,
        liveTlsVerified: false
      };
    } finally {
      this.operatorProfileTaskBusy = false;
    }
  }

  // Read-only HTTPS lookup of publicly posted shared VPNBook credentials.
  // Does not connect to a VPN or store the password.
  async freeVpnBookCredentials() {
    if (this.platform !== 'linux') throw new Error('Free operator credentials are Linux QA-only.');
    if (this.operatorTrialBusy || this.operatorProfileTaskBusy ||
        this.operatorUpdateBusy || this.gatewayActionCount > 0) {
      throw new Error('Wait for the active gateway task before fetching credentials.');
    }
    const { fetchPublicLogin } = require('./vpnbook-public-credentials');
    return fetchPublicLogin();
  }

  // Pure, read-only feasibility observation. This is NOT a full-device
  // trial action; the separate live-route and rollback gate is not enabled.
  async checkOperatorFullDevicePreflight() {
    if (this.platform !== 'linux' || !this.backendRoot) {
      throw new Error('Full-device preflight is Linux-only.');
    }
    if (this.operatorTrialBusy || this.operatorProfileTaskBusy ||
        this.operatorUpdateBusy || this.gatewayActionCount > 0) {
      throw new Error('Wait for current gateway tasks before a read-only preflight.');
    }
    if (this.operatorProfileStatus().staged !== true) {
      throw new Error('A pinned offline provider profile must be staged first.');
    }
    const dir = path.join(this.backendRoot, 'common', 'operator-profiles');
    const meta = this._readJson(path.join(dir, 'current.json'), {}) || {};
    const helper = path.join(this.backendRoot, 'linux', 'operator_full_device.py');
    if (!fs.existsSync(helper)) {
      throw new Error('Read-only full-device preflight helper is unavailable.');
    }
    this.operatorProfileTaskBusy = true;
    try {
      const result = await run('python3', [
        '-B', helper, 'preflight', '--profile', path.join(dir, meta.profile),
        '--ca-sha256', meta.caDerSha256, '--peer-cn', meta.expectedPeerCN,
        '--desired-state', path.join(this.backendRoot, 'state', 'desired-state')
      ], { cwd: this.backendRoot, timeout: 26000 });
      const data = JSON.parse(result.stdout || '{}');
      if (data.ok !== true || !Array.isArray(data.blockers) ||
          data.mode !== 'read-only-full-device-preflight' ||
          data.pinnedProviderProfileChecked !== true ||
          data.activationRequested !== false ||
          data.independentRollbackArmed !== false ||
          data.fullDevicePathEnabled !== false ||
          data.fullDeviceTunnelVerified !== false ||
          data.readyForAutomaticConnection !== false) {
        throw new Error('Full-device feasibility observation was not fail-closed.');
      }
      return data;
    } finally {
      this.operatorProfileTaskBusy = false;
    }
  }

  async operatorConnectionTrial(username, password) {
    if (this.platform !== 'linux' || !this.backendRoot) {
      throw new Error('Isolated provider trial is available only on Linux.');
    }
    if (this.operatorTrialBusy) throw new Error('A provider trial is already active.');
    if (this.operatorUpdateBusy) throw new Error('Wait for the pending update to complete before an isolated provider trial.');
    if (this.operatorProfileTaskBusy) throw new Error('Wait for operator-profile import/check to complete before its trial.');
    if (this.gatewayActionCount > 0) throw new Error('Wait for the regular gateway operation to finish before an isolated provider trial.');
    if (this.operatorProfileStatus().staged !== true) {
      throw new Error('No privately staged and unchanged operator profile exists.');
    }
    if (!/^[A-Za-z0-9._@+-]{1,96}$/.test(username) ||
        typeof password !== 'string' || password.length < 1 ||
        password.length > 256 || /[^\x20-\x7e]/.test(password)) {
      throw new Error('Invalid transient provider credentials.');
    }
    const intent = path.join(this.backendRoot, 'state', 'desired-state');
    try {
      if (fs.readFileSync(intent, 'utf8').trim() !== 'off') {
        throw new Error('Disconnect the regular OIG gateway before starting an isolated trial.');
      }
    } catch (error) {
      if (error.code === 'ENOENT') {
        throw new Error('Cannot verify gateway disconnect intent; trial refused.');
      }
      throw error;
    }
    const dir = path.join(this.backendRoot, 'common', 'operator-profiles');
    const meta = this._readJson(path.join(dir, 'current.json'), {}) || {};
    const script = path.join(this.backendRoot, 'linux', 'operator_trial.py');
    if (!fs.existsSync(script)) throw new Error('Linux trial helper is not installed.');
    this.operatorTrialBusy = true;
    try {
      // Credential JSON exists only in JS memory and the Python stdin pipe;
      // never pass the password by command argument, environment or file.
      const result = await run('python3', [
        '-B', script, 'trial', '--profile', path.join(dir, meta.profile),
        '--ca-sha256', meta.caDerSha256, '--peer-cn', meta.expectedPeerCN,
        '--timer-seconds', '90', '--hold-seconds', '3'
      ], {
        cwd: this.backendRoot, timeout: 90000,
        input: JSON.stringify({ username, password })
      });
      const data = JSON.parse(result.stdout || '{}');
      if (data.ok !== true || data.tempProfileRemoved !== true ||
          data.certificateArtifactsRemoved !== true ||
          data.independentTimerArmedBeforeActivation !== true ||
          data.trustConstraintsPreserved !== true ||
          data.identityVerifiedByApp !== true || data.liveTlsVerified !== true ||
          data.peerCN !== meta.expectedPeerCN ||
          data.caDerSha256 !== meta.caDerSha256 ||
          data.trialTransport !== 'tls-authenticated-transport-active' ||
          data.fullDeviceTunnelVerified !== false ||
          data.readyForAutomaticConnection !== false) {
        throw new Error('Trial TLS identity, scoped transport or complete cleanup was not confirmed.');
      }
      return {
        ok: true, provider: 'VPNBook', transportAttempted: true,
        trialTransport: data.trialTransport, tempProfileRemoved: true,
        certificateArtifactsRemoved: true, trustConstraintsPreserved: true,
        peerCN: data.peerCN, caDerSha256: data.caDerSha256,
        identityVerifiedByApp: true, liveTlsVerified: true,
        fullDeviceTunnelVerified: false, readyForAutomaticConnection: false
      };
    } finally {
      this.operatorTrialBusy = false;
    }
  }

  platformInfo() {
    return {
      platform: this.platform,
      version: this.version,
      release: os.release(),
      arch: os.arch(),
      hostname: os.hostname(),
      backendRoot: this.backendRoot,
      sandboxHardening: this.sandboxHardening,
      windowsPrerequisites: this.platform === 'win32' ? this._windowsPrerequisiteStatus() : null
    };
  }

  _windowsPwshPath() {
    if (this.platform !== 'win32') return '';
    const candidates = [];
    if (this.resourcesPath) candidates.push(path.join(this.resourcesPath, 'pwsh', 'pwsh.exe'));
    if (process.env.ProgramFiles) candidates.push(path.join(process.env.ProgramFiles, 'PowerShell', '7', 'pwsh.exe'));
    if (process.env['ProgramFiles(x86)']) candidates.push(path.join(process.env['ProgramFiles(x86)'], 'PowerShell', '7', 'pwsh.exe'));
    for (const dir of String(process.env.PATH || '').split(path.delimiter).filter(Boolean)) candidates.push(path.join(dir, 'pwsh.exe'));
    return candidates.find(candidate => { try { return fs.existsSync(candidate); } catch { return false; } }) || '';
  }

  _requireWindowsPwsh() {
    const pwsh = this._windowsPwshPath();
    if (!pwsh) throw new Error('PowerShell 7 runtime is unavailable. Reinstall Open Internet Gateway 2.5.18 or newer so its bundled Windows runtime is restored.');
    return pwsh;
  }

  _windowsConnectorPath() {
    return path.join(process.env.ProgramFiles || 'C:\\Program Files', 'OpenVPN Connect', 'ovpnconnector.exe');
  }

  _windowsPrerequisiteStatus() {
    if (this.platform !== 'win32') return null;
    const pwsh = this._windowsPwshPath();
    const connector = this._windowsConnectorPath();
    return {
      powerShell7: { ready: !!pwsh, path: pwsh || '' },
      openVpnConnect: { ready: fs.existsSync(connector), path: connector, bootstrapVersion: WINDOWS_OPENVPN_CONNECT.version }
    };
  }

  _sha256File(file) {
    const hash = crypto.createHash('sha256');
    const fd = fs.openSync(file, 'r');
    try {
      const buffer = Buffer.allocUnsafe(1024 * 1024);
      let read = 0;
      do {
        read = fs.readSync(fd, buffer, 0, buffer.length, null);
        if (read) hash.update(buffer.subarray(0, read));
      } while (read);
    } finally { fs.closeSync(fd); }
    return hash.digest('hex').toLowerCase();
  }

  _downloadHttpsFile(url, destination, redirects = 5) {
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    const partial = destination + '.partial';
    try { fs.unlinkSync(partial); } catch {}
    return new Promise((resolve, reject) => {
      const req = https.get(url, { headers: { 'User-Agent': 'OpenInternetGateway/' + (this.version || 'unknown') } }, res => {
        const code = Number(res.statusCode || 0);
        if ([301,302,303,307,308].includes(code) && res.headers.location && redirects > 0) {
          res.resume();
          const next = new URL(res.headers.location, url).toString();
          this._downloadHttpsFile(next, destination, redirects - 1).then(resolve, reject);
          return;
        }
        if (code < 200 || code >= 300) {
          res.resume();
          reject(new Error('Prerequisite download failed with HTTP ' + code + '.'));
          return;
        }
        const out = fs.createWriteStream(partial, { flags: 'w' });
        const hash = crypto.createHash('sha256');
        let bytes = 0;
        let settled = false;
        const fail = error => {
          if (settled) return;
          settled = true;
          try { out.destroy(); } catch {}
          try { fs.unlinkSync(partial); } catch {}
          reject(error);
        };
        res.on('data', chunk => { hash.update(chunk); bytes += chunk.length; });
        res.on('error', fail);
        out.on('error', fail);
        out.on('finish', () => {
          if (settled) return;
          out.close(() => {
            if (settled) return;
            try {
              fs.renameSync(partial, destination);
              settled = true;
              resolve({ sha256: hash.digest('hex').toLowerCase(), bytes });
            } catch (error) { fail(error); }
          });
        });
        res.pipe(out);
      });
      req.setTimeout(30000, () => req.destroy(new Error('Prerequisite download timed out.')));
      req.on('error', error => {
        try { fs.unlinkSync(partial); } catch {}
        reject(error);
      });
    });
  }

  // The vendor MSI can install services/drivers. Never initiate that native
  // system change while Windows reports any other VPN connection or tunnel.
  // This is an observation only: exit 17=occupied, 18=unable to verify.
  async _assertWindowsIndependentVpnInactive(ownedInterfaceIndex = 0) {
    const script = path.join(this.backendRoot, 'scripts', 'Guard-IndependentVpn.ps1');
    if (!fs.existsSync(script)) {
      throw new Error('Cannot verify independent Windows VPN safety: packaged guard is missing.');
    }
    if (!Number.isSafeInteger(ownedInterfaceIndex) || ownedInterfaceIndex < 0 ||
        ownedInterfaceIndex > 2147483647) {
      throw new Error('Invalid OIG owned interface identity.');
    }
    const result = await run(this._requireWindowsPwsh(), [
      '-NoProfile', '-NonInteractive', '-File', script,
      '-OwnedInterfaceIndex', String(ownedInterfaceIndex)
    ], { timeout: 15000, allowFailure: true });
    if (result.code === 17) {
      throw new Error('Another Windows VPN or tunnel is active. Prerequisite installation was refused to protect that connection. End the independent session yourself before first-time setup.');
    }
    if (result.code !== 0) {
      throw new Error('Cannot verify independent Windows VPN state; refusing prerequisite system installation.');
    }
  }

  async _ensureWindowsConnector() {
    const connector = this._windowsConnectorPath();
    if (fs.existsSync(connector)) return { ready: true, installed: false, path: connector };
    // Check before downloading and again immediately before UAC/MSI because
    // a competing VPN may start while the verified installer is downloaded.
    await this._assertWindowsIndependentVpnInactive();
    const dir = path.join(this.backendRoot, 'updates', 'prerequisites');
    const msi = path.join(dir, WINDOWS_OPENVPN_CONNECT.fileName);
    let sha256 = '';
    if (fs.existsSync(msi)) {
      try { sha256 = this._sha256File(msi); } catch {}
      if (sha256 !== WINDOWS_OPENVPN_CONNECT.sha256) {
        try { fs.unlinkSync(msi); } catch {}
        sha256 = '';
      }
    }
    if (!sha256) {
      this.emit({ type: 'progress', action: 'connect', message: 'Downloading the verified OpenVPN Connect engine for first-time setup…' });
      const downloaded = await this._downloadHttpsFile(WINDOWS_OPENVPN_CONNECT.url, msi);
      sha256 = downloaded.sha256;
      if (sha256 !== WINDOWS_OPENVPN_CONNECT.sha256) {
        try { fs.unlinkSync(msi); } catch {}
        throw new Error('OpenVPN Connect prerequisite SHA-256 did not match the official OpenVPN release checksum. Setup was refused.');
      }
    }
    this.emit({ type: 'progress', action: 'connect', message: 'Installing OpenVPN Connect once. Windows will ask for administrator approval…' });
    const pwsh = this._requireWindowsPwsh();
    const escapedMsi = msi.replace(/'/g, "''");
    const elevate = [
      "$ErrorActionPreference='Stop'",
      "$msi='" + escapedMsi + "'",
      // The pinned MSI defaults AUTOSTART=yes and runs StartApp_CA after installation; keep the vendor GUI out of OIG's headless flow.
      "$msiArgs='/i \"' + $msi + '\" /quiet /norestart AUTOSTART=no'",
      "try {",
      "  $p=Start-Process -FilePath 'msiexec.exe' -Verb RunAs -Wait -PassThru -ArgumentList $msiArgs",
      "  exit $p.ExitCode",
      "} catch { Write-Error $_.Exception.Message; exit 1223 }"
    ].join(';');
    await this._assertWindowsIndependentVpnInactive();
    const install = await run(pwsh, ['-NoProfile','-Command',elevate], { timeout: 300000, allowFailure: true });
    if (![0, 3010, 1641].includes(Number(install.code))) {
      throw new Error('OpenVPN Connect prerequisite installation failed or administrator approval was cancelled (Windows Installer exit ' + install.code + '). Administrator approval is required once.');
    }
    const deadline = Date.now() + 30000;
    while (!fs.existsSync(connector) && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 500));
    if (!fs.existsSync(connector)) throw new Error('OpenVPN Connect installation completed but ovpnconnector.exe is still missing. Restart Open Internet Gateway and retry.');
    return { ready: true, installed: true, path: connector, installerSha256: sha256, exitCode: install.code };
  }

  async _ensureWindowsRuntimePrerequisites() {
    const pwsh = this._requireWindowsPwsh();
    const assertGuiClosed = async () => {
      const interactive = await run(pwsh, [
        '-NoProfile', '-NonInteractive', '-Command',
        "$ErrorActionPreference='Stop';try{$p=Get-Process -Name 'OpenVPNConnect' -ErrorAction Stop;if($p){exit 17};exit 0}catch{if($_.FullyQualifiedErrorId -like 'NoProcessFoundForGivenName*'){exit 0};exit 18}"
      ], { timeout: 10000, allowFailure: true });
      if (interactive.code === 17) {
        throw new Error('OpenVPN Connect is already running. Close the independent GUI before connecting through Open Internet Gateway. No OpenVPN process was closed.');
      }
      if (interactive.code !== 0) {
        throw new Error('Cannot confirm OpenVPN Connect is closed; refusing a competing VPN operation.');
      }
    };
    await assertGuiClosed();
    const openVpn = await this._ensureWindowsConnector();
    // Recheck in case the vendor installer or another application opened the GUI.
    await assertGuiClosed();
    return { powerShell7: { ready: true, path: pwsh }, openVpnConnect: openVpn };
  }

  // One shared first-run/Connect prerequisite operation: duplicate installer
  // downloads and competing MSI executions must never race. This never
  // activates a VPN; Windows controls one-time elevation through native UAC.
  async prepareWindowsInstallerPrerequisites() {
    if (this.platform !== 'win32') return { supported: false };
    if (!this.backendRoot) throw new Error('Windows backend is not initialized.');
    if (process.env.OIG_CAPTURE_ONLY === '1') {
      return { supported: true, ready: false, skipped: 'disposable-qa-capture' };
    }
    if (this.windowsPrerequisiteTask) return this.windowsPrerequisiteTask;
    const task = this._ensureWindowsRuntimePrerequisites();
    this.windowsPrerequisiteTask = task;
    try { return await task; }
    finally {
      if (this.windowsPrerequisiteTask === task) this.windowsPrerequisiteTask = null;
    }
  }

  async _windows(action, extraArgs = []) {
    const main = path.join(this.backendRoot, 'OpenInternetGateway.ps1');
    const pwsh = this._requireWindowsPwsh();
    const map = {
      connect: 'Connect',
      disconnect: 'Disconnect',
      refresh: 'ConfigRefresh',
      ensure: 'Ensure',
      'auto-install': 'AutoRecoveryInstall',
      'auto-remove': 'AutoRecoveryRemove',
      'console-status': 'ConsoleStatus',
      'console-enable': 'ConsoleEnable',
      'console-disable': 'ConsoleDisable',
      'factory-status': 'ConfigStatus',
      'factory-refresh': 'ConfigRefresh'
    };

    if (action === 'status') {
      const statePath = path.join(this.backendRoot, 'state', 'current-openvpn-profile.json').replace(/'/g, "''");
      const routeGuard = path.join(this.backendRoot, 'scripts', 'Route-Pair.ps1').replace(/'/g, "''");
      const script = [
        ". '" + routeGuard + "'",
        "$routes=@(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue|Where-Object{$_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1')})",
        "$routePairValid=Test-OigFullRoutePair -Routes $routes",
        "$ipv6Safe=if($routePairValid){Test-OigIpv6EgressSafe -InterfaceIndex ([int]$routes[0].InterfaceIndex)}else{$false}",
        "$cf=@(curl.exe -4 --max-time 4 -s https://www.cloudflare.com/cdn-cgi/trace)",
        "$ip=[string]((($cf|Where-Object{$_ -like 'ip=*'}|Select-Object -First 1)-replace '^ip=',''));$ip=$ip.Trim()",
        "$loc=[string]((($cf|Where-Object{$_ -like 'loc=*'}|Select-Object -First 1)-replace '^loc=',''));$loc=$loc.Trim()",
        "$dns=@(Resolve-DnsName dns.google -Type A -DnsOnly -ErrorAction SilentlyContinue|Where-Object {$_.IPAddress -and $_.Section -eq 'Answer'}|Select-Object -ExpandProperty IPAddress)",
        "$poison=if($dns.Count -eq 0){$null}else{@($dns|Where-Object{$_ -notin @('8.8.8.8','8.8.4.4')}).Count -gt 0}",
        "$task=Get-ScheduledTask -TaskName 'OpenInternetGateway-AutoRecovery' -ErrorAction SilentlyContinue",
        "$svc=Get-Service OVPNConnectorService -ErrorAction SilentlyContinue",
        "$guardPath='" + path.join(this.backendRoot, 'state', 'anti-flap.json').replace(/'/g,"''") + "'",
        "$guard=$null;if(Test-Path $guardPath){try{$guard=Get-Content -Raw $guardPath|ConvertFrom-Json}catch{}}",
        "$desiredPath='" + path.join(this.backendRoot, 'state', 'desired-state.json').replace(/'/g,"''") + "'",
        "$desired='off';if(Test-Path $desiredPath){try{$desired=[string](Get-Content -Raw $desiredPath|ConvertFrom-Json).desired}catch{}}",
        "$state='" + statePath + "'",
        "$relay='';$profileIP='';$profileCountry='';$profileSha='';if(Test-Path $state){try{$s=Get-Content -Raw $state|ConvertFrom-Json;$relay=([string]$s.serverIP)+':'+([string]$s.port);$profileIP=[string]$s.observedIP;if(-not $profileIP){$profileIP=[string]$s.serverIP};$profileSha=[string]$s.sha256;$profileCountry=[string]$s.country;if(-not $profileCountry){$profileCountry=[string]$s.configuredCountry}}catch{}}",
        "$managedActive=($svc -and $svc.Status -eq 'Running')",
        "$probeDegraded=$false;if(-not $loc -and $managedActive -and $routePairValid -and $ipv6Safe -and $poison -eq $false -and $profileSha -match '^[a-fA-F0-9]{64}$' -and $relay -and $relay -ne ':' -and $profileCountry){$loc=$profileCountry;if(-not $ip){$ip=$profileIP};$probeDegraded=$true}",
        "[ordered]@{connected=($desired -eq 'on' -and $routes.Count -ge 2 -and $routePairValid -and $ipv6Safe -and $managedActive -and $profileSha -match '^[a-fA-F0-9]{64}$' -and $relay -and $relay -ne ':' -and $profileCountry -and $loc -eq $profileCountry -and $loc -ne 'IR' -and $poison -eq $false);ip=$ip.Trim();country=$loc.Trim();dns=$dns;poison=$poison;fullRoutes=$(if($routePairValid){2}else{0});ipv6LeakRisk=[bool]($routePairValid -and -not $ipv6Safe);relay=$relay;autoRecovery=[bool]$task;autoRecoveryState=$(if(-not $task){'Missing'}elseif(-not [bool]$task.Settings.Enabled){'Disabled'}else{[string]$task.State});interface=$(if($routePairValid){[string]($routes|Select-Object -First 1 -ExpandProperty InterfaceAlias -ErrorAction SilentlyContinue)}else{''});managedInterfaceIndex=$(if($routePairValid){[int]$routes[0].InterfaceIndex}else{0});engine=$(if($svc){'HeadlessConnector'}else{'Missing'});connectorService=$(if($svc){[string]$svc.Status}else{'Missing'});managedTunnelActive=[bool]$managedActive;healthProbeDegraded=[bool]$probeDegraded;desiredState=$desired;failureStreak=$(if($guard){[int]$guard.failureStreak}else{0});rotations24h=$(if($guard){@($guard.rotations).Count}else{0})}|ConvertTo-Json -Compress"
      ].join(';');
      const r = await run(pwsh, ['-NoProfile','-Command',script], { timeout: 12000 });
      return JSON.parse(r.stdout || '{}');
    }

    const mapped = map[action];
    if (!mapped) throw new Error('Unsupported action: ' + action);
    const elevated = ['console-enable','console-disable'].includes(action);
    if (elevated) {
      const escapedMain = main.replace(/'/g, "''");
      const escapedPwsh = pwsh.replace(/'/g, "''");
      const inner = "& '" + escapedMain + "' -Action " + mapped;
      const outer = "$p=Start-Process -FilePath '" + escapedPwsh + "' -Verb RunAs -Wait -PassThru -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-Command'," + JSON.stringify(inner) + "); exit $p.ExitCode";
      const r = await run(pwsh, ['-NoProfile','-Command',outer], { timeout: 180000 });
      return { ok: true, output: r.stdout };
    }

    const r = await run(pwsh, ['-NoProfile','-ExecutionPolicy','Bypass','-File',main,'-Action',mapped,...extraArgs], {
      cwd: this.backendRoot,
      timeout: 240000
    });
    return { ok: true, output: r.stdout || r.stderr };
  }

  async _linux(action, extraArgs = [], { expectedCancelEpoch } = {}) {
    const script = path.join(this.backendRoot, 'linux', 'oig-linux.sh');
    const env = {
      OIG_HOME: this.backendRoot,
      OIG_COMMON: path.join(this.backendRoot, 'common')
    };
    // Intended only as a stale-request fence, not a privilege/identity
    // attestation. An older exact-profile recovery must not reconnect after
    // a newer Disconnect, even if its child launches after that Disconnect.
    if (expectedCancelEpoch !== undefined) {
      if (typeof expectedCancelEpoch !== 'string' ||
          !/^(?:initial|[0-9]+\.[0-9]+\.[0-9]+)$/.test(expectedCancelEpoch)) {
        throw new Error('Invalid Linux gateway cancellation epoch.');
      }
      env.OIG_EXPECT_DISCONNECT_GENERATION = expectedCancelEpoch;
    }
    const r = await run('/bin/bash', [script, action, ...extraArgs], {
      cwd: this.backendRoot,
      env,
      timeout: action === 'status' ? 12000 : 240000
    });
    if (action === 'status') return JSON.parse(r.stdout || '{}');
    return { ok: true, output: r.stdout || r.stderr };
  }

  _profileIndexPath() {
    return this.platform === 'win32'
      ? path.join(this.backendRoot, 'runtime', 'udp-cache', 'index.json')
      : path.join(this.backendRoot, 'common', 'runtime', 'udp-cache', 'index.json');
  }

  _profileStatePath() {
    return this.platform === 'win32'
      ? path.join(this.backendRoot, 'state', 'current-openvpn-profile.json')
      : path.join(this.backendRoot, 'state', 'current-linux-profile.json');
  }

  _readJson(file, fallback = null) {
    try { return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '')); }
    catch { return fallback; }
  }

  _writeJson(file, value) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const partial = file + '.partial';
    fs.writeFileSync(partial, JSON.stringify(value, null, 2));
    fs.renameSync(partial, file);
  }

  _factoryRoot() {
    return this.platform === 'win32'
      ? path.join(this.backendRoot, 'runtime', 'config-factory')
      : path.join(this.backendRoot, 'common', 'runtime', 'config-factory');
  }

  async profiles(liveStatusOverride = null) {
    const items = this._readJson(this._profileIndexPath(), []);
    const liveStatus = liveStatusOverride || await this.status();
    const factory = this._factoryRoot();
    const successes = this._readJson(path.join(factory, 'successes.json'), {}) || {};
    const quarantine = this._readJson(path.join(factory, 'quarantine.json'), {}) || {};
    const current = this._readJson(this._profileStatePath(), {}) || {};
    const preferred = this._readJson(path.join(this.backendRoot, 'state', 'preferred-profile.json'), {}) || {};
    const benchmarks = this._readJson(path.join(this.backendRoot, 'state', 'connection-benchmarks.json'), {}) || {};
    const activeSha = String(current.sha256 || '').toLowerCase();
    const preferredSha = String(preferred.sha256 || '').toLowerCase();
    const profiles = (Array.isArray(items) ? items : []).map(item => {
      const sha = String(item.SHA256 || '').toLowerCase();
      const ping = Number.parseFloat(String(item.Ping ?? ''));
      return {
        rank: Number(item.Rank || 0),
        host: String(item.Host || ''),
        ip: String(item.IP || ''),
        port: Number(item.Port || 0),
        protocol: String(item.Protocol || '').toLowerCase(),
        country: String(item.Country || current.configuredCountry || ''),
        countryName: String(item.CountryName || ''),
        sourcePingMs: Number.isFinite(ping) ? ping : null,
        sourceScore: Number(item.Score || 0),
        sourceSpeed: Number(item.Speed || 0),
        sessions: Number(item.Sessions || 0),
        sha256: sha,
        source: String(item.Source || ''),
        active: !!liveStatus.connected && !!sha && sha === activeSha,
        preferred: !!sha && sha === preferredSha,
        validated: !!successes[sha],
        quarantined: !!quarantine[sha],
        benchmark: benchmarks[sha] || null
      };
    }).sort((a,b) => a.rank - b.rank);

    if (liveStatus.connected && activeSha && !profiles.some(p => p.active)) {
      profiles.unshift({
        rank: 0,
        host: String(current.host || 'Active managed relay'),
        ip: String(current.serverIP || liveStatus.ip || ''),
        port: Number(current.port || 0),
        protocol: String(current.protocol || '').toLowerCase(),
        country: String(current.configuredCountry || current.country || liveStatus.country || ''),
        countryName: '',
        sourcePingMs: null,
        sourceScore: 0,
        sourceSpeed: 0,
        sessions: 0,
        sha256: activeSha,
        source: 'Active tunnel state',
        active: true,
        preferred: activeSha === preferredSha,
        validated: true,
        quarantined: false,
        benchmark: benchmarks[activeSha] || null,
        syntheticActive: true
      });
    }
    const countries = [...new Set(profiles.map(p => p.country).filter(Boolean))];
    const directBenchmark = this._readJson(path.join(this.backendRoot, 'state', 'direct-internet-benchmark.json'), null);
    return { profiles, countries, activeSha, preferredSha, directBenchmark };
  }

  async connectProfile(sha256) {
    const readLinuxCancelEpoch = () => {
      if (this.platform !== 'linux') return null;
      try {
        return fs.readFileSync(path.join(this.backendRoot, 'state',
          'disconnect-generation'), 'utf8').trim();
      } catch (error) {
        return error?.code === 'ENOENT' ? 'initial' : null;
      }
    };
    const initialCancelEpoch = readLinuxCancelEpoch();
    const supersededByLinuxDisconnect = () => (
      this.platform === 'linux' &&
      (initialCancelEpoch === null ||
       readLinuxCancelEpoch() !== initialCancelEpoch)
    );
    const linuxRecoveryForbidden = () => {
      if (this.platform !== 'linux') return false;
      if (supersededByLinuxDisconnect()) return true;
      try {
        return fs.readFileSync(path.join(this.backendRoot, 'state',
          'desired-state'), 'utf8').trim() !== 'on';
      } catch { return true; }
    };
    const wanted = String(sha256 || '').toLowerCase();
    if (!wanted) throw new Error('Profile SHA-256 is required.');
    const list = await this.profiles();
    const profile = list.profiles.find(p => p.sha256 === wanted);
    if (!profile) throw new Error('Selected profile is no longer in the active config pool.');
    if (profile.quarantined) throw new Error('Selected profile is quarantined after repeated failures.');
    const previousActive = list.profiles.find(p => p.active);
    const previousSha = String(previousActive?.sha256 || list.preferredSha || '').toLowerCase();
    const previousProfile = previousActive || list.profiles.find(p => String(p.sha256 || '').toLowerCase() === previousSha);
    const preferredPath = path.join(this.backendRoot, 'state', 'preferred-profile.json');
    const savePreferred = () => this._writeJson(preferredPath, {
      sha256: wanted, country: profile.country, host: profile.host, at: new Date().toISOString()
    });
    if (profile.active) {
      savePreferred();
      return { ok: true, profile, status: await this.status() };
    }

    const request = path.join(this.backendRoot, 'state', 'exact-profile.request');
    const requestExact = async (sha, country, host) => {
      if (supersededByLinuxDisconnect()) {
        throw new Error('Relay switch canceled by a newer Disconnect.');
      }
      // Both Windows and Linux receive the selected SHA explicitly. Legacy
      // request files are removed so an old/stale exact request can never
      // affect a later app session.
      try { fs.unlinkSync(request); } catch {}
      this.emit({
        type: 'progress',
        action: 'connect-profile',
        stage: 'switching',
        message: 'Switching to ' + (country || 'selected') + ' relay ' + (host || '') + '…'
      });
      if (this.platform === 'win32') await this._windows('connect', ['-ProfileSha', sha]);
      else await this._linux('connect-profile', [sha], {
        expectedCancelEpoch: initialCancelEpoch
      });
    };
    const restorePrevious = async () => {
      if (linuxRecoveryForbidden()) return false;
      if (!previousSha || previousSha === wanted) return false;
      this.emit({
        type: 'progress',
        action: 'connect-profile',
        stage: 'restoring',
        message: 'Selected relay failed. Restoring the previous working relay…'
      });
      try {
        await requestExact(previousSha, previousProfile?.country || '', previousProfile?.host || previousProfile?.ip || '');
        const restored = this._readJson(this._profileStatePath(), {}) || {};
        const restoredSha = String(restored.sha256 || '').toLowerCase();
        return restoredSha === previousSha;
      } catch {
        try { fs.unlinkSync(request); } catch {}
        return false;
      }
    };
    const recoveredResult = async (code, message) => ({
      ok: false,
      recovered: true,
      code,
      profile,
      message,
      status: await this.status()
    });
    const recoverAnyLinux = async () => {
      if (this.platform !== 'linux' || linuxRecoveryForbidden()) return false;
      this.emit({
        type: 'progress',
        action: 'connect-profile',
        stage: 'recovering',
        message: 'Exact rollback is unavailable. Recovering with another validated relay…'
      });
      try {
        await this._linux('connect', [], {
          expectedCancelEpoch: initialCancelEpoch
        });
        if (linuxRecoveryForbidden()) return false;
        const recoveredStatus = await this.status();
        const recovered = this._readJson(this._profileStatePath(), {}) || {};
        const recoveredSha = String(recovered.sha256 || '').toLowerCase();
        if (!recoveredStatus.connected || !recoveredSha) return false;
        this._writeJson(preferredPath, {
          sha256: recoveredSha,
          country: recovered.country || recovered.configuredCountry || recoveredStatus.country || '',
          host: recovered.host || recovered.serverIP || '',
          at: new Date().toISOString()
        });
        return true;
      } catch {
        return false;
      }
    };

    try {
      await requestExact(wanted, profile.country, profile.host || profile.ip);
    } catch {
      try { fs.unlinkSync(request); } catch {}
      if (linuxRecoveryForbidden()) {
        throw new Error('Relay switch canceled by Disconnect; automatic recovery was suppressed.');
      }
      const restored = await restorePrevious();
      if (restored) return recoveredResult(
        'SELECTED_RELAY_FAILED_RESTORED',
        'Selected relay failed validation. Previous working relay was restored.'
      );
      if (await recoverAnyLinux()) return recoveredResult(
        'SELECTED_RELAY_FAILED_GENERAL_RECOVERY',
        'Selected relay and exact rollback were unavailable. Another validated relay was recovered automatically.'
      );
      throw new Error('Selected relay failed validation, and neither exact rollback nor general recovery could restore protection. Run Repair now.');
    }

    if (linuxRecoveryForbidden()) {
      throw new Error('Relay switch canceled by Disconnect; automatic recovery was suppressed.');
    }
    this.emit({
      type: 'progress',
      action: 'connect-profile',
      stage: 'validating',
      message: 'Validating the selected relay and exit country…'
    });
    const status = await this.status();
    const current = this._readJson(this._profileStatePath(), {}) || {};
    const actualSha = String(current.sha256 || '').toLowerCase();
    if (!status.connected || !actualSha || actualSha !== wanted) {
      const restored = await restorePrevious();
      if (restored) return recoveredResult(
        'SELECTED_RELAY_NOT_ACTIVE_RESTORED',
        'Selected relay did not become active. Previous working relay was restored.'
      );
      if (await recoverAnyLinux()) return recoveredResult(
        'SELECTED_RELAY_NOT_ACTIVE_GENERAL_RECOVERY',
        'Selected relay did not become active and exact rollback was unavailable. Another validated relay was recovered automatically.'
      );
      throw new Error('Selected relay did not become active. Neither exact rollback nor general recovery could restore protection. Run Repair now.');
    }
    if (profile.country && status.country && profile.country !== status.country) {
      const restored = await restorePrevious();
      if (restored) return recoveredResult(
        'SELECTED_RELAY_COUNTRY_MISMATCH_RESTORED',
        'Selected relay exit country did not match its advertised country. Previous working relay was restored.'
      );
      if (await recoverAnyLinux()) return recoveredResult(
        'SELECTED_RELAY_COUNTRY_MISMATCH_GENERAL_RECOVERY',
        'Selected relay exit country mismatched and exact rollback was unavailable. Another validated relay was recovered automatically.'
      );
      throw new Error('Selected relay exit country mismatched. Neither exact rollback nor general recovery could restore protection. Run Repair now.');
    }
    savePreferred();
    return { ok: true, profile, status };
  }

  async _directInternetPath() {
    if (this.platform === 'win32') {
      const script = [
        "$ErrorActionPreference='Stop'",
        // Several physical adapters can each retain a 0/0 route. Select the
        // Windows *effective* source and route, not the first physical 0/0.
        "$chosen=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop)",
        "$sources=@($chosen|Where-Object{$_.IPAddress -and -not $_.DestinationPrefix})",
        "$routes=@($chosen|Where-Object{$_.DestinationPrefix})",
        "if($sources.Count -ne 1 -or $routes.Count -ne 1){throw 'Effective ISP route is missing or ambiguous'}",
        "$r=$routes[0]",
        "$a=Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction Stop",
        "if(-not $a.HardwareInterface -or $a.Name -match 'OpenVPN|TAP|Wintun|OIG|WireGuard|Cloudflare|vEthernet|Loopback'){throw 'Winning route is not a physical ISP adapter'}",
        "if([int]$sources[0].InterfaceIndex -ne [int]$r.InterfaceIndex){throw 'Winning route and source adapter mismatch'}",
        "$ip=Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $r.InterfaceIndex -ErrorAction Stop|Where-Object{$_.IPAddress -eq [string]$sources[0].IPAddress -and $_.AddressState -eq 'Preferred'}|Select-Object -First 1",
        "if(-not $ip){throw 'Winning physical adapter source IPv4 is missing or not preferred'}",
        "[ordered]@{interface=[string]$a.Name;index=[int]$r.InterfaceIndex;ip=[string]$ip.IPAddress;gateway=[string]$r.NextHop}|ConvertTo-Json -Compress"
      ].join(';');
      const r = await run(this._requireWindowsPwsh(), ['-NoProfile','-Command',script], { timeout: 5000 });
      const info = JSON.parse(r.stdout || '{}');
      const physical = {
        interface: String(info.interface || ''),
        index: Number(info.index || 0),
        localIP: String(info.ip || ''),
        gateway: String(info.gateway || ''),
        curlInterface: 'host!' + String(info.ip || ''),
        bindMode: 'physical-ip'
      };
      // Windows curl host!IP binds the source, not the winning route.
      // Validate the physical egress route without modifying the OS.
      await this._assertWindowsDirectEgress(physical, '1.1.1.1');
      return physical;
    }

    if (this.platform === 'linux') {
      // A connected VPN often installs the lowest-metric default route on tun0.
      // Direct-ISP tests must instead bind a real connected Ethernet/Wi-Fi NIC.
      const routeScript = [
        "iface=$(nmcli -t -f DEVICE,TYPE,STATE device status 2>/dev/null | awk -F: '$3==\"connected\" && ($2==\"ethernet\" || $2==\"wifi\"){print $1;exit}')",
        "if [ -n \"$iface\" ]; then ip -4 route show default | grep -F \" dev $iface \" | head -n1; else ip -4 route show default | grep -Ev ' dev (tun|tap|wg|tailscale|ppp|zt|vpn)[^ ]*' | head -n1; fi"
      ].join('; ');
      const route = await run('/bin/bash', ['-lc', routeScript], { timeout: 5000 });
      const line = String(route.stdout || '').trim();
      const iface = (line.match(/\bdev\s+(\S+)/) || [])[1] || '';
      const gateway = (line.match(/\bvia\s+(\S+)/) || [])[1] || '';
      // Linux network interface names are kernel-bounded (IFNAMSIZ: 15 bytes).
      // Reject option-like and shell metacharacters before using the selected NIC.
      if (!/^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}$/.test(iface)
          || /^(tun|tap|wg|tailscale|ppp|zt|vpn)/i.test(iface)) {
        throw new Error('No safe physical IPv4 Internet route was found.');
      }
      // Pass the NIC as a literal argv element: never interpolate an interface
      // name into bash -lc (where quote/substitution syntax can be reinterpreted).
      const addr = await run('ip', ['-4','-o','addr','show','dev',iface], { timeout: 5000 });
      const localIP = (String(addr.stdout || '').match(/\binet\s+((?:\d{1,3}\.){3}\d{1,3})\/\d{1,2}\b/) || [])[1] || '';
      if (!localIP) throw new Error('Physical Internet interface has no IPv4 address.');
      return {
        interface: iface,
        index: 0,
        localIP,
        gateway,
        curlInterface: 'if!' + iface,
        bindMode: 'physical-interface'
      };
    }

    throw new Error('Direct Internet test is supported only on Windows and Linux.');
  }

  async _assertWindowsDirectEgress(pathInfo, remoteIPv4) {
    if (this.platform !== 'win32') return;
    const destination = String(remoteIPv4 || '').trim();
    const local = String(pathInfo?.localIP || '').trim();
    const index = Number(pathInfo?.index);
    if (net.isIP(destination) !== 4 || net.isIP(local) !== 4 ||
        !Number.isSafeInteger(index) || index < 1) {
      throw new Error('Cannot validate direct ISP route: invalid remote/source address or physical adapter.');
    }
    const script = [
      "$ErrorActionPreference='Stop'",
      "$chosen=@(Find-NetRoute -RemoteIPAddress $env:OIG_DIRECT_REMOTE_IPV4 -ErrorAction Stop)",
      "$sources=@($chosen|Where-Object{$_.IPAddress -and -not $_.DestinationPrefix})",
      "$routes=@($chosen|Where-Object{$_.DestinationPrefix})",
      "if($sources.Count -ne 1 -or $routes.Count -ne 1){throw 'Effective IPv4 route is absent or ambiguous'}",
      "if([int]$sources[0].InterfaceIndex -ne [int]$env:OIG_DIRECT_IFINDEX -or [int]$routes[0].InterfaceIndex -ne [int]$env:OIG_DIRECT_IFINDEX){throw 'VPN or another route overrides the physical ISP interface'}",
      "if([string]$sources[0].IPAddress -ne [string]$env:OIG_DIRECT_LOCAL_IPV4){throw 'Effective egress source differs from physical ISP address'}",
      "'VERIFIED_DIRECT_ROUTE'"
    ].join(';');
    let result;
    try {
      result = await run(this._requireWindowsPwsh(),
        ['-NoProfile','-NonInteractive','-Command',script], {
          timeout: 7500,
          env: {
            OIG_DIRECT_REMOTE_IPV4: destination,
            OIG_DIRECT_LOCAL_IPV4: local,
            OIG_DIRECT_IFINDEX: String(index)
          }
        });
    } catch {
      throw new Error('Direct ISP route cannot be verified on Windows (VPN/split routing may be active); test refused without changing network settings.');
    }
    if (String(result.stdout || '').trim() !== 'VERIFIED_DIRECT_ROUTE') {
      throw new Error('Direct ISP route could not be verified; test refused rather than attributing VPN traffic to the ISP.');
    }
  }

  _directCurlArgs(pathInfo) {
    return ['-4','--noproxy','*','--interface',pathInfo.curlInterface];
  }

  async _directTrace(pathInfo) {
    const marker = '__OIG_DIRECT_META__';
    const r = await run('curl', [
      ...this._directCurlArgs(pathInfo),'-L','--fail','--connect-timeout','5','--max-time','8',
      '-sS','-w','\\n' + marker + '%{http_code}|%{time_starttransfer}|%{remote_ip}',
      'https://www.cloudflare.com/cdn-cgi/trace'
    ], { timeout: 11000, allowFailure: true });
    const raw = String(r.stdout || '');
    const pos = raw.lastIndexOf(marker);
    if (pos < 0) throw new Error('Direct physical-interface egress validation did not return metadata.');
    const body = raw.slice(0, pos);
    const meta = raw.slice(pos + marker.length).trim().split('|');
    if (meta[0] !== '200') throw new Error('Direct physical-interface egress validation failed.');
    const ip = (body.match(/^ip=(.+)$/m) || [])[1]?.trim() || '';
    const country = (body.match(/^loc=(.+)$/m) || [])[1]?.trim() || '';
    const colo = (body.match(/^colo=(.+)$/m) || [])[1]?.trim() || '';
    const seconds = Number(meta[1]);
    return {
      publicIP: ip,
      country,
      colo,
      httpsLatencyMs: Number.isFinite(seconds) ? Math.round(seconds * 1000 * 10) / 10 : null,
      remoteIP: String(meta[2] || '').trim()
    };
  }

  async _icmpPing(ip, fast = false, pathInfo = null) {
    if (!ip) return null;
    try {
      if (this.platform === 'win32') {
        const args = fast ? ['-n','1','-w','650'] : ['-n','2','-w','1500'];
        if (pathInfo?.localIP) args.push('-S',pathInfo.localIP);
        args.push(ip);
        const r = await run('ping.exe', args, { timeout: fast ? 1400 : 5000, allowFailure: true });
        const one = r.stdout.match(/time[=<]\s*(\d+)ms/i);
        if (one) return Number(one[1]);
        const avg = r.stdout.match(/Average\s*=\s*(\d+)ms/i);
        return avg ? Number(avg[1]) : null;
      }
      const args = ['-n'];
      if (pathInfo?.interface) args.push('-I',pathInfo.interface);
      args.push(...(fast ? ['-c','1','-W','1',ip] : ['-c','2','-W','2',ip]));
      const r = await run('ping', args, { timeout: fast ? 2500 : 6000, allowFailure: true });
      const one = r.stdout.match(/time[=<]([\d.]+)\s*ms/i);
      if (one) return Math.round(Number(one[1]) * 10) / 10;
      const avg = r.stdout.match(/=\s*[\d.]+\/([\d.]+)\/[\d.]+\/[\d.]+\s*ms/);
      return avg ? Number(avg[1]) : null;
    } catch {
      return null;
    }
  }

  async _directTcpConnectMs(ip, port, pathInfo, timeoutSeconds = 0.8) {
    if (!ip || !port || !pathInfo) return null;
    const sink = this.platform === 'win32' ? 'NUL' : '/dev/null';
    try {
      const r = await run('curl', [
        ...this._directCurlArgs(pathInfo),
        '--connect-timeout',String(timeoutSeconds),'--max-time',String(timeoutSeconds),
        '-sS','-o',sink,'-w','%{time_connect}',
        'telnet://' + ip + ':' + String(port)
      ], { timeout: Math.ceil((timeoutSeconds + 1) * 1000), allowFailure: true, closeStdin: true });
      const seconds = Number(String(r.stdout || '').trim());
      return Number.isFinite(seconds) && seconds > 0 ? Math.round(seconds * 1000 * 10) / 10 : null;
    } catch {
      return null;
    }
  }

  async _quickProbeProfile(profile, pathInfo) {
    const started = Date.now();
    const pingPromise = this._icmpPing(profile.ip, true, pathInfo);
    const tcpPromise = profile.protocol === 'tcp'
      ? this._directTcpConnectMs(profile.ip, profile.port, pathInfo)
      : Promise.resolve(null);
    const [icmpPingMs, tcpConnectMs] = await Promise.all([pingPromise, tcpPromise]);
    // ICMP reachability does not prove that a TCP relay port is open.
    const fastPingMs = profile.protocol === 'tcp' ? (tcpConnectMs ?? icmpPingMs) : icmpPingMs;
    return {
      fastAt: new Date().toISOString(),
      fastPingMs,
      tcpConnectMs,
      fastReachable: profile.protocol === 'tcp' ? tcpConnectMs != null : icmpPingMs != null,
      fastMethod: profile.protocol === 'tcp'
        ? (tcpConnectMs != null ? 'tcp-direct' : (icmpPingMs != null ? 'icmp-only' : 'none'))
        : (icmpPingMs != null ? 'icmp-direct' : 'none'),
      fastElapsedMs: Date.now() - started,
      directInterface: pathInfo.interface,
      directLocalIP: pathInfo.localIP
    };
  }

  async benchmarkDirectInternet() {
    const started = Date.now();
    const pathInfo = await this._directInternetPath();
    const sink = this.platform === 'win32' ? 'NUL' : '/dev/null';
    const [trace, pingMs] = await Promise.all([
      this._directTrace(pathInfo),
      this._icmpPing('1.1.1.1', false, pathInfo)
    ]);

    const downBytes = 5_000_000;
    const down = await run('curl', [
      ...this._directCurlArgs(pathInfo),'-L','--fail','--connect-timeout','6','--max-time','20',
      '-sS','-o',sink,'-w','%{http_code}|%{time_total}|%{speed_download}|%{remote_ip}|%{size_download}',
      'https://speed.cloudflare.com/__down?bytes=' + String(downBytes)
    ], { timeout: 24000, allowFailure: true });
    const [downCode, downTime, downSpeed, downloadRemoteIP, actualDownBytes] = String(down.stdout || '').trim().split('|');
    if (down.code !== 0 || downCode !== '200' || !(Number(downSpeed) > 0) ||
        Number(actualDownBytes) !== downBytes) throw new Error('Direct ISP download test did not complete successfully.');

    const upBytes = 1_000_000;
    const tempUpload = path.join(this.backendRoot, 'state', 'direct-benchmark-upload.bin');
    fs.mkdirSync(path.dirname(tempUpload), { recursive: true });
    fs.writeFileSync(tempUpload, Buffer.alloc(upBytes));
    let up;
    try {
      up = await run('curl', [
        ...this._directCurlArgs(pathInfo),'-L','--fail','--connect-timeout','6','--max-time','20',
        '-sS','-o',sink,'-w','%{http_code}|%{time_total}|%{speed_upload}|%{remote_ip}|%{size_upload}',
        '-X','POST','--data-binary','@' + tempUpload,'https://speed.cloudflare.com/__up'
      ], { timeout: 24000, allowFailure: true });
    } finally {
      try { fs.unlinkSync(tempUpload); } catch {}
    }
    const [upCode, upTime, upSpeed, uploadRemoteIP, actualUpBytes] = String(up.stdout || '').trim().split('|');
    if (up.code !== 0 || upCode !== '200' || !(Number(upSpeed) > 0) ||
        Number(actualUpBytes) !== upBytes) throw new Error('Direct ISP upload test did not complete successfully.');

    let normalEgress = { ip: '', country: '' };
    try {
      const n = await run('curl', ['-4','--noproxy','*','--max-time','6','-sS','https://www.cloudflare.com/cdn-cgi/trace'], { timeout: 8000, allowFailure: true });
      const body = String(n.stdout || '');
      normalEgress = {
        ip: (body.match(/^ip=(.+)$/m) || [])[1]?.trim() || '',
        country: (body.match(/^loc=(.+)$/m) || [])[1]?.trim() || ''
      };
    } catch {}

    // Validate the actual Cloudflare remote IPv4 addresses after transfer,
    // not only the 1.1.1.1 preflight; no routing or DNS changes are made.
    if (this.platform === 'win32') {
      for (const remoteIP of new Set([trace.remoteIP, downloadRemoteIP, uploadRemoteIP])) {
        await this._assertWindowsDirectEgress(pathInfo, remoteIP);
      }
    }

    const result = {
      at: new Date().toISOString(),
      mode: 'direct-physical-internet',
      interface: pathInfo.interface,
      localIP: pathInfo.localIP,
      gateway: pathInfo.gateway,
      bindMode: pathInfo.bindMode,
      proxyBypassed: true,
      effectiveRouteVerified: this.platform === 'win32' ? true : null,
      publicIP: trace.publicIP,
      country: trace.country,
      colo: trace.colo,
      pingMs,
      httpsLatencyMs: trace.httpsLatencyMs,
      downloadMbps: Math.round(Number(downSpeed) * 8 / 1_000_000 * 100) / 100,
      uploadMbps: Math.round(Number(upSpeed) * 8 / 1_000_000 * 100) / 100,
      downloadBytes: Number(actualDownBytes),
      uploadBytes: Number(actualUpBytes),
      downloadSeconds: Number(downTime) || null,
      uploadSeconds: Number(upTime) || null,
      endpoint: 'speed.cloudflare.com',
      normalEgressIP: normalEgress.ip,
      normalEgressCountry: normalEgress.country,
      bypassObserved: !!trace.publicIP && !!normalEgress.ip && trace.publicIP !== normalEgress.ip,
      elapsedMs: Date.now() - started
    };
    this._writeJson(path.join(this.backendRoot, 'state', 'direct-internet-benchmark.json'), result);
    return { ok: true, benchmark: result };
  }

  async benchmarkAllFast() {
    const started = Date.now();
    const directPath = await this._directInternetPath();
    const items = this._readJson(this._profileIndexPath(), []);
    // Read-only direct-path probe: cover the entire current pool, including
    // quarantined rows, without connecting, promoting, or unquarantining them.
    const targets = (Array.isArray(items) ? items : []).map(item => ({
      sha256: String(item.SHA256 || '').toLowerCase(),
      ip: String(item.IP || ''),
      port: Number(item.Port || 0),
      protocol: String(item.Protocol || '').toLowerCase()
    })).filter(p => p.sha256 && p.ip);
    const file = path.join(this.backendRoot, 'state', 'connection-benchmarks.json');
    const all = this._readJson(file, {}) || {};
    const results = new Array(targets.length);
    let cursor = 0;
    const worker = async () => {
      while (true) {
        const index = cursor++;
        if (index >= targets.length) return;
        const profile = targets[index];
        const quick = await this._quickProbeProfile(profile, directPath);
        all[profile.sha256] = { ...(all[profile.sha256] || {}), ...quick };
        results[index] = { sha256: profile.sha256, ...quick };
      }
    };
    const concurrency = Math.min(16, Math.max(1, targets.length));
    await Promise.all(Array.from({ length: concurrency }, () => worker()));
    this._writeJson(file, all);
    return {
      ok: true,
      tested: results.length,
      reachable: results.filter(x => x?.fastReachable).length,
      noReply: results.filter(x => x && x.fastAt && !x.fastReachable).length,
      elapsedMs: Date.now() - started,
      directPath: { interface: directPath.interface, localIP: directPath.localIP, gateway: directPath.gateway, proxyBypassed: true },
      results
    };
  }

  async _activeTunnelCurlArgs(status) {
    // Connected by itself is not proof that a speed transfer uses the VPN.
    // Refuse to label physical-ISP traffic as tunnel throughput when the
    // actual effective routes have not been verified.
    if (!status?.connected || Number(status.fullRoutes || 0) < 2) {
      throw new Error('An active full-route VPN is required for tunnel speed measurement.');
    }
    if (this.platform === 'linux') {
      const vpnInterface = String(status.interface || '');
      if (!/^(?:tun|tap)[A-Za-z0-9_.:-]{0,12}$/.test(vpnInterface)) {
        throw new Error('VPN tunnel interface cannot be verified; speed test refused to use the physical ISP.');
      }
      // A bound transfer cannot silently fall back to the physical interface
      // when NetworkManager disconnects during a speed test.
      return ['-4', '--noproxy', '*', '--interface', 'if!' + vpnInterface];
    }
    if (this.platform === 'win32') {
      const vpnAlias = String(status.interface || '').trim();
      if (!vpnAlias || vpnAlias.length > 160 || /[\x00-\x1f\x7f]/.test(vpnAlias)) {
        throw new Error('Windows managed VPN interface is missing or invalid; tunnel speed test refused.');
      }
      // Both active /1 routes must belong to the SAME reported VPN interface.
      // Resolve only its assigned IPv4, not a physical network address.
      // A child-only environment variable prevents PowerShell string injection.
      const script = [
        "$ErrorActionPreference='Stop'",
        "$name=$env:OIG_SPEED_TUNNEL_IFACE",
        "$routes=@(Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop|Where-Object{$_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1')})",
        "if($routes.Count -ne 2){throw 'The managed VPN full-route pair is missing or ambiguous'}",
        "$matched=@($routes|Where-Object{$_.InterfaceAlias -eq $name})",
        "$indexes=@($matched|Select-Object -ExpandProperty InterfaceIndex -Unique)",
        "$prefixes=@($matched|Select-Object -ExpandProperty DestinationPrefix -Unique)",
        "if($matched.Count -ne 2 -or $indexes.Count -ne 1 -or $prefixes.Count -ne 2){throw 'Full VPN routes do not share one verified adapter'}",
        "$addresses=@(Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $indexes[0] -ErrorAction Stop|Where-Object{$_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '0.*'})",
        "if($addresses.Count -ne 1){throw 'VPN adapter IPv4 source is missing or ambiguous'}",
        "[string]$addresses[0].IPAddress"
      ].join(';');
      const found = await run(this._requireWindowsPwsh(), ['-NoProfile','-NonInteractive','-Command',script], {
        timeout: 8000, env: { OIG_SPEED_TUNNEL_IFACE: vpnAlias }
      });
      const sourceIP = String(found.stdout || '').trim();
      if (net.isIP(sourceIP) !== 4 || /^(?:0|127|169\.254|22[4-9]|23\d)\./.test(sourceIP)) {
        throw new Error('Windows VPN adapter has no trustworthy IPv4 source for tunnel speed.');
      }
      // Curl's host! prefix binds every HTTPS/GET/POST socket to the
      // VPN-assigned source address instead of the ordinary physical ISP.
      return ['-4', '--noproxy', '*', '--interface', 'host!' + sourceIP];
    }
    throw new Error('Tunnel speed measurement is unsupported on this platform.');
  }

  async _httpsLatencyMs(sink, curlPathArgs = ['-4', '--noproxy', '*']) {
    const samples = [];
    for (let i = 0; i < 2; i++) {
      const r = await run('curl', [
        ...curlPathArgs,'-L','--max-time','5','-sS','-o',sink,'-w','%{http_code}|%{time_starttransfer}',
        'https://www.cloudflare.com/cdn-cgi/trace'
      ], { timeout: 7000, allowFailure: true });
      const [code, seconds] = String(r.stdout || '').trim().split('|');
      const value = Number(seconds);
      if (code === '200' && Number.isFinite(value) && value > 0) samples.push(value * 1000);
    }
    if (!samples.length) return null;
    samples.sort((a,b) => a-b);
    return Math.round(samples[Math.floor(samples.length / 2)] * 10) / 10;
  }

  async benchmarkActive() {
    const status = await this.status();
    if (!status.connected) throw new Error('Connect a relay before running a real throughput test.');
    const tunnelCurlArgs = await this._activeTunnelCurlArgs(status);
    const inventory = await this.profiles(status);
    const active = inventory.profiles.find(p => p.active);
    if (!active) throw new Error('The active relay could not be mapped to the config inventory.');

    const sink = this.platform === 'win32' ? 'NUL' : '/dev/null';
    const [latencyMs, icmpPingMs] = await Promise.all([
      this._httpsLatencyMs(sink, tunnelCurlArgs),
      this._icmpPing(active.ip)
    ]);

    const downBytes = 2_000_000;
    const downloadArgs = [
      ...tunnelCurlArgs,'-L','--connect-timeout','8','--max-time','20','-sS','-o',sink,
      '-w','%{http_code}|%{time_total}|%{speed_download}|%{size_download}',
      'https://speed.cloudflare.com/__down?bytes=' + String(downBytes)
    ];
    let down;
    let downloadAttempts = 0;
    // A public exit relay or Cloudflare may briefly refuse a single HTTPS
    // transfer. Retry only on the SAME verified VPN-bound source; final
    // tunnel/interface/relay verification below remains mandatory.
    for (let attempt = 0; attempt < 2; attempt++) {
      downloadAttempts++;
      down = await run('curl', downloadArgs, { timeout: 24000, allowFailure: true });
      const [code,,speed,actualBytes] = String(down.stdout || '').trim().split('|');
      if (down.code === 0 && code === '200' && Number(speed) > 0 &&
          Number(actualBytes) === downBytes) break;
    }
    const [downCode, downTime, downSpeed, downloadedBytes] = String(down?.stdout || '').trim().split('|');
    if (down?.code !== 0 || downCode !== '200' || !(Number(downSpeed) > 0) ||
        Number(downloadedBytes) !== downBytes) {
      throw new Error('Real download test did not complete successfully after a bounded retry.');
    }

    const upBytes = 512_000;
    const tempUpload = path.join(this.backendRoot, 'state', 'benchmark-upload.bin');
    fs.mkdirSync(path.dirname(tempUpload), { recursive: true });
    fs.writeFileSync(tempUpload, Buffer.alloc(upBytes));
    let up;
    let uploadAttempts = 0;
    try {
      const uploadArgs = [
        ...tunnelCurlArgs,'-L','--connect-timeout','8','--max-time','20','-sS','-o',sink,'-w','%{http_code}|%{time_total}|%{speed_upload}|%{size_upload}',
        '-X','POST','--data-binary','@' + tempUpload,'https://speed.cloudflare.com/__up'
      ];
      for (let attempt = 0; attempt < 2; attempt++) {
        uploadAttempts++;
        up = await run('curl', uploadArgs, { timeout: 24000, allowFailure: true });
        const [code,,speed,actualBytes] = String(up.stdout || '').trim().split('|');
        if (up.code === 0 && code === '200' && Number(speed) > 0 &&
            Number(actualBytes) === upBytes) break;
      }
    } finally {
      try { fs.unlinkSync(tempUpload); } catch {}
    }
    const [upCode, upTime, upSpeed, uploadedBytes] = String(up?.stdout || '').trim().split('|');
    if (up?.code !== 0 || upCode !== '200' || !(Number(upSpeed) > 0) ||
        Number(uploadedBytes) !== upBytes) throw new Error('Real upload test did not complete successfully after a bounded retry.');

    const endStatus = await this.status();
    if (!endStatus.connected || Number(endStatus.fullRoutes || 0) < 2 ||
        ((this.platform === 'linux' || this.platform === 'win32') && endStatus.interface !== status.interface) ||
        (status.activeSha && endStatus.activeSha !== status.activeSha)) {
      throw new Error('Tunnel route or active connection changed during the speed test; result discarded.');
    }

    // The same adapter name can survive a tunnel reconnect or relay
    // rotation. Check actual bound source again and the active profile SHA
    // before attributing a completed upload/download to the original relay.
    const endCurlArgs = await this._activeTunnelCurlArgs(endStatus);
    if (JSON.stringify(endCurlArgs) !== JSON.stringify(tunnelCurlArgs)) {
      throw new Error('VPN tunnel source changed during the speed test; result discarded.');
    }
    const endInventory = await this.profiles(endStatus);
    if (!endInventory.activeSha || endInventory.activeSha !== active.sha256 ||
        !endInventory.profiles.some(p => p.active && p.sha256 === active.sha256)) {
      throw new Error('Active VPN relay rotated during the speed test; result discarded.');
    }

    const previous = active.benchmark || {};
    const result = {
      ...previous,
      at: new Date().toISOString(),
      sha256: active.sha256,
      host: active.host,
      serverIP: active.ip,
      country: status.country || active.country,
      publicIP: status.ip || '',
      throughputPath: this.platform === 'linux' ? 'vpn-interface-bound' : 'vpn-source-ip-bound',
      throughputInterface: String(status.interface || ''),
      tunnelRouteVerifiedAfterTransfer: true,
      icmpPingMs,
      httpsLatencyMs: latencyMs,
      downloadMbps: Math.round(Number(downSpeed) * 8 / 1_000_000 * 100) / 100,
      uploadMbps: Math.round(Number(upSpeed) * 8 / 1_000_000 * 100) / 100,
      downloadBytes: Number(downloadedBytes),
      uploadBytes: Number(uploadedBytes),
      downloadAttempts,
      uploadAttempts,
      downloadSeconds: Number(downTime) || null,
      uploadSeconds: Number(upTime) || null,
      endpoint: 'speed.cloudflare.com'
    };
    const file = path.join(this.backendRoot, 'state', 'connection-benchmarks.json');
    const all = this._readJson(file, {}) || {};
    all[active.sha256] = result;
    this._writeJson(file, all);
    return { ok: true, benchmark: result, status };
  }

  _githubHeaders() {
    return {
      'User-Agent': 'OpenInternetGateway/' + (this.version || 'unknown'),
      'Accept': 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28'
    };
  }

  _httpsText(url, redirects = 5) {
    return new Promise((resolve, reject) => {
      const req = https.get(url, { headers: this._githubHeaders() }, res => {
        const code = Number(res.statusCode || 0);
        if ([301,302,303,307,308].includes(code) && res.headers.location && redirects > 0) {
          res.resume();
          const next = new URL(res.headers.location, url).toString();
          this._httpsText(next, redirects - 1).then(resolve, reject);
          return;
        }
        if (code < 200 || code >= 300) {
          let body = '';
          res.on('data', d => body += d.toString());
          res.on('end', () => reject(new Error('GitHub request failed (' + code + '): ' + body.slice(0,180))));
          return;
        }
        let body = '';
        res.setEncoding('utf8');
        res.on('data', d => body += d);
        res.on('end', () => resolve(body));
      });
      req.setTimeout(12000, () => req.destroy(new Error('GitHub request timed out.')));
      req.on('error', reject);
    });
  }

  async _githubJson(url) {
    return JSON.parse(await this._httpsText(url));
  }

  _versionParts(value) {
    const core = String(value || '').trim().replace(/^v/i, '').split('-')[0];
    const parts = core.split('.').slice(0,3).map(x => Number.parseInt(x,10));
    while (parts.length < 3) parts.push(0);
    return parts.map(x => Number.isFinite(x) ? x : 0);
  }

  _compareVersions(a, b) {
    const av = this._versionParts(a);
    const bv = this._versionParts(b);
    for (let i = 0; i < 3; i++) {
      if (av[i] !== bv[i]) return av[i] > bv[i] ? 1 : -1;
    }
    return 0;
  }

  // The managed Debian installation must not silently create a second
  // versioned AppImage under the user's home on an online update.
  _linuxInstallFlavor(executable = process.execPath) {
    // Normalize only separators, not host-OS path semantics: a Linux
    // package path is also evaluated by source tests on Windows runners.
    return String(executable || '').replace(/\\/g, '/') ===
      '/opt/open-internet-gateway/open-internet-gateway'
      ? 'system-deb' : 'user-appimage';
  }

  _selectUpdateAsset(assets, version) {
    const list = Array.isArray(assets) ? assets : [];
    // Bind the downloaded binary to the exact release tag. SHA-256 proves
    // the asset's bytes, but not that an older asset is the advertised version.
    if (this.platform === 'win32') {
      return list.find(a => a.name === 'OpenInternetGateway-Setup-' + version + '.exe');
    }
    if (this.platform === 'linux') {
      const name = this._linuxInstallFlavor() === 'system-deb'
        ? 'OpenInternetGateway-Linux-Setup-' + version + '-amd64.run'
        : 'OpenInternetGateway-' + version + '-x86_64.AppImage';
      return list.find(a => a.name === name);
    }
    return null;
  }

  async updateInfo(force = false) {
    const stateFile = path.join(this.backendRoot, 'state', 'github-update.json');
    if (!force) {
      const cached = this._readJson(stateFile, null);
      const checked = cached?.checkedAt ? Date.parse(cached.checkedAt) : 0;
      if (checked && Date.now() - checked < 5 * 60 * 1000 &&
          (this.platform !== 'linux' || cached.installScope === this._linuxInstallFlavor())) {
        return cached;
      }
    }

    const release = await this._githubJson('https://api.github.com/repos/GOD13emad/OpenInternetGateway/releases/latest');
    const latestVersion = String(release.tag_name || '').replace(/^v/i, '');
    if (!latestVersion) throw new Error('GitHub latest release did not contain a version tag.');
    const asset = this._selectUpdateAsset(release.assets, latestVersion);
    const sums = (release.assets || []).find(a => a.name === 'SHA256SUMS.txt');
    const comparison = this._compareVersions(this.version, latestVersion);
    const digest = String(asset?.digest || '');
    const info = {
      checkedAt: new Date().toISOString(),
      currentVersion: this.version,
      latestVersion,
      updateAvailable: comparison < 0,
      currentAhead: comparison > 0,
      upToDate: comparison === 0,
      installScope: this.platform === 'linux' ? this._linuxInstallFlavor()
        : this.platform === 'win32' ? 'current-user' : 'unsupported',
      requiresOsAuthorization: this.platform === 'linux' && this._linuxInstallFlavor() === 'system-deb',
      releaseUrl: String(release.html_url || 'https://github.com/GOD13emad/OpenInternetGateway/releases/latest'),
      publishedAt: release.published_at || null,
      releaseName: release.name || release.tag_name || '',
      asset: asset ? {
        name: asset.name,
        url: asset.browser_download_url,
        size: Number(asset.size || 0),
        digest,
        sha256: digest.startsWith('sha256:') ? digest.slice(7).toLowerCase() : ''
      } : null,
      checksumsUrl: sums?.browser_download_url || null
    };
    this._writeJson(stateFile, info);
    return info;
  }

  async _curlText(url, maxSeconds = 20) {
    const r = await run('curl', [
      '-4','-L','--fail','--connect-timeout','8','--max-time',String(maxSeconds),
      '--retry','2','--retry-delay','1','-sS',url
    ], { timeout: (maxSeconds + 8) * 1000 });
    return String(r.stdout || '');
  }

  async _downloadWithSha256(url, destination) {
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    const partial = destination + '.partial';
    try { fs.unlinkSync(partial); } catch {}
    try {
      await run('curl', [
        '-4','-L','--fail','--connect-timeout','8','--max-time','300',
        '--retry','2','--retry-delay','1','-sS','-o',partial,url
      ], { timeout: 310000 });
      const bytes = fs.statSync(partial).size;
      const sha256 = crypto.createHash('sha256').update(fs.readFileSync(partial)).digest('hex').toLowerCase();
      fs.renameSync(partial, destination);
      return { sha256, bytes };
    } catch (error) {
      try { fs.unlinkSync(partial); } catch {}
      throw error;
    }
  }

  _updateResultPath(version) {
    return path.join(this.backendRoot, 'updates', 'v' + String(version || 'unknown'), 'apply-result.json');
  }

  _windowsPerUserExecutable() {
    return path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'Programs', 'open-internet-gateway', 'Open Internet Gateway.exe');
  }

  async launchDownloadedUpdate(downloaded, { appPid = process.pid, currentExecutable = process.execPath } = {}) {
    if (!downloaded?.path || !downloaded?.info?.latestVersion || !downloaded?.sha256) {
      throw new Error('Verified update payload is incomplete; refusing to launch an update.');
    }
    const version = String(downloaded.info.latestVersion);
    const expectedSha = String(downloaded.sha256).toLowerCase();
    const updateDir = path.dirname(downloaded.path);
    const resultFile = this._updateResultPath(version);
    fs.mkdirSync(updateDir, { recursive: true });

    if (this.platform === 'win32') {
      if (!/\.exe$/i.test(downloaded.path)) throw new Error('Windows automatic update requires the verified NSIS installer.');
      const helper = path.join(updateDir, 'apply-update.ps1');
      const target = this._windowsPerUserExecutable();
      const script = String.raw`param(
  [Parameter(Mandatory=$true)][string]$Installer,
  [Parameter(Mandatory=$true)][string]$ExpectedSha,
  [Parameter(Mandatory=$true)][string]$Version,
  [Parameter(Mandatory=$true)][int]$WaitPid,
  [Parameter(Mandatory=$true)][string]$Target,
  [Parameter(Mandatory=$true)][string]$Fallback,
  [Parameter(Mandatory=$true)][string]$ResultFile
)
$ErrorActionPreference='Stop'
function Save-Result([hashtable]$Data){
  $dir=Split-Path -Parent $ResultFile
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $Data.at=(Get-Date).ToString('o')
  $Data | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ResultFile -Encoding UTF8
}
$startedFile=$ResultFile+'.started'
Set-Content -LiteralPath $startedFile -Value (Get-Date).ToString('o') -Encoding UTF8
try {
  $deadline=(Get-Date).AddSeconds(120)
  while(Get-Process -Id $WaitPid -ErrorAction SilentlyContinue){
    if((Get-Date) -gt $deadline){throw 'Timed out waiting for the old app process to exit.'}
    Start-Sleep -Milliseconds 200
  }
  $actual=(Get-FileHash -LiteralPath $Installer -Algorithm SHA256).Hash.ToLowerInvariant()
  if($actual -ne $ExpectedSha.ToLowerInvariant()){throw 'Verified installer hash changed before apply.'}
  $p=Start-Process -FilePath $Installer -ArgumentList @('/S') -PassThru -Wait
  if($p.ExitCode -ne 0){throw ('NSIS updater failed with exit code '+$p.ExitCode)}
  if(-not(Test-Path -LiteralPath $Target)){throw 'Per-user installation target was not created.'}
  $installed=[string](Get-Item -LiteralPath $Target).VersionInfo.ProductVersion
  if($installed -notlike ($Version+'*')){throw ('Installed version mismatch: '+$installed)}
  Save-Result @{ok=$true;version=$Version;sha256=$actual;target=$Target;installScope='current-user';exitCode=$p.ExitCode}
  Start-Process -FilePath $Target
  exit 0
} catch {
  Save-Result @{ok=$false;version=$Version;error=$_.Exception.Message;target=$Target;installScope='current-user'}
  if(Test-Path -LiteralPath $Target){Start-Process -FilePath $Target}
  elseif(Test-Path -LiteralPath $Fallback){Start-Process -FilePath $Fallback}
  exit 1
}
`;
      fs.writeFileSync(helper, script, 'utf8');
      const startedFile = resultFile + '.started';
      const launchLog = path.join(updateDir, 'apply-update-launch.log');
      for (const stale of [resultFile, startedFile, launchLog]) {
        try { fs.unlinkSync(stale); } catch {}
      }
      let updatePwsh = this._requireWindowsPwsh();
      const bundledPwshRoot = path.join(this.resourcesPath || '', 'pwsh');
      const relativePwsh = path.relative(bundledPwshRoot, updatePwsh);
      const pwshIsBundled = bundledPwshRoot
        && relativePwsh
        && !relativePwsh.startsWith('..')
        && !path.isAbsolute(relativePwsh);
      if (pwshIsBundled) {
        const helperRuntime = path.join(updateDir, 'pwsh-helper');
        fs.rmSync(helperRuntime, { recursive: true, force: true });
        copyDir(bundledPwshRoot, helperRuntime);
        updatePwsh = path.join(helperRuntime, 'pwsh.exe');
        if (!fs.existsSync(updatePwsh)) throw new Error('Copied Windows update PowerShell runtime is incomplete.');
      }
      // On Windows, detached:true with windowsHide can return exit 0 while
      // PowerShell never executes its -File command. An attached, hidden
      // bootstrap starts the *real* helper with native Start-Process, which
      // survives the Electron parent quitting without taking desktop focus.
      const bootstrap = path.join(this.backendRoot, 'scripts', 'Start-UpdateBootstrap.ps1');
      if (!fs.existsSync(bootstrap)) throw new Error('Verified Windows update bootstrap script is missing.');
      fs.mkdirSync(path.dirname(resultFile), { recursive: true });
      const bootstrapArgs = [
        '-NoProfile','-NonInteractive','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',bootstrap,
        '-Runner',updatePwsh,
        '-Helper',helper,
        '-Installer',downloaded.path,
        '-ExpectedSha',expectedSha,
        '-Version',version,
        '-WaitPid',String(appPid),
        '-Target',target,
        '-Fallback',String(currentExecutable || ''),
        '-ResultFile',resultFile,
        '-LaunchLog',launchLog
      ];
      const child = spawn(updatePwsh, bootstrapArgs, {
        detached: false,
        windowsHide: true,
        stdio: ['ignore', 'ignore', 'ignore']
      });
      await new Promise((resolve, reject) => {
        child.once('spawn', resolve);
        child.once('error', reject);
      });
      child.unref();
      const startedDeadline = Date.now() + 12000;
      while (!fs.existsSync(startedFile) && Date.now() < startedDeadline) {
        if (fs.existsSync(launchLog)) throw new Error('Windows native update bootstrap refused to start.');
        await new Promise(resolve => setTimeout(resolve, 50));
      }
      if (!fs.existsSync(startedFile)) {
        throw new Error('Windows update helper failed to start with the verified PowerShell runtime.');
      }
      return { ok: true, applying: true, restart: true, installScope: 'current-user', resultFile, target };
    }

    if (this.platform === 'linux' &&
        this._linuxInstallFlavor(currentExecutable) === 'system-deb') {
      const expectedName = 'OpenInternetGateway-Linux-Setup-' + version + '-amd64.run';
      if (!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(version) ||
          path.basename(downloaded.path) !== expectedName ||
          !/^[a-f0-9]{64}$/.test(expectedSha)) {
        throw new Error('Linux Debian upgrade requires the exact verified one-file setup.');
      }
      const fileInfo = fs.lstatSync(downloaded.path);
      if (!fileInfo.isFile() || fileInfo.isSymbolicLink()) {
        throw new Error('Linux one-file update must be a regular non-symlink file.');
      }
      // Verify the embedded DEB before closing the app; the detached
      // handoff repeats SHA validation before any native OS authorization.
      const verified = await run('bash', [downloaded.path, '--verify-only'], {
        timeout: 60000
      });
      const marker = 'OIG_LINUX_ONECLICK_EMBEDDED_DEB_VERIFIED version=' + version + ' sha256=';
      const output = String(verified.stdout || '').trim();
      if (!output.startsWith(marker) || !/^[a-f0-9]{64}$/.test(output.slice(marker.length))) {
        throw new Error('Linux one-file update embedded Debian package could not be verified.');
      }
      const helper = path.join(this.backendRoot, 'linux', 'apply-oneclick-update.sh');
      if (!fs.existsSync(helper)) {
        throw new Error('Linux native Debian update handoff is unavailable.');
      }
      const child = spawn('/bin/bash', [
        helper, downloaded.path, expectedSha, version, String(appPid),
        resultFile, String(currentExecutable)
      ], { detached: true, stdio: 'ignore', env: { ...process.env } });
      await new Promise((resolve, reject) => {
        child.once('spawn', resolve);
        child.once('error', reject);
      });
      child.unref();
      return { ok: true, applying: true, restart: true,
        installScope: 'system-deb', requiresOsAuthorization: true,
        resultFile, target: '/opt/open-internet-gateway/open-internet-gateway' };
    }

    if (this.platform === 'linux') {
      if (!/\.AppImage$/i.test(downloaded.path)) throw new Error('Linux automatic update requires the verified AppImage asset.');
      const helper = path.join(updateDir, 'apply-update.sh');
      const target = path.join(os.homedir(), '.local', 'opt', 'OpenInternetGateway-' + version + '-final');
      const script = `#!/usr/bin/env bash
set -euo pipefail
image="$1"
expected="$2"
version="$3"
wait_pid="$4"
result_file="$5"
target="$6"
fallback="$7"
write_result() {
  local ok="$1" message="$2" sandbox_hardened="\${3:-false}"
  python3 - "$result_file" "$ok" "$message" "$version" "$target" "$sandbox_hardened" <<'PY'
import datetime,json,os,sys
path,ok,message,version,target,sandbox_hardened=sys.argv[1:]
os.makedirs(os.path.dirname(path),exist_ok=True)
with open(path,'w',encoding='utf-8') as f:
    json.dump({'ok':ok=='true','message':message,'version':version,'target':target,
               'installScope':'current-user','sandboxHardened':sandbox_hardened=='true',
               'at':datetime.datetime.now().astimezone().isoformat()},f,indent=2)
PY
}
fail() {
  local msg="$1"
  write_result false "$msg" || true
  if [ -x "$target/AppRun" ]; then nohup "$target/AppRun" >/tmp/oig-update-fallback.log 2>&1 </dev/null &
  elif [ -n "$fallback" ] && [ -x "$fallback" ]; then nohup "$fallback" >/tmp/oig-update-fallback.log 2>&1 </dev/null &
  fi
  exit 1
}
deadline=$((SECONDS+120))
while kill -0 "$wait_pid" 2>/dev/null; do
  [ "$SECONDS" -lt "$deadline" ] || fail "Timed out waiting for the old app process to exit."
  sleep 0.2
done
actual="$(sha256sum "$image" | awk '{print tolower($1)}')"
[ "$actual" = "\${expected,,}" ] || fail "Verified AppImage hash changed before apply."
chmod 755 "$image" || fail "Could not mark AppImage executable."
base="$HOME/.local/opt"
stage="$base/.OpenInternetGateway-\${version}-stage-$$"
candidate="$stage/squashfs-root"
mkdir -p "$base"
rm -rf "$stage"
mkdir -p "$stage"
(
  cd "$stage"
  "$image" --appimage-extract >/dev/null
) || fail "AppImage extraction failed."
[ -x "$candidate/AppRun" ] || fail "Extracted AppImage does not contain AppRun."
previous="\${target}.previous"
rm -rf "$previous"
if [ -d "$target" ]; then mv "$target" "$previous" || fail "Could not preserve previous app directory."; fi
mv "$candidate" "$target" || {
  [ -d "$previous" ] && mv "$previous" "$target" || true
  fail "Could not promote extracted AppImage."
}
rm -rf "$stage"
sandbox_hardened=false
sandbox_script="$target/resources/backend/linux/harden_sandbox.py"
if [ -f "$sandbox_script" ]; then
  sandbox_json="$(python3 "$sandbox_script" "$target" 2>/dev/null || true)"
  if printf '%s' "$sandbox_json" | python3 -c 'import json,sys; raise SystemExit(0 if json.load(sys.stdin).get("hardened") else 1)' 2>/dev/null; then
    sandbox_hardened=true
  fi
fi
desktop_dir="$HOME/.local/share/applications"
desktop="$desktop_dir/OpenInternetGateway.desktop"
desktop_tmp="\${desktop}.tmp.$$"
mkdir -p "$desktop_dir"
cat >"$desktop_tmp" <<EOF
[Desktop Entry]
Type=Application
Name=Open Internet Gateway
Comment=Stable multi-country Internet gateway
Exec=$target/AppRun %U
Icon=$target/open-internet-gateway.png
Terminal=false
Categories=Network;
StartupWMClass=OpenInternetGateway
X-AppImage-Version=$version
Actions=Quit;

[Desktop Action Quit]
Name=Quit and disconnect
Exec=$target/AppRun --quit
EOF
chmod 644 "$desktop_tmp"
mv "$desktop_tmp" "$desktop"
update-desktop-database "$desktop_dir" >/dev/null 2>&1 || true
write_result true "Update applied." "$sandbox_hardened" || true
nohup "$target/AppRun" >/tmp/oig-update-\${version}.log 2>&1 </dev/null &
exit 0
`;
      fs.writeFileSync(helper, script, 'utf8');
      try { fs.chmodSync(helper, 0o755); } catch {}
      const child = spawn('/bin/bash', [
        helper, downloaded.path, expectedSha, version, String(appPid), resultFile, target, String(currentExecutable || '')
      ], { detached: true, stdio: 'ignore', env: { ...process.env } });
      child.unref();
      return { ok: true, applying: true, restart: true, installScope: 'current-user', resultFile, target };
    }

    throw new Error('Automatic update apply is unsupported on this platform.');
  }

  async downloadUpdate() {
    const info = await this.updateInfo(true);
    if (!info.asset?.url || !info.asset?.name) throw new Error('No compatible update asset was published for this platform.');
    if (!info.updateAvailable) {
      return { ok: true, alreadyCurrent: true, info, path: null };
    }
    if (!info.asset.sha256) throw new Error('GitHub release asset has no SHA-256 digest; refusing an unverifiable update.');

    if (info.checksumsUrl) {
      const sums = await this._curlText(info.checksumsUrl, 20);
      const line = sums.split(/\r?\n/).find(x => x.trim().endsWith('  ' + info.asset.name));
      if (!line) throw new Error('Published SHA256SUMS does not include the selected update asset.');
      const checksum = line.trim().split(/\s+/)[0].toLowerCase();
      if (checksum !== info.asset.sha256) throw new Error('GitHub digest and SHA256SUMS disagree; update refused.');
    }

    const destination = path.join(this.backendRoot, 'updates', 'v' + info.latestVersion, info.asset.name);
    if (fs.existsSync(destination)) {
      const existing = crypto.createHash('sha256').update(fs.readFileSync(destination)).digest('hex').toLowerCase();
      if (existing === info.asset.sha256) return { ok: true, cached: true, info, path: destination, sha256: existing };
      try { fs.unlinkSync(destination); } catch {}
    }

    const downloaded = await this._downloadWithSha256(info.asset.url, destination);
    if (downloaded.sha256 !== info.asset.sha256) {
      try { fs.unlinkSync(destination); } catch {}
      throw new Error('Downloaded update SHA-256 does not match the published GitHub release digest.');
    }
    if (this.platform === 'linux' && /\.AppImage$/i.test(destination)) {
      try { fs.chmodSync(destination, 0o755); } catch {}
    }
    return { ok: true, cached: false, info, path: destination, sha256: downloaded.sha256, bytes: downloaded.bytes };
  }

  _factoryStatusPath() {
    return this.platform === 'win32'
      ? path.join(this.backendRoot, 'runtime', 'config-factory', 'status.json')
      : path.join(this.backendRoot, 'common', 'runtime', 'config-factory', 'status.json');
  }

  async _factoryStatus() {
    const p = this._factoryStatusPath();
    if (!fs.existsSync(p)) {
      try {
        if (this.platform === 'win32') await this._windows('factory-status');
        else await this._linux('factory-status');
      } catch {}
    }
    if (fs.existsSync(p)) {
      try { return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, '')); } catch {}
    }
    return { pool:0, validated:0, standby:0, quarantined:0, generations:0, protocols:{}, healthy:false, source:'', ageHours:null, lastRefresh:null };
  }

  async status() {
    try {
      const base = await (this.platform === 'win32' ? this._windows('status') : this._linux('status'));
      const configPool = await this._factoryStatus();
      const current = this._readJson(this._profileStatePath(), {}) || {};
      const activeSha = base?.connected ? String(current.sha256 || '').toLowerCase() : '';
      // A working volunteer relay is not independently authenticated identity.
      return { ...base, activeSha, configPool, serverIdentityVerified: false };
    } catch (error) {
      return {
        connected: false,
        serverIdentityVerified: false,
        error: error.message,
        country: '',
        ip: '',
        dns: [],
        poison: null,
        fullRoutes: 0,
        relay: '',
        autoRecovery: false,
        autoRecoveryState: 'Unavailable',
        configPool: { pool:0, validated:0, standby:0, quarantined:0, generations:0, protocols:{}, healthy:false, source:'', ageHours:null }
      };
    }
  }

  async action(action, options = {}) {
    if (this.platform === 'linux' && this.operatorTrialBusy && action !== 'disconnect') {
      throw new Error('An isolated provider trial is active; normal gateway operations are temporarily blocked.');
    }
    this.gatewayActionCount += 1;
    try {
      this.emit({ type: 'busy', action, busy: true });
      let result;
      if (this.platform === 'win32' && (action === 'connect' || action === 'connect-profile')) {
        // First-Connect must not take over an unrelated active VPN just
        // because OpenVPN Connect is already installed. Observe the current
        // OIG-owned state without modifying any routes or services.
        let ownedInterfaceIndex = 0;
        try {
          const observed = await this._windows('status');
          const index = Number(observed?.managedInterfaceIndex || 0);
          if (observed?.connected === true &&
              observed?.engine === 'HeadlessConnector' &&
              Number.isSafeInteger(index) && index > 0) {
            ownedInterfaceIndex = index;
          }
        } catch {}
        // Even a healthy OIG session can coexist with an unrelated VPN.
        // Exclude only the observed OIG-owned interface, never skip the guard.
        await this._assertWindowsIndependentVpnInactive(ownedInterfaceIndex);
        await this.prepareWindowsInstallerPrerequisites();
      }
      if (action === 'connect-profile') result = await this.connectProfile(options.sha256);
      else if (action === 'benchmark-active') result = await this.benchmarkActive();
      else if (action === 'benchmark-direct-internet') result = await this.benchmarkDirectInternet();
      else if (action === 'benchmark-all-fast') result = await this.benchmarkAllFast();
      else if (this.platform === 'win32' && action === 'connect') {
        // Qualify the current OpenVPN pool through the physical ISP path before
        // the elevated connector ranks candidates. This is read-only.
        try { await this.benchmarkAllFast(); } catch {}
        result = await this._windows('connect');
      }
      else if (this.platform === 'win32' && (action === 'refresh' || action === 'factory-refresh')) {
        // Refresh never changes desired state. Qualify the newly promoted pool
        // only after the atomic cache refresh completes.
        result = await this._windows(action);
        try { await this.benchmarkAllFast(); } catch {}
      }
      else if (this.platform === 'linux' && action === 'connect') {
        // Refresh relay reachability over the physical ISP path before ranking.
        // This is read-only: it never changes the active/default VPN route.
        try { await this.benchmarkAllFast(); } catch {}
        result = await this._linux('connect');
      }
      else if (this.platform === 'linux' && action === 'refresh') {
        // Build the new pool first, qualify it without switching tunnels, then
        // connect only if protection is currently down.
        await this._linux('factory-refresh');
        try { await this.benchmarkAllFast(); } catch {}
        result = await this._linux('connect');
      }
      else if (this.platform === 'linux' && action === 'factory-refresh') {
        result = await this._linux('factory-refresh');
        try { result.fastQualification = await this.benchmarkAllFast(); } catch {}
      }
      else result = await (this.platform === 'win32' ? this._windows(action) : this._linux(action));
      if (action === 'benchmark-all-fast' || action === 'benchmark-direct-internet') {
        this.emit({ type: 'busy', action, busy: false });
        return result;
      }
      const status = result?.status || await this.status();
      this.emit({ type: 'status', action, busy: false, status });
      return { ...result, status };
    } catch (error) {
      this.emit({ type: 'error', action, busy: false, message: error.message });
      throw error;
    } finally {
      this.gatewayActionCount = Math.max(0, this.gatewayActionCount - 1);
    }
  }

  async diagnostics() {
    const status = await this.status();
    const info = this.platformInfo();
    return {
      timestamp: new Date().toISOString(),
      status,
      platform: info,
      checks: [
        { name: 'Foreign egress', ok: !!status.connected, detail: status.country ? (status.country + ' / ' + status.ip) : 'Unavailable' },
        { name: 'DNS de-poisoning', ok: status.poison === false, detail: Array.isArray(status.dns) ? status.dns.join(', ') : String(status.dns || '') },
        { name: 'Full-route', ok: Number(status.fullRoutes || 0) >= 2, detail: String(status.fullRoutes || 0) + ' protected routes' },
        { name: 'Config Factory', ok: !!status.configPool?.healthy, detail: status.configPool ? (String(status.configPool.validated || 0) + ' validated / ' + String(status.configPool.pool || 0) + ' total') : 'Unavailable' },
        { name: 'Headless engine', ok: this.platform !== 'win32' || status.engine === 'HeadlessConnector', detail: this.platform === 'win32' ? ((status.engine || 'Missing') + ' · failures ' + String(status.failureStreak || 0) + ' · rotations24h ' + String(status.rotations24h || 0)) : 'NetworkManager headless backend' },
        { name: 'Auto-Recovery', ok: !!status.autoRecovery, detail: status.autoRecoveryState || 'Not installed' }
      ]
    };
  }

  async activity() {
    const factoryRoot = this.platform === 'win32'
      ? path.join(this.backendRoot, 'runtime', 'config-factory')
      : path.join(this.backendRoot, 'common', 'runtime', 'config-factory');
    const candidates = [
      path.join(this.backendRoot, 'evidence', 'auto-recovery-last.json'),
      path.join(this.backendRoot, 'evidence', 'connect-last-success.json'),
      path.join(this.backendRoot, 'state', 'current-openvpn-profile.json'),
      path.join(factoryRoot, 'status.json'),
      path.join(factoryRoot, 'successes.json'),
      path.join(factoryRoot, 'quarantine.json')
    ];
    const items = [];
    for (const file of candidates) {
      if (fs.existsSync(file)) {
        try { items.push({ file: path.basename(file), data: JSON.parse(fs.readFileSync(file, 'utf8')) }); } catch {}
      }
    }
    return items;
  }

  async logsPath() {
    const p = path.join(this.backendRoot, 'evidence');
    fs.mkdirSync(p, { recursive: true });
    return p;
  }
}

module.exports = Backend;
