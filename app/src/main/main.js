const { app, BrowserWindow, ipcMain, Menu, Tray, nativeImage, shell, nativeTheme, dialog } = require('electron');
const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');
const Backend = require('./platform-backend');
const { requirePrivateQaRoot, createFreshPrivateQaChild } = require('./qa-capture-root');
const { waitForQaStatusRendered, waitForFreshQaPaint } = require('./qa-capture-ready');

let mainWindow;
let tray;
let backend;
let trayPoll;
let trayRefreshing = false;
let lastStatus = null;
let quitInProgress = false;
let allowQuit = false;
const startInBackground = process.argv.includes('--background');
const quitRequestedAtLaunch = process.argv.includes('--quit');
// Freeze the destination before any capture-only pathname admission or callback.
const capturePath = process.env.OIG_CAPTURE_PATH;

// Screenshot QA must never share the installed app's browser profile,
// backend, desktop override or live single-instance lock.
if ((process.platform === 'linux' || process.platform === 'win32') && process.env.OIG_CAPTURE_ONLY === '1') {
  const captureRoot = requirePrivateQaRoot(process.env.OIG_CAPTURE_ROOT);
  const imagePath = String(capturePath || '');
  if (!path.isAbsolute(imagePath) || path.resolve(imagePath) !== imagePath ||
      path.dirname(imagePath) !== captureRoot) {
    throw new Error('Capture-only QA requires OIG_CAPTURE_PATH inside the private root.');
  }
  const imageName = path.basename(imagePath);
  if (process.platform === 'win32' && (
      /[<>:"/\\|?*\x00-\x1f]/u.test(imageName) || /[. ]$/u.test(imageName) ||
      /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)/iu.test(imageName))) {
    throw new Error('Windows capture-only QA requires an ordinary screenshot filename.');
  }
  try {
    fs.lstatSync(imagePath);
    throw new Error('Capture-only QA must not overwrite an existing screenshot.');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const privatePaths = [
    ['userData', createFreshPrivateQaChild(captureRoot, 'electron-user-data')],
    ['sessionData', createFreshPrivateQaChild(captureRoot, 'electron-session-data')]
  ];
  // Both allocations must succeed before configuring either Electron path.
  for (const [name, target] of privatePaths) {
    app.setPath(name, target);
  }
}

const launchIntent = quitRequestedAtLaunch ? 'quit' : 'show';
const gotSingleInstanceLock = app.requestSingleInstanceLock({ intent: launchIntent });
if (!gotSingleInstanceLock) app.quit();

// Only enabled for explicit disposable GitHub-hosted window-lifecycle QA.
// Never log personal state or network details in production.
function traceQaWindow(event) {
  if (process.env.OIG_QA_WINDOW_TRACE !== '1' ||
      process.env.RUNNER_ENVIRONMENT !== 'github-hosted') return;
  const state = {
    pid: process.pid,
    live: isLiveWindow(),
    visible: isLiveWindow() ? mainWindow.isVisible() : null,
    quitting: !!app.isQuitting,
    quitInProgress,
    allowQuit
  };
  console.info('OIG_QA_WINDOW_EVENT ' + event + ' ' + JSON.stringify(state));
}
traceQaWindow('first-lock-' + (gotSingleInstanceLock ? 'yes' : 'no'));

function asset(name) {
  return path.join(__dirname, '..', '..', 'assets', name);
}

function isLiveWindow(win = mainWindow) {
  return !!win && !win.isDestroyed();
}

function createWindow({ showWhenReady = !startInBackground } = {}) {
  const win = new BrowserWindow({
    width: 1180,
    height: 760,
    minWidth: 980,
    minHeight: 680,
    show: false,
    backgroundColor: '#09111f',
    title: 'Open Internet Gateway',
    icon: asset(process.platform === 'win32' ? 'icon.ico' : 'icon.png'),
    webPreferences: {
      preload: path.join(__dirname, '..', 'preload', 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      // Capture-only QA stays hidden but must repaint after async status.
      backgroundThrottling: process.env.OIG_CAPTURE_ONLY !== '1',
      offscreen: process.env.OIG_CAPTURE_ONLY === '1'
    }
  });
  mainWindow = win;
  win.removeMenu();
  win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  win.once('ready-to-show', () => {
    if (showWhenReady && !app.isQuitting && isLiveWindow(win)) win.show();
    traceQaWindow('ready-to-show');
    if (capturePath && isLiveWindow(win)) {
      setTimeout(async () => {
        let captureSucceeded = false;
        try {
          if (!isLiveWindow(win) || win.webContents.isDestroyed()) {
            throw new Error('QA window closed before capture.');
          }
          if (process.env.OIG_CAPTURE_ONLY === '1') {
            // ready-to-show only means first paint; gateway:status is async.
            // A bounded DOM readiness check prevents capturing "Checking connection".
            await waitForQaStatusRendered(win.webContents);
            const title = await win.webContents.executeJavaScript(
              "document.getElementById('connectionTitle')?.textContent?.trim() || ''"
            );
            if (!title || title === 'Checking connection') {
              throw new Error('QA DOM still displays the initial connection placeholder.');
            }
          }
          if (!isLiveWindow(win) || win.webContents.isDestroyed()) {
            throw new Error('QA window closed while waiting for status.');
          }
          const image = process.env.OIG_CAPTURE_ONLY === '1'
            ? await waitForFreshQaPaint(win.webContents)
            : await win.webContents.capturePage();
          // Never overwrite an earlier QA image (or follow a pre-existing link).
          fs.writeFileSync(capturePath, image.toPNG(), { flag: 'wx' });
          captureSucceeded = true;
        } catch (error) {
          console.error('OIG_QA_CAPTURE_FAILED ' + String(error?.message || error));
        } finally {
          if (process.env.OIG_CAPTURE_ONLY === '1') {
            // Capture-only never owns a managed VPN; always exit, including
            // timeouts and write failures. A missing image must NOT be PASS.
            app.isQuitting = true;
            if (captureSucceeded) app.exit(0);
            else app.exit(78);
          }
        }
      }, 350);
    }
  });
  win.on('close', event => {
    traceQaWindow('close-before');
    if (app.isQuitting) return;
    event.preventDefault();
    if (isLiveWindow(win)) win.hide();
    traceQaWindow('close-after-hide');
  });
  win.on('closed', () => {
    if (mainWindow === win) mainWindow = null;
  });
  return win;
}

function showDashboard() {
  traceQaWindow('show-requested');
  if (quitInProgress || allowQuit || app.isQuitting) {
    traceQaWindow('show-suppressed');
    return false;
  }
  if (!isLiveWindow(mainWindow)) {
    createWindow({ showWhenReady: true });
    return true;
  }
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
  traceQaWindow('show-after');
  return true;
}

function renderTray(status = lastStatus) {
  if (!tray || (typeof tray.isDestroyed === 'function' && tray.isDestroyed())) return;
  const connected = !!status?.connected;
  const country = status?.country || '';
  const ip = status?.ip || '';
  const stateText = connected ? ('Connected' + (country ? ' • ' + country : '')) : 'Disconnected';
  tray.setToolTip('OpenInternetGateway — ' + stateText);
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'Open Dashboard', click: showDashboard },
    { label: stateText + (ip ? ' • ' + ip : ''), enabled: false },
    { type: 'separator' },
    { label: 'Connect', enabled: !connected, click: async () => { try { await backend.action('connect'); } finally { refreshTrayStatus(); } } },
    { label: 'Disconnect', enabled: connected, click: async () => { try { await backend.action('disconnect'); } finally { refreshTrayStatus(); } } },
    { type: 'separator' },
    { label: 'Quit OpenInternetGateway', click: () => requestQuit() }
  ]));
}

async function refreshTrayStatus() {
  if (!tray || trayRefreshing || !backend) return;
  trayRefreshing = true;
  try {
    lastStatus = await backend.status();
    renderTray(lastStatus);
  } catch {
    renderTray({ connected: false });
  } finally {
    trayRefreshing = false;
  }
}

function createTray() {
  const img = nativeImage.createFromPath(asset(process.platform === 'win32' ? 'icon.ico' : 'icon.png'));
  tray = new Tray(img.resize({ width: 20, height: 20 }));
  renderTray({ connected: false });
  tray.on('double-click', showDashboard);
  refreshTrayStatus();
  trayPoll = setInterval(refreshTrayStatus, 15000);
}

function registerIpc() {
  ipcMain.handle('gateway:status', () => backend.status());
  ipcMain.handle('gateway:profiles', () => backend.profiles());
  ipcMain.handle('gateway:action', (_e, action, options) => backend.action(action, options));
  ipcMain.handle('gateway:diagnostics', () => backend.diagnostics());
  ipcMain.handle('gateway:activity', () => backend.activity());
  ipcMain.handle('gateway:platform', () => backend.platformInfo());
  ipcMain.handle('gateway:inspectWindowsPinnedAutologin', async (_event, input = {}) => {
    if (process.platform !== 'win32') throw new Error('Windows offline AUTLOGIN inspection is Windows-only.');
    const ca = String(input?.caSha256 || '').replace(/:/g, '').toLowerCase();
    const cn = String(input?.peerCN || '');
    const host = String(input?.host || '');
    const port = Number(input?.port);
    const protocol = String(input?.protocol || '');
    // Validate untrusted renderer data BEFORE showing a native chooser.
    if (!/^[a-f0-9]{64}$/.test(ca) || !/^[A-Za-z0-9._-]{1,128}$/.test(cn) ||
        !/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/.test(host) ||
        !Number.isSafeInteger(port) || port < 1 || port > 65535 ||
        !['udp', 'tcp'].includes(protocol)) {
      throw new Error('A trusted CA pin, exact peer CN, endpoint and protocol are required.');
    }
    const selected = await dialog.showOpenDialog(mainWindow, {
      title: 'Inspect an independently pinned Windows OpenVPN AUTLOGIN profile (offline only)',
      properties: ['openFile'],
      filters: [{ name: 'OpenVPN configuration', extensions: ['ovpn'] }]
    });
    if (selected.canceled || selected.filePaths?.length !== 1) return { canceled: true };
    return backend.inspectWindowsPinnedAutologinProfile(selected.filePaths[0],
      { caSha256: ca, peerCN: cn, host, port, protocol });
  });
  ipcMain.handle('gateway:operatorProfileStatus', () => backend.operatorProfileStatus());
  ipcMain.handle('gateway:operatorNativeCheck', () => backend.checkOperatorNativeCompatibility());
  ipcMain.handle('gateway:operatorFullDevicePreflight', () => backend.checkOperatorFullDevicePreflight());
  ipcMain.handle('gateway:freeVpnBookCredentials', () => {
    if (process.platform !== 'linux') throw new Error('Free VPNBook login is Linux QA-only.');
    return backend.freeVpnBookCredentials();
  });
  ipcMain.handle('gateway:operatorTrial', (_event, input = {}) => {
    if (process.platform !== 'linux') throw new Error('Operator VPN trial is Linux-only.');
    return backend.operatorConnectionTrial(input.username, input.password);
  });
  ipcMain.handle('gateway:stageOperatorProfile', async (_e, input = {}) => {
    if (process.platform !== 'linux') throw new Error('Operator profile import is Linux-only.');
    const caSha256 = String(input?.caSha256 || '');
    const peerCN = String(input?.peerCN || '');
    // Validate before opening the native file chooser, and never accept a
    // filesystem path supplied by the renderer. The chooser remains cancelable.
    if (!/^(?:[a-fA-F0-9]{2}:?){32}$/.test(caSha256) ||
        !/^[A-Za-z0-9._-]{1,128}$/.test(peerCN)) {
      throw new Error('Enter an independently verified CA SHA-256 and expected server certificate CN.');
    }
    const chosen = await dialog.showOpenDialog(mainWindow, {
      title: 'Choose VPNBook OpenVPN configuration (offline staging only)',
      properties: ['openFile'],
      filters: [{ name: 'OpenVPN configuration', extensions: ['ovpn'] }]
    });
    if (chosen.canceled || chosen.filePaths?.length !== 1) return { canceled: true };
    return backend.stageOperatorProfile(chosen.filePaths[0], caSha256, peerCN);
  });
  ipcMain.handle('gateway:openLogs', async () => shell.openPath(await backend.logsPath()));
  ipcMain.handle('gateway:updateInfo', (_e, force) => backend.updateInfo(!!force));
  ipcMain.handle('gateway:installUpdate', async () => {
    if (backend.operatorTrialBusy) throw new Error('Wait for isolated VPN trial cleanup before updating.');
    if (backend.operatorProfileTaskBusy) throw new Error('Wait for operator-profile import/check to complete before updating.');
    if (backend.operatorUpdateBusy) throw new Error('An update is already in progress.');
    backend.operatorUpdateBusy = true;
    let handedOff = false;
    try {
      const result = await backend.downloadUpdate();
      if (result.alreadyCurrent || !result.path) return { ...result, applying: false };
      const launched = await backend.launchDownloadedUpdate(result, {
        appPid: process.pid,
        currentExecutable: process.execPath
      });
      if (launched?.applying) {
        if (process.platform === 'linux' && backend?.backendRoot) {
          // Disarm the old parent-exit watchdog. The new app writes its own lease
          // after restart; a failed updater helper relaunches the previous app.
          try {
            const lease = path.join(backend.backendRoot, 'state', 'app-process.lease');
            fs.mkdirSync(path.dirname(lease), { recursive: true });
            fs.writeFileSync(lease, 'update ' + process.pid + ' ' + Date.now() + '\n');
          } catch {}
        }
        handedOff = true;
        setTimeout(requestProcessExitPreservingTunnel, 500);
      }
      return { ...result, ...launched };
    } finally {
      // If update handoff started, block new trials until process exit.
      if (!handedOff) backend.operatorUpdateBusy = false;
    }
  });
  ipcMain.handle('gateway:openRelease', async () => {
    let url = 'https://github.com/GOD13emad/OpenInternetGateway/releases/latest';
    try { url = (await backend.updateInfo(false)).releaseUrl || url; } catch {}
    await shell.openExternal(url);
    return { ok: true, url };
  });
  ipcMain.handle('gateway:setTheme', (_e, theme) => {
    nativeTheme.themeSource = ['light', 'dark', 'system'].includes(theme) ? theme : 'system';
    return { ok: true, theme: nativeTheme.themeSource };
  });
}

function linuxProcStartToken(pid) {
  try {
    const raw = fs.readFileSync('/proc/' + String(pid) + '/stat', 'utf8').trim();
    const end = raw.lastIndexOf(') ');
    if (end < 0) return '';
    const fieldsAfterComm = raw.slice(end + 2).split(/\s+/);
    return fieldsAfterComm[19] || '';
  } catch {
    return '';
  }
}

function startLinuxExitWatchdog() {
  if (process.platform !== 'linux' || !backend || process.env.OIG_CAPTURE_ONLY === '1') return;
  const root = backend.backendRoot;
  const watcher = path.join(root, 'linux', 'watch-parent.sh');
  const start = linuxProcStartToken(process.pid);
  if (!root || !start || !fs.existsSync(watcher)) return;
  const stateDir = path.join(root, 'state');
  fs.mkdirSync(stateDir, { recursive: true });
  fs.writeFileSync(path.join(stateDir, 'app-process.lease'), String(process.pid) + ' ' + start + '\n');
  try { fs.chmodSync(watcher, 0o755); } catch {}
  const child = spawn('/bin/bash', [watcher, String(process.pid), start, root], {
    detached: true,
    stdio: 'ignore',
    env: { ...process.env, OIG_HOME: root, OIG_COMMON: path.join(root, 'common') }
  });
  child.unref();
}

async function disconnectBeforeQuit() {
  if (!backend) return;
  // Explicit Quit is an intent change, not a health inference. A transient
  // geo/status probe must never leave a managed tunnel or desired=on behind.
  await backend.action('disconnect');
}

async function requestQuit() {
  if (quitInProgress || allowQuit) return;
  if (backend?.operatorTrialBusy || backend?.operatorProfileTaskBusy) {
    console.warn('OpenInternetGateway: a provider trial is active; Quit waits for cleanup.');
    showDashboard();
    return;
  }
  quitInProgress = true;
  app.isQuitting = true;
  if (trayPoll) clearInterval(trayPoll);
  try {
    await disconnectBeforeQuit();
    allowQuit = true;
    app.quit();
  } catch (error) {
    console.error('OpenInternetGateway refused to quit before tunnel disconnect:', error);
    quitInProgress = false;
    app.isQuitting = false;
    showDashboard();
  }
}

function requestProcessExitPreservingTunnel() {
  if (allowQuit) return;
  if (backend?.operatorTrialBusy || backend?.operatorProfileTaskBusy) {
    console.warn('OpenInternetGateway: cannot exit during provider trial cleanup.');
    return;
  }
  // Installer/update lifecycle exits are not the user's explicit Quit command.
  // Keep desired-state and the independent tunnel intact while the dashboard
  // is replaced and restarted.
  app.isQuitting = true;
  if (trayPoll) clearInterval(trayPoll);
  allowQuit = true;
  app.quit();
}

if (gotSingleInstanceLock) {
app.on('second-instance', (_event, argv, _workingDirectory, additionalData) => {
    const intent = additionalData?.intent || (argv.includes('--quit') ? 'quit' : 'show');
    traceQaWindow('second-instance-' + intent);
    if (intent === 'quit') { requestQuit(); return; }
    showDashboard();
  });
  
  app.whenReady().then(async () => {
    backend = new Backend({
      version: app.getVersion(),
      resourcesPath: process.resourcesPath,
      appPath: app.getAppPath(),
      userData: app.getPath('userData'),
      emit: (payload) => {
        if (mainWindow && !mainWindow.isDestroyed() && mainWindow.webContents && !mainWindow.webContents.isDestroyed()) {
          mainWindow.webContents.send('gateway:event', payload);
        }
        if (payload?.status) { lastStatus = payload.status; renderTray(lastStatus); }
      }
    });
    const initialized = await backend.initialize();
    if (process.platform === 'linux' && app.isPackaged
        && process.env.OIG_CAPTURE_ONLY !== '1') {
      const sandbox = initialized?.sandboxHardening;
      const sandboxReady = !!sandbox?.supported
        && !!sandbox?.hardened
        && sandbox?.processArgvVerified === true
        && sandbox?.currentProcessNoSandbox === false;
      if (!sandboxReady) {
        const reason = String(sandbox?.reason || 'The Chromium sandbox state could not be verified.');
        dialog.showErrorBox(
          'Secure startup blocked',
          'Open Internet Gateway refused to start because Chromium sandbox protection could not be verified. The application will not run with --no-sandbox.\n\n'
            + reason
            + '\n\nUse the official Linux package with its root-owned sandbox helper, or enable unprivileged user namespaces.'
        );
        app.exit(78);
        return;
      }
    }
    startLinuxExitWatchdog();
    if (quitRequestedAtLaunch) { requestQuit(); return; }
    if (process.platform === 'win32' && app.isPackaged && process.env.OIG_CAPTURE_ONLY !== '1') {
      app.setLoginItemSettings({ openAtLogin: true, path: process.execPath, args: ['--background'] });
    }
    registerIpc();
    createWindow();
    // A passive Windows QA capture must not register a host notification icon.
    if (process.env.OIG_CAPTURE_ONLY !== '1') createTray();

    // The NSIS per-user installer launches the app after installation.
    // On that INTERACTIVE first run, prepare only missing Windows VPN
    // prerequisites. Hosted capture/tray CI and login autostart never request
    // UAC, and no VPN is connected, stopped or enabled by this setup.
    if (process.platform === 'win32' && app.isPackaged &&
        process.env.OIG_CAPTURE_ONLY !== '1' &&
        process.env.RUNNER_ENVIRONMENT !== 'github-hosted' &&
        !startInBackground &&
        !backend._windowsPrerequisiteStatus()?.openVpnConnect?.ready) {
      setTimeout(() => {
        if (app.isQuitting) return;
        backend.prepareWindowsInstallerPrerequisites().catch(error => {
          if (app.isQuitting || !isLiveWindow()) return;
          dialog.showMessageBox(mainWindow, {
            type: 'warning',
            title: 'Open Internet Gateway setup',
            message: 'OpenVPN Connect prerequisite setup was not completed.',
            detail: String(error?.message || error) +
              '\n\nThe dashboard remains available. Retry by selecting Connect when ready.',
            buttons: ['OK']
          }).catch(() => {});
        });
      }, 850);
    }
  });
  
  app.on('activate', () => {
    showDashboard();
  });

  // Tray-style desktop apps must stay alive when the last BrowserWindow is
  // closed/destroyed. Explicit Quit remains the only app-termination path.
  app.on('window-all-closed', () => {});
  
  process.on('SIGTERM', () => {
    if (process.platform === 'win32') requestProcessExitPreservingTunnel();
    else requestQuit();
  });
  process.on('SIGINT', () => {
    if (process.platform === 'win32') requestProcessExitPreservingTunnel();
    else requestQuit();
  });
  
  app.on('before-quit', (event) => {
    if (allowQuit) {
      if (trayPoll) clearInterval(trayPoll);
      return;
    }
    event.preventDefault();
    if (process.platform === 'win32') requestProcessExitPreservingTunnel();
    else requestQuit();
  });
  
}
