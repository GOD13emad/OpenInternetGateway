const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { requirePrivateQaRoot } = require('../src/main/qa-capture-root');

test('Linux capture-only root requires an owned, private real directory', {
  skip: process.platform !== 'linux'
}, () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'oig-capture-private-'));
  try {
    assert.equal(requirePrivateQaRoot(temp), temp);
    assert.throws(() => requirePrivateQaRoot(''), /private absolute OIG_CAPTURE_ROOT/);
    assert.throws(() => requirePrivateQaRoot('relative'), /private absolute OIG_CAPTURE_ROOT/);
    assert.throws(() => requirePrivateQaRoot('/'), /filesystem root/);
    assert.throws(() => requirePrivateQaRoot(os.tmpdir()), /owned private non-symlink root/);

    const other = path.join(temp, 'world-readable');
    fs.mkdirSync(other, { mode: 0o755 });
    assert.throws(() => requirePrivateQaRoot(other), /owned private non-symlink root/);
    const target = path.join(temp, 'target');
    fs.mkdirSync(target, { mode: 0o700 });
    const directLink = path.join(temp, 'shortcut');
    fs.symlinkSync(target, directLink);
    assert.throws(() => requirePrivateQaRoot(directLink),
      /owned private non-symlink root/);
    const nested = path.join(target, 'nested');
    fs.mkdirSync(nested, { mode: 0o700 });
    assert.throws(() => requirePrivateQaRoot(path.join(directLink, 'nested')),
      /owned private non-symlink root/);
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});

test('Linux capture-only backend never overwrites the installed user backend or desktop entry', {
  skip: process.platform !== 'linux'
}, () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'oig-capture-backend-'));
  try {
    const ownerHome = path.join(temp, 'owner');
    const capture = path.join(temp, 'capture');
    const resources = path.join(temp, 'packaged');
    const resourceLinux = path.join(resources, 'backend', 'linux');
    fs.mkdirSync(ownerHome, { recursive: true, mode: 0o700 });
    fs.mkdirSync(capture, { mode: 0o700 });
    fs.mkdirSync(resourceLinux, { recursive: true });
    fs.writeFileSync(path.join(resourceLinux, 'oig-linux.sh'), '# disposable QA fixture\n');
    fs.writeFileSync(path.join(resourceLinux, 'watch-parent.sh'), '# disposable QA fixture\n');
    const original = path.join(ownerHome, '.local', 'share',
      'OpenInternetGateway', 'linux', 'oig-linux.sh');
    const desktop = path.join(ownerHome, '.local', 'share', 'applications',
      'OpenInternetGateway.desktop');
    fs.mkdirSync(path.dirname(original), { recursive: true });
    fs.mkdirSync(path.dirname(desktop), { recursive: true });
    fs.writeFileSync(original, 'EXISTING_USER_BACKEND_UNTOUCHED');
    fs.writeFileSync(desktop, '[Desktop Entry]\nName=Open Internet Gateway\nExec=open-internet-gateway\n');
    const originalHash = fs.readFileSync(original, 'utf8');
    const desktopHash = fs.readFileSync(desktop, 'utf8');
    const runner = [
      "const Backend=require(process.env.OIG_QA_BACKEND_MODULE)",
      "const path=require('node:path')",
      "const b=new Backend({version:'2.5.20',resourcesPath:process.env.OIG_QA_RESOURCES,appPath:process.env.OIG_QA_RESOURCES,userData:path.join(process.env.OIG_CAPTURE_ROOT,'electron-user-data'),emit:()=>{}})",
      "b.initialize().then(()=>console.log(JSON.stringify({root:b.backendRoot}))).catch(e=>{console.error(e.message);process.exitCode=1})"
    ].join(';');
    const run = spawnSync(process.execPath, ['-e', runner], {
      env: {
        ...process.env,
        HOME: ownerHome,
        OIG_CAPTURE_ONLY: '1',
        OIG_CAPTURE_ROOT: capture,
        OIG_QA_BACKEND_MODULE: path.join(__dirname, '../src/main/platform-backend.js'),
        OIG_QA_RESOURCES: resources
      },
      encoding: 'utf8',
      timeout: 8000
    });
    assert.equal(run.error, undefined);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(JSON.parse(run.stdout).root, path.join(capture, 'backend-linux'));
    assert.equal(fs.readFileSync(path.join(capture, 'backend-linux',
      'linux', 'oig-linux.sh'), 'utf8'), '# disposable QA fixture\n');
    assert.equal(fs.readFileSync(original, 'utf8'), originalHash);
    assert.equal(fs.readFileSync(desktop, 'utf8'), desktopHash);
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});

test('Linux screenshot paths and Electron data isolate before the single instance lock', () => {
  const main = fs.readFileSync(path.join(__dirname, '../src/main/main.js'), 'utf8');
  const guard = main.indexOf("process.platform === 'linux' && process.env.OIG_CAPTURE_ONLY === '1'");
  const lock = main.indexOf('app.requestSingleInstanceLock');
  assert.ok(guard >= 0 && lock > guard);
  const preLock = main.slice(guard, lock);
  assert.match(preLock, /requirePrivateQaRoot\(process\.env\.OIG_CAPTURE_ROOT\)/);
  assert.match(preLock, /path\.dirname\(path\.resolve\(imagePath\)\) !== captureRoot/);
  assert.match(preLock, /fs\.lstatSync\(imagePath\)/);
  assert.match(preLock, /app\.setPath\(name, target\)/);
  assert.match(preLock, /electron-user-data/);
  assert.match(preLock, /electron-session-data/);
  assert.match(main, /if \(process\.env\.OIG_CAPTURE_ONLY !== '1'\) createTray\(\)/);
  assert.doesNotMatch(main, /app\.commandLine\.appendSwitch\(['"]no-sandbox['"]\)/);
  assert.doesNotMatch(main, /process\.argv\.push\(['"]--no-sandbox['"]\)/);
});

test('Linux Electron bootstrap sets private browser/session data paths before acquiring any instance lock', {
  skip: process.platform !== 'linux'
}, () => {
  const vm = require('node:vm');
  const mainPath = path.join(__dirname, '../src/main/main.js');
  const mainSource = fs.readFileSync(mainPath, 'utf8');
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'oig-capture-electron-vm-'));
  const screenshot = path.join(temp, 'capture.png');
  try {
    const seen = [];
    let locked = false;
    const fakeApp = {
      setPath(name, value) {
        assert.equal(locked, false, 'Electron userData/sessionData must be redirected before lock');
        seen.push([name, value]);
      },
      requestSingleInstanceLock() {
        locked = true;
        return true;
      },
      whenReady() {
        return { then() {} };
      },
      on() {}
    };
    const vmRequire = name => {
      if (name === 'electron') return { app: fakeApp };
      if (name === './platform-backend') return class {};
      if (name === './qa-capture-root') return require('../src/main/qa-capture-root');
      if (name === './qa-capture-ready') return require('../src/main/qa-capture-ready');
      return require(name);
    };
    const run = env => vm.runInNewContext(mainSource, {
      require: vmRequire,
      process: { platform: 'linux', env, argv: [], on() {} },
      console,
      __dirname: path.dirname(mainPath),
      setTimeout() {},
      clearInterval() {}
    }, { timeout: 2000 });

    const cleanEnv = {
      OIG_CAPTURE_ONLY: '1',
      OIG_CAPTURE_ROOT: temp,
      OIG_CAPTURE_PATH: screenshot
    };
    run(cleanEnv);
    assert.equal(locked, true);
    assert.deepEqual(seen, [
      ['userData', path.join(temp, 'electron-user-data')],
      ['sessionData', path.join(temp, 'electron-session-data')]
    ]);
    for (const [, value] of seen) {
      assert.equal(fs.statSync(value).mode & 0o077, 0);
    }
    assert.equal(fs.existsSync(screenshot), false);

    const failBeforeLock = (env, pattern) => {
      locked = false;
      seen.length = 0;
      assert.throws(() => run(env), pattern);
      assert.equal(locked, false, 'Invalid QA inputs must fail before instance lock');
      assert.equal(seen.length, 0);
    };
    failBeforeLock({ ...cleanEnv, OIG_CAPTURE_ROOT: '/' },
      /filesystem root/);
    failBeforeLock({ ...cleanEnv, OIG_CAPTURE_PATH: path.join(temp, '..', 'other.png') },
      /OIG_CAPTURE_PATH inside the private root/);
    fs.writeFileSync(screenshot, 'EXISTING_FILE_SENTINEL');
    failBeforeLock(cleanEnv, /must not overwrite an existing screenshot/);
    assert.equal(fs.readFileSync(screenshot, 'utf8'), 'EXISTING_FILE_SENTINEL');
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});
