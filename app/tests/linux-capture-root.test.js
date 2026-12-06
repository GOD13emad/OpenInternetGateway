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
    // TMPDIR may already be a private directory. Test an explicit public fixture below.

    const other = path.join(temp, 'world-readable');
    fs.mkdirSync(other, { mode: 0o755 });
    fs.chmodSync(other, 0o755);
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
  const guard = main.indexOf("(process.platform === 'linux' || process.platform === 'win32') && process.env.OIG_CAPTURE_ONLY === '1'");
  const lock = main.indexOf('app.requestSingleInstanceLock');
  assert.ok(guard >= 0 && lock > guard);
  const preLock = main.slice(guard, lock);
  assert.match(preLock, /requirePrivateQaRoot\(process\.env\.OIG_CAPTURE_ROOT\)/);
  assert.match(preLock, /path\.resolve\(imagePath\) !== imagePath/);
  assert.match(preLock, /path\.dirname\(imagePath\) !== captureRoot/);
  assert.match(main, /const capturePath = process\.env\.OIG_CAPTURE_PATH;/);
  assert.match(preLock, /const imagePath = String\(capturePath \|\| ''\)/);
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


// Reject reused capture destinations before any application/profile writes.
function occupiedQaChild(root, name, kind) {
  const child = path.join(root, name);
  if (kind === 'file') {
    fs.writeFileSync(child, 'FIXTURE_SENTINEL');
    return child;
  }
  const target = kind === 'link' ? path.join(root, 'unrelated-target') : child;
  fs.mkdirSync(target, { mode: 0o700 });
  if (kind === 'link') fs.symlinkSync(target, child);
  const sentinel = path.join(target, 'sentinel.txt');
  fs.writeFileSync(sentinel, 'FIXTURE_SENTINEL');
  return sentinel;
}

for (const name of ['electron-user-data', 'electron-session-data']) {
  for (const kind of ['directory', 'file', 'link']) {
    test('Linux Electron rejects occupied ' + name + ' (' + kind + ') before any path binding', {
      skip: process.platform !== 'linux'
    }, () => {
      const vm = require('node:vm');
      const mainPath = path.join(__dirname, '../src/main/main.js');
      const mainSource = fs.readFileSync(mainPath, 'utf8');
      const root = fs.mkdtempSync(path.join(os.tmpdir(), 'oig-capture-occupied-electron-'));
      try {
        const sentinel = occupiedQaChild(root, name, kind);
        const seen = [];
        let locked = false;
        const fakeApp = {
          setPath(n, p) { seen.push([n, p]); },
          requestSingleInstanceLock() { locked = true; return true; },
          whenReady() { return { then() {} }; },
          on() {}
        };
        const vmRequire = n => {
          if (n === 'electron') return { app: fakeApp };
          if (n === './platform-backend') return class {};
          if (n === './qa-capture-root') return require('../src/main/qa-capture-root');
          if (n === './qa-capture-ready') return require('../src/main/qa-capture-ready');
          return require(n);
        };
        assert.throws(() => vm.runInNewContext(mainSource, {
          require: vmRequire,
          process: { platform: 'linux', env: {
            OIG_CAPTURE_ONLY: '1', OIG_CAPTURE_ROOT: root,
            OIG_CAPTURE_PATH: path.join(root, 'capture.png')
          }, argv: [], on() {} },
          console, __dirname: path.dirname(mainPath), setTimeout() {}, clearInterval() {}
        }, { timeout: 2000 }), /EEXIST/);
        assert.equal(locked, false);
        assert.deepEqual(seen, []);
        assert.equal(fs.readFileSync(sentinel, 'utf8'), 'FIXTURE_SENTINEL');
      } finally { fs.rmSync(root, { recursive: true, force: true }); }
    });
  }
}

for (const kind of ['directory', 'file', 'link']) {
  test('Linux backend rejects occupied capture destination (' + kind + ') without mutating fixture', {
    skip: process.platform !== 'linux'
  }, async () => {
    const Backend = require('../src/main/platform-backend');
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'oig-capture-occupied-backend-'));
    const previous = Object.fromEntries(['OIG_CAPTURE_ONLY','OIG_CAPTURE_ROOT'].map(k => [k,process.env[k]]));
    try {
      const capture = path.join(root, 'capture');
      const resources = path.join(root, 'resources');
      const resourceLinux = path.join(resources, 'backend', 'linux');
      fs.mkdirSync(capture, { mode: 0o700 });
      fs.mkdirSync(resourceLinux, { recursive: true });
      fs.writeFileSync(path.join(resourceLinux, 'sentinel.txt'), 'NEW_FIXTURE_BYTES');
      const sentinel = occupiedQaChild(capture, 'backend-linux', kind);
      if (kind !== 'file') {
        const target = path.dirname(sentinel);
        fs.mkdirSync(path.join(target, 'linux'), { mode: 0o700 });
        fs.writeFileSync(path.join(target, 'linux', 'sentinel.txt'), 'ORIGINAL_LINUX_SENTINEL');
      }
      process.env.OIG_CAPTURE_ONLY = '1';
      process.env.OIG_CAPTURE_ROOT = capture;
      const b = new Backend({ resourcesPath: resources, appPath: resources, userData: path.join(root, 'dummy') });
      let sandboxCalls = 0;
      b._hardenLinuxChromiumSandbox = async () => { sandboxCalls++; return {}; };
      await assert.rejects(b.initialize(), /EEXIST/);
      assert.equal(b.backendRoot, null);
      assert.equal(sandboxCalls, 0);
      assert.equal(fs.readFileSync(sentinel, 'utf8'), 'FIXTURE_SENTINEL');
      if (kind !== 'file') {
        assert.equal(fs.readFileSync(path.join(path.dirname(sentinel), 'linux', 'sentinel.txt'), 'utf8'),
          'ORIGINAL_LINUX_SENTINEL');
      }
    } finally {
      for (const k of Object.keys(previous)) {
        if (previous[k] === undefined) delete process.env[k]; else process.env[k] = previous[k];
      }
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
}


// Execute the real capture callback with only inert Electron/paint stubs.
// All path cases operate exclusively inside a fresh synthetic fixture.
function captureFixture() {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'oig-capture-path-'));
  const root = path.join(temp, 'capture');
  fs.mkdirSync(root, { mode: 0o700 });
  const image = path.join(root, 'capture.png');
  const vm = require('node:vm');
  const mainPath = path.join(__dirname, '../src/main/main.js');
  const mainSource = fs.readFileSync(mainPath, 'utf8');
  function launch(imagePath) {
    const env = { OIG_CAPTURE_ONLY: '1', OIG_CAPTURE_ROOT: root, OIG_CAPTURE_PATH: imagePath };
    const seen = [], exits = [], scheduled = [], errors = [];
    let locked = false;
    const fakeApp = {
      setPath(n, p) { seen.push([n, p]); },
      requestSingleInstanceLock() { locked = true; return true; },
      whenReady() { return { then() {} }; },
      on() {},
      exit(code) { exits.push(code); }
    };
    class FakeWindow {
      constructor() {
        this.events = {};
        this.webContents = {
          isDestroyed: () => false,
          executeJavaScript: async () => 'Synthetic ready'
        };
      }
      isDestroyed() { return false; }
      removeMenu() {}
      loadFile() {}
      show() {}
      once(n, f) { this.events[n] = f; }
      on(n, f) { this.events[n] = f; }
    }
    const vmRequire = n => {
      if (n === 'electron') return { app: fakeApp, BrowserWindow: FakeWindow };
      if (n === './platform-backend') return class {};
      if (n === './qa-capture-root') return require('../src/main/qa-capture-root');
      if (n === './qa-capture-ready') return {
        waitForQaStatusRendered: async () => true,
        waitForFreshQaPaint: async () => ({ toPNG: () => Buffer.from('SYNTHETIC_IMAGE') })
      };
      return require(n);
    };
    const context = vm.createContext({
      require: vmRequire, process: { platform: 'linux', env, argv: [], on() {} },
      console: { info() {}, log() {}, error(s) { errors.push(String(s)); } },
      __dirname: path.dirname(mainPath),
      setTimeout(f) { scheduled.push(f); }, clearInterval() {}
    });
    let failure;
    try { vm.runInContext(mainSource, context, { timeout: 2000 }); }
    catch (e) { failure = e; }
    async function capture() {
      if (failure) throw failure;
      const win = vm.runInContext('createWindow({showWhenReady:false})', context, { timeout: 2000 });
      win.events['ready-to-show']();
      assert.equal(scheduled.length, 1);
      await scheduled[0]();
    }
    return { env, seen, exits, errors, locked, failure, capture };
  }
  return { temp, root, image, launch, cleanup() { fs.rmSync(temp, { recursive: true, force: true }); } };
}

test('Linux capture callback writes only the startup-validated destination despite later environment drift', {
  skip: process.platform !== 'linux'
}, async () => {
  const f = captureFixture();
  try {
    const unrelated = path.join(f.temp, 'unrelated.png');
    const started = f.launch(f.image);
    assert.equal(started.failure, undefined);
    assert.equal(started.locked, true);
    started.env.OIG_CAPTURE_PATH = unrelated;
    await started.capture();
    assert.deepEqual(started.exits, [0]);
    assert.equal(fs.readFileSync(f.image, 'utf8'), 'SYNTHETIC_IMAGE');
    assert.equal(fs.existsSync(unrelated), false);
  } finally { f.cleanup(); }
});

for (const kind of ['noncanonical', 'redirected-parent', 'outside', 'existing', 'dangling-link']) {
  test('Linux capture rejects ' + kind + ' destination before binding paths or lock', {
    skip: process.platform !== 'linux'
  }, () => {
    const f = captureFixture();
    try {
      let target = f.image;
      if (kind === 'noncanonical') target = f.root + '/./capture.png';
      if (kind === 'redirected-parent') {
        const outside = path.join(f.temp, 'separate', 'nested');
        fs.mkdirSync(outside, { recursive: true });
        fs.symlinkSync(outside, path.join(f.root, 'redirect'));
        target = f.root + '/redirect/../capture.png';
      }
      if (kind === 'outside') target = path.join(f.temp, 'unrelated.png');
      if (kind === 'existing') fs.writeFileSync(f.image, 'EXISTING_FIXTURE');
      if (kind === 'dangling-link') fs.symlinkSync(path.join(f.temp, 'absent-target'), f.image);
      const started = f.launch(target);
      assert.ok(started.failure, 'must reject before configuring Electron');
      assert.match(String(started.failure.message), /inside the private root|must not overwrite an existing screenshot/);
      assert.equal(started.locked, false);
      assert.equal(started.seen.length, 0);
      if (kind === 'existing') assert.equal(fs.readFileSync(f.image, 'utf8'), 'EXISTING_FIXTURE');
      if (kind === 'dangling-link') assert.equal(fs.lstatSync(f.image).isSymbolicLink(), true);
      assert.equal(fs.existsSync(path.join(f.temp, 'unrelated.png')), false);
    } finally { f.cleanup(); }
  });
}

test('Linux capture exclusive callback refuses a file created after admission', {
  skip: process.platform !== 'linux'
}, async () => {
  const f = captureFixture();
  try {
    const started = f.launch(f.image);
    assert.equal(started.failure, undefined);
    fs.writeFileSync(f.image, 'LATE_FIXTURE_SENTINEL');
    await started.capture();
    assert.deepEqual(started.exits, [78]);
    assert.equal(fs.readFileSync(f.image, 'utf8'), 'LATE_FIXTURE_SENTINEL');
    assert.equal(started.errors.length, 1);
  } finally { f.cleanup(); }
});
