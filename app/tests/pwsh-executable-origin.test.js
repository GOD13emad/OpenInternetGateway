// Isolated executable-resolution guard. No PowerShell, VPN, updater or network execution.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Backend = require('../src/main/platform-backend.js');

function withFakeExePaths(testCase) {
  const originalExists = fs.existsSync;
  const tracked = ['PATH', 'ProgramFiles', 'ProgramFiles(x86)'];
  const originalEnv = new Map(tracked.map(key => [key, process.env[key]]));
  try { testCase((present) => { fs.existsSync = candidate => present.has(String(candidate)); return candidate => present.has(String(candidate)); }); }
  finally {
    fs.existsSync = originalExists;
    for (const [key, value] of originalEnv) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

test('Windows PowerShell lookup rejects PATH-only executable even if it exists', () => {
  withFakeExePaths(setExists => {
    const untrusted = path.join(os.tmpdir(), 'untrusted-path-only');
    const fake = path.join(untrusted, 'pwsh.exe');
    process.env.PATH = untrusted;
    const verifier=setExists(new Set([fake]));
    const backend = Object.create(Backend.prototype);
    backend.platform = 'win32'; backend.resourcesPath = '';
    backend._verifiedPwshExecutable=verifier;
    assert.equal(backend._windowsPwshPath(), '', 'must fail closed instead of accepting PATH-resolved pwsh');
  });
});

test('Windows PowerShell lookup still prefers packaged runtime over PATH', () => {
  withFakeExePaths(setExists => {
    const root = path.join(os.tmpdir(), 'trusted-app-resources');
    const bundled = path.join(root, 'pwsh', 'pwsh.exe');
    const injected = path.join(os.tmpdir(), 'untrusted-path-only', 'pwsh.exe');
    process.env.PATH = path.dirname(injected);
    const verifier=setExists(new Set([injected, bundled]));
    const backend = Object.create(Backend.prototype);
    backend.platform = 'win32'; backend.resourcesPath = root;
    backend._verifiedPwshExecutable=verifier;
    assert.equal(backend._windowsPwshPath(), bundled);
  });
});

test('non-Windows PowerShell lookup never returns a binary', () => {
  const backend = Object.create(Backend.prototype);
  backend.platform = 'linux'; backend.resourcesPath = '/does/not/matter';
  assert.equal(backend._windowsPwshPath(), '');
});


test('Windows PowerShell lookup rejects forged ProgramFiles and ProgramFiles(x86) executables', () => {
  withFakeExePaths(setExists => {
    const fake64 = path.join(os.tmpdir(), 'untrusted-programfiles');
    const fake32 = path.join(os.tmpdir(), 'untrusted-programfiles-x86');
    process.env.ProgramFiles = fake64;
    process.env['ProgramFiles(x86)'] = fake32;
    const malicious64 = path.join(fake64, 'PowerShell', '7', 'pwsh.exe');
    const malicious32 = path.join(fake32, 'PowerShell', '7', 'pwsh.exe');
    const verifier=setExists(new Set([malicious64, malicious32]));
    const backend = Object.create(Backend.prototype);
    backend.platform = 'win32'; backend.resourcesPath = ''; backend.appPath = '';
    backend._verifiedPwshExecutable=verifier;
    assert.equal(backend._windowsPwshPath(), '', 'never accept environment-derived privileged executables');
  });
});

test('Windows source checkout accepts only app-vendored PowerShell after preparation', () => {
  withFakeExePaths(setExists => {
    const appRoot = path.join(os.tmpdir(), 'trusted-source-checkout');
    const vendor = path.join(appRoot, 'vendor', 'pwsh', 'pwsh.exe');
    const fake = path.join(os.tmpdir(), 'untrusted-programfiles', 'PowerShell', '7', 'pwsh.exe');
    process.env.ProgramFiles = path.join(os.tmpdir(), 'untrusted-programfiles');
    const verifier=setExists(new Set([vendor, fake]));
    const backend = Object.create(Backend.prototype);
    backend.platform = 'win32'; backend.resourcesPath = ''; backend.appPath = appRoot;
    backend._verifiedPwshExecutable=verifier;
    assert.equal(backend._windowsPwshPath(), vendor, 'development requires prepared app-vendored runtime');
  });
});

test('actual unverified pwsh bytes and an aliased parent fail closed', () => {
  const temp=fs.mkdtempSync(path.join(os.tmpdir(),'oig-pwsh-identity-test-'));
  const backend=Object.create(Backend.prototype);
  backend.platform='win32'; backend.resourcesPath=path.join(temp,'resources'); backend.appPath='';
  const exeDir=path.join(backend.resourcesPath,'pwsh');
  try {
    fs.mkdirSync(exeDir,{recursive:true});
    const exe=path.join(exeDir,'pwsh.exe');
    fs.writeFileSync(exe,'UNTRUSTED_FAKE_POWER_SHELL');
    assert.equal(backend._windowsPwshPath(),'','a regular but unknown binary must fail fixed-byte admission');
    fs.unlinkSync(exe);
    fs.mkdirSync(path.join(temp,'actual-runtime'));
    fs.writeFileSync(path.join(temp,'actual-runtime','pwsh.exe'),'UNTRUSTED_FAKE_POWER_SHELL');
    fs.rmdirSync(exeDir);
    fs.symlinkSync(path.join(temp,'actual-runtime'),exeDir,process.platform==='win32'?'junction':'dir');
    assert.equal(backend._windowsPwshPath(),'','a symlink/junction to a binary must fail');
    fs.unlinkSync(exeDir);
  } finally { fs.rmSync(temp,{recursive:true,force:true}); }
});

test('missing packaged runtime never falls back to a source-vendor candidate', () => {
  const backend=Object.create(Backend.prototype);
  backend.platform='win32';
  backend.resourcesPath=path.join(os.tmpdir(),'oig-missing-packaged-root');
  backend.appPath=path.join(os.tmpdir(),'oig-fake-source');
  backend._verifiedPwshExecutable = candidate =>
    String(candidate).includes('vendor'); // test shim, never production
  assert.equal(backend._windowsPwshPath(),'',
    'packaged runtime must not select a source-vendor fallback');
});

test('reviewed prepared PowerShell executable has a fixed SHA and updater validates its copied runtime', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'src', 'main', 'platform-backend.js'), 'utf8');
  const prepare = fs.readFileSync(path.join(__dirname, '..', 'tools', 'prepareWindowsPwsh.js'), 'utf8');
  const pinned = 'a7ad362b22e0e289772cccf78c7af3b99e32f3084e675392e4a9ffddf380bf05';
  assert.ok(source.includes(pinned) && prepare.includes(pinned), 'fixed executable fingerprint must match');
  assert.match(source, /if \(!this\._verifiedPwshExecutable\(updatePwsh\)\)/);
  assert.match(source, /statIdentityEqual\(before,after\)/);
  assert.match(source, /fs\.realpathSync\.native\(current\)/);
  assert.match(prepare, /sha256\(path\.join\(target, 'pwsh\.exe'\)\) === PWSH_EXE_SHA256/);
  assert.match(prepare, /!== PWSH_EXE_SHA256/);
});

test('production Windows backend ignores injected LOCALAPPDATA and refuses relocation before writes', async () => {
  const temp=fs.mkdtempSync(path.join(os.tmpdir(),'oig-win-localappdata-poison-'));
  const prev=process.env.LOCALAPPDATA;
  const attackRoot=path.join(temp,'poisoned-local');
  const nativeLocal=path.join(os.userInfo().homedir,'AppData','Local');
  const b=new Backend({version:'test',resourcesPath:path.join(temp,'no-resources'),
    appPath:path.join(temp,'no-app'),userData:temp,emit:()=>{}});
  b.platform='win32';
  try {
    process.env.LOCALAPPDATA=attackRoot;
    assert.throws(()=>b._windowsLocalAppDataDirectory(),
      /OIG_WINDOWS_LOCALAPPDATA_REDIRECT_REQUIRES_REVIEW/);
    await assert.rejects(b.initialize(),/OIG_WINDOWS_LOCALAPPDATA_REDIRECT_REQUIRES_REVIEW/);
    assert.equal(fs.existsSync(attackRoot),false,'poisoned path must not be created');
    process.env.LOCALAPPDATA=nativeLocal;
    assert.equal(b._windowsLocalAppDataDirectory(),nativeLocal);
    delete process.env.LOCALAPPDATA;
    assert.equal(b._windowsLocalAppDataDirectory(),nativeLocal);
  } finally {
    if(prev===undefined)delete process.env.LOCALAPPDATA;
    else process.env.LOCALAPPDATA=prev;
    fs.rmSync(temp,{recursive:true,force:true});
  }
});

test('reject relative and traversal-containing fixture roots without touching filesystem', () => {
  const b=Object.create(Backend.prototype);
  b.platform='win32';
  for(const candidate of ['../Local','x/../../outside','']) {
    b.windowsLocalAppDataRoot=candidate;
    assert.throws(()=>b._windowsLocalAppDataDirectory(),/OIG_WINDOWS_LOCALAPPDATA_ROOT_UNTRUSTED/);
  }
  b.windowsLocalAppDataRoot=os.tmpdir()+path.sep+'..'+path.sep+'outside';
  assert.throws(()=>b._windowsLocalAppDataDirectory(),/OIG_WINDOWS_LOCALAPPDATA_ROOT_UNTRUSTED/);
});


test('directly linked application-owned Windows backend root is rejected', async () => {
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'oig-owned-root-link-denial-'));
  const profile=path.join(root,'local');
  const outside=path.join(root,'unrelated');
  const installed=path.join(profile,'OpenInternetGateway');
  const resources=path.join(root,'resources');
  try {
    fs.mkdirSync(profile);
    fs.mkdirSync(outside);
    fs.mkdirSync(path.join(resources,'backend','windows'),{recursive:true});
    fs.writeFileSync(path.join(outside,'keep'),'PRESERVE');
    fs.symlinkSync(outside,installed,process.platform==='win32'?'junction':'dir');
    const backend=new Backend({version:'test',resourcesPath:resources,appPath:resources,
      userData:root,windowsLocalAppDataRoot:profile,emit:()=>{}});
    backend.platform='win32';
    await assert.rejects(backend.initialize(),/Linked Windows backend installation root denied/);
    assert.equal(fs.readFileSync(path.join(outside,'keep'),'utf8'),'PRESERVE');
    assert.equal(fs.existsSync(path.join(outside,'OpenInternetGateway.ps1')),false);
  } finally {
    fs.rmSync(root,{recursive:true,force:true});
  }
});
