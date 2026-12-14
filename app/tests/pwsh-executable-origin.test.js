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


test('Windows elevated prerequisite installer pins the OS msiexec path, never PATH lookup', () => {
  // Read only: no MSI, PowerShell, UAC, network or system execution.
  const source = fs.readFileSync(path.join(__dirname,'..','src','main','platform-backend.js'),'utf8');
  const begin = source.indexOf('const elevate = [');
  const end = source.indexOf("].join(';');",begin);
  assert.ok(begin>=0 && end>begin,'find the actual prerequisite installer command builder');
  const command = source.slice(begin,end);
  const slash = String.fromCharCode(92,92);
  const pinnedExe = 'C:' + slash + 'Windows' + slash + 'System32' + slash + 'msiexec.exe';
  assert.ok(command.includes(pinnedExe),'Windows Installer must use fixed OS-owned System32 path');
  assert.match(command,/GetFolderPath\(\[Environment\+SpecialFolder\]::System\)/);
  assert.match(command,/OIG_SYSTEM_EXEC_ROOT_MISMATCH/);
  assert.match(command,/OIG_SYSTEM_MSIEXEC_UNAVAILABLE/);
  assert.match(command,/OIG_SYSTEM_MSIEXEC_REPARSE_DENIED/);
  assert.match(command,/Start-Process -FilePath \$msiexec -Verb RunAs -Wait -PassThru/);
  assert.doesNotMatch(command,/Start-Process -FilePath ['"]?msiexec\.exe/);
  const launch = command.indexOf('Start-Process -FilePath $msiexec');
  for(const guard of ['OIG_SYSTEM_EXEC_ROOT_MISMATCH',
    'OIG_SYSTEM_MSIEXEC_UNAVAILABLE','OIG_SYSTEM_MSIEXEC_REPARSE_DENIED']){
    assert.ok(command.indexOf(guard)<launch,'guard must execute before launch: '+guard);
  }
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

test('runtime integrity gate binds reviewed prepared executable and validates post-copy', () => {
  const src=fs.readFileSync(path.join(__dirname,'..','src','main','platform-backend.js'),'utf8');
  const preparer=fs.readFileSync(path.join(__dirname,'..','tools','prepareWindowsPwsh.js'),'utf8');
  const pinned='a7ad362b22e0e289772cccf78c7af3b99e32f3084e675392e4a9ffddf380bf05';
  assert.ok(src.includes(pinned)&&preparer.includes(pinned));
  assert.match(src,/fs\.lstatSync\(current\)/);
  assert.match(src,/stat\.isSymbolicLink\(\)/);
  assert.match(src,/fs\.realpathSync\.native\(current\)/);
  assert.match(src,/statIdentityEqual\(before,after\)/);
  assert.match(src,/hash\.digest\('hex'\)===PINNED_PWSH_EXE_SHA256/);
  assert.match(src,/this\._verifiedPwshExecutable\(updatePwsh\)/);
  assert.match(src,/Linked PowerShell helper entry denied/);
  assert.match(preparer,/sha256\(path\.join\(target, 'pwsh\.exe'\)\) === PWSH_EXE_SHA256/);
  assert.match(preparer,/!== PWSH_EXE_SHA256/);
});


test('release asset selector never accepts alternate versions or path-bearing names', () => {
  const b=Object.create(Backend.prototype);
  b.platform='win32';
  const w='OpenInternetGateway-Setup-2.5.19.exe';
  assert.equal(b._selectUpdateAsset([{name:w}], '2.5.19').name,w);
  for(const name of ['OpenInternetGateway-Setup-2.5.18.exe',
    'OpenInternetGateway-Setup-../../other.exe',
    'OpenInternetGateway-Setup-2.5.19.exe/../bad.exe'])
    assert.equal(b._selectUpdateAsset([{name}], '2.5.19'),undefined);
  b.platform='linux';
  const linux='OpenInternetGateway-2.5.19-x86_64.AppImage';
  assert.equal(b._selectUpdateAsset([{name:linux}], '2.5.19').name,linux);
  for(const name of ['OpenInternetGateway-2.5.18-x86_64.AppImage',
    '../other.AppImage','OpenInternetGateway-../../other.AppImage'])
    assert.equal(b._selectUpdateAsset([{name}], '2.5.19'),undefined);
});

test('exact canonical versioned update stage rejects path traversal before filesystem access', async () => {
  const b=Object.create(Backend.prototype);
  const root=path.join(os.tmpdir(),'oig-owner-update-path-only-validation-fixture');
  b.backendRoot=root; b.platform='win32';
  const version='2.5.19',name='OpenInternetGateway-Setup-2.5.19.exe';
  const valid=b._approvedUpdateAssetDestination(version,name);
  assert.equal(valid,path.join(root,'updates','v'+version,name));
  for(const [v,n] of [['../2.5.19',name],['2.5.19/../other',name],
    [version,'../../file.exe'],[version,'OpenInternetGateway-Setup-2.5.18.exe']])
    assert.throws(()=>b._approvedUpdateAssetDestination(v,n),/UPDATE_(VERSION|ASSET_NAME)_UNTRUSTED/);
  const info={latestVersion:version,asset:{name,sha256:'a'.repeat(64)}};
  await assert.rejects(b.launchDownloadedUpdate({
    info,path:path.join(root,'escape.exe'),sha256:'a'.repeat(64)
  }),/Update payload escaped its exact versioned download directory\./);
  await assert.rejects(b.launchDownloadedUpdate({
    info,path:valid,sha256:'b'.repeat(64)
  }),/Update asset identity or checksum is not trusted\./);
  assert.equal(fs.existsSync(path.join(root,'updates')),false,
    'bad paths and digests must refuse before staging directories or helper writes');
});


test('owned ephemeral updater runtime replaces only its own marked directory', () => {
  const temp=fs.mkdtempSync(path.join(os.tmpdir(),'oig-updater-native-temp-'));
  const backend=Object.create(Backend.prototype);
  backend.platform='win32'; backend.tempRoot=temp;
  const root=path.join(fs.realpathSync.native(temp),'OpenInternetGateway-Updater');
  const unrelated=path.join(temp,'unrelated-owned-data');
  fs.mkdirSync(unrelated);fs.writeFileSync(path.join(unrelated,'keep'),'KEEP');
  try {
    assert.equal(backend._isolatedWindowsUpdaterRuntimeRoot(),root);
    const stage=backend._prepareIsolatedWindowsUpdaterDirectory(root);
    assert.equal(stage,path.join(root,'pwsh-helper'));
    assert.equal(JSON.parse(fs.readFileSync(path.join(stage,'.oig-temporary-updater-owner.json'),'utf8')).schema,1);
    fs.writeFileSync(path.join(stage,'stale-staging'), 'only removed under marked staging');
    assert.equal(backend._prepareIsolatedWindowsUpdaterDirectory(root),stage);
    assert.equal(fs.existsSync(path.join(stage,'stale-staging')),false);
    assert.equal(fs.readFileSync(path.join(unrelated,'keep'),'utf8'),'KEEP');
  } finally { fs.rmSync(temp,{recursive:true,force:true}); }
});

test('unmarked helper directory and aliased temporary root fail closed before cleanup', () => {
  const temp=fs.mkdtempSync(path.join(os.tmpdir(),'oig-updater-reject-'));
  const b=Object.create(Backend.prototype); b.platform='win32'; b.tempRoot=temp;
  try {
    const root=b._isolatedWindowsUpdaterRuntimeRoot();
    const stage=path.join(root,'pwsh-helper');
    fs.mkdirSync(stage);fs.writeFileSync(path.join(stage,'keep'),'MUST_NOT_DELETE');
    assert.throws(()=>b._prepareIsolatedWindowsUpdaterDirectory(root),/ENOENT|OIG_UPDATER_EXISTING_MARKER_UNTRUSTED/);
    assert.equal(fs.readFileSync(path.join(stage,'keep'),'utf8'),'MUST_NOT_DELETE');
    const alias=path.join(temp,'redirected-temp');
    fs.mkdirSync(path.join(temp,'real-temp'));
    fs.symlinkSync(path.join(temp,'real-temp'),alias,process.platform==='win32'?'junction':'dir');
    b.tempRoot=alias;
    assert.throws(()=>b._isolatedWindowsUpdaterRuntimeRoot(),/OIG_UPDATER_TEMP_REPARSE_DENIED/);
    assert.equal(fs.existsSync(path.join(temp,'real-temp','OpenInternetGateway-Updater')),false);
  } finally {fs.rmSync(temp,{recursive:true,force:true});}
});

test('updater binary cannot be staged under release asset directory', () => {
  const main=fs.readFileSync(path.join(__dirname,'..','src','main','main.js'),'utf8');
  const backend=fs.readFileSync(path.join(__dirname,'..','src','main','platform-backend.js'),'utf8');
  assert.match(main,/tempRoot: app\.getPath\('temp'\)/);
  assert.match(backend,/this\._isolatedWindowsUpdaterRuntimeRoot\(\)/);
  assert.match(backend,/this\._prepareIsolatedWindowsUpdaterDirectory\(trustedStagingRoot\)/);
  assert.doesNotMatch(backend,/helperRuntime\s*=\s*path\.join\(updateDir,\s*'pwsh-helper'\)/);
  assert.match(backend,/OIG_UPDATER_EXISTING_MARKER_MISMATCH/);
});


test('backend initialization is repeatable without following an installed script junction', async () => {
  // Isolated fixture: the backend receives an explicit test-only root.
  // Neither process environment nor the owner's installed state is changed.
  const temp=fs.mkdtempSync(path.join(os.tmpdir(),'oig-win-reinit-qa-'));
  const root=path.join(temp,'local');
  const packaged=path.join(temp,'resources');
  const scripts=path.join(packaged,'backend','windows','scripts');
  const source=path.join(scripts,'Repeatable-Test.ps1');
  try {
    fs.mkdirSync(scripts,{recursive:true});
    fs.writeFileSync(source,'Write-Output VERSION_ONE');
    const backend=new Backend({
      version:'test',resourcesPath:packaged,appPath:packaged,
      userData:temp,tempRoot:temp,windowsLocalAppDataRoot:root,emit:()=>{}
    });
    backend.platform='win32';
    await backend.initialize();
    const installed=path.join(root,'OpenInternetGateway','scripts');
    const target=path.join(installed,'Repeatable-Test.ps1');
    assert.equal(fs.readFileSync(target,'utf8'),'Write-Output VERSION_ONE');
    fs.writeFileSync(source,'Write-Output VERSION_TWO');
    await backend.initialize();
    assert.equal(fs.readFileSync(target,'utf8'),'Write-Output VERSION_TWO');
    assert.deepEqual(fs.readdirSync(installed).sort(),['Repeatable-Test.ps1'],
      'atomic replacement should not strand a second staged file');

    const parked=path.join(root,'OpenInternetGateway','scripts-parked');
    const outside=path.join(temp,'unrelated-data');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside,'keep'),'KEEP_ORIGINAL');
    fs.renameSync(installed,parked);
    fs.symlinkSync(outside,installed,process.platform==='win32'?'junction':'dir');
    fs.writeFileSync(source,'Write-Output VERSION_THREE');
    await assert.rejects(backend.initialize(),/Linked backend destination directory denied/);
    assert.equal(fs.readFileSync(path.join(outside,'keep'),'utf8'),'KEEP_ORIGINAL');
    assert.equal(fs.existsSync(path.join(outside,'Repeatable-Test.ps1')),false,
      'linked destination must not receive application scripts');
    fs.unlinkSync(installed); // remove only the fixture's link
    fs.renameSync(parked,installed);
  } finally {
    fs.rmSync(temp,{recursive:true,force:true});
  }
});


test('OS-managed ancestor junctions can be canonicalized without trusting directly linked roots', async () => {
  const temp=fs.mkdtempSync(path.join(os.tmpdir(),'oig-win-ancestor-alias-'));
  const actual=path.join(temp,'backing'), alias=path.join(temp,'os-selected-alias');
  fs.mkdirSync(actual);
  try {
    fs.symlinkSync(actual,alias,process.platform==='win32'?'junction':'dir');
    fs.mkdirSync(path.join(actual,'temp'));
    const b=Object.create(Backend.prototype);
    b.platform='win32'; b.tempRoot=path.join(alias,'temp');
    assert.equal(b._isolatedWindowsUpdaterRuntimeRoot(),
      path.join(fs.realpathSync.native(path.join(actual,'temp')),'OpenInternetGateway-Updater'));
    b.tempRoot=alias;
    assert.throws(()=>b._isolatedWindowsUpdaterRuntimeRoot(),/OIG_UPDATER_TEMP_REPARSE_DENIED/);

    const resources=path.join(actual,'resources');
    const scripts=path.join(resources,'backend','windows','scripts');
    fs.mkdirSync(scripts,{recursive:true});
    fs.writeFileSync(path.join(scripts,'Os-Canonical.ps1'),'Write-Output SAFE');
    const hosted=new Backend({version:'test',resourcesPath:path.join(alias,'resources'),
      appPath:path.join(alias,'resources'),userData:actual,tempRoot:path.join(alias,'temp'),
      windowsLocalAppDataRoot:path.join(alias,'local'),emit:()=>{}});
    hosted.platform='win32';
    await hosted.initialize();
    await hosted.initialize();
    assert.equal(fs.readFileSync(path.join(actual,'local','OpenInternetGateway','scripts','Os-Canonical.ps1'),'utf8'),
      'Write-Output SAFE');
  } finally {
    fs.rmSync(temp,{recursive:true,force:true});
  }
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

test('constructor retains the explicit OS-selected updater temporary root', () => {
  const temp=path.resolve(os.tmpdir(),'oig-constructor-only');
  const b=new Backend({tempRoot:temp});
  assert.equal(b.tempRoot,temp);
});
