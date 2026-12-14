const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const Backend = require('../src/main/platform-backend');

test('Windows OpenVPN connector path derives only from native OS Known Folder', () => {
  const b=Object.create(Backend.prototype);
  b.platform='win32';
  const root=path.join(path.sep,'trusted-native-os-programfiles');
  b._nativeWindowsProgramFilesDirectory=()=>root;
  const before=process.env.ProgramFiles;
  try {
    process.env.ProgramFiles=path.join(path.sep,'attacker-controlled-programfiles');
    assert.equal(b._windowsConnectorPath(),
      path.join(root,'OpenVPN Connect','ovpnconnector.exe'));
    process.env.ProgramFiles=path.join(path.sep,'another-untrusted-location');
    assert.equal(b._windowsConnectorPath(),
      path.join(root,'OpenVPN Connect','ovpnconnector.exe'));
  } finally {
    if(before===undefined)delete process.env.ProgramFiles;
    else process.env.ProgramFiles=before;
  }
});

test('missing native Windows Known Folder fails closed before downloading or installing',async()=>{
  const b=Object.create(Backend.prototype);
  b.platform='win32';
  b._nativeWindowsProgramFilesDirectory=()=>'';
  b._downloadHttpsFile=()=>{throw new Error('DID_NOT_FAIL_CLOSED');};
  b._requireWindowsPwsh=()=>{throw new Error('DID_NOT_FAIL_CLOSED');};
  await assert.rejects(b._ensureWindowsConnector(),/Native Windows Program Files Known Folder is unavailable/);
});

test('Known Folder lookup uses SHA-pinned packaged PowerShell, not environment PATH or ProgramFiles',()=>{
  const code=fs.readFileSync(path.join(__dirname,'..','src/main/platform-backend.js'),'utf8');
  const begin=code.indexOf('  _nativeWindowsProgramFilesDirectory() {');
  const end=code.indexOf('  _windowsPrerequisiteStatus()',begin);
  assert.ok(begin>=0 && end>begin);
  const scope=code.slice(begin,end);
  assert.match(scope,/GetFolderPath\(\[System\.Environment\+SpecialFolder\]::ProgramFiles\)/);
  assert.match(scope,/this\._windowsPwshPath\(\)/);
  assert.match(scope,/spawnSync\(pwsh/);
  assert.match(scope,/shell: false/);
  assert.doesNotMatch(scope,/process\.env\.ProgramFiles|process\.env\.SystemDrive/);
  assert.doesNotMatch(scope,/process\.env\.PATH/);
});
