const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

test('Linux sandbox helper admits only the caller executable root and safe root-owned helper', {
  skip: process.platform !== 'linux' && 'Linux proc and Python security fixture'
}, () => {
  const source = path.resolve(__dirname, '..', 'backend', 'linux', 'harden_sandbox.py');
  const sourceText = require('node:fs').readFileSync(source,'utf8');
  assert.match(sourceText,/result\[\"helper\"\] = \"verified-root-owned\"/);
  assert.doesNotMatch(sourceText,/result\[\"helper\"\] = helper/);
  const script = String.raw`
import importlib.util, json, os, stat, sys
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('oig_sandbox_security',sys.argv[1])
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
parent='/home/user/OIG-runtime/open-internet-gateway'
runtime='/home/user/OIG-runtime'
assert m.trusted_runtime_from_parent(runtime,parent)==runtime
for raw in ['/tmp/other','',runtime+'/../bad',runtime+'/sub',runtime+'/',runtime+'\\0evil','relative']:
    assert m.trusted_runtime_from_parent(raw,parent)=='', raw
assert m.trusted_runtime_from_parent(runtime,parent+' (deleted)')==''
assert m.trusted_runtime_from_parent(runtime, '/home/user/other/Electron')==''
valid='/opt/open-internet-gateway/chrome-sandbox'
for unsafe in ['/tmp/outside/chrome-sandbox','relative','/usr/../tmp/evil','/etc/cron.d/danger','/opt/not\x00valid','/opt/vendor/chrome-sandbox']:
    assert m.admitted_root_helper_path(unsafe)=='', unsafe
assert m.admitted_root_helper_path(valid)==valid
assert m.admitted_root_helper_path('/usr/local/lib/chromium/chrome-sandbox')=='/usr/local/lib/chromium/chrome-sandbox'

class FakeStat:
    def __init__(self,mode,uid=0,gid=0):
        self.st_mode=mode;self.st_uid=uid;self.st_gid=gid

def fake_stat(path):
    if path==valid: return FakeStat(stat.S_IFREG|0o4755)
    return FakeStat(stat.S_IFDIR|0o755)

with patch.object(m.os,'lstat',side_effect=fake_stat):
    with patch.object(m,'sha256_file',return_value='good'):
        assert m.verified_root_owned_helper(valid,'good')==valid
        assert m.verified_root_owned_helper(valid,'wrong')==''
    def writable(path):
        if path=='/opt/open-internet-gateway': return FakeStat(stat.S_IFDIR|0o777)
        return fake_stat(path)
    with patch.object(m.os,'lstat',side_effect=writable):
        with patch.object(m,'sha256_file',return_value='good'):
            assert m.verified_root_owned_helper(valid,'good')==''
    def linked(path):
        if path==valid: return FakeStat(stat.S_IFLNK|0o777)
        return fake_stat(path)
    with patch.object(m.os,'lstat',side_effect=linked):
        with patch.object(m,'sha256_file',return_value='good'):
            assert m.verified_root_owned_helper(valid,'good')==''
    with patch.object(m.os,'lstat',side_effect=lambda _: (_ for _ in ()).throw(AssertionError('untrusted path probed'))):
        assert m.verified_root_owned_helper('/tmp/untrusted','good')==''
print(json.dumps({'ok':True,'scope':'pure security fixture','privileges_changed':False}))
`;
  const r = spawnSync('python3', ['-c', script, source], {encoding:'utf8', timeout:10000});
  assert.equal(r.status,0,r.stderr||r.stdout);
  assert.deepEqual(JSON.parse(r.stdout),{ok:true,scope:'pure security fixture',privileges_changed:false});
});

test('Linux sandbox helper native proc parent executable matches Node process.execPath', {
  skip: process.platform !== 'linux' && 'Linux native proc parent'
}, () => {
  const source = path.resolve(__dirname, '..', 'backend', 'linux', 'harden_sandbox.py');
  const expected = path.dirname(process.execPath);
  const script = String.raw`
import importlib.util, json, os, sys
spec=importlib.util.spec_from_file_location('oig_sandbox_native',sys.argv[1])
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
assert m.trusted_runtime_from_parent(sys.argv[2])==sys.argv[2]
assert m.trusted_runtime_from_parent('/tmp/foreign')==''
print(json.dumps({'nativeParentBound':True}))
`;
  const r = spawnSync('python3', ['-c', script, source, expected], {encoding:'utf8', timeout:10000});
  assert.equal(r.status,0,r.stderr||r.stdout);
  assert.deepEqual(JSON.parse(r.stdout),{nativeParentBound:true});
});

test('Linux sandbox derives runtime solely from the OS parent without a user CLI root', {
  skip: process.platform !== 'linux' && 'Linux proc runtime path fixture'
}, () => {
  const fs = require('node:fs');
  const source = path.resolve(__dirname, '..', 'backend', 'linux', 'harden_sandbox.py');
  const backend = fs.readFileSync(path.resolve(__dirname, '..', 'src/main/platform-backend.js'),'utf8');
  assert.match(backend, /run\('python3', \[helperScript\]/);
  assert.doesNotMatch(backend, /\[helperScript, runtimeRoot\]/);
  const nativeChild = String.raw`
import importlib.util, json, os, sys
spec=importlib.util.spec_from_file_location('oig_no_user_root',sys.argv[1])
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
assert m.trusted_runtime_from_parent()==sys.argv[2]
print(json.dumps({'nativeParentPathAccepted':True}))
`;
  const result=spawnSync('python3',['-c',nativeChild,source,path.dirname(process.execPath)],{
    encoding:'utf8',timeout:10000
  });
  assert.equal(result.status,0,result.stderr||result.stdout);
  assert.deepEqual(JSON.parse(result.stdout),{nativeParentPathAccepted:true});
  // No CLI filesystem input is required; invoking as a developer in
  // a non-AppImage Node directory must not write a packaged runtime.
  const cli=spawnSync('python3',[source],{encoding:'utf8',timeout:10000});
  assert.equal(cli.status,0,cli.stderr||cli.stdout);
  const data=JSON.parse(cli.stdout);
  assert.equal(data.supported,false);
  assert.equal(data.changed,false);
  assert.equal(data.hardened,false);
});

test('Linux sandbox helper fails closed on a direct external CLI path', {
  skip: process.platform !== 'linux' && 'Linux proc and Python security fixture'
}, () => {
  const source = path.resolve(__dirname, '..', 'backend', 'linux', 'harden_sandbox.py');
  const r = spawnSync('python3', [source, '/tmp/oig-external-unauthorized'], {
    encoding:'utf8',timeout:10000,env:{...process.env,OIG_CHROME_SANDBOX:'/tmp/forged-root-helper'}
  });
  assert.equal(r.status,0,r.stderr||r.stdout);
  const result=JSON.parse(r.stdout);
  assert.equal(result.supported,false);
  assert.equal(result.hardened,false);
  assert.equal(result.changed,false);
  assert.match(result.reason,/Untrusted or absent parent runtime identity/);
});
