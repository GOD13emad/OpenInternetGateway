const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {ownedCaptureLocation, trustedCapturePath, writeOwnedCapturePng} = require('../src/main/capture-path');

test('Windows capture-only destination comes from native user profile, not environment', () => {
  const options = {platform:'win32',home:'C:\\Users\\OigFixture'};
  const trusted = 'C:\\Users\\OigFixture\\AppData\\Local\\OpenInternetGateway\\Captures\\dashboard.png';
  assert.equal(ownedCaptureLocation(options).file,trusted);
  assert.equal(trustedCapturePath(trusted,options),trusted);
  assert.equal(trustedCapturePath(trusted.toLowerCase(),options),trusted);
  for(const rejected of [
    'C:\\Users\\OigFixture\\Desktop\\dashboard.png',
    'C:\\Users\\OigFixture\\AppData\\Local\\OpenInternetGateway\\Captures\\..\\dashboard.png',
    '\\\\attacker.example\\share\\dashboard.png',
    'C:\\Users\\OigFixture\\AppData\\Local\\OpenInternetGateway\\Captures\\dashboard.png.bat',
    '--output=file', ''
  ]) assert.throws(()=>trustedCapturePath(rejected,options),/OIG_CAPTURE_PATH/);
});

test('capture-only writes once, never overwrites and never follows a linked capture ancestor', () => {
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'oig-capture-boundary-'));
  const outside=fs.mkdtempSync(path.join(os.tmpdir(),'oig-capture-external-'));
  try {
    const platform=process.platform === 'win32' ? 'win32' : 'linux';
    const options={platform,home:tmp};
    const file=ownedCaptureLocation(options).file;
    const bytes=Buffer.from([137,80,78,71,13,10,26,10,0,0,0,0]);
    const wrong=path.join(tmp,'other.png');
    assert.throws(()=>writeOwnedCapturePng(wrong,bytes,options),/OIG_CAPTURE_PATH/);
    assert.equal(fs.existsSync(path.join(tmp,platform==='win32'?'AppData':'.local')),false);
    assert.equal(writeOwnedCapturePng(file,bytes,options),file);
    assert.deepEqual(fs.readFileSync(file),bytes);
    assert.throws(()=>writeOwnedCapturePng(file,Buffer.from('OVERWRITE'),options),/EEXIST/);
    assert.deepEqual(fs.readFileSync(file),bytes);
    const other=fs.mkdtempSync(path.join(os.tmpdir(),'oig-capture-link-'));
    try{
      const linkedOptions={platform,home:other};
      const link=path.join(other,platform==='win32'?'AppData':'.local');
      let linkCreated=true;
      try { fs.symlinkSync(outside,link,'dir'); }
      catch(error) {
        if (platform==='win32' && ['EPERM','EACCES'].includes(error.code)) linkCreated=false;
        else throw error;
      }
      if(linkCreated) {
        assert.throws(()=>writeOwnedCapturePng(ownedCaptureLocation(linkedOptions).file,bytes,linkedOptions),
          /not an ordinary unlinked directory/);
        assert.equal(fs.readdirSync(outside).length,0);
      }
    } finally {fs.rmSync(other,{recursive:true,force:true});}
  } finally {
    fs.rmSync(tmp,{recursive:true,force:true});
    fs.rmSync(outside,{recursive:true,force:true});
  }
});

test('hosted installer capture remains gated to OIG_CAPTURE_ONLY with native profile path', () => {
  const workflow=fs.readFileSync(path.resolve(__dirname,'../../.github/workflows/build.yml'),'utf8');
  const main=fs.readFileSync(path.resolve(__dirname,'../src/main/main.js'),'utf8');
  assert.match(workflow,/GetFolderPath\(\[Environment\+SpecialFolder\]::UserProfile\)/);
  assert.match(workflow,/OpenInternetGateway\\Captures/);
  assert.match(workflow,/APPDATA'\] = Join-Path \$chromiumRoot 'Roaming'/);
  assert.match(main,/if \(process\.env\.OIG_CAPTURE_ONLY === '1' && process\.env\.OIG_CAPTURE_PATH/);
  assert.match(main,/writeOwnedCapturePng\(process\.env\.OIG_CAPTURE_PATH, image\.toPNG\(\)\)/);
  assert.doesNotMatch(main,/fs\.writeFileSync\(process\.env\.OIG_CAPTURE_PATH/);
});
