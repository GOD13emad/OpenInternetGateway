const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {spawnSync} = require('node:child_process');
const yaml = require('js-yaml');

const workflow = yaml.load(fs.readFileSync(
  path.join(__dirname, '../../.github/workflows/release.yml'), 'utf8'));
const signerScript = fs.readFileSync(
  path.join(__dirname, '../tools/verifyReleaseWindowsSignature.ps1'), 'utf8');

test('Windows QA build remains unsigned and separate from tag-only signer secrets', () => {
  const steps = workflow.jobs.windows.steps;
  const qa = steps.findIndex(step => step.name === 'Build unsigned Windows QA installer');
  const authorization = steps.findIndex(step =>
    step.name === 'Require protected and approved release tag before building');
  const tag = steps.findIndex(step => step.name === 'Build signed Windows release installer');
  const verify = steps.findIndex(step =>
    step.name === 'Require trusted Windows signer for public release tags');
  const upload = steps.findIndex(step =>
    step.with && step.with.name === 'release-windows');
  assert.ok(authorization >= 0 && authorization < qa &&
    tag > qa && verify > tag && upload > verify,
    'tag protection and approval must be checked before unsigned/signed build paths');
  assert.equal(steps[authorization].if, "startsWith(github.ref, 'refs/tags/v')");
  assert.equal(steps[authorization].shell, 'pwsh');
  assert.equal(steps[authorization].id, 'release_authorization');
  assert.equal(workflow.jobs.windows.outputs.release_mode, '${{ steps.release_authorization.outputs.mode }}');
  assert.equal(steps[authorization].env.OIG_RELEASE_UNSIGNED_APPROVED_TAG, '${{ vars.OIG_RELEASE_UNSIGNED_APPROVED_TAG }}');
  assert.equal(steps[authorization].env.OIG_RELEASE_REF_PROTECTED,
    '${{ github.ref_protected }}');
  assert.equal(steps[authorization].env.OIG_RELEASE_APPROVED_TAG,
    '${{ vars.OIG_RELEASE_APPROVED_TAG }}');
  assert.equal(steps[authorization].env.WIN_CSC_LINK, undefined);
  assert.match(steps[authorization].run, /OIG_RELEASE_TAG_REF_NOT_PROTECTED/);
  assert.match(steps[authorization].run, /OIG_RELEASE_TAG_NOT_EXACTLY_APPROVED/);
  assert.match(steps[authorization].run, /-cne \$env:GITHUB_REF_NAME/);
  assert.equal(steps[qa].if, "${{ !startsWith(github.ref, 'refs/tags/v') }}");
  assert.equal(steps[qa].run, 'npm run dist:win');
  assert.equal(steps[qa].env, undefined, 'QA build must not access signing keys');
  assert.equal(steps[tag].if, "steps.release_authorization.outputs.mode == 'signed'");
  assert.equal(steps[tag].shell, 'pwsh');
  assert.equal(steps[tag].env.WIN_CSC_LINK,
    '${{ secrets.OIG_WIN_CSC_LINK }}');
  assert.equal(steps[tag].env.WIN_CSC_KEY_PASSWORD,
    '${{ secrets.OIG_WIN_CSC_KEY_PASSWORD }}');
  assert.equal(steps[tag].env.OIG_RELEASE_SIGNER_THUMBPRINT,
    '${{ vars.OIG_RELEASE_SIGNER_THUMBPRINT }}');
  assert.match(steps[tag].run, /OIG_RELEASE_SIGNER_THUMBPRINT_NOT_CONFIGURED/);
  assert.match(steps[tag].run, /OIG_RELEASE_WINDOWS_SIGNING_CREDENTIALS_UNCONFIGURED/);
  assert.match(steps[tag].run, /npm run dist:win -- --config\.forceCodeSigning=true/);
  assert.match(steps[tag].run, /LASTEXITCODE -ne 0/);
  assert.doesNotMatch(steps[tag].run, /Write-Host.*WIN_CSC|echo.*WIN_CSC/);
  assert.equal(steps[verify].if, "steps.release_authorization.outputs.mode == 'signed'");
  assert.equal(steps[verify].shell, 'pwsh');
  assert.equal(steps[verify].env.OIG_RELEASE_SIGNER_THUMBPRINT,
    '${{ vars.OIG_RELEASE_SIGNER_THUMBPRINT }}');
  assert.match(steps[verify].run, /OIG_RELEASE_SIGNER_THUMBPRINT_NOT_CONFIGURED/);
  assert.match(steps[verify].run, /verifyReleaseWindowsSignature\.ps1/);
  assert.match(steps[verify].run, /OIG_RELEASE_EXPECTED_ONE_WINDOWS_INSTALLER/);
  assert.match(steps[verify].run, /OIG_RELEASE_EXPECTED_ONE_WINDOWS_APP_EXE/);
  assert.match(steps[verify].run, /app\/dist\/win-unpacked/);
  assert.match(steps[verify].run, /Open Internet Gateway\.exe/);
  assert.match(steps[verify].run, /-ExpectedThumbprint \$env:OIG_RELEASE_SIGNER_THUMBPRINT/);
  assert.equal((steps[verify].run.match(/verifyReleaseWindowsSignature\.ps1/g) || []).length, 2,
    'both packaged application and NSIS installer require pinned Authenticode validation');
  assert.match(steps[verify].run, /-InstallerPath \$appExecutables\[0\]\.FullName/);
  assert.match(steps[verify].run, /-InstallerPath \$installers\[0\]\.FullName/);
});

test('Native Windows authorization selects unsigned only for an exact explicitly approved protected tag', {
  skip: process.platform === 'win32'
}, (ctx) => {
  const script = workflow.jobs.windows.steps.find(step =>
    step.id === 'release_authorization').run;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'oig-release-policy-'));
  ctx.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  const output = path.join(dir, 'output');
  const cases = [
    ['false','v2.5.20','v2.5.20',null,/OIG_RELEASE_TAG_REF_NOT_PROTECTED/],
    ['','v2.5.20','',null,/OIG_RELEASE_TAG_REF_NOT_PROTECTED/],
    ['true','','v2.5.20',null,/OIG_RELEASE_TAG_NOT_EXACTLY_APPROVED/],
    ['true','v2.5.19','v2.5.20',null,/OIG_RELEASE_TAG_NOT_EXACTLY_APPROVED/],
    ['true','V2.5.20','',null,/OIG_RELEASE_TAG_NOT_EXACTLY_APPROVED/],
    ['true','v2.5.20','v2.5.19',null,/OIG_RELEASE_UNSIGNED_TAG_NOT_EXACTLY_APPROVED/],
    ['true','v2.5.20','V2.5.20',null,/OIG_RELEASE_UNSIGNED_TAG_NOT_EXACTLY_APPROVED/],
    ['true','v2.5.20',' ',null,/OIG_RELEASE_UNSIGNED_TAG_NOT_EXACTLY_APPROVED/],
    ['true','v2.5.20','','signed'],
    ['true','v2.5.20','v2.5.20','unsigned']
  ];
  for (const [protectedRef, approved, unsigned, mode, error] of cases) {
    fs.writeFileSync(output, '');
    const run = spawnSync('pwsh', ['-NoLogo','-NoProfile','-NonInteractive','-Command',script], {
      env: {PATH: process.env.PATH, GITHUB_REF_NAME:'v2.5.20', GITHUB_OUTPUT:output,
        OIG_RELEASE_REF_PROTECTED:protectedRef, OIG_RELEASE_APPROVED_TAG:approved,
        OIG_RELEASE_UNSIGNED_APPROVED_TAG:unsigned}, encoding:'utf8', timeout:5000
    });
    if (run.error && run.error.code === 'ENOENT') { ctx.skip('pwsh unavailable'); return; }
    assert.equal(run.error, undefined);
    assert.equal(run.status === 0, Boolean(mode));
    if (mode) assert.equal(fs.readFileSync(output,'utf8').trim(), 'mode=' + mode);
    else { assert.match(run.stdout + run.stderr,error); assert.equal(fs.readFileSync(output,'utf8'),''); }
  }
});

test('Native signing preflight rejects missing credentials and wrong publisher pin before building', {
  skip: process.platform === 'win32'
}, () => {
  const signed = workflow.jobs.windows.steps.find(step =>
    step.name === 'Build signed Windows release installer');
  const pin = 'A'.repeat(40);
  const cases = [
    {link: '', password: '', pin, expected: /OIG_RELEASE_WINDOWS_SIGNING_CREDENTIALS_UNCONFIGURED/},
    {link: 'dummy', password: '', pin, expected: /OIG_RELEASE_WINDOWS_SIGNING_CREDENTIALS_UNCONFIGURED/},
    {link: '', password: 'dummy', pin, expected: /OIG_RELEASE_WINDOWS_SIGNING_CREDENTIALS_UNCONFIGURED/},
    {link: 'dummy', password: 'dummy', pin: '', expected: /OIG_RELEASE_SIGNER_THUMBPRINT_NOT_CONFIGURED/},
    {link: 'dummy', password: 'dummy', pin: 'invalid',
      expected: /OIG_RELEASE_SIGNER_THUMBPRINT_NOT_CONFIGURED/}
  ];
  for (const sample of cases) {
    const run = spawnSync('pwsh', ['-NoLogo', '-NoProfile', '-NonInteractive',
      '-Command', signed.run], {
      env: {
        PATH: process.env.PATH,
        WIN_CSC_LINK: sample.link,
        WIN_CSC_KEY_PASSWORD: sample.password,
        OIG_RELEASE_SIGNER_THUMBPRINT: sample.pin
      },
      encoding: 'utf8',
      timeout: 5000
    });
    if (run.error && run.error.code === 'ENOENT') return;
    assert.equal(run.error, undefined);
    assert.notEqual(run.status, 0, 'unconfigured release must reject before any build');
    assert.match(run.stderr + run.stdout, sample.expected);
  }
});

test('Publish job requires exact approved tag and successful Windows verification', () => {
  const job = workflow.jobs.publish;
  assert.equal(job.if, "startsWith(github.ref, 'refs/tags/v')");
  assert.ok(job.needs.includes('windows'));
  assert.ok(job.needs.includes('test'));
  assert.ok(job.needs.includes('linux'));
  const approval = job.steps[0];
  assert.equal(approval.name, 'Require authorization for this exact release tag');
  assert.equal(approval.env.OIG_RELEASE_APPROVED_TAG, '${{ vars.OIG_RELEASE_APPROVED_TAG }}');
  assert.equal(approval.env.OIG_RELEASE_REF_PROTECTED, '${{ github.ref_protected }}');
  assert.match(approval.run, /OIG_RELEASE_REF_PROTECTED/);
  assert.match(approval.run, /OIG_RELEASE_APPROVED_TAG/);
  assert.match(approval.run, /GITHUB_REF_NAME/);
  assert.equal(approval.env.OIG_RELEASE_UNSIGNED_APPROVED_TAG, '${{ vars.OIG_RELEASE_UNSIGNED_APPROVED_TAG }}');
  assert.equal(approval.env.OIG_RELEASE_WINDOWS_MODE, '${{ needs.windows.outputs.release_mode }}');
  const publisher = job.steps.findIndex(step =>
    step.name === 'Create GitHub Release');
  assert.ok(publisher > 0);
});

test('Tag-specific approval actually rejects missing and wrong-tag authorization', {
  skip: process.platform === 'win32'
}, () => {
  const approval = workflow.jobs.publish.steps[0].run;
  for (const [approved, protectedRef, unsigned, mode, shouldPass] of [
    ['', 'true','v2.5.20','unsigned',false], ['v2.5.19','true','','signed',false],
    ['v2.5.20','false','v2.5.20','unsigned',false],
    ['v2.5.20','true','','signed',true],
    ['v2.5.20','true','v2.5.20','unsigned',true],
    ['v2.5.20','true','','unsigned',false],
    ['v2.5.20','true','v2.5.20','signed',false],
    ['v2.5.20','true','V2.5.20','unsigned',false],
    ['v2.5.20','true','v2.5.19','unsigned',false],
    ['v2.5.20','true','','',false]
  ]) {
    const run = spawnSync('bash', ['-e', '-c', approval], {
      env: {PATH:process.env.PATH,GITHUB_REF_NAME:'v2.5.20',
        OIG_RELEASE_REF_PROTECTED:protectedRef,OIG_RELEASE_APPROVED_TAG:approved,
        OIG_RELEASE_UNSIGNED_APPROVED_TAG:unsigned,OIG_RELEASE_WINDOWS_MODE:mode},
      encoding:'utf8',timeout:5000
    });
    assert.equal(run.error,undefined);
    assert.equal(run.status === 0,shouldPass,
      'unexpected release authorization result for ' + JSON.stringify([approved,protectedRef,unsigned,mode]));
  }
});

test('Windows native verifier explicitly enforces trust, embedded signature and signer pin', () => {
  const guards = [
    /Get-AuthenticodeSignature\s+-LiteralPath/,
    /Status\s+-ne\s+'Valid'/,
    /SignatureType\s+-ne\s+'Authenticode'/,
    /SignerCertificate/,
    /Thumbprint\.ToUpperInvariant\(\)/,
    /1\.3\.6\.1\.5\.5\.7\.3\.3/,
    /OIG_RELEASE_SIGNATURE_UNTRUSTED_OR_MISSING/,
    /OIG_RELEASE_SIGNER_THUMBPRINT_MISMATCH/,
    /OIG_RELEASE_SIGNER_MISSING_CODE_SIGNING_EKU/,
    /Get-FileHash\s+-LiteralPath/,
    /OIG_RELEASE_INSTALLER_CHANGED_DURING_SIGNATURE_VALIDATION/
  ];
  for (const guard of guards) {
    assert.match(signerScript, guard);
  }
  assert.doesNotMatch(signerScript, /--no-sandbox|Set-AuthenticodeSignature|Import-Certificate/);
});


test('Explicit unsigned release builds without secrets and verifies actual unsigned app and installer before upload', () => {
  const steps = workflow.jobs.windows.steps;
  const build = steps.findIndex(s => s.name === 'Build explicitly approved unsigned Windows release installer');
  const verify = steps.findIndex(s => s.name === 'Verify explicitly approved unsigned Windows release files');
  const upload = steps.findIndex(s => s.with && s.with.name === 'release-windows');
  assert.ok(build >= 0 && verify > build && upload > verify);
  for (const i of [build,verify]) {
    assert.equal(steps[i].if,"steps.release_authorization.outputs.mode == 'unsigned'");
    assert.doesNotMatch(JSON.stringify(steps[i]),/secrets\./);
  }
  assert.equal(steps[build].env.CSC_IDENTITY_AUTO_DISCOVERY,'false');
  assert.match(steps[build].run,/npm run dist:win/);
  assert.match(steps[verify].run,/Get-AuthenticodeSignature/);
  assert.match(steps[verify].run,/-cne 'NotSigned'/);
  assert.match(steps[verify].run,/\$appExecutables\[0\]/);
  assert.match(steps[verify].run,/\$installers\[0\]/);
  assert.match(steps[verify].run,/ReparsePoint/);
  const publisher = workflow.jobs.publish.steps.find(s => s.name === 'Create GitHub Release');
  assert.match(publisher.run,/unsigned/i);
  assert.match(publisher.run,/SmartScreen/);
  assert.match(publisher.run,/SHA256SUMS\.txt/);
  assert.match(publisher.run,/--verify-tag/);
  assert.match(publisher.run,/--generate-notes/);
  assert.ok(workflow.jobs.publish.steps.some(s => s.name === 'Generate checksums' && /sha256sum/.test(s.run)));
});


test('Unsigned executable verification rejects unexpected signing status and missing or extra files', {
  skip: process.platform === 'win32'
}, (ctx) => {
  const script = workflow.jobs.windows.steps.find(s =>
    s.name === 'Verify explicitly approved unsigned Windows release files').run;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'oig-unsigned-verification-'));
  ctx.after(() => fs.rmSync(dir, {recursive:true,force:true}));
  const dist = path.join(dir,'app','dist');
  fs.mkdirSync(path.join(dist,'win-unpacked'),{recursive:true});
  const installer = path.join(dist,'OpenInternetGateway-Setup-2.5.20.exe');
  const app = path.join(dist,'win-unpacked','Open Internet Gateway.exe');
  fs.writeFileSync(installer,'inert installer fixture');
  fs.writeFileSync(app,'inert app fixture');
  const mocked = [
    "function Get-AuthenticodeSignature { param([string] $LiteralPath)",
    "if ($env:OIG_FIXTURE_MUTATE -eq 'true') { Add-Content -LiteralPath $LiteralPath 'mutation' }",
    "[pscustomobject] @{ Status = $env:OIG_FIXTURE_STATUS }",
    "}", "$ErrorActionPreference = 'Stop'", script
  ].join('\n');
  const cases = [
    ['NotSigned','false',true,null],
    ['Valid','false',false,/OIG_RELEASE_UNSIGNED_EXPECTED_NOT_SIGNED/],
    ['UnknownError','false',false,/OIG_RELEASE_UNSIGNED_EXPECTED_NOT_SIGNED/],
    ['NotSigned','true',false,/OIG_RELEASE_UNSIGNED_FILE_CHANGED/]
  ];
  const run = (status,mutate) => spawnSync('pwsh',['-NoLogo','-NoProfile','-NonInteractive','-Command',mocked],{
    cwd:dir,env:{PATH:process.env.PATH,OIG_FIXTURE_STATUS:status,OIG_FIXTURE_MUTATE:mutate},
    encoding:'utf8',timeout:5000
  });
  for (const [status,mutate,success,error] of cases) {
    const result = run(status,mutate);
    if (result.error && result.error.code === 'ENOENT') { ctx.skip('pwsh unavailable');return; }
    assert.equal(result.error,undefined);
    assert.equal(result.status===0,success);
    if (success) assert.equal((result.stdout.match(/OIG_WINDOWS_RELEASE_UNSIGNED_SHA256=/g)||[]).length,2);
    else assert.match(result.stdout+result.stderr,error);
  }
  fs.writeFileSync(path.join(dist,'OpenInternetGateway-Setup-extra.exe'),'extra');
  assert.match(run('NotSigned','false').stderr,/OIG_RELEASE_EXPECTED_ONE_WINDOWS_INSTALLER/);
  fs.rmSync(path.join(dist,'OpenInternetGateway-Setup-extra.exe'));
  fs.rmSync(app);
  assert.match(run('NotSigned','false').stderr,/OIG_RELEASE_EXPECTED_ONE_WINDOWS_APP_EXE/);
});

test('Release command adds an unsigned disclosure only in unsigned mode, with no external invocation', {
  skip: process.platform === 'win32'
}, () => {
  const publisher = workflow.jobs.publish.steps.find(s=>s.name==='Create GitHub Release');
  assert.equal(publisher.env.OIG_RELEASE_WINDOWS_MODE,'${{ needs.windows.outputs.release_mode }}');
  const mock = 'gh() { printf "%s\\n" "$@"; }\n' + publisher.run;
  for (const mode of ['signed','unsigned']) {
    const result = spawnSync('bash',['-e','-c',mock],{
      env:{PATH:process.env.PATH,OIG_RELEASE_WINDOWS_MODE:mode,GITHUB_REF_NAME:'v2.5.20',
        GITHUB_REPOSITORY:'fixture/repo'},encoding:'utf8',timeout:5000
    });
    assert.equal(result.error,undefined);
    assert.equal(result.status,0);
    const args = result.stdout.trim().split('\n');
    assert.ok(args.includes('--verify-tag'));
    assert.ok(args.includes('--generate-notes'));
    assert.equal(args.includes('--notes'),mode==='unsigned');
    if (mode==='unsigned') assert.match(args[args.indexOf('--notes')+1],/SmartScreen.*SHA256SUMS\.txt.*Do not disable system security controls/);
  }
});
