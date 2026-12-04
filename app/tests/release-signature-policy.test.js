const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const yaml = require('js-yaml');

const workflow = yaml.load(fs.readFileSync(
  path.join(__dirname, '../../.github/workflows/release.yml'), 'utf8'));
const signerScript = fs.readFileSync(
  path.join(__dirname, '../tools/verifyReleaseWindowsSignature.ps1'), 'utf8');

test('Windows QA build remains unsigned and separate from tag-only signer secrets', () => {
  const steps = workflow.jobs.windows.steps;
  const qa = steps.findIndex(step => step.name === 'Build unsigned Windows QA installer');
  const tag = steps.findIndex(step => step.name === 'Build signed Windows release installer');
  const verify = steps.findIndex(step =>
    step.name === 'Require trusted Windows signer for public release tags');
  const upload = steps.findIndex(step =>
    step.with && step.with.name === 'release-windows');
  assert.ok(qa >= 0 && tag > qa && verify > tag && upload > verify,
    'build, signer verification and upload must be in safe order');
  assert.equal(steps[qa].if, "${{ !startsWith(github.ref, 'refs/tags/v') }}");
  assert.equal(steps[qa].run, 'npm run dist:win');
  assert.equal(steps[qa].env, undefined, 'QA build must not access signing keys');
  assert.equal(steps[tag].if, "startsWith(github.ref, 'refs/tags/v')");
  assert.equal(steps[tag].shell, 'pwsh');
  assert.equal(steps[tag].env.WIN_CSC_LINK,
    '${{ secrets.OIG_WIN_CSC_LINK }}');
  assert.equal(steps[tag].env.WIN_CSC_KEY_PASSWORD,
    '${{ secrets.OIG_WIN_CSC_KEY_PASSWORD }}');
  assert.equal(steps[tag].env.OIG_RELEASE_SIGNER_THUMBPRINT,
    '${{ vars.OIG_RELEASE_SIGNER_THUMBPRINT }}');
  assert.match(steps[tag].run, /OIG_RELEASE_SIGNER_THUMBPRINT_NOT_CONFIGURED/);
  assert.match(steps[tag].run, /OIG_RELEASE_WINDOWS_SIGNING_CREDENTIALS_UNCONFIGURED/);
  assert.match(steps[tag].run, /npm run dist:win/);
  assert.match(steps[tag].run, /LASTEXITCODE -ne 0/);
  assert.doesNotMatch(steps[tag].run, /Write-Host.*WIN_CSC|echo.*WIN_CSC/);
  assert.equal(steps[verify].if, "startsWith(github.ref, 'refs/tags/v')");
  assert.equal(steps[verify].shell, 'pwsh');
  assert.equal(steps[verify].env.OIG_RELEASE_SIGNER_THUMBPRINT,
    '${{ vars.OIG_RELEASE_SIGNER_THUMBPRINT }}');
  assert.match(steps[verify].run, /OIG_RELEASE_SIGNER_THUMBPRINT_NOT_CONFIGURED/);
  assert.match(steps[verify].run, /verifyReleaseWindowsSignature\.ps1/);
  assert.match(steps[verify].run, /OIG_RELEASE_EXPECTED_ONE_WINDOWS_INSTALLER/);
  assert.match(steps[verify].run, /-ExpectedThumbprint \$env:OIG_RELEASE_SIGNER_THUMBPRINT/);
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
  assert.match(approval.run, /OIG_RELEASE_APPROVED_TAG/);
  assert.match(approval.run, /GITHUB_REF_NAME/);
  const publisher = job.steps.findIndex(step =>
    step.name === 'Create GitHub Release');
  assert.ok(publisher > 0);
});

test('Tag-specific approval actually rejects missing and wrong-tag authorization', {
  skip: process.platform === 'win32'
}, () => {
  const approval = workflow.jobs.publish.steps[0].run;
  for (const [approved, shouldPass] of [
    ['', false], ['v2.5.19', false], ['v2.5.20', true]
  ]) {
    const run = spawnSync('bash', ['-e', '-c', approval], {
      env: {
        PATH: process.env.PATH,
        GITHUB_REF_NAME: 'v2.5.20',
        OIG_RELEASE_APPROVED_TAG: approved
      },
      encoding: 'utf8',
      timeout: 5000
    });
    assert.equal(run.error, undefined);
    assert.equal(run.status === 0, shouldPass,
      'unexpected release authorization result for ' + JSON.stringify(approved));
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
