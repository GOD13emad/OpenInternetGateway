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

test('Tag release requires a verified Windows publisher before uploading the installer', () => {
  const windows = workflow.jobs.windows;
  const steps = windows.steps;
  const built = steps.findIndex(step => step.run === 'npm run dist:win');
  const signer = steps.findIndex(step =>
    step.name === 'Require trusted Windows signer for public release tags');
  const upload = steps.findIndex(step =>
    step.with && step.with.name === 'release-windows');
  assert.ok(built >= 0 && signer > built && upload > signer,
    'signature validation must precede hosted artifact upload');
  assert.equal(steps[signer].if, "startsWith(github.ref, 'refs/tags/v')");
  assert.equal(steps[signer].shell, 'pwsh');
  assert.equal(steps[signer].env.OIG_RELEASE_SIGNER_THUMBPRINT,
    '${{ vars.OIG_RELEASE_SIGNER_THUMBPRINT }}');
  assert.match(steps[signer].run, /OIG_RELEASE_SIGNER_THUMBPRINT_NOT_CONFIGURED/);
  assert.match(steps[signer].run, /verifyReleaseWindowsSignature\.ps1/);
  assert.match(steps[signer].run, /OIG_RELEASE_EXPECTED_ONE_WINDOWS_INSTALLER/);
  assert.match(steps[signer].run, /-ExpectedThumbprint \$env:OIG_RELEASE_SIGNER_THUMBPRINT/);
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
