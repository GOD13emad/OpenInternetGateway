const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

test('Linux real-kernel netns smoke refuses owner-host execution without native isolation',
  { skip: process.platform !== 'linux' }, () => {
    const result = spawnSync(
      'python3', ['-B', '-I',
        path.join(__dirname, 'local-linux-nft-kernel-netns-smoke.py'),
        '--disposable-root-netns'],
      { encoding: 'utf8', timeout: 8000,
        env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' } }
    );
    assert.notEqual(result.status, 0, result.stderr || result.stdout);
    const prefix = 'OIG_NATIVE_ISOLATED_NETNS_KERNEL_RECEIPT=';
    const line = result.stdout.split('\n').find((part) => part.startsWith(prefix));
    assert.ok(line, result.stderr || result.stdout);
    const receipt = JSON.parse(line.slice(prefix.length));
    assert.equal(receipt.schema, 'oig-isolated-netns-kernel-v1');
    assert.equal(receipt.pass, false);
    assert.equal(receipt.isolatedNetnsVerified, false);
    assert.equal(receipt.ownerHostFirewallChanged, false);
    assert.equal(receipt.ownerHostVpnChanged, false);
    assert.equal(receipt.productionKillSwitchVerified, false);
    assert.match(receipt.failureDetail, /REFUSED: native OS-approved isolated namespace required|REFUSED: host network namespace|REFUSED: nonempty network namespace/);
  });

// The native isolated kernel smoke needs its real positive CI path as well
// as the negative owner-host guard above. Do not remove the namespace check.
test('hosted native kernel gate uses a bounded new network namespace and uploads evidence', () => {
  const workflow = require('node:fs').readFileSync(
    path.resolve(__dirname, '../../.github/workflows/hosted-linux-native-networkmanager.yml'), 'utf8');
  const step = workflow.match(/- name: Real isolated kernel dual-stack and forwarding lockdown\n[\s\S]*?(?=\n      - name:)/);
  assert.ok(step, 'positive native kernel execution missing');
  const text = step[0];
  const command = 'sudo -n /usr/bin/timeout --kill-after=10s 120s /usr/bin/unshare --net /usr/bin/python3 -B -I';
  const index = text.indexOf(command);
  assert.ok(index > 0, 'bounded, OS-created isolated netns required');
  const guard = text.slice(0, index);
  for (const token of ['RUNNER_ENVIRONMENT', 'github-hosted', 'GITHUB_ACTIONS', 'GOD13emad/OpenInternetGateway', 'github.event.pull_request.head.sha']) assert.ok(guard.includes(token), token);
  assert.match(text, /local-linux-nft-kernel-netns-smoke\.py --disposable-root-netns/);
  assert.match(text, /isolatedNetnsVerified/);
  assert.match(text, /productionKillSwitchVerified/);
  assert.match(workflow, /oig-hosted-native-netns\.json/);
});
