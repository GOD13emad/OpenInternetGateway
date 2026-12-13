const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {spawnSync} = require('node:child_process');

test('Linux config factory admits only the canonical package-owned common directories', {
  skip: process.platform !== 'linux' && 'This Python backend requires Linux fcntl'
}, () => {
  const source = path.resolve(__dirname, '..', 'backend', 'linux');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'oig-owned-common-'));
  const env = {...process.env, OIG_FACTORY_OFFLINE: '1'};
  try {
    for (const layout of ['source', 'installed']) {
      const base = path.join(tmp, layout);
      const linux = path.join(base, 'backend', 'linux');
      const common = layout === 'source'
        ? path.join(base, 'common') : path.join(base, 'backend', 'common');
      const outside = path.join(base, 'outside');
      fs.mkdirSync(linux, {recursive: true});
      fs.mkdirSync(common, {recursive: true});
      fs.mkdirSync(outside, {recursive: true});
      for (const file of ['config_factory.py', 'refresh_cache.py']) {
        fs.copyFileSync(path.join(source, file), path.join(linux, file));
      }
      const factory = path.join(linux, 'config_factory.py');
      const wrapper = path.join(linux, 'refresh_cache.py');
      const run = (script, args) => spawnSync('python3', [script, ...args], {
        cwd: base, env, encoding: 'utf8', timeout: 10000
      });
      const valid = run(factory, ['status', '--common', common]);
      assert.equal(valid.status, 0, valid.stderr || valid.stdout);
      assert.equal(JSON.parse(valid.stdout).healthy, false);
      assert.equal(fs.existsSync(path.join(common, 'runtime', 'config-factory', 'status.json')), true);
      for (const bad of [outside, path.join(base, 'common-other'), common + '/../outside']) {
        const res = run(factory, ['status', '--common', bad]);
        assert.notEqual(res.status, 0);
        assert.match(res.stderr, /OIG_COMMON_(PATH_UNTRUSTED|OUTSIDE_PACKAGE_ROOT)/);
      }
      const alias = path.join(base, 'alias-to-owned-common');
      fs.symlinkSync(common, alias, 'dir');
      const aliasDenied = run(factory, ['status', '--common', alias]);
      assert.notEqual(aliasDenied.status, 0);
      assert.match(aliasDenied.stderr, /OIG_COMMON_OUTSIDE_PACKAGE_ROOT/);
      fs.unlinkSync(alias);
      const before = fs.readdirSync(outside);
      const denied = run(wrapper, [outside]);
      assert.notEqual(denied.status, 0);
      assert.match(denied.stderr, /OIG_COMMON_OUTSIDE_PACKAGE_ROOT/);
      assert.deepEqual(fs.readdirSync(outside), before);
      const ownedBackup = common + '.safe';
      fs.renameSync(common, ownedBackup);
      fs.symlinkSync(outside, common, 'dir');
      const linked = run(factory, ['status', '--common', common]);
      assert.notEqual(linked.status, 0);
      assert.match(linked.stderr, /OIG_COMMON_OUTSIDE_PACKAGE_ROOT/);
      assert.deepEqual(fs.readdirSync(outside), before);
      fs.unlinkSync(common);
      fs.renameSync(ownedBackup, common);
    }
  } finally {
    fs.rmSync(tmp, {recursive: true, force: true});
  }
});
