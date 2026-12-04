'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  waitForQaStatusRendered,
  waitForFreshQaPaint,
  STATUS_RENDERED_CHECK
} = require('../src/main/qa-capture-ready');

function fakeContents(states) {
  let index = 0;
  const scripts = [];
  return {
    scripts,
    isDestroyed: () => false,
    executeJavaScript: async script => {
      scripts.push(script);
      const state = states[Math.min(index++, states.length - 1)];
      if (state instanceof Error) throw state;
      return state;
    }
  };
}

test('capture readiness resolves only after the actual renderer-status marker is true', async () => {
  const contents = fakeContents([false, false, true]);
  assert.equal(await waitForQaStatusRendered(contents, { timeoutMs: 1500, pollMs: 1 }), true);
  assert.equal(contents.scripts.length, 3);
  assert.ok(contents.scripts.every(x => x === STATUS_RENDERED_CHECK));
  assert.match(STATUS_RENDERED_CHECK, /oigStatusRendered/);
});

test('capture readiness rejects a missing, falsy or destroyed renderer', async () => {
  for (const value of [undefined, null, false, 0, 'true']) {
    const contents = fakeContents([value]);
    await assert.rejects(waitForQaStatusRendered(contents, { timeoutMs: 10, pollMs: 1 }),
      /did not finish rendering/);
  }
  await assert.rejects(waitForQaStatusRendered({
    isDestroyed: () => true,
    executeJavaScript: () => { throw new Error('must not execute'); }
  }), /destroyed before status rendering/);
});

test('capture readiness fails closed on renderer-script exception or hung renderer', async () => {
  await assert.rejects(waitForQaStatusRendered(fakeContents([new Error('renderer context gone')]),
    { timeoutMs: 100, pollMs: 1 }), /renderer context gone/);
  const neverResolves = {
    isDestroyed: () => false,
    executeJavaScript: () => new Promise(() => {})
  };
  await assert.rejects(waitForQaStatusRendered(neverResolves,
    { timeoutMs: 30, pollMs: 5 }), /did not finish rendering/);
});

test('capture readiness refuses invalid timing configuration before trying a renderer', async () => {
  const contents = fakeContents([true]);
  for (const options of [{ timeoutMs: 0 }, { timeoutMs: -1 }, { timeoutMs: 1.5 },
    { pollMs: 0 }, { pollMs: -10 }, { pollMs: Number.POSITIVE_INFINITY }]) {
    await assert.rejects(waitForQaStatusRendered(contents, options), /positive integers/);
  }
  assert.equal(contents.scripts.length, 0);
});

test('only actual status rendering asserts the DOM marker after all status fields update', () => {
  const root = path.join(__dirname, '..', 'src');
  const renderer = fs.readFileSync(path.join(root, 'renderer', 'app.js'), 'utf8');
  const main = fs.readFileSync(path.join(root, 'main', 'main.js'), 'utf8');
  const statusStart = renderer.indexOf('function renderStatus(s) {');
  const statusEnd = renderer.indexOf('\nfunction markHealth(', statusStart);
  const statusMethod = renderer.slice(statusStart, statusEnd);
  assert.ok(statusStart >= 0 && statusEnd > statusStart);
  assert.match(statusMethod, /document\.documentElement\.dataset\.oigStatusRendered = '1'/);
  assert.ok(statusMethod.indexOf("dataset.oigStatusRendered = '1'") >
    statusMethod.indexOf("setText('factorySource'"));
  assert.match(main, /await waitForQaStatusRendered\(win\.webContents\)/);
  assert.match(main, /backgroundThrottling: process.env.OIG_CAPTURE_ONLY !== '1'/);
  assert.match(main, /offscreen: process.env.OIG_CAPTURE_ONLY === '1'/);
  assert.match(main, /await waitForFreshQaPaint\(win\.webContents\)/);
  assert.match(fs.readFileSync(path.join(root, 'main', 'qa-capture-ready.js'), 'utf8'),
    /webContents\.invalidate\(\)/);
  assert.match(main, /QA DOM still displays the initial connection placeholder/);
  assert.match(main, /if \(process\.env\.OIG_CAPTURE_ONLY === '1'\)/);
  assert.match(main, /fs\.writeFileSync\(process\.env\.OIG_CAPTURE_PATH, image\.toPNG\(\), \{ flag: 'wx' \}\)/);
  assert.match(main, /if \(captureSucceeded\) app\.exit\(0\);\s*else app\.exit\(78\);/);
  assert.match(main, /process\.env\.OIG_CAPTURE_ONLY !== '1'\) createTray\(\)/);
  // A diagnostic string may mention --no-sandbox; passing the flag is forbidden.
  assert.doesNotMatch(main, /app\.commandLine\.appendSwitch\(['"]no-sandbox/);
});

test('native QA offscreen capture takes a fresh paint event after status readiness', async () => {
  const { EventEmitter } = require('node:events');
  const contents = new EventEmitter();
  let starts = 0;
  let invalidates = 0;
  const frame = { isEmpty: () => false, toPNG: () => Buffer.from('fake frame') };
  contents.isOffscreen = () => true;
  contents.isDestroyed = () => false;
  contents.isPainting = () => false;
  contents.startPainting = () => { starts++; };
  contents.invalidate = () => {
    invalidates++;
    setImmediate(() => contents.emit('paint', {}, { x: 0, y: 0 }, frame));
  };
  assert.equal(await waitForFreshQaPaint(contents, { timeoutMs: 200 }), frame);
  assert.equal(starts, 1);
  assert.equal(invalidates, 1);
  assert.equal(contents.listenerCount('paint'), 0);
});

test('native offscreen capture fails closed when paint never arrives', async () => {
  const { EventEmitter } = require('node:events');
  const contents = new EventEmitter();
  contents.isOffscreen = () => true;
  contents.isDestroyed = () => false;
  contents.isPainting = () => true;
  contents.invalidate = () => {};
  await assert.rejects(waitForFreshQaPaint(contents, { timeoutMs: 25 }),
    /did not produce a fresh paint event/);
  assert.equal(contents.listenerCount('paint'), 0);
});

test('native offscreen capture rejects non-offscreen, destroyed, and invalidating failures', async () => {
  const { EventEmitter } = require('node:events');
  const normal = new EventEmitter();
  normal.isOffscreen = () => false;
  normal.isDestroyed = () => false;
  await assert.rejects(waitForFreshQaPaint(normal), /requires a live offscreen renderer/);
  const destroyed = new EventEmitter();
  destroyed.isOffscreen = () => true;
  destroyed.isDestroyed = () => true;
  await assert.rejects(waitForFreshQaPaint(destroyed), /requires a live offscreen renderer/);
  const broken = new EventEmitter();
  broken.isOffscreen = () => true;
  broken.isDestroyed = () => false;
  broken.isPainting = () => true;
  broken.invalidate = () => { throw new Error('invalidation failed'); };
  await assert.rejects(waitForFreshQaPaint(broken), /invalidation failed/);
  assert.equal(broken.listenerCount('paint'), 0);
  await assert.rejects(waitForFreshQaPaint(broken, { timeoutMs: 0 }), /positive integer/);
});
