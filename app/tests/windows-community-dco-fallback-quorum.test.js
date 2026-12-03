'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

test('disposable DCO WFP control requires two consecutive HTTPS passes on same owned route',
  { skip: process.platform !== 'linux' }, () => {
    const result = spawnSync('python3', ['-B',
      path.join(__dirname, 'windows-community-dco-fallback-quorum-smoke.py')], {
      encoding: 'utf8',
      timeout: 8000,
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' }
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
    assert.match(result.stdout, /OIG_DCO_WFP_BOUNDED_CONVERGENCE_OFFLINE_PASS/);
    assert.match(result.stdout, /ROUTE_AND_PROCESS_LOSS_REFUSED/);
  });
