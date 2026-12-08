'use strict';
// Smoke tests: boot the real server, check the homepage and /api/state.
// The ONLY passphrase-like literal in this file is the obviously-fake
// test fixture 'test-only-fixture'. Run via `npm test` (before guard-tests).
// Exits non-zero if any check fails. Prints Ran/Passed/Failed verbatim.

const { spawn } = require('child_process');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const PORT = 3321;
const BASE = 'http://127.0.0.1:' + PORT;
const FIXTURE = 'test-only-fixture';

let ran = 0;
let passed = 0;
let failed = 0;

function check(name, cond, extra) {
  ran += 1;
  if (cond) {
    passed += 1;
    console.log('ok - ' + name);
  } else {
    failed += 1;
    console.log('FAIL - ' + name + (extra !== undefined ? ' :: ' + extra : ''));
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitReady(child, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(BASE + '/');
      if (res.status === 200) return true;
    } catch (e) { /* not up yet */ }
    await sleep(100);
  }
  return false;
}

async function main() {
  const child = spawn('node', ['server.js'], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(PORT), APP_PASSPHRASE: FIXTURE },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d; });
  try {
    check('server becomes ready', await waitReady(child, 15000), stderr.slice(0, 500));

    const home = await fetch(BASE + '/');
    const homeText = await home.text();
    check('homepage 200', home.status === 200, 'status=' + home.status);
    check('homepage title', homeText.includes('<title>AI Hacker Studio</title>'));
    check('homepage serves app.js reference', homeText.includes('<script src="app.js"></script>'));
    check('homepage has Dimension Scan tab', homeText.includes('id="tab-scan"'));
    check('homepage has Dimension Scan panel', homeText.includes('id="panel-scan"'));

    const noHeader = await fetch(BASE + '/api/state');
    check('api state without header is 401', noHeader.status === 401, 'status=' + noHeader.status);

    const stateRes = await fetch(BASE + '/api/state', {
      headers: { 'x-app-passphrase': FIXTURE },
    });
    const stateBody = await stateRes.json().catch(() => ({}));
    check('api state with fixture header is 200', stateRes.status === 200, 'status=' + stateRes.status);
    check('api state returns ok:true', stateBody.ok === true, JSON.stringify(stateBody).slice(0, 200));
    check('api state has progress/journal/reports arrays',
      Array.isArray(stateBody.progress) && Array.isArray(stateBody.journal) && Array.isArray(stateBody.reports));
  } finally {
    child.kill('SIGTERM');
    await Promise.race([
      new Promise((r) => child.once('exit', r)),
      sleep(5000).then(() => { try { child.kill('SIGKILL'); } catch (e) {} }),
    ]);
  }
  console.log('smoke-tests: Ran ' + ran + ', Passed ' + passed + ', Failed ' + failed);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error('smoke-tests crashed:', e);
  process.exit(1);
});
