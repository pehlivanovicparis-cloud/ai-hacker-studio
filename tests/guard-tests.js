'use strict';
// Guard tests for the 2026-11-24 hardening: passphrase gate, write rate
// limit, body cap, security headers, client helper (vm harness over the
// REAL public/app.js), static helper assertions, and a no-secret sweep.
// The ONLY passphrase-like literal in this file is the obviously-fake
// test fixture 'test-only-fixture'. Run via `npm test` (after smoke-tests).
// Exits non-zero if any check fails. Prints Ran/Passed/Failed verbatim.
//
// NOTE: the write tests mutate data/data.json (expected — the server saves
// state). The harness restores data.json byte-identical afterwards; these
// tests never commit or push anything.

const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.resolve(__dirname, '..');
const PORT = 3321;
const UNSET_PORT = 3322;
const BASE = 'http://127.0.0.1:' + PORT;
const UNSET_BASE = 'http://127.0.0.1:' + UNSET_PORT;
const FIXTURE = 'test-only-fixture';
const HEADERS = { 'x-app-passphrase': FIXTURE };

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
    console.log('FAIL - ' + name + (extra !== undefined ? ' :: ' + String(extra).slice(0, 300) : ''));
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitReady(base, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(base + '/');
      if (res.status === 200) return true;
    } catch (e) { /* not up yet */ }
    await sleep(100);
  }
  return false;
}

function startServer(port, withPassphrase) {
  const env = { ...process.env, PORT: String(port) };
  if (withPassphrase) env.APP_PASSPHRASE = FIXTURE;
  else delete env.APP_PASSPHRASE;
  const child = spawn('node', ['server.js'], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d; });
  child._stderrText = () => stderr;
  return child;
}

async function stopServer(child) {
  child.kill('SIGTERM');
  await Promise.race([
    new Promise((r) => child.once('exit', r)),
    sleep(5000).then(() => { try { child.kill('SIGKILL'); } catch (e) {} }),
  ]);
}

const EXPECTED_HEADERS = {
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'same-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'content-security-policy': "default-src 'self'; script-src 'self'",
  'strict-transport-security': 'max-age=63072000; includeSubDomains',
};

function checkSecurityHeaders(name, res) {
  for (const [header, value] of Object.entries(EXPECTED_HEADERS)) {
    check(name + ' header ' + header, res.headers.get(header) === value,
      'got=' + JSON.stringify(res.headers.get(header)));
  }
}

// ---------------------------------------------------------------------------
// 1. HTTP guard behaviour
// ---------------------------------------------------------------------------
async function httpTests() {
  // --- Unset-passphrase transitional behaviour (separate server) ---
  const unsetChild = startServer(UNSET_PORT, false);
  try {
    check('unset: server becomes ready', await waitReady(UNSET_BASE, 15000), unsetChild._stderrText().slice(0, 300));
    const getRes = await fetch(UNSET_BASE + '/api/state');
    const getBody = await getRes.json().catch(() => ({}));
    check('unset: GET /api/state allowed (200)', getRes.status === 200, 'status=' + getRes.status);
    check('unset: GET returns ok:true', getBody.ok === true);
    check('unset: GET /api/state sends Cache-Control: no-store',
      getRes.headers.get('cache-control') === 'no-store',
      'got=' + JSON.stringify(getRes.headers.get('cache-control')));
    const postRes = await fetch(UNSET_BASE + '/api/progress', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: 'lab-1', status: 'done', notes: '' }),
    });
    const postBody = await postRes.json().catch(() => ({}));
    check('unset: POST refused with 503', postRes.status === 503, 'status=' + postRes.status);
    check('unset: POST error is passphrase not configured', postBody.error === 'passphrase not configured', JSON.stringify(postBody));
  } finally {
    await stopServer(unsetChild);
  }

  // --- Passphrase set ---
  const child = startServer(PORT, true);
  try {
    check('server becomes ready', await waitReady(BASE, 15000), child._stderrText().slice(0, 300));

    const home = await fetch(BASE + '/');
    check('static homepage 200 without header', home.status === 200, 'status=' + home.status);
    checkSecurityHeaders('static homepage', home);

    // Malformed percent-encoding in the path is a 400, not a 500/crash.
    const badEnc = await fetch(BASE + '/%E0%A4%A');
    await badEnc.text().catch(() => {});
    check('malformed percent-encoding is 400', badEnc.status === 400, 'status=' + badEnc.status);

    // A symlink inside public/ pointing outside must not be served.
    const linkPath = path.join(ROOT, 'public', '__guard-test-link__');
    try { fs.unlinkSync(linkPath); } catch (e) { /* not present */ }
    try {
      fs.symlinkSync(path.join(ROOT, 'data', 'data.json'), linkPath);
      const linkRes = await fetch(BASE + '/__guard-test-link__');
      await linkRes.text().catch(() => {});
      check('symlink escaping public/ is 404', linkRes.status === 404, 'status=' + linkRes.status);
    } finally {
      try { fs.unlinkSync(linkPath); } catch (e) { /* already gone */ }
    }

    const noHeader = await fetch(BASE + '/api/state');
    const noHeaderBody = await noHeader.json().catch(() => ({}));
    check('401 without header', noHeader.status === 401, 'status=' + noHeader.status);
    check('401 body shape', noHeaderBody.ok === false && noHeaderBody.error === 'unauthorized', JSON.stringify(noHeaderBody));
    checkSecurityHeaders('401 response', noHeader);

    const wrong = await fetch(BASE + '/api/state', { headers: { 'x-app-passphrase': 'wrong-value' } });
    check('401 with wrong header', wrong.status === 401, 'status=' + wrong.status);

    const okRes = await fetch(BASE + '/api/state', { headers: HEADERS });
    const okBody = await okRes.json().catch(() => ({}));
    check('200 with correct header', okRes.status === 200, 'status=' + okRes.status);
    check('200 body ok:true', okBody.ok === true);
    checkSecurityHeaders('api response', okRes);

    const postNoHeader = await fetch(BASE + '/api/progress', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: 'lab-1', status: 'done', notes: '' }),
    });
    check('401 on POST without header', postNoHeader.status === 401, 'status=' + postNoHeader.status);

    // --- Reads are never rate-limited ---
    let readsOk = 0;
    for (let i = 0; i < 65; i += 1) {
      const r = await fetch(BASE + '/api/state', { headers: { ...HEADERS, 'x-forwarded-for': 'test-guard-reads' } });
      if (r.status === 200) readsOk += 1;
    }
    check('65 GETs from one IP all 200 (reads not rate-limited)', readsOk === 65, 'ok=' + readsOk);

    // --- 429 on the 61st write in one window from one IP ---
    const writePayload = JSON.stringify({ key: 'lab-1', status: 'in_progress', notes: 'guard rate test' });
    const statuses = [];
    for (let i = 0; i < 61; i += 1) {
      const r = await fetch(BASE + '/api/progress', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...HEADERS, 'x-forwarded-for': 'test-guard-429' },
        body: writePayload,
      });
      statuses.push(r.status);
      await r.text().catch(() => {});
    }
    const first60Ok = statuses.slice(0, 60).every((s) => s === 200);
    check('first 60 writes from one IP are 200', first60Ok, JSON.stringify(statuses));
    const lastRes = await fetch(BASE + '/api/progress', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...HEADERS, 'x-forwarded-for': 'test-guard-429' },
      body: writePayload,
    });
    const lastBody = await lastRes.json().catch(() => ({}));
    check('62nd write from same IP is 429 (61st write was the 429 trigger check below)', lastRes.status === 429, 'status=' + lastRes.status);
    check('429 body shape', lastBody.ok === false && lastBody.error === 'rate limited', JSON.stringify(lastBody));
    check('61st write was 429', statuses[60] === 429, 'status=' + statuses[60]);
    // Passphrase is checked BEFORE the rate limit: same exhausted IP, no
    // header must get 401, not 429.
    const exhaustedNoHeader = await fetch(BASE + '/api/progress', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': 'test-guard-429' },
      body: writePayload,
    });
    check('exhausted IP without header gets 401 (passphrase before rate limit)', exhaustedNoHeader.status === 401, 'status=' + exhaustedNoHeader.status);
    // A different IP is unaffected.
    const otherIp = await fetch(BASE + '/api/progress', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...HEADERS, 'x-forwarded-for': 'test-guard-other' },
      body: writePayload,
    });
    check('different IP still writes (per-IP limit)', otherIp.status === 200, 'status=' + otherIp.status);
    // Rate-limit key is the LAST x-forwarded-for entry (the one the nearest
    // trusted proxy appended), not the client-controlled first entry.
    const spoofedFirst = await fetch(BASE + '/api/progress', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...HEADERS, 'x-forwarded-for': 'spoofed-first, test-guard-429' },
      body: writePayload,
    });
    await spoofedFirst.text().catch(() => {});
    check('same last entry still 429 despite different first entry', spoofedFirst.status === 429, 'status=' + spoofedFirst.status);
    const freshLast = await fetch(BASE + '/api/progress', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...HEADERS, 'x-forwarded-for': 'test-guard-429, test-guard-last-fresh' },
      body: writePayload,
    });
    await freshLast.text().catch(() => {});
    check('different last entry gets a fresh budget (200)', freshLast.status === 200, 'status=' + freshLast.status);

    // --- 413 on a >1MiB body (distinct test IP) ---
    const bigBody = JSON.stringify({ key: 'lab-1', status: 'done', notes: 'x'.repeat(1000001) });
    check('413 fixture body really exceeds 1MiB', bigBody.length > 1000000, 'len=' + bigBody.length);
    const bigRes = await fetch(BASE + '/api/progress', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...HEADERS, 'x-forwarded-for': 'test-guard-413' },
      body: bigBody,
    });
    const bigResBody = await bigRes.json().catch(() => ({}));
    check('413 on >1MiB body', bigRes.status === 413, 'status=' + bigRes.status);
    check('413 body shape', bigResBody.ok === false && bigResBody.error === 'body too large', JSON.stringify(bigResBody).slice(0, 200));

    // --- Just under the cap is NOT a 413 ---
    const baseJson = JSON.stringify({ key: 'lab-1', status: 'done', notes: '' });
    const underNotes = 'x'.repeat(999999 - baseJson.length);
    const underBody = JSON.stringify({ key: 'lab-1', status: 'done', notes: underNotes });
    check('under-cap fixture is exactly 999999 chars', underBody.length === 999999, 'len=' + underBody.length);
    const underRes = await fetch(BASE + '/api/progress', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...HEADERS, 'x-forwarded-for': 'test-guard-413b' },
      body: underBody,
    });
    await underRes.text().catch(() => {});
    check('999999-char body is not 413 (400 from notes validation)', underRes.status === 400, 'status=' + underRes.status);
  } finally {
    await stopServer(child);
  }
}

// ---------------------------------------------------------------------------
// 2. Client helper: vm harness loading the REAL public/app.js
// ---------------------------------------------------------------------------
function makeDomStub() {
  const created = [];
  function makeEl(tag) {
    const el = {
      tagName: String(tag || 'div').toUpperCase(),
      children: [],
      dataset: {},
      style: {},
      classList: { add() {}, remove() {}, toggle() {} },
      className: '',
      textContent: '',
      value: '',
      type: '',
      hidden: false,
      tabIndex: 0,
      parentNode: null,
      _handlers: {},
      _removed: false,
      _innerHTML: '',
      appendChild(child) { child.parentNode = el; el.children.push(child); return child; },
      removeChild(child) {
        const i = el.children.indexOf(child);
        if (i >= 0) el.children.splice(i, 1);
        child.parentNode = null;
        return child;
      },
      remove() {
        el._removed = true;
        if (el.parentNode) el.parentNode.removeChild(el);
      },
      addEventListener(type, fn) { (el._handlers[type] = el._handlers[type] || []).push(fn); },
      removeEventListener() {},
      setAttribute(name, value) { el['_attr_' + name] = value; },
      getAttribute(name) { const v = el['_attr_' + name]; return v === undefined ? null : v; },
      querySelectorAll() { return []; },
      querySelector() { return makeEl('div'); },
      focus() {},
      scrollIntoView() {},
      click() { fire(el, 'click', { preventDefault() {} }); },
    };
    Object.defineProperty(el, 'innerHTML', {
      get() { return el._innerHTML; },
      set(v) { el._innerHTML = v; },
    });
    created.push(el);
    // Proxy: unknown properties (e.g. form named controls like .scope)
    // yield a fresh stub element instead of throwing, mirroring browser
    // form behaviour closely enough for top-level init code.
    return new Proxy(el, {
      get(t, p) {
        if (typeof p === 'symbol' || p === 'then') return t[p];
        if (p in t) return t[p];
        return makeEl('div');
      },
      set(t, p, v) { t[p] = v; return true; },
    });
  }
  function fire(el, type, event) {
    const handlers = el._handlers[type] || [];
    handlers.forEach((fn) => fn(event || { key: '', preventDefault() {} }));
  }
  const bodyEl = makeEl('body');
  const documentStub = {
    createElement: (tag) => makeEl(tag),
    getElementById: () => makeEl('div'),
    querySelectorAll: () => [],
    querySelector: () => makeEl('div'),
    body: bodyEl,
    addEventListener() {},
  };
  return { created, documentStub, fire };
}

async function clientHarnessTests() {
  const code = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  const { created, documentStub, fire } = makeDomStub();

  const storage = new Map();
  const sessionStorageStub = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => { storage.set(k, String(v)); },
    removeItem: (k) => { storage.delete(k); },
    clear: () => { storage.clear(); },
  };
  const fetchCalls = [];
  let fetchQueue = [];
  async function fetchStub(url, opts) {
    fetchCalls.push({ url, opts: opts || {} });
    const next = fetchQueue.shift();
    if (!next) throw new Error('fetch queue empty for ' + url);
    const bodyText = typeof next.body === 'string' ? next.body : JSON.stringify(next.body === undefined ? {} : next.body);
    const headersObj = next.headers || {};
    return {
      ok: next.status >= 200 && next.status < 300,
      status: next.status,
      json: async () => (typeof next.body === 'string' ? JSON.parse(next.body) : (next.body === undefined ? {} : next.body)),
      text: async () => bodyText,
      headers: {
        get: (name) => {
          const v = headersObj[String(name).toLowerCase()];
          return v === undefined ? null : v;
        },
        forEach: (fn) => {
          for (const [k, v] of Object.entries(headersObj)) fn(v, k);
        },
      },
    };
  }

  const sandbox = {
    document: documentStub,
    sessionStorage: sessionStorageStub,
    fetch: fetchStub,
    console,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    alert: () => {},
  };
  vm.createContext(sandbox);
  // Init response for the top-level refresh() call.
  fetchQueue = [{ status: 200, body: { ok: true, progress: [], journal: [], reports: [] } }];
  vm.runInContext(code + '\n;globalThis.__harnessApi = api;\n;globalThis.__harnessScan = { SCAN_CHECKS, runDimensionScan };\n', sandbox, { filename: 'app.js' });
  const api = sandbox.__harnessApi;
  const harnessScan = sandbox.__harnessScan;
  check('harness: real app.js loads and exposes api helper', typeof api === 'function');
  await sleep(50);

  const seenInputs = new Set();
  async function waitForPasswordInput(timeoutMs) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const input = created.find((el) => el.type === 'password' && !el._removed && !seenInputs.has(el));
      if (input) { seenInputs.add(input); return input; }
      await sleep(10);
    }
    return null;
  }
  function latestOverlay() {
    const overlays = created.filter((el) => el.className === 'passphrase-overlay');
    return overlays[overlays.length - 1] || null;
  }

  // Scenario A: 401 -> prompt -> retry with stored passphrase.
  storage.clear();
  fetchQueue = [
    { status: 401, body: { ok: false, error: 'unauthorized' } },
    { status: 200, body: { ok: true, progress: [], journal: [], reports: [] } },
  ];
  const callsBeforeA = fetchCalls.length;
  const promiseA = api('/api/state');
  const inputA = await waitForPasswordInput(3000);
  check('harness A: 401 shows a password prompt', inputA !== null);
  check('harness A: prompt input is type=password', inputA !== null && inputA.type === 'password');
  if (inputA) {
    inputA.value = FIXTURE;
    const unlock = created.filter((el) => el.textContent === 'Unlock').pop();
    check('harness A: prompt has an Unlock button', unlock !== undefined);
    if (unlock) fire(unlock, 'click', { preventDefault() {} });
  }
  let resultA = null;
  let errorA = null;
  try { resultA = await promiseA; } catch (e) { errorA = e; }
  check('harness A: retry succeeds after prompt', resultA !== null && resultA.ok === true, errorA && errorA.message);
  check('harness A: exactly two fetch calls (initial + one retry)', fetchCalls.length - callsBeforeA === 2, 'delta=' + (fetchCalls.length - callsBeforeA));
  const retryCall = fetchCalls[fetchCalls.length - 1];
  check('harness A: retry carries x-app-passphrase header',
    retryCall && retryCall.opts.headers && retryCall.opts.headers['x-app-passphrase'] === FIXTURE);
  check('harness A: entry stored in sessionStorage only', storage.get('appPassphrase') === FIXTURE);
  const overlayA = latestOverlay();
  check('harness A: overlay removed afterwards', overlayA !== null && overlayA._removed === true);

  // Scenario B: Escape cancels, no retry, no stored value.
  storage.clear();
  fetchQueue = [{ status: 401, body: { ok: false, error: 'unauthorized' } }];
  const callsBeforeB = fetchCalls.length;
  const promiseB = api('/api/state');
  const inputB = await waitForPasswordInput(3000);
  check('harness B: 401 shows a password prompt', inputB !== null);
  if (inputB) fire(inputB, 'keydown', { key: 'Escape', preventDefault() {} });
  let errorB = null;
  try { await promiseB; } catch (e) { errorB = e; }
  check('harness B: Escape rejects with unauthorized', errorB !== null && errorB.message === 'unauthorized', errorB && errorB.message);
  check('harness B: no retry after cancel (one fetch call)', fetchCalls.length - callsBeforeB === 1, 'delta=' + (fetchCalls.length - callsBeforeB));
  check('harness B: nothing stored in sessionStorage', sessionStorageStub.getItem('appPassphrase') === null);
  const overlayB = latestOverlay();
  check('harness B: overlay removed after Escape', overlayB !== null && overlayB._removed === true);

  // Scenario C: 503 passphrase-not-configured surfaces exactly, no prompt.
  const inputsBeforeC = seenInputs.size;
  fetchQueue = [{ status: 503, body: { ok: false, error: 'passphrase not configured' } }];
  const callsBeforeC = fetchCalls.length;
  let errorC = null;
  try { await api('/api/progress', 'POST', { key: 'lab-1', status: 'done' }); } catch (e) { errorC = e; }
  await sleep(100);
  check('harness C: 503 throws exact message', errorC !== null && errorC.message === 'passphrase not configured', errorC && errorC.message);
  check('harness C: no retry on 503', fetchCalls.length - callsBeforeC === 1, 'delta=' + (fetchCalls.length - callsBeforeC));
  check('harness C: no prompt shown on 503', seenInputs.size === inputsBeforeC);

  // Scenario D: stored passphrase attached, no prompt.
  storage.set('appPassphrase', FIXTURE);
  const inputsBeforeD = seenInputs.size;
  fetchQueue = [{ status: 200, body: { ok: true, progress: [], journal: [], reports: [] } }];
  const callsBeforeD = fetchCalls.length;
  let resultD = null;
  try { resultD = await api('/api/state'); } catch (e) { resultD = null; }
  await sleep(50);
  check('harness D: stored passphrase request succeeds', resultD !== null && resultD.ok === true);
  const callD = fetchCalls[fetchCalls.length - 1];
  check('harness D: stored passphrase attached to request',
    callD && callD.opts.headers && callD.opts.headers['x-app-passphrase'] === FIXTURE);
  check('harness D: no prompt when passphrase already stored', seenInputs.size === inputsBeforeD);
  check('harness D: single fetch call', fetchCalls.length - callsBeforeD === 1);

  // --- Dimension Scan (vm harness over the REAL public/app.js) ---
  // The scan makes 24 meta-mode calls in a fixed order: 0D x1, 1D x5,
  // 2D x6, 3D x1, 4D x1, 5D x3, 6D x1, 7D x2, 8D x1, 9D x3. The queue
  // below mirrors the real server: writes refused 503 (passphrase unset),
  // reads gated 401, write-only routes answer GET with 405, path variants
  // 404/405, hidden files 404.
  check('harness scan: SCAN_CHECKS exposed', harnessScan && Array.isArray(harnessScan.SCAN_CHECKS));
  check('harness scan: SCAN_CHECKS has 11 entries (0D–10D)',
    harnessScan && harnessScan.SCAN_CHECKS.length === 11,
    harnessScan && JSON.stringify(harnessScan.SCAN_CHECKS.map((c) => c.n)));
  check('harness scan: dimensions cover 0–10 in order',
    harnessScan && harnessScan.SCAN_CHECKS.map((c) => c.n).join(',') === '0,1,2,3,4,5,6,7,8,9,10');
  check('harness scan: runDimensionScan is a function',
    harnessScan && typeof harnessScan.runDimensionScan === 'function');

  function scanQueue(overrides) {
    const now = new Date().toUTCString();
    const secHeaders = {
      'content-security-policy': "default-src 'self'; script-src 'self'",
      'strict-transport-security': 'max-age=63072000; includeSubDomains',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'same-origin',
    };
    const homeHtml = '<!DOCTYPE html><html><head><title>AI Hacker Studio</title><link rel="stylesheet" href="styles.css"></head><body><script src="app.js"></script></body></html>';
    const stateBody = { ok: true, progress: [], journal: [], reports: [] };
    const refused = { status: 503, body: { ok: false, error: 'passphrase not configured' } };
    const q = [
      refused, // 0D
      refused, refused, refused, refused, refused, // 1D x5
      { status: 200, body: homeHtml, headers: secHeaders }, // 2D: GET /
      { status: 401, body: { ok: false, error: 'unauthorized' } }, // 2D: /api/state
      { status: 401, body: { ok: false, error: 'unauthorized' } }, // 2D: /api/export
      { status: 405, body: { ok: false, error: 'method not allowed' } }, // 2D: /api/progress
      { status: 405, body: { ok: false, error: 'method not allowed' } }, // 2D: /api/journal
      { status: 405, body: { ok: false, error: 'method not allowed' } }, // 2D: /api/report
      { status: 200, body: homeHtml, headers: secHeaders }, // 3D: GET /
      { status: 401, body: { ok: false, error: 'unauthorized' }, headers: { date: now, 'cache-control': 'no-store' } }, // 4D
      { status: 404, body: 'Not found' }, // 5D: /API/STATE
      { status: 405, body: { ok: false, error: 'method not allowed' } }, // 5D: /api//state
      { status: 405, body: { ok: false, error: 'method not allowed' } }, // 5D: /api/state/
      { status: 200, body: stateBody }, // 6D: /api/state
      { status: 200, body: stateBody }, // 7D: /api/state
      { status: 200, body: stateBody }, // 7D: /api/export
      { status: 200, body: homeHtml, headers: secHeaders }, // 8D: GET /
      { status: 404, body: 'Not found' }, // 9D: /.git/HEAD
      { status: 404, body: 'Not found' }, // 9D: /.env
      { status: 404, body: 'Not found' }, // 9D: /data/data.json
    ];
    if (overrides) {
      for (const [i, entry] of Object.entries(overrides)) q[Number(i)] = entry;
    }
    return q;
  }

  // All-pass run: every dimension passes, rollup passes.
  fetchQueue = scanQueue();
  const callsBeforeScan = fetchCalls.length;
  let scanResults = null;
  try { scanResults = await harnessScan.runDimensionScan(); } catch (e) { scanResults = null; }
  check('harness scan: run returns 11 results',
    Array.isArray(scanResults) && scanResults.length === 11,
    scanResults && JSON.stringify(scanResults.map((r) => r.n + ':' + (r.pass ? 'P' : 'F'))));
  if (Array.isArray(scanResults) && scanResults.length === 11) {
    for (let n = 0; n <= 10; n += 1) {
      check('harness scan: ' + n + 'D passes on the clean canned server',
        scanResults[n].pass === true && scanResults[n].n === n,
        JSON.stringify(scanResults[n]));
    }
  }
  check('harness scan: exactly 24 meta calls (1+5+6+1+1+3+1+2+1+3)',
    fetchCalls.length - callsBeforeScan === 24, 'delta=' + (fetchCalls.length - callsBeforeScan));
  const probeCalls = fetchCalls.slice(callsBeforeScan, callsBeforeScan + 6)
    .filter((c) => c.url === '/api/progress' && c.opts.method === 'POST');
  check('harness scan: 0D/1D write probes carry no passphrase header even when one is stored',
    probeCalls.length === 6 && probeCalls.every((c) => !(c.opts.headers || {})['x-app-passphrase']),
    JSON.stringify(probeCalls.map((c) => c.opts.headers)));

  // Fail-path run: 0D probe answers 200, and the 8D homepage loads an
  // external script — 0D and 8D fail and the 10D rollup fails.
  const badHome = '<!DOCTYPE html><html><head><script src="https://example.com/x.js"></script></head><body></body></html>';
  fetchQueue = scanQueue({
    0: { status: 200, body: { ok: true, entry: { key: 'lab-1', status: 'done' } } },
    20: { status: 200, body: badHome, headers: {} },
  });
  let scanFail = null;
  try { scanFail = await harnessScan.runDimensionScan(); } catch (e) { scanFail = null; }
  check('harness scan: 0D fails when the write probe answers 200',
    Array.isArray(scanFail) && scanFail[0].pass === false, scanFail && JSON.stringify(scanFail[0]));
  check('harness scan: 8D fails when the homepage loads an external host',
    Array.isArray(scanFail) && scanFail[8].pass === false, scanFail && JSON.stringify(scanFail[8]));
  check('harness scan: 10D rollup fails when 0D fails',
    Array.isArray(scanFail) && scanFail[10].pass === false, scanFail && JSON.stringify(scanFail[10]));
  check('harness scan: 1D still passes in the fail-path run',
    Array.isArray(scanFail) && scanFail[1].pass === true, scanFail && JSON.stringify(scanFail[1]));

  // 4D accepts the real Vercel edge value — public, max-age=0,
  // must-revalidate (nothing stale is served) — not only no-store.
  // Queue index 13 is the 4D probe.
  fetchQueue = scanQueue({
    13: { status: 401, body: { ok: false, error: 'unauthorized' }, headers: { date: new Date().toUTCString(), 'cache-control': 'public, max-age=0, must-revalidate' } },
  });
  let scanVercel = null;
  try { scanVercel = await harnessScan.runDimensionScan(); } catch (e) { scanVercel = null; }
  check('harness scan: 4D passes on the Vercel edge Cache-Control value',
    Array.isArray(scanVercel) && scanVercel[4].pass === true, scanVercel && JSON.stringify(scanVercel[4]));
  check('harness scan: 10D rollup passes on the Vercel edge Cache-Control value',
    Array.isArray(scanVercel) && scanVercel[10].pass === true, scanVercel && JSON.stringify(scanVercel[10]));
  // And 4D still fails when the header is missing entirely (plain node server).
  fetchQueue = scanQueue({
    13: { status: 401, body: { ok: false, error: 'unauthorized' }, headers: { date: new Date().toUTCString() } },
  });
  let scanNoCc = null;
  try { scanNoCc = await harnessScan.runDimensionScan(); } catch (e) { scanNoCc = null; }
  check('harness scan: 4D fails when Cache-Control is missing',
    Array.isArray(scanNoCc) && scanNoCc[4].pass === false, scanNoCc && JSON.stringify(scanNoCc[4]));
}

// ---------------------------------------------------------------------------
// 3. Static assertions on the client helper source
// ---------------------------------------------------------------------------
function staticTests() {
  const appJs = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  const fetchSites = (appJs.match(/fetch\s*\(/g) || []).length;
  check('static: exactly one fetch call site in public/app.js', fetchSites === 1, 'count=' + fetchSites);
  const apiIdx = appJs.indexOf('async function api(');
  const fetchIdx = appJs.indexOf('fetch(');
  check('static: the one fetch site is inside the api helper', apiIdx !== -1 && fetchIdx > apiIdx);
  check('static: helper source contains x-app-passphrase', appJs.includes('x-app-passphrase'));
  check('static: helper source uses sessionStorage', appJs.includes('sessionStorage'));
  check('static: helper handles 401 retry', appJs.includes('401') && appJs.includes('askPassphrase'));
  check('static: helper handles 503 passphrase not configured', appJs.includes('503') && appJs.includes('passphrase not configured'));
  check('static: helper meta mode exists for the scan', appJs.includes('_wantMeta'));
  check('static: meta mode never prompts (returns status instead)', appJs.includes('prompts for a passphrase and never throws on HTTP status'));
  check('static: no localStorage use in app.js', !/localStorage\s*\.\s*(getItem|setItem|removeItem)/.test(appJs));
  const appJsNoComments = appJs.replace(/\/\/.*$/gm, '');
  check('static: no window.prompt call in app.js', !appJsNoComments.includes('window.prompt'));
  check('static: prompt uses a password input', appJs.includes("input.type = 'password'") || appJs.includes('type = "password"'));
  check('static: prompt handles Escape', appJs.includes('Escape'));
  check('static: no javascript: URLs in app.js', !appJs.includes('javascript:'));
  const indexHtml = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  check('static: index.html has no inline script block', !/<script(?![^>]*\bsrc=)/.test(indexHtml));
  check('static: index.html has no inline event handlers', !/\son(click|submit|load|input|change|keydown|keyup|mouseover|focus|blur)\s*=/.test(indexHtml));
  check('static: index.html has no eval/new Function', !/eval\s*\(|new Function/.test(indexHtml));
  check('static: index.html has Dimension Scan tab button', indexHtml.includes('id="tab-scan"'));
  check('static: index.html has Dimension Scan panel', indexHtml.includes('id="panel-scan"'));
  check('static: app.js defines SCAN_CHECKS', appJs.includes('const SCAN_CHECKS'));
  check('static: app.js defines runDimensionScan', appJs.includes('async function runDimensionScan'));
  check('static: scan tab button controls the scan panel', indexHtml.includes('id="tab-scan" aria-controls="panel-scan"'));

  const serverJs = fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8');
  check('static: server uses timingSafeEqual', serverJs.includes('timingSafeEqual'));
  check('static: server reads APP_PASSPHRASE from process.env per request', serverJs.includes('process.env.APP_PASSPHRASE'));
  check('static: server hashes passphrase with SHA-256', serverJs.includes("createHash('sha256')"));
  check('static: server has rate limit key pattern', serverJs.includes("'rl:'"));
  check('static: server maps body too large to 413', serverJs.includes('413') && serverJs.includes("error: 'body too large'"));
}

// ---------------------------------------------------------------------------
// 4. No-secret sweep (same patterns as the web-vuln-studio suite)
// ---------------------------------------------------------------------------
function sweepTests() {
  const patterns = [
    ['AKIA key', /AKIA[0-9A-Z]{16}/],
    ['GitHub token', /ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}/],
    ['sk- secret', /sk-[A-Za-z0-9]{16,}/],
    ['private-key block', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
    ['literal Bearer token', /Bearer\s+[A-Za-z0-9._-]{20,}/],
    ['password/secret/api-key literal', /(password|passwd|secret|api[_-]?key)\s*[:=]\s*['"][^'"]{4,}['"]/i],
  ];
  const hits = [];
  const fixtureHitsOutsideTests = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'tests') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) { walk(full); continue; }
      if (!entry.isFile()) continue;
      let text;
      try { text = fs.readFileSync(full, 'utf8'); } catch (e) { continue; }
      if (text.includes('\0')) continue;
      for (const [name, re] of patterns) {
        if (re.test(text)) hits.push(path.relative(ROOT, full) + ' :: ' + name);
      }
      if (text.includes(FIXTURE)) fixtureHitsOutsideTests.push(path.relative(ROOT, full));
    }
  }
  walk(ROOT);
  check('sweep: 0 secret-pattern hits outside tests/', hits.length === 0, hits.join('; '));
  check('sweep: fixture literal appears in no file outside tests/', fixtureHitsOutsideTests.length === 0, fixtureHitsOutsideTests.join(', '));
}

async function main() {
  await httpTests();
  await clientHarnessTests();
  staticTests();
  sweepTests();
  console.log('guard-tests: Ran ' + ran + ', Passed ' + passed + ', Failed ' + failed);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error('guard-tests crashed:', e);
  process.exit(1);
});
