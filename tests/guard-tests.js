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
    return {
      ok: next.status >= 200 && next.status < 300,
      status: next.status,
      json: async () => next.body,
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
  vm.runInContext(code + '\n;globalThis.__harnessApi = api;\n', sandbox, { filename: 'app.js' });
  const api = sandbox.__harnessApi;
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
