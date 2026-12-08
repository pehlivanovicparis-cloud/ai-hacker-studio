/*
 * AI Hacker Studio — standalone server.
 *
 * Node.js standard library only (zero dependencies).
 * Serves public/ and a small JSON API. Progress, journal entries and
 * reports are persisted to data/data.json, created from data/seed.json
 * on first run. The seed is empty: the standalone copy starts fresh.
 *
 * Run:  node server.js        (then open http://localhost:3000)
 * Port: PORT env var, default 3000.
 */

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------
const http = require('http');
const fs = require('fs');
const path = require('path');

const ROOT = __dirname;
const DATA_FILE = path.join(ROOT, 'data', 'data.json');
const SEED_FILE = path.join(ROOT, 'data', 'seed.json');
const PUBLIC_DIR = path.join(ROOT, 'public');

// Store: file-backed locally (data/data.json, created from seed on first
// run — identical to the original behaviour), Vercel KV-backed when
// KV_REST_API_URL + KV_REST_API_TOKEN are set. See lib/store.js.
const { createStore } = require('./lib/store');

function normalizeData(data) {
  if (!Array.isArray(data.progress)) data.progress = [];
  if (!Array.isArray(data.journal)) data.journal = [];
  if (!Array.isArray(data.reports)) data.reports = [];
  if (!Number.isInteger(data.nextJournalId) || data.nextJournalId < 1) data.nextJournalId = 1;
  if (!Number.isInteger(data.nextReportId) || data.nextReportId < 1) data.nextReportId = 1;
  return data;
}

const store = createStore({
  key: 'studio:state',
  seedPath: SEED_FILE,
  dataPath: DATA_FILE,
  normalize: normalizeData,
});

// In-memory state. File mode: loaded once, like the original server.
// KV mode: reloaded fresh from KV on every request (a serverless
// invocation must never trust a warm in-memory copy).
let db = null;

async function ensureDb() {
  if (db === null || store.useKv) db = await store.load();
  return db;
}

// Same save semantics as before: every mutation commits. File mode writes
// via tmp file + rename; KV mode writes the whole state to the KV key.
async function saveData(data) {
  await store.save(data);
}

// ---------------------------------------------------------------------------
// Validation (server-side; mirrors the hosted app's action schemas)
// ---------------------------------------------------------------------------
const PROGRESS_KEY = /^(lab|lakera|plan)-([1-9]|10)$/;
const STATUSES = new Set(['not_started', 'in_progress', 'done']);
const REPORT_STATUSES = new Set(['draft', 'complete']);

function validProgressKey(key) {
  if (typeof key !== 'string' || !PROGRESS_KEY.test(key)) return false;
  const [prefix, num] = key.split('-');
  const n = Number(num);
  if (prefix === 'lab') return n >= 1 && n <= 7;
  if (prefix === 'lakera') return n >= 1 && n <= 10;
  if (prefix === 'plan') return n >= 1 && n <= 7;
  return false;
}

function isInt(v) { return Number.isInteger(v); }
function isStr(v) { return typeof v === 'string'; }
function optStr(v, max) {
  if (v === undefined || v === null) return '';
  if (!isStr(v) || v.length > max) return null;
  return v;
}
// Lakera score: must be a number; NaN rejected; rounded and clamped 0–100.
function normalizeScore(v) {
  if (v === undefined || v === null) return null;
  if (typeof v !== 'number' || Number.isNaN(v)) return undefined;
  return Math.min(100, Math.max(0, Math.round(v)));
}

function bad(res, message) {
  sendJson(res, 400, { ok: false, error: message });
}

// ---------------------------------------------------------------------------
// Security headers + API guard (passphrase gate + write rate limit).
// This is the single choke point: handler() calls it before any routing or
// state access, for /api/* paths only. Static assets are unaffected apart
// from the response headers, which are set for every response.
// ---------------------------------------------------------------------------
const crypto = require('crypto');

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  // Verified clean 2026-11-24: index.html has a single external <script
  // src="app.js">, no inline <script>, no inline event-handler attributes,
  // no eval/new Function, no javascript: URLs, no external resources.
  // Curated content is rendered via innerHTML but every user/state value
  // passes through esc(). See README.md for the CSP decision.
  'Content-Security-Policy': "default-src 'self'; script-src 'self'",
  // HSTS: Vercel already sends this on its own domains; this covers a
  // self-hosted HTTPS run. Browsers ignore it over plain HTTP, so local
  // development is unaffected.
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
};

function setSecurityHeaders(res) {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    res.setHeader(name, value);
  }
}

function sha256(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

// Last entry of x-forwarded-for — the address the nearest trusted proxy
// appended — else the socket address; sanitized for use as part of a store
// key and capped at 64 chars. The FIRST entry is client-controlled (anyone
// can prepend arbitrary addresses), so it must never be the rate-limit key.
function clientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  let ip = '';
  if (typeof forwarded === 'string') {
    const parts = forwarded.split(',').map((s) => s.trim()).filter(Boolean);
    if (parts.length) ip = parts[parts.length - 1];
  }
  if (!ip && req.socket && req.socket.remoteAddress) ip = req.socket.remoteAddress;
  ip = String(ip || 'unknown').replace(/[^A-Za-z0-9.:_-]/g, '').slice(0, 64);
  return ip || 'unknown';
}

// Returns true when the request may proceed, false when a guard response
// has already been sent. Never reads or writes state on a guard rejection,
// and never logs the passphrase header. The passphrase env var is read fresh
// on every request (never cached, no file/seed/default fallback).
// Passphrase check runs BEFORE the rate limit, so unauthenticated requests
// consume no rate-limit budget. Returns a Promise because the rate-limit
// counter lives in the (possibly KV-backed) store.
async function checkApiGuard(req, res) {
  const passphrase = process.env.APP_PASSPHRASE || '';
  if (passphrase) {
    const supplied = req.headers['x-app-passphrase'];
    if (typeof supplied !== 'string') {
      sendJson(res, 401, { ok: false, error: 'unauthorized' });
      return false;
    }
    // SHA-256 hashes are fixed-length, so timingSafeEqual is safe for
    // unequal-length inputs.
    if (!crypto.timingSafeEqual(sha256(passphrase), sha256(supplied))) {
      sendJson(res, 401, { ok: false, error: 'unauthorized' });
      return false;
    }
  } else if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
    // Transitional behaviour while no passphrase is configured: reads stay
    // open, every write is refused without touching state.
    sendJson(res, 503, { ok: false, error: 'passphrase not configured' });
    return false;
  }

  // Rate limit: writes only (POST/DELETE/PUT to /api/*), 60 per fixed
  // 60-second window, per client IP. Reads are never rate-limited. If the
  // counter store throws, fail open (allow the request).
  if (req.method === 'POST' || req.method === 'DELETE' || req.method === 'PUT') {
    try {
      const window = Math.floor(Date.now() / 60000);
      const key = 'rl:' + window + ':' + clientIp(req);
      const raw = await store.getRaw(key);
      let count = 0;
      if (raw !== null && raw !== undefined) {
        try { count = (JSON.parse(raw) || {}).count || 0; } catch (e) { count = 0; }
      }
      count += 1;
      await store.setRaw(key, JSON.stringify({ count }));
      if (count > 60) {
        sendJson(res, 429, { ok: false, error: 'rate limited' });
        return false;
      }
    } catch (e) {
      // Fail open: counter unavailable, request proceeds.
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------
function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  // API responses are never cached: state changes under the learner, and
  // the Dimension Scan 4D check requires no-store (or max-age=0 with
  // must-revalidate) on /api/state. Static assets keep their own caching.
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}

function sendText(res, status, body, contentType) {
  res.writeHead(status, { 'Content-Type': contentType });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    let tooLarge = false;
    req.on('data', (chunk) => {
      if (tooLarge) return; // drain the rest without accumulating
      body += chunk;
      if (body.length > 1_000_000) {
        // Same 1,000,000-char threshold and same 'body too large' rejection
        // as before. The request is NOT destroyed: destroying it closed the
        // socket before any response could be sent, so the caller saw a
        // dropped connection instead of the mapped 413. Draining to 'end'
        // keeps the socket open so handleApi can answer 413.
        tooLarge = true;
        body = '';
      }
    });
    req.on('end', () => {
      if (tooLarge) return reject(new Error('body too large'));
      if (!body) return resolve({});
      try { resolve(JSON.parse(body)); }
      catch (e) { reject(new Error('invalid JSON')); }
    });
    req.on('error', reject);
  });
}

const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8' };

function serveStatic(req, res, urlPath) {
  let rel;
  try {
    rel = urlPath === '/' ? 'index.html' : decodeURIComponent(urlPath.slice(1));
  } catch (e) {
    return sendText(res, 400, 'Bad request', 'text/plain; charset=utf-8');
  }
  rel = path.normalize(rel).replace(/^(\.\.[\/\\])+/, '');
  const file = path.join(PUBLIC_DIR, rel);
  if (!file.startsWith(PUBLIC_DIR) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
    return sendText(res, 404, 'Not found', 'text/plain; charset=utf-8');
  }
  // Resolve symlinks: a link inside public/ pointing outside must not be
  // served, even though isFile() passes for it.
  let real;
  try {
    real = fs.realpathSync(file);
  } catch (e) {
    return sendText(res, 404, 'Not found', 'text/plain; charset=utf-8');
  }
  const realPublic = fs.realpathSync(PUBLIC_DIR);
  if (real !== realPublic && !real.startsWith(realPublic + path.sep)) {
    return sendText(res, 404, 'Not found', 'text/plain; charset=utf-8');
  }
  const ext = path.extname(real);
  sendText(res, 200, fs.readFileSync(real), MIME[ext] || 'application/octet-stream');
}

// ---------------------------------------------------------------------------
// Report -> Markdown (used by the per-report export)
// ---------------------------------------------------------------------------
function reportToMarkdown(r) {
  const lines = [];
  lines.push('# ' + (r.title || 'Untitled report'));
  lines.push('');
  lines.push('Status: ' + (r.status || 'draft'));
  if (r.target_name) lines.push('Target: ' + r.target_name);
  if (r.target_url) lines.push('Target URL: ' + r.target_url);
  if (r.target_desc) lines.push('Target description: ' + r.target_desc);
  lines.push('');
  if (r.scope) { lines.push('## Scope'); lines.push(''); lines.push(r.scope); lines.push(''); }
  if (r.recon) { lines.push('## Recon'); lines.push(''); lines.push(r.recon); lines.push(''); }
  if (r.findings) { lines.push('## Findings'); lines.push(''); lines.push(r.findings); lines.push(''); }
  if (r.fixes) { lines.push('## Fixes / Defenses'); lines.push(''); lines.push(r.fixes); lines.push(''); }
  const tests = Array.isArray(r.tests) ? r.tests : [];
  if (tests.length) {
    lines.push('## Tests');
    lines.push('');
    tests.forEach((t) => lines.push('- ' + t));
    lines.push('');
  }
  lines.push('---');
  lines.push('AI Hacker Studio — authorized labs only (PortSwigger Academy / Lakera Gandalf).');
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------
function publicState() {
  return { progress: db.progress, journal: db.journal, reports: db.reports };
}

async function handleApi(req, res, url) {
  const pathname = url.pathname;

  if (req.method === 'GET' && pathname === '/api/state') {
    return sendJson(res, 200, { ok: true, ...publicState() });
  }

  if (req.method === 'GET' && pathname === '/api/export') {
    const body = JSON.stringify(publicState(), null, 2);
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': 'attachment; filename="ai-hacker-studio-backup.json"',
      'Cache-Control': 'no-store',
    });
    return res.end(body);
  }

  const mdMatch = pathname.match(/^\/api\/report\/(\d+)\/markdown$/);
  if (req.method === 'GET' && mdMatch) {
    const id = Number(mdMatch[1]);
    const r = db.reports.find((x) => x.id === id);
    if (!r) return sendJson(res, 404, { ok: false, error: 'report not found' });
    res.writeHead(200, {
      'Content-Type': 'text/markdown; charset=utf-8',
      'Content-Disposition': 'attachment; filename="report-' + id + '.md"',
      'Cache-Control': 'no-store',
    });
    return res.end(reportToMarkdown(r));
  }

  if (req.method !== 'POST') {
    return sendJson(res, 405, { ok: false, error: 'method not allowed' });
  }

  let body;
  try { body = await readBody(req); }
  catch (e) {
    if (e.message === 'body too large') {
      return sendJson(res, 413, { ok: false, error: 'body too large' });
    }
    return bad(res, e.message);
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    return bad(res, 'body must be a JSON object');
  }

  // --- set progress -------------------------------------------------------
  if (pathname === '/api/progress') {
    if (!validProgressKey(body.key)) return bad(res, 'invalid progress key (lab-1..7, lakera-1..10, plan-1..7)');
    if (!STATUSES.has(body.status)) return bad(res, 'invalid status');
    const score = normalizeScore(body.score);
    if (score === undefined) return bad(res, 'score must be a number 0-100 or null');
    const notes = optStr(body.notes, 4000);
    if (notes === null) return bad(res, 'notes must be a string up to 4000 characters');
    const now = new Date().toISOString();
    let entry = db.progress.find((p) => p.key === body.key);
    if (!entry) {
      entry = { key: body.key, status: body.status, score, notes, updated_at: now };
      db.progress.push(entry);
    } else {
      entry.status = body.status;
      entry.score = score;
      entry.notes = notes;
      entry.updated_at = now;
    }
    await saveData(db);
    return sendJson(res, 200, { ok: true, entry });
  }

  // --- add journal entry --------------------------------------------------
  if (pathname === '/api/journal') {
    const title = body.title;
    if (!isStr(title) || title.length < 1 || title.length > 200) return bad(res, 'title is required (1-200 characters)');
    const fields = [
      ['prompt', 4000], ['result', 4000], ['intent', 120], ['technique', 120],
      ['evasion', 120], ['input_channel', 120], ['context_key', 64],
    ];
    const entry = { id: db.nextJournalId, title, created_at: new Date().toISOString() };
    for (const [name, max] of fields) {
      const v = optStr(body[name], max);
      if (v === null) return bad(res, name + ' must be a string up to ' + max + ' characters');
      entry[name] = v;
    }
    db.nextJournalId += 1;
    db.journal.push(entry);
    await saveData(db);
    return sendJson(res, 200, { ok: true, id: entry.id, entry });
  }

  // --- delete journal entry ----------------------------------------------
  if (pathname === '/api/journal/delete') {
    if (!isInt(body.id)) return bad(res, 'id must be an integer');
    const idx = db.journal.findIndex((j) => j.id === body.id);
    if (idx === -1) return sendJson(res, 404, { ok: false, error: 'journal entry not found' });
    db.journal.splice(idx, 1);
    await saveData(db);
    return sendJson(res, 200, { ok: true, deleted: body.id });
  }

  // --- create / update report --------------------------------------------
  if (pathname === '/api/report') {
    const title = body.title;
    if (!isStr(title) || title.length < 1 || title.length > 200) return bad(res, 'title is required (1-200 characters)');
    const fields = [
      ['target_name', 300], ['target_url', 500], ['target_desc', 2000],
      ['scope', 2000], ['recon', 4000], ['findings', 6000], ['fixes', 6000],
    ];
    const values = {};
    for (const [name, max] of fields) {
      const v = optStr(body[name], max);
      if (v === null) return bad(res, name + ' must be a string up to ' + max + ' characters');
      values[name] = v;
    }
    // tests: array of strings, or a JSON string of an array (as the hosted
    // app stores it). Normalised to an array.
    let tests = [];
    if (body.tests !== undefined && body.tests !== null) {
      if (Array.isArray(body.tests)) {
        tests = body.tests;
      } else if (isStr(body.tests)) {
        if (body.tests.length > 12000) return bad(res, 'tests must be up to 12000 characters');
        try { tests = JSON.parse(body.tests); } catch (e) { return bad(res, 'tests string must be a JSON array'); }
      } else {
        return bad(res, 'tests must be an array or a JSON string');
      }
      if (!Array.isArray(tests) || tests.some((t) => !isStr(t) || t.length > 500)) {
        return bad(res, 'tests must be an array of strings up to 500 characters each');
      }
    }
    const status = body.status === undefined ? 'draft' : body.status;
    if (!REPORT_STATUSES.has(status)) return bad(res, 'status must be draft or complete');
    const now = new Date().toISOString();
    if (body.id !== undefined && body.id !== null) {
      if (!isInt(body.id)) return bad(res, 'id must be an integer');
      const r = db.reports.find((x) => x.id === body.id);
      if (!r) return sendJson(res, 404, { ok: false, error: 'report not found' });
      Object.assign(r, values, { title, tests, status, updated_at: now });
      await saveData(db);
      return sendJson(res, 200, { ok: true, id: r.id, report: r });
    }
    const report = { id: db.nextReportId, title, ...values, tests, status, created_at: now, updated_at: now };
    db.nextReportId += 1;
    db.reports.push(report);
    await saveData(db);
    return sendJson(res, 200, { ok: true, id: report.id, report });
  }

  // --- delete report ------------------------------------------------------
  if (pathname === '/api/report/delete') {
    if (!isInt(body.id)) return bad(res, 'id must be an integer');
    const idx = db.reports.findIndex((r) => r.id === body.id);
    if (idx === -1) return sendJson(res, 404, { ok: false, error: 'report not found' });
    db.reports.splice(idx, 1);
    await saveData(db);
    return sendJson(res, 200, { ok: true, deleted: body.id });
  }

  return sendJson(res, 404, { ok: false, error: 'unknown api route' });
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------
// The request handler is exported so Vercel can run it serverless
// (api/index.js). `node server.js` still starts the standalone server.
async function handler(req, res) {
  // Security headers on every response (local runs match production).
  setSecurityHeaders(res);
  const url = new URL(req.url, 'http://localhost');
  const isApi = url.pathname === '/api/state' || url.pathname.startsWith('/api/');
  if (isApi) {
    // Choke point: passphrase gate + write rate limit, before any state
    // is read or written. ensureDb() runs only for requests that pass.
    if (!(await checkApiGuard(req, res))) return;
  }
  await ensureDb();
  if (isApi) {
    await handleApi(req, res, url);
    return;
  }
  serveStatic(req, res, url.pathname);
}

module.exports = handler;

if (require.main === module) {
  const server = http.createServer((req, res) => {
    handler(req, res).catch((e) => {
      // Generic message to the client: internal error text can carry local
      // paths (filesystem / KV errors). Log the detail server-side only.
      console.error('handler error:', e);
      if (!res.headersSent) sendJson(res, 500, { ok: false, error: 'internal error' });
    });
  });
  const PORT = Number(process.env.PORT) || 3000;
  server.listen(PORT, () => {
    console.log('AI Hacker Studio listening on http://localhost:' + PORT);
  });
}
