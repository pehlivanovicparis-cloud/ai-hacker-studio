# AI Hacker Studio

Become an AI Hacker by 2027 — a study tracker for LLM red-teaming, built for
authorized labs only: **PortSwigger Web Security Academy** (Web LLM Attacks,
7 labs) and **Lakera Gandalf Agent Breaker** (10 apps). It also carries the
Arcanum Prompt Injection Taxonomy (v1.5+), the OWASP LLM Top 10 (2025), a
decision studio, a prompt journal, and a red-team report builder.

**Ethics rule:** everything here is for authorized, intentionally-vulnerable
labs. Never use these techniques against production systems or any system
without explicit written authorization.

## What it does

- **Overview** — current mission (derived from real progress), the six-step
  kill chain (RECON → MAP → INJECT → AMPLIFY → EXFIL/IMPACT → DEFEND), level
  path (Beginner → Master → Pro → Executive), 30-day plan tracker, OWASP LLM
  Top 10, defense checklist.
- **Prompt Playbook** — the 7 PortSwigger labs with steps, lessons and
  defenses; mark each lab not started / in progress / done and keep writeup
  notes.
- **Lakera Playbook** — the 10 Gandalf apps with score entry (0–100, 75+
  passes), plus the 5-step Phase 2 playbook.
- **Technique Library** — 24 Arcanum techniques, searchable across the four
  taxonomy axes (intent, technique, evasion, input channel).
- **Dimensions × Brute Force** — the 0D-to-10D attack model: each dimension
  mapped to a brute-force concept with attacker view, defender view, the
  core keyspace math, a defender checklist, and a legal-testing-only
  attacker checklist. Learn it as a defender first.
- **Agent Playbook** — using your Muse agent for defense + authorized
  testing: the 3 rules before any scan, setup (one project = one scope,
  scribe, allow-lists, secrets, rate limits), agent role per dimension,
  research with full logging, copyable prompt templates, pre-flight
  checklist, and where to practice legally.
- **Log Analyzer** — paste anonymized auth logs from a system you own and
  flag brute force, password spraying, and lateral movement, with a
  detection rule for each hit. Runs entirely in the browser; nothing you
  paste is sent anywhere.
- **Dimension Scan** — 11 read-only checks against this app itself, one per
  dimension (0D–10D), run in the browser through the same API helper:
  unauthenticated write probes that must be refused, route surface,
  security headers, clock skew and cache headers, path-variant bypass,
  state-key isolation, secret-like key sweep, external hosts in served
  HTML, and hidden files. 10D is the rollup verdict. The live five-app
  scan is run separately by Cosmo.
- **Decision Studio** — 8 field situations, each with what to read, what
  moves to try, and what defense to recommend.
- **Prompt Journal** — log prompts with Arcanum classification fields.
- **Report Builder** — red-team report template (scope prefilled to
  authorized labs only), with per-report Markdown export and a whole-state
  JSON backup export.

Progress keys are validated server-side: `lab-1`–`lab-7`, `lakera-1`–`lakera-10`,
`plan-1`–`plan-7`. Lakera scores must be numbers; they are rounded and clamped
to 0–100. Deletes are two-step with a 4-second auto-disarm.

## Run it

Requires Node.js 18+ (standard library only — zero dependencies, nothing to
install).

```sh
node server.js
```

Then open http://localhost:3000. To use another port:

```sh
PORT=4000 node server.js
```

## How progress is stored

State lives in `data/data.json`, created from `data/seed.json` on first run.
`data/data.json` is gitignored — it holds your progress, journal entries and
reports. The committed `data/seed.json` is **empty**: this standalone copy
starts fresh. Nothing is copied over from any hosted version; saved notes from
the hosted Studio were not carried into this repository.

To back up, use the **Download JSON backup** button in the Report Builder tab
(or `GET /api/export`). To restore, replace `data/data.json` with the backup
and restart the server.

## Security (hardened 2026-11-24)

All `/api/*` requests pass through one guard at the top of the exported
handler in `server.js`, before any routing or state access. Static assets
are not gated (they only gain the security headers below).

- **Passphrase gate.** Set the `APP_PASSPHRASE` environment variable (see
  Setup below). When set, every `/api/*` request — GET, POST, DELETE, PUT —
  must carry the header `x-app-passphrase` equal to that value; the server
  compares SHA-256 hashes of both values with `crypto.timingSafeEqual`, so
  unequal lengths are safe. A missing or wrong header gets
  `401 {"ok":false,"error":"unauthorized"}` and no state is read or written.
  The header value is never logged. The env var is read fresh on every
  request — it is never cached and there is no file, seed, or default
  fallback value.
- **Transitional behaviour while unset.** If `APP_PASSPHRASE` is not set,
  GETs stay open and every write (POST/DELETE/PUT to `/api/*`) is refused
  with `503 {"ok":false,"error":"passphrase not configured"}` without
  touching state. Set the passphrase to close this down.
- **Write rate limit.** POST/DELETE/PUT to `/api/*` are limited to 60 writes
  per client IP per fixed 60-second window (`Math.floor(Date.now()/60000)`).
  The 61st write gets `429 {"ok":false,"error":"rate limited"}`. The IP is
  the last entry of `x-forwarded-for` (the one the nearest trusted proxy
  appended — the first entry is client-controlled and must never be the
  key), else the socket address, sanitized and capped at 64 chars. Reads
  are never rate-limited, and the passphrase check runs first, so
  unauthenticated requests consume no budget. Counters live in
  `lib/store.js` `getRaw`/`setRaw` (`rl:<window>:<ip>` holding
  `{"count": n}`): Vercel KV when KV env is set, otherwise a module-level
  in-memory Map. Orphaned old-window keys are left behind (acceptable — they
  are small and keyed by window). If the counter store throws, the guard
  fails open and allows the request.
- **Body cap.** Request bodies over 1,000,000 chars are rejected with
  `413 {"ok":false,"error":"body too large"}`. (The cap itself is unchanged
  from before; the reader now drains an oversize body instead of destroying
  the request, because destroying it closed the connection before the 413
  could be sent.)
- **Field length limits.** Every state-writing route was audited: all
  writable string fields already carried caps (progress notes ≤4000;
  journal title ≤200, prompt/result ≤4000, intent/technique/evasion/
  input_channel ≤120, context_key ≤64; report title ≤200, target_name ≤300,
  target_url ≤500, target_desc/scope ≤2000, recon ≤4000, findings/fixes
  ≤6000, tests items ≤500 each / JSON-string form ≤12000; progress keys
  match a fixed regex and statuses are enums). No new string caps were
  needed and no existing limit was loosened.
- **Security headers.** Every response (local and production) carries:
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: same-origin`,
  `Permissions-Policy: camera=(), microphone=(), geolocation=()`,
  `Strict-Transport-Security: max-age=63072000; includeSubDomains`, and a
  Content-Security-Policy (see below). The same values are declared in
  `vercel.json` `headers` for source `/(.*)`. Every `/api/*` response also
  carries `Cache-Control: no-store` (set in `sendJson` and the two export
  endpoints) — API state is never cached; static assets are unaffected.
- **Content-Security-Policy decision.** CSP is
  `default-src 'self'; script-src 'self'`, in both `server.js` and
  `vercel.json`. Verified by grep on 2026-11-24: `index.html` has a single
  external `<script src="app.js">`, no inline `<script>` blocks, no inline
  event-handler attributes, no `eval`/`new Function`, no `javascript:` URLs,
  and no external resources (the only `https://…` text is a form
  placeholder). Curated content is rendered via `innerHTML`, but every
  user/state value passes through the `esc()` encoder, and no feature
  requires script execution beyond the app's own script — so
  `script-src 'self'` is safe here.
- **Client passphrase flow.** All `/api/*` traffic goes through the single
  `api()` helper in `public/app.js` (the only `fetch` call site). It
  attaches `x-app-passphrase` from `sessionStorage` key `appPassphrase`
  (never `localStorage`, never the URL, never logged). On a 401 it shows a
  small modal overlay with a password input (Escape cancels, overlay
  removed afterwards — no `window.prompt`), stores the entry in
  `sessionStorage` only, and retries the failed call exactly once. A 503
  `passphrase not configured` on a write throws an error carrying that
  exact message, which the existing `alert()` call sites surface.

## Setup

1. In the Vercel dashboard, open this project's Settings → Environment
   Variables and add `APP_PASSPHRASE` with a strong value you generate
   (never commit a value, never reuse a value from another app). Apply it
   to Production (and Preview if you use it), then redeploy.
2. Locally, run with the variable in the environment, e.g.
   `APP_PASSPHRASE=<your value> PORT=3000 node server.js` — do not put the
   value in any file. Without it, reads stay open and writes return 503
   (see above).
3. In the browser, the first API call that needs the passphrase shows the
   prompt; the entry lives in `sessionStorage`, so it lasts for the tab
   session only — a new tab prompts again.

## Tests

```sh
npm test
```

`tests/smoke-tests.js` boots the server and checks the homepage and
`/api/state`; `tests/guard-tests.js` covers the passphrase gate (401/200/
wrong header, unset 503 behaviour), the 61st-write 429, the 413 body cap,
security headers, the client helper via a Node `vm` harness over the real
`public/app.js` (401 → prompt → retry, Escape cancel, 503 surfacing,
stored-passphrase attach), static helper assertions, and a no-secret sweep.
Both spawn their own server on a test port with the obviously-fake fixture
passphrase; the write tests mutate `data/data.json`, so restore it from
backup afterwards if you run them against live state (it is gitignored).

## API

- `GET /api/state` — progress, journal entries, reports.
- `POST /api/progress` — `{key, status, score?, notes?}`.
- `POST /api/journal` — create a journal entry.
- `POST /api/journal/delete` — `{id}`.
- `POST /api/report` — create or update a report (pass `id` to update).
- `POST /api/report/delete` — `{id}`.
- `GET /api/export` — whole-state JSON backup.
- `GET /api/report/:id/markdown` — one report as Markdown.

## License

© 2026 Paris Pehlivanovic. All rights reserved. See `LICENSE`.
