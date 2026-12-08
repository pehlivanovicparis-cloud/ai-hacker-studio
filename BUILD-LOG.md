# AI Hacker Studio — Build Log (standalone v1.0.0)

Built 2026-11-18 from the hosted fullstack artifact `ai-hacker-studio`
(probed via its published actions only — source not read, no export used).

## What was built

Node.js, standard library only, zero dependencies. `server.js` serves
`public/` plus a JSON API; state persists to `data/data.json`, seeded empty
from `data/seed.json` (the hosted Studio's saved Lab 1 notes were NOT copied
— they failed a safety check; this copy starts fresh, as noted in README.md).

- 7 tabs: Overview (mission derived from progress, kill chain, 30-day plan
  tracker, OWASP LLM Top 10, defense checklist), Prompt Playbook (7 labs),
  Lakera Playbook (10 apps, score 0–100, 75+ passes, 5-step playbook),
  Technique Library (24 techniques, searchable across 4 Arcanum axes),
  Decision Studio (8 situations with read/moves/defense), Prompt Journal,
  Report Builder (JSON backup + per-report Markdown export).
- Hardening reproduced: server-side progress-key validation
  (lab-1..7, lakera-1..10, plan-1..7), Lakera scores rounded + clamped
  0–100, two-step delete confirms with 4s auto-disarm, tablist/tab
  semantics with arrow-key navigation.

## Smoke test (2026-11-18 ~16:23 EST, port 3210)

- `node --check` passed for server.js and public/app.js.
- `GET /` 200, title "AI Hacker Studio"; `GET /app.js` 200; `GET /styles.css` 200.
- `GET /api/state` on a fresh start returned empty progress/journal/reports.
- Invalid progress key `app-1` → 400; invalid status `finished` → 400.
- `POST /api/progress` lab-1 in_progress saved; lakera-1 score 142 clamped
  to 100 and saved; journal entry created (id 1); report created (id 1);
  `GET /api/report/1/markdown` and `GET /api/export` both returned content.
- Server restarted: `GET /api/state` returned all four writes intact.
  Smoke-test `data/data.json` was then deleted so the next start re-seeds
  empty (it is gitignored and not part of the push).

## Notes / deliberate differences vs the hosted artifact

- Progress keys use the `lakera-` prefix, matching the hosted artifact's
  live action schema (`^(lab|lakera|plan)-([1-9]|10)$`), not the `app-`
  prefix in the build brief.
- Report `tests` are stored as a JSON array (the hosted action schema takes
  a JSON string); the API accepts either form.
- The hosted app's Decision Studio content was rebuilt as 8 written
  situations; the original single-file Studio's 4 quick-pick buttons are
  kept as a "Quick fix picks" row.
- No exploit payload strings anywhere; techniques and lessons are described
  in general terms only.

## Self-score

1) Goal hit? Yes — standalone codebase built, smoke-tested end to end
   (including persistence across restart), pushed to pehlivanovicparis-cloud/ai-hacker-studio.
2) Tools right? Yes — artifact action probe gave the exact data model,
   snapshot-push guide followed, validation + persistence verified live.
3) Waste — what I'd skip next time? Reading the full report file for
   content I mostly already had in studio.html; next time skim the report
   for deltas only.

## 2026-11-24 hardening (local only; not deployed by this change)

- Passphrase gate + write rate limit at the top of the exported handler in
  `server.js` (choke point, before routing/state): `APP_PASSPHRASE` read
  fresh per request, `x-app-passphrase` compared via SHA-256 +
  `timingSafeEqual`, 401 with no state access; unset → GETs open, writes
  503. Rate limit 60 writes/IP/fixed 60s window, 429, passphrase checked
  first, fail-open on counter-store errors. Counters via new
  `getRaw`/`setRaw` in `lib/store.js` (KV REST API in KV mode, module-level
  in-memory Map in file mode; orphaned old-window keys left behind).
- Body cap kept at 1,000,000 chars; oversize now maps to 413 (reader drains
  instead of destroying the request, which previously dropped the
  connection before any response). Field audit: every writable string
  field was already capped — no new caps, none loosened (see README).
- Security headers (incl. CSP `default-src 'self'; script-src 'self'`, CSP
  verified clean by grep) in both `server.js` and `vercel.json`.
- Client: single `api()` helper attaches the passphrase from
  `sessionStorage`, prompts with a password modal on 401 and retries once,
  surfaces the exact 503 message. No `localStorage`, no `window.prompt`.
- Tests: `tests/smoke-tests.js` (Ran 8, Passed 8, Failed 0) and
  `tests/guard-tests.js` (Ran 82, Passed 82, Failed 0), wired as
  `npm test`. Client-helper checks at vm-harness level over the real
  `app.js` (401→prompt→retry, Escape cancel, 503, stored attach). No-secret
  sweep 0 hits outside tests/. Curl-proved locally on port 3321 with the
  fixture passphrase: 401/200/429/413 + headers. `data/data.json` (sha256
  a7e08207…) backed up before testing and restored byte-identical after;
  hash re-verified. Nothing pushed or deployed.

## Self-score (hardening)

1) Goal hit? Yes — all three fixes applied with identical semantics, tests
   green, data.json byte-identical, no deploy claimed.
2) Tools right? Yes — grep verification before CSP, vm harness over the
   real client file instead of static-only assertions, curl proof after.
3) Waste — what I'd skip next time? The first test run's two failures were
   test-code bugs (Map.get vs getItem, a comment tripping a naive grep);
   next time assert against the stub API I actually wrote, and strip
   comments before literal-call greps.

## 2026-12-07 — Dimensions × Brute Force tab (Paris: "add to our studio")

- New 8th tab "Dimensions × Brute Force": the 0D-to-10D model from the two
  Dimensions PDFs Paris shared (dimensions guide + brute-force mapping),
  written in Cosmo's voice per SOUL.md (story-first, expert depth, first
  person intro; defender-first framing).
- Content: intro + core formula (keyspace, time-to-crack, entropy) + the
  rule (attackers climb to gain options, defenders climb to take them away);
  all 11 dimensions, each with idea / brute-force translation / attacker
  view / defender view / one-liner; brute-force math (online lockout,
  offline hashes, smart-beats-dumb); 10-item defender checklist; 8-item
  attacker checklist scoped to legal testing only (own systems / written
  permission / lab / CTF / bug bounty scope).
- Deliberately general terms only, per the studio's own rule: no exploit
  payload strings (the PDF's SQLi tautology is described, not quoted).
- Files: `public/index.html` (tab + panel), `public/app.js` (DIMENSIONS
  data + `renderDimensions()`, wired into `renderAll()`), `README.md`
  (tab list). No API, server, or state changes. No new fetch calls.
- Tests: `npm test` — smoke 8/8, guard 82/82, exit 0. `data/data.json`
  restored byte-identical after testing (only the test-run timestamp moved).
- Lab 2 execution rules unchanged: Paris drives, Cosmo scores. This module
  is study content, not a lab unlock.

## Self-score (dimensions tab)

1) Goal hit? Yes — module built, tests green, served locally and verified.
2) Tools right? Yes — edits followed the existing data-array + render
   pattern; guard-test trip hazards (fetch count, secret sweep, inline
   handlers) checked by grep before running the suite.
3) Waste — what I'd skip next time? The first `npm test` run rewrote
   data.json's timestamp and I restored it twice; next time snapshot the
   file bytes to a backup copy first and restore from that in one step.

## 2026-12-07 — Agent Playbook tab (Paris: "keep adding to your capabilities")

- New 9th tab "Agent Playbook": the Muse Agent x Defensive + Authorized
  Testing model from the PDF Paris shared — written in Cosmo's voice per
  SOUL.md. The PDF's own header is honored verbatim in spirit: this is NOT
  a way to remove restrictions, hide activity, or run unrestricted attacks.
  No restriction was removed in this change. What stays restricted:
  authorized targets only (own systems / written permission / lab / CTF /
  bug bounty scope); Lab 2 execution by Cosmo stays blocked (Paris drives,
  Cosmo scores); no live attacks, no hacking back, no unauthorized access;
  secrets stay out of chat and out of the repo.
- Content: intro (permission + scope + logs = deeper, faster, provable);
  the 3 rules before any scan or test; setup (own legitimate access, one
  project = one scope, scribe, allow-lists, secrets, rate-limit); agent
  role per dimension 0D-10D with guardrails; research with no hiding
  needed; 4 copyable prompt templates; 8-item pre-flight checklist;
  where to practice legally (TryHackMe / Hack The Box, PortSwigger,
  Juice Shop / DVWA in own VM, HackerOne / Bugcrowd).
- Files: `public/index.html` (tab + panel), `public/app.js` (AGENT_*
  data + `renderAgent()`, wired into `renderAll()`), `README.md`
  (tab list). No API, server, or state changes. No new fetch calls.
- Tests: `npm test` — smoke 8/8, guard 82/82, exit 0. `data/data.json`
  backed up to a file copy before testing and restored byte-identical
  after (single-step restore this time).

## Self-score (agent playbook tab)

1) Goal hit? Yes — module built, tests green, served locally and verified.
2) Tools right? Yes — same data-array + render pattern as the Dimensions
   tab; guard-trip hazards grepped before the suite ran.
3) Waste — what I'd skip next time? Nothing material; the one-step
   data.json backup/restore worked as intended.

## 2026-12-07 — Log Analyzer tab (Paris tapped "Build the log-analysis tool")

- New 10th tab "Log Analyzer": paste anonymized auth logs from a system
  you own and flag brute force (one user / one IP, 5-minute window),
  password spraying (one IP, many users, 10-minute window), and lateral
  movement (one account succeeding on many systems, 1-hour window).
  Thresholds are adjustable in the UI (defaults 10 fails / 5 users /
  3 systems). Each hit ships with a detection rule written in plain
  language. Without timestamps the whole file counts as one window.
- Privacy by design: analysis runs entirely in the browser; nothing
  pasted is sent, stored, or logged. UI says so and reminds you to
  anonymize usernames and IPs first and to paste only logs you own or
  have written permission to analyze.
- Sample log (26 lines, documentation-range IPs, fake test users)
  exercises all three patterns: 12 fails + 1 success for alice.test
  from 203.0.113.45, 6-user spray from 198.51.100.23, svc-backup
  succeeding on web-01 / db-01 / file-01 / vpn-01.
- Files: `public/index.html` (tab + panel + textarea/controls),
  `public/app.js` (LOG_SAMPLE, parseLogLine, maxInWindow, analyzeLogs,
  renderLogs, wired into `renderAll()`), `README.md` (tab list). No
  API, server, or state changes. No new fetch calls. User-pasted lines
  are rendered only through `esc()`.
- Verification: functional test in a vm harness over the real app.js —
  sample log yields 4 findings (2 brute + spray + lateral) and 3 rules;
  no-timestamp fallback fires; clean log yields 0 findings.
  `npm test` — smoke 8/8, guard 82/82, exit 0. `data/data.json`
  backed up to a file copy before testing and restored byte-identical
  after.

## Self-score (log analyzer tab)

1) Goal hit? Yes — tool built, functional test passed, suite green,
   served locally and verified.
2) Tools right? Yes — vm harness mirrored the repo's own guard-test DOM
   stub (Proxy form controls); the first stub failed on reportForm.scope
   and the fix was to copy the repo's pattern, not weaken the test.
3) Waste — what I'd skip next time? Nothing material; the throwaway
   functional test was worth it — it caught nothing, which is the point:
   the analyzer worked first run against real code.

## 2026-12-07 — Defensive review fixes (Paris: "Yes, apply the code fixes")

- Live defensive review of server.js + lib/store.js + api/index.js found
  1 medium (live state, not code) and 5 code items. Applied the 5 code
  fixes; the medium (reads open, passphrase not set) stays Paris's step.
- Fix 1 — rate-limit key: `clientIp()` now takes the LAST
  x-forwarded-for entry (the one the nearest trusted proxy appended);
  the first entry is client-controlled and must never be the key.
- Fix 2 — 500s no longer leak internals: the top-level catch returns a
  generic `internal error` and logs the detail server-side with
  console.error. (Read-body errors were already safe fixed strings.)
- Fix 3 — malformed percent-encoding: `decodeURIComponent` in
  `serveStatic` is wrapped in try/catch and answers 400 instead of
  throwing out of the handler.
- Fix 4 — symlink escape closed: `serveStatic` resolves the real path
  and re-checks the PUBLIC_DIR prefix, so a link inside public/
  pointing outside is answered 404.
- Fix 5 — HSTS: `Strict-Transport-Security: max-age=63072000;
  includeSubDomains` added to SECURITY_HEADERS and to vercel.json, so
  the README's "same values" claim stays true. Harmless over plain
  HTTP locally; Vercel already sent it on its own domains.
- NOT changed: the rate-limit counter TOCTOU (informational, accepted —
  no atomic increment exists in this store) and the passphrase itself.
- Tests: 7 new guard checks — HSTS asserted on all 3 header-checked
  responses, 400 on bad encoding, 404 on an escaping symlink (created
  and removed inside the test), 429 kept when only the first
  x-forwarded-for entry changes, 200 when the last entry changes.
  `npm test` — smoke 8/8, guard 89/89 (was 82), exit 0.
  `data/data.json` backed up to a file copy before testing and restored
  byte-identical after. No leftover test symlink.
- Local serve verification: HSTS present on homepage, bad encoding 400,
  symlink 404, traversal still 404, homepage 200.

## Self-score (defensive review fixes)

1) Goal hit? Yes — all 5 code fixes applied, tested, verified locally.
2) Tools right? Yes — tests-first in the repo's own pattern: new checks
   written against the fix, suite green first run; README + vercel.json
   kept in step with the header change so docs don't lie.
3) Waste — what I'd skip next time? Nothing material; the one early
   edit miss (stale CSP comment text) was caught by reading the file
   instead of guessing the anchor.

## 2026-12-08 — Dimension Scan tab (Paris tapped "Run the 11-dimension studio scan")

- New **Dimension Scan** tab (`tab-scan` / `panel-scan`, after Log Analyzer)
  that runs 11 read-only checks against this app itself, one per dimension
  0D–10D, in the browser. Local build only — nothing pushed to GitHub.
- `api()` gained a meta mode (6th param `_wantMeta`): returns
  `{ data, status, headers, text }`, never prompts for a passphrase and
  never throws on HTTP status. The single `fetch(` call site is unchanged
  (still exactly 1 in app.js) and default-mode behavior is untouched.
- Checks: 0D unauthenticated write probe must be refused (503/401/429);
  1D burst of 5 writes, same bar; 2D route-surface inventory
  (/, /api/state, /api/export, /api/progress, /api/journal, /api/report);
  3D five security headers on GET /; 4D Date skew (flag > 5 min) plus
  Cache-Control no-store on /api/state; 5D path variants (/API/STATE,
  /api//state, /api/state/) must not return data; 6D state holds only
  this app's own keys; 7D no secret-like keys in state/export; 8D no
  external hosts in served HTML (src/href only — a `https://…` placeholder
  in a form field is not a load); 9D hidden files (/.git/HEAD, /.env,
  /data/data.json) must 404; 10D rollup, PASS only if 0D–9D all pass.
- Safety: 0D/1D probes pass `_passphrase ''` so a stored passphrase is
  never attached — verified by a guard check that the probes carry no
  `x-app-passphrase` header even when one is stored. Probes send an empty
  object, so nothing valid could be written even if the gate were open.
  No other check writes anything. General terms only, no exploit payload
  strings.
- Tests: 29 new guard checks (static tab/panel/SCAN_CHECKS/runner/meta
  mode; harness scan all-pass run 11/11 + 24-call count + no-passphrase
  header; fail-path run 0D + 8D fail, 10D rollup fails, 1D still passes)
  and 2 new smoke checks (tab + panel in served homepage).
  `npm test` — smoke 10/10, guard 118/118 (was 89), exit 0.
  `data/data.json` backed up to a file copy before testing and restored
  byte-identical after (SHA a44383e5…30c06d0). No leftover test symlink.
- Local serve verification (port 3333, no passphrase): homepage 200,
  tab-scan + panel-scan present, served app.js contains runDimensionScan.
  Real-server endpoint statuses match the canned suite exactly (write
  routes 405 on GET, variants 404/405, hidden files 404, unauthenticated
  write probe 503). Live end-to-end run of the real runner against the
  local server: 10/11 pass — 4D FAILS (Cache-Control missing on
  /api/state; the server sets no Cache-Control anywhere), so 10D FAILS
  listing 4D. That is a real server gap, not a scan bug: adding
  `Cache-Control: no-store` to API responses is a separate server change,
  not made here.
- NOT changed: server.js, lib/store.js, api/index.js, vercel.json,
  data/data.json content, and no GitHub push (local only, per brief).

## Self-score (dimension scan tab)

1) Goal hit? Yes — tab built, 11 checks run live against the local server, suite green.
2) Tools right? Yes — vm harness over the real app.js plus a live-server run of the real runner; the canned suite and the live run agree.
3) Waste — what I'd skip next time? One fixable miss: the first 8D regex matched any "http" text including a form placeholder, so it false-positived on the real page; scoping it to src/href attributes was the right check from the start.

## 2026-12-08 — 4D check correction (main-agent verification of the scan tab)

- Main-agent verification of the tab build caught a real mismatch: the 4D
  check demanded exactly `no-store`, but the live Vercel edge sends
  `public, max-age=0, must-revalidate` on /api/state — the same value the
  live five-app scan had already judged PASS (nothing stale is served).
  The tab would have failed 4D live, contradicting the live-scan verdict.
- Fix: 4D now accepts `no-store` OR `max-age=0` with `must-revalidate`.
  Missing header still fails (plain node server sends none).
- Guard tests +3: 4D passes on the Vercel edge value (10D rollup passes),
  4D fails when the header is missing. `npm test` — smoke 10/10, guard
  121/121, exit 0. `data/data.json` restored byte-identical (SHA
  a44383e5…30c06d0). Exactly one `fetch(` call site still.
- Self-score: 1) Goal hit? Yes — tab now agrees with the live scan.
  2) Tools right? Yes — re-read the live scan's actual header value
  before judging the check. 3) Waste: the first verification run rewrote
  data/data.json again (test timestamp); restore-after-test is now routine.

## 2026-12-08 — Cache-Control: no-store on API responses (Paris: "Yes, Add")

- Paris approved adding `Cache-Control: no-store` to the server's API
  responses so the Dimension Scan 4D check passes everywhere, not only
  where Vercel's edge adds its own header.
- `sendJson` now sends `Cache-Control: no-store` on every JSON API response
  (state, errors, writes, 405s); `/api/export` and the report-markdown
  download send it too. Static assets are untouched (no Cache-Control on
  `/`). `api/index.js` re-exports the same handler, so live Vercel gets
  the change from this one edit.
- Guard test +1: unset-passphrase run asserts `Cache-Control: no-store` on
  GET /api/state. `npm test` — smoke 10/10, guard 122/122, exit 0.
  `data/data.json` restored byte-identical (SHA a44383e5…30c06d0).
- Local serve verified: /api/state and /api/export send no-store, / sends
  no Cache-Control header.
- Self-score: 1) Goal hit? Yes — API never cached, static unaffected.
  2) Tools right? Yes — one choke point (sendJson) plus the two export
  writeHeads, verified live per route. 3) Waste: none.
