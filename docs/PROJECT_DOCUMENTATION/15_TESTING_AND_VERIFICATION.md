# 15 — Testing and Verification

| Section | Topic |
| --- | --- |
| 1 | What is tested — and what is not |
| 2 | Test stack and configuration |
| 3 | Backend test inventory (90 tests) |
| 4 | Frontend test inventory (9 tests) |
| 5 | Running the suites |
| 6 | Verified results |
| 7 | How the tests work |
| 8 | Live verification scenarios |
| 9 | Manual browser smoke checklist |
| 10 | API smoke checks |
| 11 | When something fails |
| 12 | Related documents |

This document records the automated test suites, the exact number of tests, how to run them, and
how to verify the running application safely. Counts and file names were checked against
`backend/tests/*.test.js`, `frontend/src/test/*.test.jsx`, the two Vitest configs, and a local run
of `npm test` and `npm run build`.

Captured output for the current release is retained in
`report/evidence/npm-test.txt`, `report/evidence/npm-build.txt`,
`report/evidence/scan.json`, and `report/evidence/live-summary.txt`. Verified results below cite
those files; headings marked **Illustrative output** are examples instead, and timings, paths,
and timestamps vary by machine.

---

## 1. What is tested — and what is not

```mermaid
flowchart TD
    A["npm test<br/>(root workspace)"] --> B["npm run test -w backend"]
    A --> C["npm run test -w frontend"]
    B --> D["Vitest: 12 files / 90 tests<br/>node environment + Supertest"]
    C --> E["Vitest: 9 files / 9 tests<br/>jsdom + Testing Library"]
    D --> F["99 tests total"]
    E --> F
    F --> G["npm run build<br/>separate production check"]
```

| Layer | Tested | Not tested |
| --- | --- | --- |
| Backend check engines | Stable check IDs, PASS/FAIL/WARNING/ERROR/NOT_APPLICABLE decisions, evidence fields, missing tools, unreadable policy | Real production hosts — tests use fixtures |
| Backend safety | Approved commands, safe paths, loopback-only clients, no mutating calls in scanners | Actual hardening changes (the application never makes them) |
| Backend API | Health, validation, history, status updates, comparison, settings, report formats, concurrent scan rejection | Remote clients outside loopback (intentionally refused) |
| Frontend pages | Rendering of real API-shaped fixture data, filter/list/detail content, report hrefs, comparison figures | Pixel-perfect styling or live network conditions |
| Production build | Vite build succeeds and emits lazy chunks | Runtime behaviour of a deployed public server (the app is loopback-only) |

The tests **never require root** and never modify the machine's SSH, firewall, or file
permissions. They use in-memory/fixture data. Live scenarios that *do* change a host belong on a
disposable VM and are described in section 8.

---

## 2. Test stack and configuration

| Tool | Where declared | Purpose |
| --- | --- | --- |
| `vitest` | `backend/package.json` (`^3.0.5`), `frontend/package.json` (`^3.1.1`) | Test runner for both workspaces |
| `supertest` | `backend/package.json` (`^7.0.0`) | HTTP-level tests against the Express app |
| `@testing-library/react` | `frontend/package.json` (`^16.3.0`) | Render components and query the DOM |
| `jsdom` | `frontend/package.json` (`^26.1.0`) | Browser-like DOM for frontend tests |
| Root `npm test` | `package.json` | Runs backend tests, then frontend tests |

**Backend — `backend/vitest.config.js`:**

```javascript
test: {
  environment: 'node',
  include: ['tests/**/*.test.js'],
  testTimeout: 20000,
}
```

**Frontend — `frontend/vite.config.js`:**

```javascript
test: {
  environment: 'jsdom',
  setupFiles: './src/test/setup.js',
  include: ['src/**/*.test.{js,jsx}'],
}
```

`frontend/src/test/setup.js` calls `cleanup()` after each test and installs two polyfills missing
from jsdom: a no-op `ResizeObserver` class and a `window.matchMedia()` stub returning
`matches: false`. These exist because Recharts needs DOM measurement APIs.

---

## 3. Backend test inventory (90 tests)

There are **12 backend test files with 90 `it(...)` calls** in total.

| File | Tests | What it covers |
| --- | --- | --- |
| `tests/api.test.js` | 5 | Health/system/modules response shape; strict request validation and concurrent scan rejection; history, status updates, and JSON/HTML/PDF reports; history comparison, settings, and safe audit deletion; the four user/permission audit routes |
| `tests/checkScoring.test.js` | 8 | Check-result scoring: `PASS`, `WARNING`, `FAIL`, `ERROR`, `SKIPPED`, and `NOT_APPLICABLE` handling; `INFO`-severity `WARNING` deducts 0 and still appears in the summary; clamping at zero |
| `tests/firewallChecks.test.js` | 8 | Eight stable firewall checks and evidence fields; no firewall tool; unreadable policy as ERROR; default-deny UFW pass; default-allow and unrestricted SSH accept failures; IPv6 ACCEPT failure; wildcard vs loopback listeners; `ss` output parsing |
| `tests/firewall.test.js` | 5 | nftables as the enforcing implementation when UFW is inactive; missing tool reported separately from an open policy; UFW defaults, outbound policy, and unrestricted allows; insufficient permissions; read-only command wiring |
| `tests/permissionChecks.test.js` | 26 | All eleven `PERM-*` checks: sensitive file modes, shadow, sudoers, SSH keys, SUID/SGID baseline, writable privileged binaries, sticky bit, world-writable paths, symlinks, scan completeness, and `PERM-011` mount-option statuses including Debian-family `SKIPPED`/INFO |
| `tests/permissions.test.js` | 4 | World-writable sensitive files and symlink refusal; broad shadow permissions and unexpected SUID binaries; loose SSH private key and file limit; excluded filesystem roots |
| `tests/safety.test.js` | 3 | No shell/mutating filesystem calls in scanners; rejection of unapproved commands and unsafe paths; refusal of non-loopback API clients |
| `tests/scoring.test.js` | 4 | Score starts at 100 and applies weights once per duplicate; resolved/false-positive ignored and score clamped at zero; password-hash redaction; new/persistent/resolved comparison |
| `tests/sshChecks.test.js` | 8 | Stable IDs for all required checks; hardened configuration pass; password auth and root login failures with evidence; world-writable/non-root config files; weak cryptography; weakening directives as warnings; unreadable service state as ERROR; daemon checks not-applicable when server is absent |
| `tests/ssh.test.js` | 5 | `Include` precedence; `sshd -T` as effective configuration; missing OpenSSH without invented settings; rejected includes outside config directory and world-writable file; `Match` blocks recorded as a limitation |
| `tests/userChecks.test.js` | 11 | All twelve `USR-*` checks: database readability, UID 0 and duplicates, admin groups, shells, empty fields, hashes in passwd, sudoers and NOPASSWD, aging, and unusual indicators; hash-free evidence |
| `tests/users.test.js` | 3 | UID 0, sudo membership, interactive system shells; empty shadow password without storing the hash; temporary account files and unreadable shadow file |

`userChecks.test.js`, `permissionChecks.test.js`, and `checkScoring.test.js` test the pure check
engines and the shared scoring functions; `users.test.js` and `permissions.test.js` test the
scanners. All four modules are enabled by default, so these engines are part of the running API
and dashboard, not dormant code.

---

## 4. Frontend test inventory (9 tests)

There are **9 frontend test files, each with one `it(...)` call**.

| File | Test | Assertions it makes |
| --- | --- | --- |
| `src/test/overviewPage.test.jsx` | Renders score, module status, system information, and real audit activity | Heading `Security Overview`; score `77`; distribution `Parrot Security`; both module names; username `swaroop`; memory string `2.0 GiB / 8.0 GiB`. Recharts is mocked with `<div>` stand-ins. |
| `src/test/sshPage.test.jsx` | Renders real check results, evidence, and stored findings | Heading `SSH Security`; `PasswordAuthentication is enabled`; `Fail` badge; evidence `PasswordAuthentication yes`; impact and remediation text; stored finding title. |
| `src/test/firewallPage.test.jsx` | Renders real check results and listening socket evidence | Heading `Firewall Security`; check title; evidence string; `All interfaces` scope; process name `sshd` from `summary.modules.firewall.listeners`. |
| `src/test/usersPage.test.jsx` | Renders user check results and stored findings | Heading `Users & Privilege`; `USR-002` title and evidence; the stored `Unexpected account has UID 0` finding. |
| `src/test/permissionsPage.test.jsx` | Renders permission evidence without treating every SUID binary as a vulnerability | Heading `File Permissions`; a `PERM-005` fixture check (`SUID and SGID baseline`) shown as `PASS` with its metadata evidence. |
| `src/test/findingsPage.test.jsx` | Loads, filters, and shows real finding evidence | Heading `Findings`; finding title; risk text; `1 stored finding match these filters.`; presence of `Workflow status`. |
| `src/test/historyPage.test.jsx` | Lists stored audits and shows comparison results | Heading `Audit History`; `2 stored audits. Select up to two to compare.`; two labelled checkboxes; two check-score values. |
| `src/test/reportsPage.test.jsx` | Offers real report downloads for a completed audit | Heading `Reports`; exact `href` values `/api/reports/<id>/json` and `/api/reports/<id>/csv`; presence of HTML and PDF links. |
| `src/test/settingsPage.test.jsx` | Shows running configuration and host context | Heading `Settings`; bind host `127.0.0.1`; `ssh, firewall`; `Disabled (read-only)`; registered module name. |

Every frontend test mocks `../services/api`, so no server or real host is contacted. The fixtures
deliberately use API-shaped objects (envelope contents, check IDs, timestamps) so a test failure
usually means the page stopped rendering real fields correctly.

---

## 5. Running the suites

From the project root:

```bash
cd ~/NixShield
npm test
npm run build
```

| Command | Effect |
| --- | --- |
| `npm test` | Runs `npm run test -w backend && npm run test -w frontend`; stops if backend tests fail |
| `npm run test -w backend` | Backend only — 90 tests in 12 files |
| `npm run test -w frontend` | Frontend only — 9 tests in 9 files |
| `npm run build` | Runs `vite build` in the frontend workspace; writes `frontend/dist` |
| `npm run scan` | Not a test — performs a real read-only audit with the CLI |

To run a single file during development, use the workspace runner with a path filter, for example
`npm run test -w frontend -- src/test/reportsPage.test.jsx`.

---

## 6. Verified results

A local run on the repository state used for these documents produced the following. The
summaries below are **captured output (abridged)** from
`report/evidence/npm-test.txt`; timing values and timestamps differ on every machine.

Backend summary:

```text
 ✓ tests/firewallChecks.test.js (8 tests)
 ✓ tests/sshChecks.test.js (8 tests)
 ✓ tests/checkScoring.test.js (8 tests)
 ✓ tests/firewall.test.js (5 tests)
 ✓ tests/permissions.test.js (4 tests)
 ✓ tests/users.test.js (3 tests)
 ✓ tests/ssh.test.js (5 tests)
 ✓ tests/safety.test.js (3 tests)
 ✓ tests/permissionChecks.test.js (26 tests)
 ✓ tests/userChecks.test.js (11 tests)
 ✓ tests/scoring.test.js (4 tests)
 ✓ tests/api.test.js (5 tests)

 Test Files  12 passed (12)
      Tests  90 passed (90)
```

Frontend summary:

```text
 ✓ src/test/permissionsPage.test.jsx (1 test)
 ✓ src/test/settingsPage.test.jsx (1 test)
 ✓ src/test/historyPage.test.jsx (1 test)
 ✓ src/test/usersPage.test.jsx (1 test)
 ✓ src/test/sshPage.test.jsx (1 test)
 ✓ src/test/reportsPage.test.jsx (1 test)
 ✓ src/test/findingsPage.test.jsx (1 test)
 ✓ src/test/firewallPage.test.jsx (1 test)
 ✓ src/test/overviewPage.test.jsx (1 test)

 Test Files  9 passed (9)
      Tests  9 passed (9)
```

| Measure | Verified value | Evidence |
| --- | --- | --- |
| Backend tests | 90 passed in 12 files | `report/evidence/npm-test.txt` |
| Frontend tests | 9 passed in 9 files | `report/evidence/npm-test.txt` |
| Combined `npm test` | **99 tests** | `report/evidence/npm-test.txt` |
| `npm run build` | Succeeded; lazy page chunks plus shared chunks and CSS emitted | `report/evidence/npm-build.txt` |

A successful build creates `frontend/dist/index.html` and hashed asset files such as
`index-*.js`, `OverviewPage-*.js`, and `api-*.js`. The largest chunk was below Vite's default
warning threshold. Chunk sizes are documented in
[11 — Frontend and UI](11_FRONTEND_AND_UI.md), section 10.

---

## 7. How the tests work

| Technique | Where | Why |
| --- | --- | --- |
| Fixture objects | All backend engine tests | Deterministic SSH policy text, `ss` output, and file metadata instead of real host state |
| Supertest HTTP calls | `backend/tests/api.test.js` | Exercises Express routes, Zod validation, error envelope, and middleware without a listening port |
| Mocked API module with `vi.mock` | All nine frontend tests | Pages receive predictable data; tests stay fast and offline |
| Mocked Recharts | `overviewPage.test.jsx` | Avoids SVG layout APIs that jsdom does not implement |
| `ResizeObserver` and `matchMedia` stubs | `src/test/setup.js` | Prevent chart/browser API errors under jsdom |
| `afterEach(cleanup)` | `src/test/setup.js` | Removes rendered DOM between tests so queries do not leak |
| Real SQLite temp databases | Backend API/service tests | Verifies persistence, history, and deletion without touching `data/nixshield.sqlite` |

The production code path is different: a real audit runs `sshd -T`, `ufw status verbose`, `ss
-tulpen`, and other read-only commands on the current host through a fixed-path `execFile` runner.
No test substitutes for that live evidence.

---

## 8. Live verification scenarios

These scenarios **change host state** and must only be run on a disposable VM or test machine.
NixShield itself never makes these changes. After each change, run `npm run scan` or click
**Run read-only audit** in the dashboard. The full matrix is in
[the verification scenarios document](../VERIFICATION.md).

| Scenario | Change on the test host | Expected auditor result |
| --- | --- | --- |
| SSH absent | `sudo apt remove openssh-server` | `SSH-001` PASS; daemon checks `NOT_APPLICABLE`; no invented root-login FAIL |
| SSH inactive | `sudo systemctl stop ssh` | `SSH-002` WARNING/LOW; effective configuration still assessed |
| Root login with password | `PermitRootLogin yes` and `PasswordAuthentication yes`, then restart SSH | `SSH-003` FAIL/CRITICAL, `SSH-004` FAIL/MEDIUM |
| Empty passwords allowed | `PermitEmptyPasswords yes` | `SSH-006` FAIL/CRITICAL |
| Weak algorithms | 3DES ciphers, MD5 MACs, SHA-1 KEX | `SSH-012` FAIL/HIGH |
| World-writable SSH config | `sudo chmod 0666 /etc/ssh/sshd_config` (test host only; restore afterwards) | `SSH-010` FAIL/CRITICAL |
| Unreadable SSH config | Remove read permission for the auditor user | `SSH-010`/`SSH-011` ERROR, never PASS |
| Invalid config | Add an invalid directive | `SSH-014` FAIL/HIGH from `sshd -t` |
| No firewall tools | Remove `ufw`, `nftables`, `iptables` | `FW-001` FAIL/HIGH; no exposure PASS invented |
| Unreadable firewall | Run as an unprivileged user with root-only policies | `FW-002`/`FW-006` ERROR, not PASS |
| UFW default allow | `sudo ufw default allow incoming` | `FW-003` FAIL/HIGH |
| Unrestricted SSH allow | `sudo ufw allow 22/tcp` from anywhere | `FW-004` WARNING/MEDIUM with port evidence |
| IPv6 gap | `ip6tables -P INPUT ACCEPT` while IPv4 is DROP | `FW-005` FAIL/HIGH |
| Wildcard listener | Bind a service to `0.0.0.0:3306` | `FW-008` FAIL/HIGH from `ss -tulpen` |
| Loopback only | Bind the same service to `127.0.0.1` | `FW-008` PASS |
| Empty password field (on a disposable test account) | Clear a password field in a test account database | `USR-007` FAIL/CRITICAL; no hash value is stored in the response |
| World-writable sensitive file | `chmod 0666` a sensitive system file (disposable host only; restore afterwards) | `PERM-001` FAIL/CRITICAL with mode evidence only |
| Missing sticky bit | Remove the sticky bit from `/tmp` (disposable host only; restore afterwards) | `PERM-007` FAIL/HIGH |
| Unexpected privileged binary | Place a root-owned test SUID binary outside the baseline (disposable host only) | `PERM-005` and `PERM-010` WARNING, never a clean PASS |
| Shared temp mount options | Keep Debian-family defaults on `/tmp`, `/var/tmp`, `/dev/shm` | `PERM-011` SKIPPED/INFO; missing `nosuid`/`nodev` is not a failure on Debian-family systems |
| Mount options hardened | Mount all shared temp paths with `nosuid,nodev` (disposable host) | `PERM-011` PASS |
| Mount data unavailable | Make `findmnt` missing or report denied output | `PERM-011` SKIPPED or ERROR, never PASS |

Assertions that must always hold: stable check IDs (`SSH-001`–`SSH-014`, `FW-001`–`FW-008`,
`USR-001`–`USR-012`, `PERM-001`–`PERM-011`);
`ERROR`, `SKIPPED`, and `NOT_APPLICABLE` never converted to PASS; no fabricated result when a
command is missing; fixed `execFile` commands; loopback-only bind; and consistent API envelopes.
An individual check's meaning is documented in
[05 — SSH Security Auditor](05_SSH_AUDITOR.md) and
[06 — Firewall Security Auditor](06_FIREWALL_AUDITOR.md).

---

## 9. Manual browser smoke checklist

Use this after installation or any frontend change. Start the app as described in
[14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md).

| Page | What to confirm |
| --- | --- |
| Any route | Suspense fallback `Loading workspace…` appears briefly on first load; sidebar shows exactly nine enabled links. |
| Overview | Gauge, ten stat cards, four module cards, severity chart, scoring list, system panel, and recent audit table render without console errors. |
| SSH Security | All six filters work; clicking a check shows evidence, impact, remediation, and optional reference; findings show a workflow status dropdown. |
| Firewall Security | Listener table shows protocol/address/port/scope/process (or the honest empty-state hint); findings list renders. |
| Users & Privilege | Twelve `USR-*` checks filter and show evidence; no password hash appears; stored findings allow a workflow status change. |
| File Permissions | Eleven `PERM-*` checks filter and show metadata evidence; baseline SUID entries and `PERM-011`'s advisory mount result are shown as evidence rather than failures. |
| Findings | Four filters and search update the count and list; selecting a finding shows JSON evidence; a status change is saved and the list reloads. |
| Audit History | Selecting two audits enables `Compare selected`; comparison shows new/persistent/resolved; Delete requires a second confirmation and Cancel aborts it. |
| Reports | Only completed audits appear; all four links point to `/api/reports/<selected-id>/{json,csv,html,pdf}` and return content. |
| Settings | Three read-only sections load; note that the `Command timeout` row currently displays `scanTimeoutMs` (see [11](11_FRONTEND_AND_UI.md), section 12). |
| Unknown URL | `404 — Page not available` appears with a link back to Overview. |

---

## 10. API smoke checks

With the app running, these commands verify the JSON layer independently of the browser:

```bash
curl -s http://127.0.0.1:4780/api/health
curl -s http://127.0.0.1:4780/api/audit/overview
curl -s 'http://127.0.0.1:4780/api/findings?limit=5'
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5173/
```

Captured output for the health endpoint (`report/evidence/live-summary.txt`):

```json
{"success":true,"data":{"status":"ok","service":"nixshield","time":"2026-11-27T16:59:31.466Z"}}
```

A `200` from the frontend and a `success: true` envelope from the API together confirm that the
Vite proxy, the Express routes, and the dashboard bootstrap all work. An empty `lastAudit` or
empty findings list is expected before the first read-only audit.

---

## 11. When something fails

| Symptom | First check | More help |
| --- | --- | --- |
| `npm test` fails in backend | Read the failing test name; most failures are fixture/validation mismatches | [15](15_TESTING_AND_VERIFICATION.md) section 3 identifies the file's purpose |
| `npm test` fails in frontend | Check whether an API mock or the `setup.js` polyfill is missing | [11 — Frontend and UI](11_FRONTEND_AND_UI.md), section 9 |
| Build fails | Confirm Node ≥ 20 and that `npm install` completed | [14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md) |
| API not reachable | `curl http://127.0.0.1:4780/api/health` | [16 — Troubleshooting](16_TROUBLESHOOTING.md) |
| Dashboard shows a red error banner | Read the interceptor-produced message; it mirrors the API error envelope | [16 — Troubleshooting](16_TROUBLESHOOTING.md) |
| Results look unrealistically empty | No audit has been stored, or evidence was unreadable | [16 — Troubleshooting](16_TROUBLESHOOTING.md) |

Do not "fix" a failing safety test by relaxing an allow-list, path check, or loopback guard: those
tests protect the read-only design of the application.

---

## 12. Related documents

- [Documentation index](INDEX.md) — complete document map and reading order.
- [11 — Frontend and UI](11_FRONTEND_AND_UI.md) — the nine frontend tests' target pages in detail.
- [20 — User & Privilege Auditor](20_USER_AUDITOR.md) / [21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md) — the two new modules covered by the added tests.
- [14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md) — install and start the application.
- [16 — Troubleshooting](16_TROUBLESHOOTING.md) — symptom-to-fix guide for runtime problems.
- [Verification scenario matrix](../VERIFICATION.md) — full live host scenario table.
- [Captured test/build output](../../report/evidence/npm-test.txt),
  [build output](../../report/evidence/npm-build.txt),
  [scan JSON](../../report/evidence/scan.json), and
  [live summary](../../report/evidence/live-summary.txt) — raw evidence for the results above.
- [Main README](../../README.md) — testing section and project overview.
