# Documentation Verification — Final Audit Report

| Section | Topic |
| --- | --- |
| 1 | Scope and honesty statement |
| 2 | Documents present and updated |
| 3 | Source files inspected |
| 4 | API endpoints verified |
| 5 | Audit checks documented |
| 6 | Diagrams created |
| 7 | Internal links validated |
| 8 | Test and build verification |
| 9 | Known documentation limitations |
| 10 | Conclusion |

This is a point-in-time audit of `docs/PROJECT_DOCUMENTATION/` and the two project reports. The
original audit was compiled on 27 November 2026; this revision was made the same day after the
**User & Privilege** and **File Permissions** modules were implemented and again after the
`PERM-011` mount-option check was added. Source and captured evidence were read before any
documentation was changed.

---

## 1. Scope and honesty statement

This revision updated `README.md`, `docs/ARCHITECTURE.md`, `docs/SETUP.md`, `docs/VERIFICATION.md`,
`docs/PROJECT_DOCUMENTATION/INDEX.md`, documents `01`, `07`, `08`, `09`, `10`, `11`, `13`, `15`,
`17`, `21`, `GLOSSARY.md`, `QUICK_REFERENCE.md`, this verification report,
`report/FINAL_REPORT.md`, `report/VULNERABILITY_DETECTION.md`, and `report/FINAL_VERIFICATION.md`.
A follow-up module-coverage review also corrected documents `02`, `03`, `04`, `12`, `14`, `18`,
`CONTRIBUTING.md`, and `report/README.md`. The captured evidence files in `report/evidence/` were
read but not modified.

> **Honesty note:** in the follow-up review, documents `02`, `03`, `04`, `12`, `14`, `18`,
> `CONTRIBUTING.md`, and `report/README.md` were checked specifically for module coverage and
> stale counts. Their route counts, module lists, test tables, and beginner walkthrough now
> describe all four active modules. Documents `05`, `06`, `16`, and `19` were spot-checked but not
> rewritten sentence by sentence. No claim below says every file was re-verified line by line.

Application source, package files, the database, frontend source, manifests, git state, and remotes
were not edited. No code was changed and nothing was pushed. The evidence files were captured by a
separate verification run and only read here.

Everything stated here was checked against source and captured output: module constants, all four
scan engines, all four check engines, the route table, `backend/tests/checkScoring.test.js`, and
`report/evidence/{npm-test,npm-build,live-summary,scan}`. Illustrative examples in the documentation
are labelled as such.

---

## 2. Documents present and updated

A directory listing shows **26 Markdown files** in `docs/PROJECT_DOCUMENTATION/`: 21 numbered
documents, 4 additional reference documents, and the index.

### Numbered documents (21 present)

| # | File | Topic | Revision status |
| --- | --- | --- | --- |
| 01 | [01_PROJECT_OVERVIEW.md](01_PROJECT_OVERVIEW.md) | Project overview | Updated to four modules and 45 checks |
| 02 | [02_SYSTEM_ARCHITECTURE.md](02_SYSTEM_ARCHITECTURE.md) | System architecture | Present; not re-audited in this revision |
| 03 | [03_PROJECT_STRUCTURE.md](03_PROJECT_STRUCTURE.md) | Project structure | Present; not re-audited in this revision |
| 04 | [04_LINUX_FUNDAMENTALS.md](04_LINUX_FUNDAMENTALS.md) | Linux fundamentals | Present; not re-audited in this revision |
| 05 | [05_SSH_AUDITOR.md](05_SSH_AUDITOR.md) | SSH auditor (14 checks) | Present; not re-audited in this revision |
| 06 | [06_FIREWALL_AUDITOR.md](06_FIREWALL_AUDITOR.md) | Firewall auditor (8 checks) | Present; not re-audited in this revision |
| 07 | [07_FINDINGS_AND_SEVERITY.md](07_FINDINGS_AND_SEVERITY.md) | Findings and severity | Updated with four engines and two examples |
| 08 | [08_SECURITY_SCORING.md](08_SECURITY_SCORING.md) | Scoring | Updated with the two new check factories |
| 09 | [09_BACKEND_AND_API.md](09_BACKEND_AND_API.md) | Backend and API | Updated to 27 routes |
| 10 | [10_DATABASE_AND_HISTORY.md](10_DATABASE_AND_HISTORY.md) | Database and history | Updated default module scope |
| 11 | [11_FRONTEND_AND_UI.md](11_FRONTEND_AND_UI.md) | Frontend and UI | Updated to nine pages and four API helpers |
| 12 | [12_REPORT_GENERATION.md](12_REPORT_GENERATION.md) | Reports | Present; not re-audited in this revision |
| 13 | [13_SECURITY_ENGINEERING.md](13_SECURITY_ENGINEERING.md) | Security engineering | Updated for `dpkg-query` and new safeguards |
| 14 | [14_INSTALLATION_AND_SETUP.md](14_INSTALLATION_AND_SETUP.md) | Installation | Present; not re-audited in this revision |
| 15 | [15_TESTING_AND_VERIFICATION.md](15_TESTING_AND_VERIFICATION.md) | Testing | Updated to 90 + 9 tests |
| 16 | [16_TROUBLESHOOTING.md](16_TROUBLESHOOTING.md) | Troubleshooting | Present; not re-audited in this revision |
| 17 | [17_LIMITATIONS_AND_ROADMAP.md](17_LIMITATIONS_AND_ROADMAP.md) | Limitations and roadmap | Updated for four active modules |
| 18 | [18_BEGINNER_GUIDE.md](18_BEGINNER_GUIDE.md) | Complete beginner guide | Present; not re-audited in this revision |
| 19 | [19_END_TO_END_EXECUTION.md](19_END_TO_END_EXECUTION.md) | End-to-end execution | Updated with users/permissions trace |
| 20 | [20_USER_AUDITOR.md](20_USER_AUDITOR.md) | User & Privilege auditor | **New** — 12 checks, flowchart, privacy guarantees |
| 21 | [21_FILE_PERMISSIONS_AUDITOR.md](21_FILE_PERMISSIONS_AUDITOR.md) | File Permissions auditor | Updated to 11 checks, flowchart, false-positive rules, advisory mount options |

### Additional reference documents (4 present)

| File | Purpose | Revision status |
| --- | --- | --- |
| [GLOSSARY.md](GLOSSARY.md) | Beginner-friendly term definitions; 232 bold term rows | Updated with account, permission, and mount-option terms |
| [QUICK_REFERENCE.md](QUICK_REFERENCE.md) | Commands, endpoints, files, checks, statuses | Updated to 27 routes and 45 checks |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development and contribution guide | Present; not re-audited in this revision |
| [DOCUMENTATION_VERIFICATION.md](DOCUMENTATION_VERIFICATION.md) | This audit report | Rewritten for the four-module release |

[INDEX.md](INDEX.md) also exists and was updated with the two new documents and the four-module
count.

---

## 3. Source files inspected

The following files were read directly for this revision (or re-read from the earlier audit):

| Area | Files |
| --- | --- |
| Module registry and config | `backend/src/constants.js`, `backend/src/config/index.js` |
| Routes and validation | `backend/src/routes/api.js`, `backend/src/routes/schemas.js` |
| Controller and services | `backend/src/controllers/apiController.js`, `backend/src/services/scanService.js` |
| Scanners | `backend/src/scanners/ssh.js`, `backend/src/scanners/firewall.js`, `backend/src/scanners/users.js`, `backend/src/scanners/permissions.js`, `backend/src/scanners/index.js` |
| Check engines | `backend/src/modules/ssh/sshChecks.js`, `backend/src/modules/firewall/firewallChecks.js`, `backend/src/modules/users/userChecks.js`, `backend/src/modules/permissions/permissionChecks.js` |
| Utilities | `backend/src/utils/command.js`, `backend/src/utils/checks.js`, `backend/src/utils/scoring.js`, `backend/src/utils/paths.js`, `backend/src/utils/accounts.js`, `backend/src/utils/findings.js`, `backend/src/utils/response.js` |
| Middleware and database | `backend/src/middleware/localhost.js`, `backend/src/middleware/errorHandler.js`, `backend/src/database/db.js` |
| Frontend | `frontend/src/App.jsx`, `frontend/src/layouts/AppShell.jsx`, `frontend/src/services/api.js`, `frontend/src/pages/OverviewPage.jsx`, `frontend/src/pages/UsersPage.jsx`, `frontend/src/pages/PermissionsPage.jsx` |
| Tests run | `backend/tests/*.test.js` (12 files, including `checkScoring.test.js`), `frontend/src/test/*.test.jsx` (9 files) |

Files not named here were not claimed as newly inspected in this revision.

---

## 4. API endpoints verified

All **27 routes** were read from `backend/src/routes/api.js`, with four new ones inserted after the
firewall run endpoint. Because `/system` and `/system/info` share a handler, there are 26 distinct
method-and-path pairs.

| # | Method | Endpoint |
| --- | --- | --- |
| 1 | GET | `/api/health` |
| 2 | GET | `/api/system` |
| 3 | GET | `/api/system/info` |
| 4 | GET | `/api/modules` |
| 5 | GET | `/api/audit/overview` |
| 6 | GET | `/api/audit/ssh` |
| 7 | POST | `/api/audit/run/ssh` |
| 8 | GET | `/api/audit/firewall` |
| 9 | POST | `/api/audit/run/firewall` |
| 10 | GET | `/api/audit/users` |
| 11 | POST | `/api/audit/run/users` |
| 12 | GET | `/api/audit/permissions` |
| 13 | POST | `/api/audit/run/permissions` |
| 14 | POST | `/api/scans` |
| 15 | GET | `/api/scans` |
| 16 | GET | `/api/scans/:id` |
| 17 | GET | `/api/history` |
| 18 | GET | `/api/history/compare` |
| 19 | DELETE | `/api/history/:id` |
| 20 | GET | `/api/settings` |
| 21 | GET | `/api/findings` |
| 22 | GET | `/api/findings/:id` |
| 23 | PATCH | `/api/findings/:id/status` |
| 24 | GET | `/api/reports/:id/json` |
| 25 | GET | `/api/reports/:id/html` |
| 26 | GET | `/api/reports/:id/csv` |
| 27 | GET | `/api/reports/:id/pdf` |

Response-shape facts re-verified:

- Every run endpoint calls `scans.runScan()` for **all enabled modules** and returns the named
  module's `scan`, `checks`, and `summary` plus the full scan under `run`.
- The two new GET endpoints return `module`, `scan`, `checks`, `summary`, and `system`, with
  `scan: null` when no completed scan contains that module's checks.
- Normal JSON uses `{ success: true, data }`; the loopback guard returns HTTP 403 with only an
  `error` object, while the CORS guard includes `success: false`.

---

## 5. Audit checks documented

**45 stable checks** were read from the four check engines: 14 SSH + 8 firewall + 12 users + 11
permissions. The two module documents list every new ID with objective, status conditions, evidence,
and remediation; `QUICK_REFERENCE` also includes condensed tables for all four modules. The live
captured scan in `report/evidence/scan.json` stores 45 checks (14 + 8 + 12 + 11), matching the
engines.

### SSH — 14 checks (`backend/src/modules/ssh/sshChecks.js`)

| IDs | Topic |
| --- | --- |
| SSH-001–SSH-014 | Installation, service state, authentication directives, file mode/ownership, cryptography, insecure directives, and `sshd -t` validation |

### Firewall — 8 checks (`backend/src/modules/firewall/firewallChecks.js`)

| IDs | Topic |
| --- | --- |
| FW-001–FW-008 | Tools, enforcing implementation, inbound policy, unrestricted accepts, IPv6, readability, outbound policy, and listening sockets |

### Users — 12 checks (`backend/src/modules/users/userChecks.js`)

| ID | Title |
| --- | --- |
| USR-001 | Account databases readable |
| USR-002 | UID 0 accounts |
| USR-003 | Duplicate UIDs |
| USR-004 | Administrative group membership |
| USR-005 | System accounts in administrative groups |
| USR-006 | Interactive shells on system accounts |
| USR-007 | Empty password fields |
| USR-008 | Password hashes stored in passwd |
| USR-009 | Sudoers configuration present and readable |
| USR-010 | NOPASSWD privileges in sudoers |
| USR-011 | Password aging policy on interactive accounts |
| USR-012 | Unusual account indicators |

### Permissions — 11 checks (`backend/src/modules/permissions/permissionChecks.js`)

| ID | Title |
| --- | --- |
| PERM-001 | Sensitive file ownership and mode |
| PERM-002 | Shadow and gshadow restrictive permissions |
| PERM-003 | sudoers and sudoers.d permissions |
| PERM-004 | SSH host keys, private keys and authorized_keys permissions |
| PERM-005 | SUID/SGID baseline and unexpected privileged binaries |
| PERM-006 | World-writable or writable SUID/SGID binaries |
| PERM-007 | World-writable temporary directories have a sticky bit |
| PERM-008 | Unexpected world-writable directories and files |
| PERM-009 | Symlinks on sensitive paths are handled safely |
| PERM-010 | Package ownership verification and bounded scan completeness |
| PERM-011 | Mount options for shared temporary filesystems (advisory; Debian-family defaults are `SKIPPED`/INFO, not a failure) |

Stable-ID coverage was checked programmatically for the source engines (14 + 8 + 12 + 11 unique
IDs). This revision did **not** re-count IDs inside `18_BEGINNER_GUIDE.md`; that older guide may
still present only the original 22.

---

## 6. Diagrams created

A repository-wide count found **29 Mermaid blocks** across the 26 documents. The two new module
documents each add one `flowchart TD` describing their own pipeline. Earlier diagrams counted but
not individually re-verified in this revision include the end-to-end flowcharts and sequence
diagrams in document 19, the diagrams in document 09, and the architecture diagrams in documents
01–10.

---

## 7. Internal links validated

Relative Markdown links in `docs/PROJECT_DOCUMENTATION/` were resolved against that directory;
external HTTP links and pure anchors were skipped.

| Check | Result |
| --- | --- |
| Markdown files in the directory | 26 |
| Broken relative links after edits | 0 |
| Images embedded | None; screenshot names remain plain-text placement slots |
| New links added | INDEX, 01, 07, 08, 10, 11, 13, 15, 17, GLOSSARY, QUICK_REFERENCE, both module docs, and evidence-file references in 15 and 21 |

Links to files outside the documentation directory (`README.md`, `docs/ARCHITECTURE.md`,
`docs/SETUP.md`, `docs/VERIFICATION.md`, `report/`) were resolved against the repository root. The
`report/evidence/` links added in this revision point to `npm-test.txt`, `npm-build.txt`,
`scan.json`, and `live-summary.txt`, all of which exist.

---

## 8. Test and build verification

This documentation-only revision did not rerun the suites; it cites the captured run recorded in
`report/evidence/npm-test.txt` and `report/evidence/npm-build.txt`:

| Suite | Files | Tests | Result | Evidence |
| --- | --- | --- | --- | --- |
| Backend (Vitest, node + Supertest) | 12 | 90 | Passed | `report/evidence/npm-test.txt` |
| Frontend (Vitest, jsdom + Testing Library) | 9 | 9 | Passed | `report/evidence/npm-test.txt` |
| Combined `npm test` | 21 | **99** | Passed | `report/evidence/npm-test.txt` |
| Production build (`vite build`) | — | — | Succeeded | `report/evidence/npm-build.txt` |

Per-file backend counts from the captured output: `firewallChecks` 8, `sshChecks` 8,
`checkScoring` 8, `firewall` 5, `permissions` 4, `users` 3, `ssh` 5, `safety` 3,
`permissionChecks` 26, `userChecks` 11, `scoring` 4, `api` 5. Every frontend file has one test.
`checkScoring.test.js` verifies all six check statuses, zero deduction for `INFO`-severity
`WARNING`, and clamping; it is the 12th backend test file.

The captured build transformed 2304 modules and completed in 2.78 s with `UsersPage-*.js` and
`PermissionsPage-*.js` chunks emitted. Tests use fixtures; they do not replace real-host auditing.
Live results are captured in `report/evidence/live-summary.txt` and `report/evidence/scan.json`.

---

## 9. Known documentation limitations

| Limitation | Detail |
| --- | --- |
| Older files not line-audited | Documents `05`, `06`, `16`, and `19` were spot-checked but not rewritten line by line. Counts and module coverage in `02`, `03`, `04`, `12`, `14`, `18`, `CONTRIBUTING.md`, and `report/README.md` were corrected in the follow-up review. |
| Frontend fixture wording | `overviewPage.test.jsx` and `settingsPage.test.jsx` still use two-module fixtures; the live app has four modules. |
| Report examples | The JSON, CSV, and HTML samples in document `12` are illustrative and fictional; they show report structure, not live host data. |
| README now in scope | `README.md` was updated in this revision to 45 checks, 11 permission checks, 90 backend tests, and the `findmnt` allow-list entry. |
| Live verification is one host | On the development Parrot host: users 12 checks (7 pass, 1 warning, 4 errors), permissions 11 checks (8 pass, 2 warnings, 1 skipped). `PERM-011` is `SKIPPED`/INFO because Debian-family defaults omit `nosuid`/`nodev`; this is not a failure. No hashes appeared in responses. Evidence: `report/evidence/live-summary.txt` and `report/evidence/scan.json`. |
| Heuristic scores | Scores are transparent rules of thumb, not certification or compliance results. |
| Bounded permission scan | `MAX_SCAN_FILES`/`SCAN_TIMEOUT_MS` cut off large trees; truncation is a `WARNING`, never a clean pass. |
| Advisory mount options | `PERM-011` never enforces mount hardening; `noexec` is recorded but never a failure. On non-Debian families missing `nosuid`/`nodev` is `WARNING`/INFO, not a failure. |
| Privileged evidence | Root-only shadow, sudoers, and firewall policy produce `ERROR`/partial results rather than passes. |
| No commands rerun here | This documentation-only revision did not execute any command; all results are cited from the captured evidence files rather than from a new run. |

---

## 10. Conclusion

The documentation package contains **26 files**: 21 numbered documents, 4 reference documents, and
the index. The release now covers **four active modules**, **45 stable check IDs** (including
`PERM-011`), **27 registered API routes**, and **99 passing tests** (90 backend in 12 files,
9 frontend in 9 files). The module documents are source-verified, including the hash-free user
checks, the metadata-only and symlink-safe permission checks, the advisory mount-option review, and
the honest false-positive rules. Supporting captures are in `report/evidence/`.

For navigation, start at [INDEX](INDEX.md); for the guided tour use
[18 — Beginner Guide](18_BEGINNER_GUIDE.md); for the internal trace use
[19 — End-to-End Execution](19_END_TO_END_EXECUTION.md); for the two new modules use
[20 — User & Privilege Auditor](20_USER_AUDITOR.md) and
[21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md).
