# NixShield — Final Verification Report

Date: 27 November 2026  
Scope: all four audit modules on the actual Parrot Security host, plus automated suites and
controlled temporary fixtures. No system configuration, user, password, sudoers file, or file
permission was changed on the host. No push was performed.

---

## Evidence files

Every documented result below cites captured output. These files were produced by the verification
run on 27 November 2026 and were only **read**, not modified, by this documentation pass:

| File | How it was captured | What it supports |
| --- | --- | --- |
| [`report/evidence/npm-test.txt`](evidence/npm-test.txt) | `npm test` at the repository root | Backend 90/90 in 12 files; frontend 9/9 in 9 files; per-file test counts; API report-download status codes in `api.test.js` |
| [`report/evidence/npm-build.txt`](evidence/npm-build.txt) | `npm run build` | Production build succeeded, 2304 modules transformed, lazy chunks emitted, built in 2.78 s |
| [`report/evidence/scan.json`](evidence/scan.json) | Read-only completed scan, scan `bbbf670c-3121-4a3c-8c88-21c0f61a1be1` | 45 stored checks, 11 findings, four module summaries, comparison counts, scores, check evidence, and `PERM-011` details |
| [`report/evidence/live-summary.txt`](evidence/live-summary.txt) | Read-only health check, scan, `findmnt`, and `dpkg-query` probes | Health response, score 77, module check counts, temp-directory modes/options, package ownership |

Commands used for the live probes were read-only: `findmnt -T <path> -o OPTIONS -n` and
`dpkg-query -S <path>`. No result in this report is claimed from a command that was not captured in
one of these files. This documentation-only revision did **not** rerun any command.

---

## 1. Features completed

| Module | Checks | Status |
| --- | --- | --- |
| SSH Security Auditor | `SSH-001`–`SSH-014` (14) | ✅ Working |
| Firewall Security Auditor | `FW-001`–`FW-008` (8) | ✅ Working |
| User & Privilege Security Auditor | `USR-001`–`USR-012` (12) | ✅ Working |
| File Permission Security Auditor | `PERM-001`–`PERM-011` (11) | ✅ Working |

Total: **45 stable checks**. All four modules are enabled by default through
`AUDIT_MODULES=ssh,firewall,users,permissions`. The API still registers **27 routes**; `PERM-011`
added no routes. `PERM-011` reviews mount options on shared temporary filesystems as advisory
evidence and does not change mounts.

Integration verified (`report/evidence/scan.json`, `report/evidence/npm-test.txt`):

- Dashboard: nine pages; page rendering is covered by the nine frontend tests.
- Scoring: finding score and check score both computed from all four modules.
- Findings: stored per scan with severity, evidence, impact, remediation, and workflow status.
- History: comparison and deletion operate on findings; the captured comparison is `new=0`,
  `persistent=11`, `resolved=0`.
- Database: checks and findings persisted for all modules; cascade delete is exercised by the API
  test suite.
- Reports: JSON, CSV, HTML, and PDF generated from the same completed scan; the API test suite
  observed HTTP 200 for all four formats.

---

## 2. Files created or modified

### New backend files

| File | Purpose |
| --- | --- |
| `backend/src/modules/users/userChecks.js` | Pure User & Privilege check engine (12 checks) |
| `backend/src/modules/permissions/permissionChecks.js` | Pure File Permission check engine (11 checks, including `PERM-011`) |
| `backend/tests/userChecks.test.js` | 11 controlled user/privilege fixture tests |
| `backend/tests/permissionChecks.test.js` | 26 controlled permission fixture tests |
| `backend/tests/checkScoring.test.js` | 8 scoring tests for all six statuses, `INFO` deduction, and clamping |

### Modified backend files

| File | Change |
| --- | --- |
| `backend/src/constants.js` | All four modules enabled by default |
| `backend/src/routes/api.js` | Four new audit endpoints (27 routes in total, unchanged by `PERM-011`) |
| `backend/src/scanners/index.js` | Passes the safe runner to the permission scanner |
| `backend/src/scanners/users.js` | Adds check results, bounded sudoers parsing, no hash exposure |
| `backend/src/scanners/permissions.js` | Adds check results, package ownership, `lstat`-only facts, `/etc/os-release` family, and allow-listed `findmnt` metadata |
| `backend/src/utils/accounts.js` | Additive `parseShadowDetails()` without hash field |
| `backend/src/utils/command.js` | Allow-lists `dpkg-query` for package ownership and `findmnt` for temp-directory mount options |
| `backend/tests/api.test.js` | Four-module API coverage and check-count updates |

### New frontend files

| File | Purpose |
| --- | --- |
| `frontend/src/pages/UsersPage.jsx` | Users & Privilege dashboard page |
| `frontend/src/pages/PermissionsPage.jsx` | File Permissions dashboard page |
| `frontend/src/test/usersPage.test.jsx` | Users page rendering test |
| `frontend/src/test/permissionsPage.test.jsx` | Permissions page rendering test |

### Modified frontend files

| File | Change |
| --- | --- |
| `frontend/src/App.jsx` | Lazy routes for `/users` and `/permissions` |
| `frontend/src/layouts/AppShell.jsx` | Two new sidebar links |
| `frontend/src/pages/OverviewPage.jsx` | Module cards link to all four module pages |
| `frontend/src/services/api.js` | Four new Axios helper functions |

### Documentation and evidence

Updated: `README.md`, `docs/ARCHITECTURE.md`, `docs/SETUP.md`, `docs/VERIFICATION.md`,
`report/FINAL_REPORT.md`, `report/VULNERABILITY_DETECTION.md`, this report, and the
`docs/PROJECT_DOCUMENTATION/` set, including `21_FILE_PERMISSIONS_AUDITOR.md` and its verification
index. Captured evidence: `report/evidence/npm-test.txt`, `report/evidence/npm-build.txt`,
`report/evidence/scan.json`, and `report/evidence/live-summary.txt`. No application source, package
file, database, frontend source, git state, or remote was changed by this documentation pass.

---

## 3. APIs added

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/audit/users` | Latest user/privilege audit with checks |
| POST | `/api/audit/run/users` | Run a read-only audit, return users results |
| GET | `/api/audit/permissions` | Latest file-permission audit with checks |
| POST | `/api/audit/run/permissions` | Run a read-only audit, return permission results |

Total registered routes: **27**. Both run endpoints call `scans.runScan()` for all enabled modules
and return the requested module's view plus the full scan as `run`. `PERM-011` did not add a route.

---

## 4. Tests performed and results

| Test | Result | Supporting output |
| --- | --- | --- |
| `npm test` — backend | **90 passed** across 12 files | `report/evidence/npm-test.txt` |
| `npm test` — frontend | **9 passed** across 9 files | `report/evidence/npm-test.txt` |
| Combined `npm test` | **99 passed** | `report/evidence/npm-test.txt` |
| `npm run build` | ✅ Passed, 2304 modules transformed, no large-chunk warning | `report/evidence/npm-build.txt` |
| Targeted `permissionChecks.test.js` | **26 passed** | `report/evidence/npm-test.txt` |
| Targeted `checkScoring.test.js` | **8 passed** | `report/evidence/npm-test.txt` |
| Targeted `userChecks.test.js` | **11 passed** | `report/evidence/npm-test.txt` |
| Live scan on Parrot host | Completed, score 77, all four modules present | `report/evidence/live-summary.txt`, `report/evidence/scan.json` |
| Live API `/api/audit/*` | SSH 14, Firewall 8, Users 12, Permissions 11 checks | `report/evidence/live-summary.txt` |
| Live database / report JSON | 45 checks and 11 findings persisted; four module summaries | `report/evidence/scan.json` |
| JSON / CSV / HTML / PDF report formats | HTTP 200 in the API test suite | `report/evidence/npm-test.txt` (`api.test.js`) |
| History comparison | `new=0 persistent=11 resolved=0` | `report/evidence/scan.json` (`comparison`) |

### Scoring verification

`backend/tests/checkScoring.test.js` contributes 8 passing tests (`report/evidence/npm-test.txt`):

- `PASS` deducts zero and is counted only in `summary.passed`.
- `WARNING` deducts its severity weight and is counted in `summary.severity`.
- `FAIL` deducts its severity weight and is counted in `summary.failed`.
- `ERROR`, `SKIPPED`, and `NOT_APPLICABLE` deduct zero and are counted in their own summary fields.
- An `INFO`-severity `WARNING` deducts **zero** while remaining visible in the summary.
- Several CRITICAL failures clamp the score at 0.

The scoring implementation itself is unchanged. `INFO` has weight 0 in `scoreChecks()`, which is
why `PERM-011`'s Debian-family `SKIPPED` and non-Debian `WARNING` results never lower the check
score.

Live module summaries from the final completed scan (`report/evidence/live-summary.txt`):

| Module | Result summary |
| --- | --- |
| SSH | 14 checks: 1 PASS, 13 NOT_APPLICABLE (`sshd` absent on this host) |
| Firewall | 8 checks: 1 PASS, 1 WARNING, 3 ERROR, 1 SKIPPED, 2 N/A (policy root-readable only) |
| Users | 12 checks: 7 PASS, 1 WARNING, 4 ERROR (shadow/sudoers unreadable as normal user) |
| Permissions | 11 checks: 8 PASS, 2 WARNING, 1 SKIPPED (`PERM-011`, INFO severity) |

---

## 5. False-positive validation — File Permission Auditor

### 5.1 Controlled fixtures

The dedicated fixture suite `backend/tests/permissionChecks.test.js` (26 tests) verifies:

- baseline SUID binaries such as `/usr/bin/passwd` are **not failed**;
- `/tmp` with the sticky bit PASSES;
- `/tmp` without the sticky bit FAILS;
- an unexpected SUID with unknown package ownership is **WARNING, not FAIL**;
- an unexpected SUID confirmed by `dpkg-query` is **WARNING, not FAIL**;
- an ordinary world-writable path is WARNING while a sensitive world-writable file is CRITICAL;
- a world-writable SUID executable is CRITICAL;
- symlinks are recorded with `lstat` and their targets are not followed or exposed;
- a truncated bounded scan never reports PASS;
- `PERM-011` is included among the 11 stable IDs;
- Debian-family mounts that omit `nosuid`/`nodev` are `SKIPPED`/INFO, **not FAIL**;
- an inspected mount set with both `nosuid` and `nodev` is PASS, and missing data is SKIPPED while
  permission-denied data is ERROR;
- non-Debian mounts missing those options are `WARNING`/INFO and never a pass;
- `noexec` is recorded in evidence but is never a failure condition;
- the scanner queries `findmnt` only for real, non-symlink temp directories with the fixed argument
  shape and skips the check when no runner is provided.

All of these tests are part of the 90 backend passes recorded in `report/evidence/npm-test.txt`.

### 5.2 Actual Parrot host

Package ownership was checked read-only with `dpkg-query -S` (`report/evidence/live-summary.txt`):

| Binary | Package | Auditor result |
| --- | --- | --- |
| `/usr/bin/passwd` | `passwd` | Baseline PASS — not flagged |
| `/usr/bin/sudo` | `sudo` | Baseline PASS — not flagged |
| `/usr/bin/su` | `util-linux` | Baseline PASS — not flagged |
| `/usr/bin/vmware-user-suid-wrapper` | `open-vm-tools-desktop` | WARNING with package evidence, not FAIL |

No packaged, root-owned, non-writable SUID binary was reported as a failure. The live scan also
stores four `Additional setuid binary is installed` findings and one unexpected setuid binary with
package evidence (`report/evidence/scan.json`, `PERM-005` and `PERM-010`).

Temporary directories were inspected read-only (`report/evidence/live-summary.txt` and
`report/evidence/scan.json`):

| Path | Mode | Owner | Sticky | Mount options | Check result |
| --- | --- | --- | --- | --- | --- |
| `/tmp` | `1777` | `root:root` | yes | `rw,noatime,inode64` | `PERM-007` PASS; contributes to `PERM-011` SKIPPED |
| `/var/tmp` | `1777` | `root:root` | yes | `rw,relatime,ssd,discard=async,space_cache=v2,subvolid=256,subvol=/@` | `PERM-007` PASS; contributes to `PERM-011` SKIPPED |
| `/dev/shm` | `1777` | `root:root` | yes | `rw,nosuid,nodev,inode64` | `PERM-007` PASS; hardened mount evidence |

`PERM-011` result on this host is **SKIPPED with INFO severity**. `/tmp` and `/var/tmp` lack both
`nosuid` and `nodev`; `/dev/shm` has them. The distribution ID is `parrot`, mapped to the Debian
family, so the absence of those options is explicitly **not treated as a failure** and the check
draws no conclusion about mount hardening. `ID_LIKE` is not used. The sticky bit is still assessed
separately by `PERM-007` and passes on all three directories. `noexec` is recorded in evidence but
is never a failure condition for a shared temporary directory (`report/evidence/scan.json`,
`PERM-011` description and evidence).

Sensitive file checks on the host (`report/evidence/scan.json`, `PERM-001`–`PERM-004` evidence):

| Path | Mode | Result |
| --- | --- | --- |
| `/etc/passwd` | `0644 root:root` | `PERM-001` PASS |
| `/etc/group` | `0644 root:root` | `PERM-001` PASS |
| `/etc/shadow` | `0640 root:shadow` | `PERM-002` PASS |
| `/etc/gshadow` | `0640 root:shadow` | `PERM-002` PASS |
| `/etc/sudoers` | `0440 root:root` | `PERM-003` PASS |
| `~/.ssh/id_ed25519` | `0600` | `PERM-004` PASS |
| `~/.ssh/authorized_keys` | `0600` | `PERM-004` PASS |

---

## 6. Remaining issues and known limitations

1. **Mount options are advisory, not enforced.** `PERM-011` consumes only `findmnt` metadata and
   never mounts, remounts, or edits configuration. Missing or denied data is `SKIPPED`/`ERROR`,
   Debian-family defaults lacking `nosuid`/`nodev` are `SKIPPED`/INFO (not a failure), and
   non-Debian defaults are `WARNING`/INFO. `noexec` is recorded but never a failure. See
   `report/evidence/scan.json` and section 5.2.
2. **Root-only evidence on the development host.** Firewall policy, shadow, and some sudoers
   evidence produce `ERROR` under the unprivileged account. This is intentional and is never
   reported as PASS. Run `sudo -E npm run scan` when elevated reads are acceptable.
3. **`sshd` absent on the development host.** All 14 SSH checks still appear, with 13 marked
   `NOT_APPLICABLE`; no root-login or weak-crypto failure is fabricated.
4. **Package ownership depends on `dpkg-query`.** If it is unavailable or denied, ownership is
   `unknown` and the check becomes `WARNING`, never PASS.
5. **Bounded filesystem scanning.** `MAX_SCAN_FILES` and `SCAN_TIMEOUT_MS` limit traversal;
   truncation produces `WARNING` and a limitation, not a clean result.
6. **Older documentation outside the update set.** The numbered documents not edited in this pass
   may still describe earlier counts; `docs/PROJECT_DOCUMENTATION/DOCUMENTATION_VERIFICATION.md`
   records exactly which documents were re-audited.
7. **Not captured in this evidence set.** Earlier manual probes for every frontend route returning
   HTTP 200, CORS behaviour with an evil origin, and a pattern scan of responses were not rerun and
   are therefore not claimed as verified results here.
8. **No push performed.** Per instruction, changes remain local until explicit approval.

---

## 7. Conclusion

All four NixShield auditors work and are integrated with the dashboard, scoring, findings,
history, database, and reports. The release contains 45 checks (including the advisory
`PERM-011`) and the captured suites pass 90 backend tests in 12 files plus 9 frontend tests in
9 files. The File Permission Auditor's false-positive safeguards were validated with both
controlled fixtures and the actual Parrot host: legitimate distribution SUID/SGID binaries and
sticky-bit temporary directories are not reported as vulnerabilities, Debian-family mount defaults
are skipped at INFO severity rather than failed, and unsupported or unreadable evidence produces
`WARNING`, `ERROR`, or `SKIPPED` rather than a pass or an unsupported failure claim. All results
above are traceable to the four files listed under **Evidence files**.
