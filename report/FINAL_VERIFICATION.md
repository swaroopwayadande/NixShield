# NixShield — Final Verification Report

Date: 27 November 2026  
Scope: all four audit modules on the actual Parrot Security host, plus automated suites and
controlled temporary fixtures. No system configuration, user, password, sudoers file, or file
permission was changed on the host. No push was performed.

---

## 1. Features completed

| Module | Checks | Status |
| --- | --- | --- |
| SSH Security Auditor | `SSH-001`–`SSH-014` (14) | ✅ Working |
| Firewall Security Auditor | `FW-001`–`FW-008` (8) | ✅ Working |
| User & Privilege Security Auditor | `USR-001`–`USR-012` (12) | ✅ Working |
| File Permission Security Auditor | `PERM-001`–`PERM-010` (10) | ✅ Working |

All four modules are enabled by default through `AUDIT_MODULES=ssh,firewall,users,permissions`.

Integration verified:

- Dashboard: nine pages, each returning HTTP 200.
- Scoring: finding score and check score both computed from all four modules.
- Findings: stored per scan with severity, evidence, impact, remediation, and workflow status.
- History: comparison and deletion operate on all findings.
- Database: checks and findings persisted for all modules; cascade delete intact.
- Reports: JSON/CSV/HTML/PDF generated from the same completed scan.

---

## 2. Files created or modified

### New backend files

| File | Purpose |
| --- | --- |
| `backend/src/modules/users/userChecks.js` | Pure User & Privilege check engine (12 checks) |
| `backend/src/modules/permissions/permissionChecks.js` | Pure File Permission check engine (10 checks) |
| `backend/tests/userChecks.test.js` | 11 controlled user/privilege fixture tests |
| `backend/tests/permissionChecks.test.js` | 16 controlled permission fixture tests |

### Modified backend files

| File | Change |
| --- | --- |
| `backend/src/constants.js` | All four modules enabled by default |
| `backend/src/routes/api.js` | Four new audit endpoints |
| `backend/src/scanners/index.js` | Passes the safe runner to the permission scanner |
| `backend/src/scanners/users.js` | Adds check results, bounded sudoers parsing, no hash exposure |
| `backend/src/scanners/permissions.js` | Adds check results, package ownership, lstat-only facts |
| `backend/src/utils/accounts.js` | Additive `parseShadowDetails()` without hash field |
| `backend/src/utils/command.js` | Allow-lists `dpkg-query` only |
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

### Documentation

Updated: `README.md`, `docs/ARCHITECTURE.md`, `docs/SETUP.md`, `docs/VERIFICATION.md`,
`report/FINAL_REPORT.md`, `report/VULNERABILITY_DETECTION.md`, and the
`docs/PROJECT_DOCUMENTATION/` set, including new `20_USER_AUDITOR.md` and
`21_FILE_PERMISSIONS_AUDITOR.md`.

---

## 3. APIs added

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/audit/users` | Latest user/privilege audit with checks |
| POST | `/api/audit/run/users` | Run a read-only audit, return users results |
| GET | `/api/audit/permissions` | Latest file-permission audit with checks |
| POST | `/api/audit/run/permissions` | Run a read-only audit, return permission results |

Total registered routes: **27**. Both run endpoints call `scans.runScan()` for all enabled
modules and return the requested module's view plus the full scan as `run`.

---

## 4. Tests performed and results

| Test | Result |
| --- | --- |
| `npm test` — backend | **72 passed** across 11 files |
| `npm test` — frontend | **9 passed** across 9 files |
| `npm run build` | ✅ Passes, no large-chunk warning |
| Targeted `permissionChecks.test.js` | **16 passed** |
| Targeted `userChecks.test.js` | **11 passed** |
| Live scan on Parrot host | Completed, score 77, all four modules present |
| Live API `/api/audit/*` | SSH 14, Firewall 8, Users 12, Permissions 10 checks |
| Live database rows | 44 checks and 11 findings persisted for the final scan |
| Live report JSON | 44 checks, 11 findings, four module summaries |
| CSV / HTML / PDF downloads | HTTP 200 for all three |
| History comparison | `new=0 persistent=11 resolved=0` |
| All nine frontend routes | HTTP 200 |
| CORS | evil origin 403, allowed origin 200 |
| Secret scan of users/permissions responses | 0 password-hash or raw-shadow patterns |

Live module summaries from the final completed scan:

| Module | Result summary |
| --- | --- |
| SSH | 14 checks: 1 PASS, 13 NOT_APPLICABLE (`sshd` absent on this host) |
| Firewall | 8 checks: 1 PASS, 1 WARNING, 3 ERROR, 1 SKIPPED, 2 N/A (policy root-readable only) |
| Users | 12 checks: 7 PASS, 1 WARNING, 4 ERROR (shadow/sudoers unreadable as normal user) |
| Permissions | 10 checks: 8 PASS, 2 WARNING |

---

## 5. False-positive validation — File Permission Auditor

### 5.1 Controlled fixtures

The dedicated fixture suite `backend/tests/permissionChecks.test.js` (16 tests) verifies:

- baseline SUID binaries such as `/usr/bin/passwd` are **not failed**;
- `/tmp` with the sticky bit PASSES;
- `/tmp` without the sticky bit FAILS;
- an unexpected SUID with unknown package ownership is **WARNING, not FAIL**;
- an unexpected SUID confirmed by `dpkg-query` is **WARNING, not FAIL**;
- an ordinary world-writable path is WARNING while a sensitive world-writable file is CRITICAL;
- a world-writable SUID executable is CRITICAL;
- symlinks are recorded with `lstat` and their targets are not followed or exposed;
- a truncated bounded scan never reports PASS;
- legacy findings remain compatible with the new checks.

### 5.2 Actual Parrot host

Package ownership was checked read-only with `dpkg-query -S`:

| Binary | Package | Auditor result |
| --- | --- | --- |
| `/usr/bin/passwd` | `passwd` | Baseline PASS — not flagged |
| `/usr/bin/sudo` | `sudo` | Baseline PASS — not flagged |
| `/usr/bin/su` | `util-linux` | Baseline PASS — not flagged |
| `/usr/bin/vmware-user-suid-wrapper` | `open-vm-tools-desktop` | WARNING with package evidence, not FAIL |
| `/usr/bin/ntfs-3g` | `ntfs-3g` | LOW baseline inventory note |
| `/usr/bin/newuidmap` | `uidmap` | LOW baseline inventory note |
| `/usr/bin/newgidmap` | `uidmap` | LOW baseline inventory note |
| `/usr/sbin/pppd` | `ppp` | LOW baseline inventory note |

No packaged, root-owned, non-writable SUID binary was reported as a failure.

Temporary directories were inspected read-only:

| Path | Mode | Owner | Sticky | Check |
| --- | --- | --- | --- | --- |
| `/tmp` | `1777` | `root:root` | yes | `PERM-007` PASS |
| `/var/tmp` | `1777` | `root:root` | yes | `PERM-007` PASS |
| `/dev/shm` | `1777` | `root:root` | yes | `PERM-007` PASS |

Mount options: `findmnt -T /tmp` reports `tmpfs rw,noatime,inode64`. There is no `nosuid` or
`nodev` mount option. NixShield currently checks mode, ownership, and sticky bit; it does not
evaluate mount options. This is documented as a known limitation rather than claimed as a
passing control.

Sensitive file checks on the host:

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

1. **No `nosuid`/`nodev` mount-option check.** Sticky bit and mode are checked, but mount
   options are not evaluated by the auditor.
2. **Root-only evidence on the development host.** Firewall policy, shadow, and some sudoers
   evidence produce `ERROR` under the unprivileged account. This is intentional and is never
   reported as PASS. Run `sudo -E npm run scan` when elevated reads are acceptable.
3. **`sshd` absent on the development host.** All 14 SSH checks still appear, with 13 marked
   `NOT_APPLICABLE`; no root-login or weak-crypto failure is fabricated.
4. **Package ownership depends on `dpkg-query`.** If it is unavailable or denied, ownership is
   `unknown` and the check becomes `WARNING`, never PASS.
5. **Bounded filesystem scanning.** `MAX_SCAN_FILES` and `SCAN_TIMEOUT_MS` limit traversal;
   truncation produces `WARNING` and a limitation, not a clean result.
6. **Earlier documentation described a two-module baseline.** The new module documents and
   verification report supersede those counts; the documentation set is being reconciled.
7. **No push performed.** Per instruction, changes remain local until explicit approval.

---

## 7. Conclusion

All four NixShield auditors work and are integrated with the dashboard, scoring, findings,
history, database, and reports. The File Permission Auditor's false-positive safeguards were
validated with both controlled fixtures and the actual Parrot host: legitimate distribution
SUID/SGID binaries and sticky-bit temporary directories are not reported as vulnerabilities,
while unsupported or unreadable evidence produces `WARNING` or `ERROR` rather than a pass or an
unsupported failure claim.
