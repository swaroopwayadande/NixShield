# NixShield — Detailed Project Report

| Field | Value |
| --- | --- |
| Project | NixShield — local read-only Linux security auditor |
| Version | 1.0.0 |
| Date | 27 November 2026 |
| Author | Swaroop Wayadande |
| Repository | `git@github.com:swaroopwayadande/NixShield.git` |
| Branch | `master` |
| Status | All implementation phases complete |

---

## 1. Executive summary

NixShield is a defensive security tool that audits a Linux host without changing it. It
collects real evidence from the effective OpenSSH configuration, the firewall implementation
actually enforcing policy, the TCP/UDP sockets listening on the network, local account databases
and sudoers rules, and filesystem metadata such as modes and ownership. It stores that evidence in
SQLite, presents it through a local web dashboard, and exports it as JSON, CSV, HTML, or PDF.

The guiding rule is **read-only by construction**. The backend uses a fixed allow-list of
executables and `execFile` with argument arrays. There is no shell interpolation, no
remediation command, and no code path that edits configuration, service state, firewall rules,
or file permissions. If evidence cannot be read, the auditor records `ERROR`, `SKIPPED`, or
`NOT_APPLICABLE` — it never converts an unreadable check into a pass.

The delivered system contains 45 stable checks across four modules (14 SSH, 8 firewall,
12 user/privilege, 11 file permissions), nine dashboard pages, 27 registered API routes (26 distinct
method and path pairs), a transparent scoring model, audit history with comparison and deletion,
and automated tests. On the development host the captured run completed 90 backend and 9 frontend
tests, built cleanly, and served both the API and dashboard on loopback-only addresses. The raw
output is in `report/evidence/npm-test.txt` and `report/evidence/npm-build.txt`.

---

## 2. Problem statement

Security auditing on a Linux host is usually done with ad-hoc shell commands. That approach
has several problems:

1. **No repeatable evidence.** Command output is read once, forgotten, and cannot be compared
   with a previous audit.
2. **Manual interpretation is inconsistent.** The same `sshd_config` value can be judged
   differently by different operators, especially when `Match` blocks, includes, and effective
   `sshd -T` values differ from the file on disk.
3. **False confidence.** A common mistake is treating an installed but inactive UFW as proof
   that the host firewall is safe, or treating an unreadable policy as "no problem".
4. **Remediation risk.** Many hardening scripts modify the host. A tool intended to inspect a
   production-style host must never be the cause of an outage.
5. **Opaque scoring.** A single number without its calculation is not useful for review.
6. **No structured workflow.** Findings need to be searchable, reviewable, and comparable
   across time.

NixShield addresses these by capturing real evidence, storing it, scoring it transparently,
and presenting each conclusion with its source, impact, and remediation — all without touching
the host.

---

## 3. Objectives and scope

### Objectives

- Audit SSH and firewall posture from actual host state.
- Audit account privilege and file-permission posture without exposing password hashes or file contents.
- Store audit history and allow comparison between two audits.
- Expose all data through a validated JSON API with a consistent response envelope.
- Provide a focused, dark-themed local dashboard.
- Make the read-only guarantee enforceable in code, not just documentation.
- Keep scoring explainable and reproducible.

### In scope

- Effective SSH configuration and daemon state.
- Firewall implementation selection and inbound exposure.
- Listening-socket inventory and wildcard binding.
- UID 0 accounts, administrative groups, empty password fields, sudoers NOPASSWD rules, and password aging.
- Sensitive file modes, SSH key permissions, SUID/SGID baseline, sticky bits, and package ownership of unexpected privileged binaries.
- Findings workflow, history, and reports.
- Local system information collection.

### Out of scope

- Automatic remediation of any module's findings.
- Full sudo-policy simulation, symlink-target analysis, and non-Debian package ownership lookup.
- Remote or non-loopback deployment.
- Industry certification or compliance scoring.

---

## 4. What works — delivered functionality

### Backend

| Area | Capability |
| --- | --- |
| Configuration | Validated environment loading; non-loopback bind rejected at startup |
| Security | Helmet CSP, CORS allow-list, rate limit, 32 KiB body limit, strict Zod schemas |
| Command execution | `execFile` with fixed executable paths, argument arrays, timeouts, output caps |
| SSH engine | 14 checks with stable IDs and real effective-configuration evidence |
| Firewall engine | 8 checks plus `ss -tulpen` listener inventory |
| Users engine | 12 checks from hash-free passwd/group/shadow states and bounded sudoers parsing |
| Permissions engine | 11 metadata-only checks using `lstat`, a bounded walk, `dpkg-query -S` for unexpected privileged binaries, and advisory `findmnt` mount options |
| Persistence | SQLite with WAL mode, cascading deletes, findings, checks, scans, modules |
| Scoring | Finding score and separate check-based score |
| Reports | JSON, CSV, HTML, PDF generated from a stored scan |
| History | Listing, comparison, and safe deletion of audit records |

### Frontend

| Page | Function |
| --- | --- |
| Overview | Score gauge, severity chart, module cards, system facts, recent audits, scoring formula |
| SSH Security | Check list and detail, evidence, stored findings, workflow status |
| Firewall Security | Check list and detail, listening socket table, stored findings |
| Users & Privilege | 12 account checks, hash-free evidence, stored findings, workflow status |
| File Permissions | 10 metadata-only checks, evidence detail, stored findings, workflow status |
| Findings | Filter by severity, status, module, and text; inspect evidence; update review status |
| Audit History | Select two audits, compare new/persistent/resolved findings, delete local record |
| Reports | Choose a completed audit and download JSON/CSV/HTML/PDF |
| Settings | Read-only running configuration, host context, registered modules |

### API endpoints

`GET /api/health`, `GET /api/system`, `GET /api/system/info`, `GET /api/modules`,
`GET /api/audit/overview`, `GET /api/audit/ssh`, `POST /api/audit/run/ssh`,
`GET /api/audit/firewall`, `POST /api/audit/run/firewall`, `GET /api/audit/users`,
`POST /api/audit/run/users`, `GET /api/audit/permissions`, `POST /api/audit/run/permissions`,
`POST /api/scans`, `GET /api/scans`, `GET /api/scans/:id`, `GET /api/findings`,
`GET /api/findings/:id`, `PATCH /api/findings/:id/status`, `GET /api/history`,
`GET /api/history/compare`, `DELETE /api/history/:id`, `GET /api/settings`, and
`GET /api/reports/:id/{json,csv,html,pdf}`.

All JSON responses use `{ success: true, data }` or `{ success: false, error }`.

---

## 5. System design

### 5.1 Architecture

```text
React dashboard
  -> Axios (/api, proxied by Vite in development)
  -> Express app
     -> CORS allow-list
     -> loopback guard
     -> request logging
     -> rate limit
     -> Helmet CSP
     -> Zod validation
     -> controller
     -> scan service / query service
        -> read-only scanners -> fixed-path command runner
        -> SQLite
  -> { success: true, data: ... }
```

### 5.2 Backend layers

| Layer | Responsibility |
| --- | --- |
| `routes/` | Express routes and strict Zod schemas for body, params, and query |
| `controllers/` | HTTP mapping, envelope responses, overview aggregation |
| `middleware/` | Validation, error handling, loopback enforcement, logging |
| `services/` | Scan orchestration, system information, report rendering |
| `scanners/` | Read-only host inspection for SSH, firewall, users, and permissions |
| `modules/` | Pure check-evaluation engines separated from command execution |
| `database/` | Schema, seeding, row mapping |
| `utils/` | Command runner, scoring, redaction, path validation, HTML escaping |

### 5.3 Data model

| Table | Purpose |
| --- | --- |
| `scans` | Scan id, timestamps, status, score, summary JSON, comparison JSON, host JSON |
| `findings` | Fingerprint, module, severity, evidence, resource, risk, remediation, workflow status |
| `checks` | Stable check id, module, severity, status, description, evidence, impact, remediation |
| `modules` | Seeded module metadata |
| `application_settings` | Runtime configuration notes |

Foreign keys are enabled and findings/checks cascade when an audit record is deleted.

### 5.4 Request flow example — run SSH audit

1. Browser calls `POST /api/audit/run/ssh`.
2. Zod validates an empty JSON body.
3. Controller confirms the module is enabled.
4. Scan service creates a `running` row in `scans`.
5. All enabled scanners execute read-only commands in parallel.
6. SSH (14), firewall (8), users (12), and permissions (11) check engines evaluate all 45 checks; the response is sliced to the requested module.
7. Findings are deduplicated by fingerprint and persisted with carried workflow status.
8. Checks are persisted with their stable IDs.
9. Scores, module summaries, and comparison with the previous scan are stored.
10. The scan is marked `completed`, and the SSH audit response is returned.

### 5.5 Security controls

- Loopback-only bind: `HOST` outside `127.0.0.1`, `localhost`, or `::1` is refused at startup.
- CORS: unexpected origins receive HTTP 403.
- Helmet CSP: scripts limited to self; frames and object embedding disabled.
- Strict Zod schemas reject unknown query keys and request bodies.
- 32 KiB request body limit and per-route rate limiting.
- Commands use fixed executable paths and argument arrays; no shell interpolation.
- Evidence is redacted before persistence; password hashes are never printed or stored, and permission checks collect metadata rather than file contents.
- CSV cells are quoted and formula-leading values are escaped.

### 5.6 Scoring model

**Finding score:** starts at 100; deduplicate findings; subtract 20 per CRITICAL, 10 per HIGH,
5 per MEDIUM, 2 per LOW, 0 per INFORMATIONAL. Resolved and false-positive findings do not
deduct. Clamped to 0–100.

**Check score:** starts at 100; deduct only for `FAIL` and `WARNING` checks using the same
weights. `ERROR`, `SKIPPED`, and `NOT_APPLICABLE` checks are excluded. This is stored
separately from the finding score so old reports remain stable.

---

## 6. How NixShield finds vulnerabilities

### 6.1 Evidence sources

| Source | What it provides |
| --- | --- |
| `sshd -T` | Effective SSH configuration after includes and defaults |
| `sshd -t` | Syntax validation of the effective configuration |
| `sshd_config` + `Include` files | Raw directives, file mode, ownership, symlinks, `Match` blocks |
| `systemctl is-active ssh/sshd` | Daemon running state |
| `ufw status verbose` | UFW status, default policies, allow/deny rules |
| `nft list ruleset` | nftables chains, hooks, policies, accept rules |
| `iptables -S`, `ip6tables -S` | IPv4/IPv6 policies and accept rules |
| `ss -tulpen` | TCP/UDP listeners, bind addresses, and process names |
| `/etc/passwd`, `/etc/group`, `/etc/shadow`, sudoers files | Account inventory, password-field states, aging data, and normalized NOPASSWD rules (no hashes) |
| `lstat` / `readdir` on sensitive paths and executable roots | File mode, owner, group, SUID/SGID, sticky bit, symlinks, and unexpected world-writable paths |
| `dpkg-query -S` | Owning package of an unexpected privileged binary |
| `findmnt -T <path> -o OPTIONS -n` | Mount option names for real, non-symlink temporary directories (`/tmp`, `/var/tmp`, `/dev/shm`) |

`sshd -T` is authoritative for effective SSH values. If it is missing or unreadable, the
auditor falls back to parsed file values and documented OpenSSH defaults, and records that
limitation. `Match` blocks are reported as a limitation because `sshd -T` describes the
default connection, not every match branch.

### 6.2 Detection logic — SSH

| ID | Check | Failure condition |
| --- | --- | --- |
| SSH-001 | Server installed | Always recorded; absence yields no daemon exposure |
| SSH-002 | Service state | `failed` → FAIL; inactive → WARNING; permission denied → ERROR |
| SSH-003 | PermitRootLogin | `yes` → FAIL (CRITICAL if password auth also enabled; otherwise HIGH) |
| SSH-004 | PasswordAuthentication | `yes` → FAIL/MEDIUM |
| SSH-005 | PubkeyAuthentication | `no` → WARNING, HIGH if passwords remain enabled |
| SSH-006 | PermitEmptyPasswords | `yes` → FAIL/CRITICAL |
| SSH-007 | X11Forwarding | `yes` → WARNING/LOW |
| SSH-008 | MaxAuthTries | `<1` FAIL/HIGH, `>10` FAIL/MEDIUM, `>6` WARNING/LOW |
| SSH-009 | LoginGraceTime | `0` FAIL/MEDIUM, `>120` WARNING/LOW |
| SSH-010 | Config file mode | world-writable FAIL/CRITICAL, group-writable WARNING/MEDIUM |
| SSH-011 | Config file ownership | non-root owner FAIL/HIGH, unreadable owner ERROR |
| SSH-012 | Cryptography | weak CBC ciphers, RC4/3DES, MD5/SHA1 MACs, weak KEX → WARNING/FAIL |
| SSH-013 | Insecure directives | `PermitUserEnvironment`, `GatewayPorts`, `StrictModes no`, etc. → WARNING |
| SSH-014 | Config validation | `sshd -t` non-zero → FAIL/HIGH; unreadable → ERROR |

### 6.3 Detection logic — firewall

| ID | Check | Failure condition |
| --- | --- | --- |
| FW-001 | Control point present | No ufw/nft/iptables/ip6tables → FAIL/HIGH |
| FW-002 | Enforcing policy | No selected implementation → FAIL/HIGH; policy unreadable → ERROR |
| FW-003 | Default inbound policy | `allow`/`accept` → FAIL/HIGH; unknown → WARNING |
| FW-004 | Unrestricted accepts | Any inbound accept from any source, with port-risk mapping |
| FW-005 | IPv6 inbound policy | `ACCEPT` → FAIL/HIGH; unreadable → ERROR |
| FW-006 | Policy readability | No enforcing policy readable → ERROR; partial → WARNING |
| FW-007 | Outbound policy | Informational PASS when recorded, SKIPPED otherwise |
| FW-008 | Listening sockets | Non-loopback wildcard listeners on risky ports → FAIL or WARNING |

The firewall engine deliberately selects the implementation **actually enforcing policy**.
An inactive UFW is not treated as the host firewall when nftables or iptables is enforcing
rules. Docker-only iptables rules are noted but not presented as a host policy.

### 6.4 Detection logic — users (12 checks)

| ID | Check | Non-pass condition |
| --- | --- | --- |
| USR-001 | Account databases readable | passwd or group unreadable → ERROR |
| USR-002 | UID 0 accounts | Multiple UID 0 → FAIL/HIGH; missing or non-root UID 0 → WARNING/MEDIUM |
| USR-003 | Duplicate UIDs | Shared UID → FAIL (HIGH for UID 0, else MEDIUM) |
| USR-004 | Administrative group membership | Inventory PASS when readable; ERROR otherwise |
| USR-005 | System accounts in admin groups | Service account in sudo/wheel/admin → FAIL/HIGH |
| USR-006 | Interactive shells on system accounts | Interactive system shell → WARNING/MEDIUM |
| USR-007 | Empty password fields | Empty field → FAIL/CRITICAL; shadow unreadable → ERROR |
| USR-008 | Password hashes in passwd | Hash in passwd → FAIL/CRITICAL (names only, never the hash) |
| USR-009 | Sudoers present and readable | Missing → SKIPPED; unreadable → ERROR; never PASS when missing |
| USR-010 | NOPASSWD privileges | Rule present → WARNING (HIGH broad, MEDIUM specific) |
| USR-011 | Password aging | `maxDays` > 365 or no lastChange → WARNING/INFO |
| USR-012 | Unusual account indicators | Unknown admin member, odd UID, or home anomaly → WARNING/MEDIUM |

Sudoers parsing skips symlinks, is capped at 50 drop-ins and 20 rules, and keeps only normalized
NOPASSWD text. See `docs/PROJECT_DOCUMENTATION/20_USER_AUDITOR.md`.

### 6.5 Detection logic — file permissions (11 checks)

| ID | Check | Non-pass condition |
| --- | --- | --- |
| PERM-001 | Sensitive file ownership and mode | World-writable FAIL/CRITICAL; non-root FAIL/HIGH; group-writable WARNING/MEDIUM |
| PERM-002 | Shadow and gshadow permissions | World-writable FAIL/CRITICAL; too broad FAIL/HIGH; 0640 root:shadow accepted |
| PERM-003 | sudoers and sudoers.d permissions | World-writable file FAIL/CRITICAL; world-writable directory or broad ownership FAIL/HIGH |
| PERM-004 | SSH key permissions | World-readable private key FAIL/CRITICAL; writable key material FAIL/HIGH |
| PERM-005 | SUID/SGID baseline | Unexpected writable or non-root binary FAIL; safe unexpected binary WARNING |
| PERM-006 | Writable SUID/SGID binaries | Writable privileged binary FAIL (CRITICAL when world-writable) |
| PERM-007 | Temporary directory sticky bit | Missing sticky bit FAIL/HIGH; symlink WARNING; mode 1777 PASS |
| PERM-008 | Unexpected world-writable paths | Sensitive FAIL; ordinary WARNING/LOW; truncation WARNING/MEDIUM |
| PERM-009 | Symlinks handled safely | Link encountered WARNING/INFO; never followed, not a FAIL by itself |
| PERM-010 | Package ownership and completeness | Unknown ownership or truncated scan WARNING; never PASS when unknown |
| PERM-011 | Shared temporary mount options (advisory) | No/denied `findmnt` data SKIPPED/ERROR; all mounts with `nosuid` and `nodev` PASS; Debian-family defaults missing them SKIPPED/INFO (not a failure); other families WARNING/INFO; `noexec` never a failure |

The walk is bounded by `MAX_SCAN_FILES` and `SCAN_TIMEOUT_MS` and excludes `/proc`, `/sys`, `/dev`,
and `/run`. Distribution family comes from the `ID` in `/etc/os-release`; `ID_LIKE` is not used.
See `docs/PROJECT_DOCUMENTATION/21_FILE_PERMISSIONS_AUDITOR.md`.

### 6.6 Avoiding false findings

- Missing command → `SKIPPED`/`NOT_APPLICABLE`, never PASS.
- Permission denied → `ERROR`, with the exact limitation recorded.
- Timeout or truncated output → explicit limitation; no conclusion is invented.
- Findings are deduplicated by fingerprint before scoring.
- Accept rules are checked for unrestricted source before being flagged.
- Loopback listeners are separated from wildcard/non-loopback listeners.
- Old scans with modules no longer enabled are filtered to the active
  `ssh,firewall,users,permissions` scope in the overview.
- Baseline SUID/SGID binaries and ordinary world-writable shared directories are review evidence,
  not automatic failures; unknown package ownership is a warning, never a pass.

---

## 7. Execution and verification

### 7.1 Run locally

```bash
cd ~/NixShield
npm install
npm run dev
```

Dashboard: <http://127.0.0.1:5173> · API: <http://127.0.0.1:4780>

Production-style:

```bash
npm run build
npm start        # serves dashboard and API on 127.0.0.1:4780
```

One-off CLI audit:

```bash
npm run scan
sudo -E npm run scan   # when root-readable evidence is needed
```

### 7.2 Verify communication

```bash
curl -s http://127.0.0.1:4780/api/health
curl -s http://127.0.0.1:4780/api/system/info
curl -s http://127.0.0.1:4780/api/audit/overview
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5173/
```

Expected: health returns `service: "nixshield"`, system info contains real host facts, overview
contains the latest stored audit, and the frontend returns HTTP 200.

### 7.3 Test results

| Test suite | Result | Evidence |
| --- | --- | --- |
| Backend | 90 tests passed across 12 files | `report/evidence/npm-test.txt` |
| Frontend | 9 tests passed across 9 files | `report/evidence/npm-test.txt` |
| Combined | 99 tests passed | `report/evidence/npm-test.txt` |
| Production build | Passes with no large-chunk warning | `report/evidence/npm-build.txt` |

Tests use fixtures; production audits always inspect the real host. `backend/tests/checkScoring.test.js`
verifies all six check statuses, zero deduction for an `INFO`-severity `WARNING`, and clamping.

### 7.4 Observed results on the development host

The development host is Parrot Security 7.4 with no `sshd` installed and firewall policy
readable only by root:

| Observation | Result |
| --- | --- |
| SSH | `SSH-001` PASS; 13 daemon checks `NOT_APPLICABLE` |
| Firewall | `FW-001` PASS; `FW-002`, `FW-005`, `FW-006` ERROR; `FW-008` WARNING |
| Finding score | 77 (three MEDIUM and four LOW findings) |
| Check score | 88 (two MEDIUM and one LOW check warnings; `INFO` warnings deduct zero) |
| Unprivileged limitation | Reported explicitly, not treated as a pass |
| Users & privileges (later live check) | 12 checks: 7 pass, 1 warning, 4 errors (root-only shadow/sudoers evidence); no password hashes in responses |
| File permissions (later live check) | 11 checks: 8 pass, 2 warnings, 1 skipped; `PERM-011` is `SKIPPED`/INFO on Debian-family defaults and is not a failure; no key material in responses |

This demonstrates the intended behavior: missing or unreadable evidence is reported honestly.
The live capture is in `report/evidence/live-summary.txt` and `report/evidence/scan.json`.

---

## 8. Limitations

- Without root, some firewall policy and SSH validation checks cannot be read and are recorded
  as errors.
- `Match` blocks in `sshd_config` are reported but not individually expanded; `sshd -T` covers
  only the default connection.
- Scores are heuristic and are not a compliance certification.
- The permission walk is bounded; truncation and unknown package ownership are warnings rather than clean passes.
- The user module cannot inspect root-only shadow or sudoers data when run unprivileged; those checks become errors or skips.
- Symlink targets are never followed, so a link's target is outside the audit.
- The application binds only to loopback and is not intended as a multi-user network service.

---

## 9. Conclusion

NixShield delivers a complete local audit workflow across four modules and 45 stable checks: it
collects real host evidence, records stable check results, explains every weakness with impact and
remediation, stores history, supports comparison and reporting, and refuses to guess when evidence
is unavailable. Account data is handled without printing hashes and filesystem checks read only
metadata. The read-only guarantee is enforced in the command layer, the API layer, and the UI,
making the tool safe to run on a host that is being evaluated.

All implementation phases are complete, the repository is published on GitHub `master`, and the
application is running locally for testing.
