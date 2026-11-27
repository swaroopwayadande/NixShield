# NixShield Quick Reference

| Section | Topic |
| --- | --- |
| 1 | Common commands |
| 2 | API endpoints |
| 3 | Important source files |
| 4 | Audit modules and check IDs |
| 5 | Statuses and severity |
| 6 | Troubleshooting shortcuts |
| 7 | Related documents |

A one-page lookup for the commands, URLs, files, IDs, and statuses used by NixShield. Everything
here is verified against the repository. For explanations in plain language, see the
[GLOSSARY](GLOSSARY.md); for a guided tour, see the [18 — Beginner Guide](18_BEGINNER_GUIDE.md).

---

## 1. Common commands

Run these from the project root (`~/NixShield`).

### Start and stop

| Command | What it does |
| --- | --- |
| `npm install` | Install workspace dependencies into `node_modules` |
| `./run.sh` | Start backend on `127.0.0.1:4780` and dashboard on `127.0.0.1:5173`; Ctrl+C stops both |
| `npm run dev` | Development mode: auto-restarting backend plus Vite frontend |
| `npm run build` | Build the production frontend into `frontend/dist` |
| `npm start` | Start Express; serves built frontend and API on `127.0.0.1:4780` |
| `npm run scan` | One-off terminal audit; prints JSON summary |
| `sudo -E npm run scan` | One-off audit with root read access for root-only policy |
| `npm test` | Run all backend and frontend tests |

> Do not run the Vite dev server as root. For elevated dashboard evidence, run only the backend
> with `sudo -E npm run start -w backend` and keep the frontend under your normal account.

### Verify communication

```bash
curl -s http://127.0.0.1:4780/api/health
curl -s http://127.0.0.1:4780/api/system/info
curl -s http://127.0.0.1:4780/api/audit/overview
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5173/
```

Expected: `service: "nixshield"`, real host facts, the latest stored audit, and HTTP `200` from the
frontend.

### Read-only inspection commands used by the backend

| Command | Source | Purpose |
| --- | --- | --- |
| `sshd -T` | `backend/src/scanners/ssh.js` | Effective SSH configuration |
| `sshd -t` | `backend/src/scanners/ssh.js` | Configuration syntax validation |
| `systemctl is-active ssh` / `sshd` | `backend/src/scanners/ssh.js` | SSH service state |
| `ufw status verbose` | `backend/src/scanners/firewall.js` | UFW status, defaults, rules |
| `nft list ruleset` | `backend/src/scanners/firewall.js` | nftables chains and policies |
| `iptables -S` | `backend/src/scanners/firewall.js` | IPv4 policies and rules |
| `ip6tables -S` | `backend/src/scanners/firewall.js` | IPv6 policies and rules |
| `ss -tulpen` | `backend/src/scanners/firewall.js` | Listening TCP/UDP sockets |
| `dpkg-query -S <path>` | `backend/src/scanners/permissions.js` | Owning package of an unexpected privileged binary only |

All commands go through the fixed-path `execFile` runner in `backend/src/utils/command.js` — no
shell, fixed argument arrays, timeouts, and output caps. The users scanner runs no command; the
permission scanner otherwise uses `lstat`/`readdir` metadata only.

---

## 2. API endpoints

The backend registers **27 routes** (26 distinct method/path pairs) in `backend/src/routes/api.js`. Normal JSON responses use
`{ success: true, data }`; errors use `{ success: false, error: { message, code } }`.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Liveness and service name |
| GET | `/api/system` | Host facts (legacy alias) |
| GET | `/api/system/info` | OS, kernel, CPU, RAM, disk, user, privilege status |
| GET | `/api/modules` | Enabled modules and last result |
| GET | `/api/audit/overview` | Score, counts, module status, system facts, history |
| GET | `/api/audit/ssh` | Latest SSH scan with stored checks |
| POST | `/api/audit/run/ssh` | Run read-only modules and return SSH results |
| GET | `/api/audit/firewall` | Latest firewall scan, checks, and listeners |
| POST | `/api/audit/run/firewall` | Run read-only modules and return firewall results |
| GET | `/api/audit/users` | Latest users scan with 12 `USR-*` checks, no hashes |
| POST | `/api/audit/run/users` | Run all modules and return users results |
| GET | `/api/audit/permissions` | Latest permissions scan with 11 `PERM-*` checks |
| POST | `/api/audit/run/permissions` | Run all modules and return permissions results |
| POST | `/api/scans` | Run all enabled read-only modules |
| GET | `/api/scans` | Audit history with `limit` and `offset` |
| GET | `/api/scans/:id` | Audit detail with findings and checks |
| GET | `/api/history` | Audit history list |
| GET | `/api/history/compare?left=&right=` | Compare two audits by finding fingerprint |
| DELETE | `/api/history/:id` | Delete one local audit record |
| GET | `/api/settings` | Read-only running configuration |
| GET | `/api/findings` | Filter by `scanId`, `module`, `severity`, `status`, `q` |
| GET | `/api/findings/:id` | Finding detail |
| PATCH | `/api/findings/:id/status` | Update workflow status and rescore |
| GET | `/api/reports/:id/json` | JSON report document |
| GET | `/api/reports/:id/csv` | CSV findings export |
| GET | `/api/reports/:id/html` | HTML report |
| GET | `/api/reports/:id/pdf` | PDF report |

**Envelope exceptions:** `/api/reports/:id/json` returns the report document directly, and
CSV/HTML/PDF return their native content types. The loopback guard returns HTTP `403` with only an
`error` object (no `success` key); the CORS guard returns `403` with `success: false`.

Common error codes: `VALIDATION` (400), `CORS` (403), `LOCALHOST_ONLY` (403), `NOT_FOUND` (404),
`MODULE_DISABLED` (404), `SCAN_IN_PROGRESS` (409), `RATE_LIMIT` (429), `INTERNAL` (500).

Full reference: [09 — Backend and API](09_BACKEND_AND_API.md).

---

## 3. Important source files

### Backend

| File | Role |
| --- | --- |
| `backend/src/app.js` | Express app, Helmet CSP, CORS, loopback guard, rate limit, static frontend |
| `backend/src/server.js` | Process entry point and graceful shutdown |
| `backend/src/cli.js` | One-off terminal audit |
| `backend/src/config/index.js` | Validated environment configuration |
| `backend/src/constants.js` | Module registry; active modules `ssh,firewall,users,permissions`; finding statuses |
| `backend/src/routes/api.js` | 27 API routes |
| `backend/src/routes/schemas.js` | Strict Zod schemas |
| `backend/src/middleware/validate.js` | Zod validation middleware |
| `backend/src/middleware/localhost.js` | Loopback-only guard |
| `backend/src/middleware/errorHandler.js` | 404 and error envelope |
| `backend/src/controllers/apiController.js` | HTTP handlers and overview aggregate |
| `backend/src/services/scanService.js` | Scan orchestration, persistence, comparison, rescore |
| `backend/src/services/systemService.js` | Host facts and privilege context |
| `backend/src/services/reportService.js` | JSON/CSV/HTML/PDF generation |
| `backend/src/scanners/ssh.js` | SSH evidence collection and parsing |
| `backend/src/scanners/firewall.js` | Firewall evidence collection and parsing |
| `backend/src/scanners/users.js` | Hash-free account and sudoers evidence |
| `backend/src/scanners/permissions.js` | Bounded, `lstat`-only file metadata collection |
| `backend/src/modules/ssh/sshChecks.js` | 14 pure SSH check definitions |
| `backend/src/modules/firewall/firewallChecks.js` | 8 pure firewall check definitions |
| `backend/src/modules/users/userChecks.js` | 12 pure user check definitions |
| `backend/src/modules/permissions/permissionChecks.js` | 11 pure permission check definitions |
| `backend/src/utils/command.js` | Fixed-path `execFile` runner |
| `backend/src/utils/findings.js` | Redaction, fingerprints, deduplication |
| `backend/src/utils/scoring.js` | Finding score and severity counts |
| `backend/src/utils/checks.js` | Check score and status summary |
| `backend/src/database/db.js` | SQLite schema, WAL, row mapping |
| `backend/tests/` | 12 test files, 90 passing tests |

### Frontend

| File | Role |
| --- | --- |
| `frontend/src/App.jsx` | Routes with lazy-loaded pages |
| `frontend/src/layouts/AppShell.jsx` | Sidebar and read-only notice |
| `frontend/src/pages/OverviewPage.jsx` | Score gauge, charts, module cards, host facts, history |
| `frontend/src/pages/SshPage.jsx` | SSH checks, evidence, findings, workflow status |
| `frontend/src/pages/FirewallPage.jsx` | Firewall checks and listening-socket inventory |
| `frontend/src/pages/UsersPage.jsx` | 12 user checks, evidence, findings, workflow status |
| `frontend/src/pages/PermissionsPage.jsx` | 11 permission checks, evidence, findings, workflow status |
| `frontend/src/pages/FindingsPage.jsx` | Searchable findings workspace |
| `frontend/src/pages/HistoryPage.jsx` | Comparison and deletion |
| `frontend/src/pages/ReportsPage.jsx` | Export links for completed audits |
| `frontend/src/pages/SettingsPage.jsx` | Read-only configuration view |
| `frontend/src/services/api.js` | Axios client and envelope handling |
| `frontend/src/test/` | 9 test files, 9 passing tests |

### Root and docs

| File | Role |
| --- | --- |
| `run.sh` | One-command launcher with cleanup on Ctrl+C |
| `scripts/dev.js` | Development launcher for both workspaces |
| `package.json` | npm workspaces and scripts |
| `.env.example` | Supported environment variables |
| `docs/PROJECT_DOCUMENTATION/INDEX.md` | Documentation index |

---

## 4. Audit modules and check IDs

### SSH — 14 checks (`backend/src/modules/ssh/sshChecks.js`)

| ID | Topic | Typical failure condition |
| --- | --- | --- |
| `SSH-001` | Server installation | Always recorded; absence means no daemon exposure |
| `SSH-002` | Service state | `failed` → FAIL; `inactive` → WARNING; unreadable → ERROR |
| `SSH-003` | `PermitRootLogin` | `yes` → FAIL: CRITICAL with passwords, otherwise HIGH |
| `SSH-004` | `PasswordAuthentication` | `yes` → FAIL/MEDIUM |
| `SSH-005` | `PubkeyAuthentication` | `no` → WARNING, HIGH if passwords remain on |
| `SSH-006` | `PermitEmptyPasswords` | `yes` → FAIL/CRITICAL |
| `SSH-007` | `X11Forwarding` | `yes` → WARNING/LOW |
| `SSH-008` | `MaxAuthTries` | `<1` FAIL/HIGH, `>10` FAIL/MEDIUM, `>6` WARNING/LOW |
| `SSH-009` | `LoginGraceTime` | `0` FAIL/MEDIUM, `>120` WARNING/LOW |
| `SSH-010` | Config file mode | world-writable FAIL/CRITICAL, group-writable WARNING/MEDIUM |
| `SSH-011` | Config file owner | non-root FAIL/HIGH, unreadable ERROR |
| `SSH-012` | Cryptography | weak CBC/RC4/3DES ciphers, MD5/SHA-1 MACs, weak KEX |
| `SSH-013` | Insecure directives | `PermitUserEnvironment`, `GatewayPorts`, `StrictModes no`, etc. |
| `SSH-014` | `sshd -t` validation | non-zero exit FAIL/HIGH; unreadable ERROR |

Reference used by these checks: `https://man.openbsd.org/sshd_config`.

### Firewall — 8 checks (`backend/src/modules/firewall/firewallChecks.js`)

| ID | Topic | Typical failure condition |
| --- | --- | --- |
| `FW-001` | Control point present | No ufw/nft/iptables/ip6tables → FAIL/HIGH |
| `FW-002` | Enforcing policy | No selected implementation → FAIL/HIGH; unreadable → ERROR |
| `FW-003` | Default inbound | `allow`/`accept` → FAIL/HIGH; unknown → WARNING |
| `FW-004` | Unrestricted accepts | Any inbound accept from any source, with port-risk mapping |
| `FW-005` | IPv6 inbound | `ACCEPT` → FAIL/HIGH; unreadable → ERROR |
| `FW-006` | Policy readability | No enforcing policy readable → ERROR; partial → WARNING |
| `FW-007` | Outbound policy | Informational PASS when recorded, SKIPPED otherwise |
| `FW-008` | Listening sockets | Non-loopback listeners on risky ports → FAIL or WARNING |

Port-risk examples used by the firewall engine: `2375` Docker API → CRITICAL; `21`, `23`, `3306`,
`3389`, `5432`, `5900`, `6379`, `9200`, `11211`, `27017` → HIGH; `22` → MEDIUM; `25`, `53`, `80`,
`443` → LOW. Reference: the nftables quick-reference wiki.

### Users & privileges — 12 checks (`backend/src/modules/users/userChecks.js`)

| ID | Topic | Typical non-pass condition |
| --- | --- | --- |
| `USR-001` | Account databases readable | passwd or group unreadable → ERROR |
| `USR-002` | UID 0 accounts | More than one UID 0 → FAIL/HIGH; none or non-root → WARNING/MEDIUM |
| `USR-003` | Duplicate UIDs | Shared UID → FAIL (HIGH for UID 0, otherwise MEDIUM) |
| `USR-004` | Administrative group membership | Inventory PASS when readable; ERROR otherwise |
| `USR-005` | System accounts in admin groups | System account in sudo/wheel/admin → FAIL/HIGH |
| `USR-006` | Interactive shells on system accounts | Interactive system shell → WARNING/MEDIUM |
| `USR-007` | Empty password fields | Empty field → FAIL/CRITICAL; shadow unreadable → ERROR |
| `USR-008` | Password hashes in passwd | Hash in passwd → FAIL/CRITICAL; names only, never the hash |
| `USR-009` | Sudoers present and readable | Missing → SKIPPED; unreadable → ERROR; never PASS when missing |
| `USR-010` | NOPASSWD privileges | NOPASSWD rule → WARNING (HIGH broad, MEDIUM specific) |
| `USR-011` | Password aging | `maxDays` > 365 or missing lastChange → WARNING/INFO |
| `USR-012` | Unusual account indicators | Unknown admin member, odd UID, or home anomaly → WARNING/MEDIUM |

Reference: `https://man7.org/linux/man-pages/man5/passwd.5.html`.

### File permissions — 11 checks (`backend/src/modules/permissions/permissionChecks.js`)

| ID | Topic | Typical non-pass condition |
| --- | --- | --- |
| `PERM-001` | Sensitive file ownership and mode | World-writable FAIL/CRITICAL; non-root FAIL/HIGH; group-writable WARNING/MEDIUM |
| `PERM-002` | Shadow and gshadow mode | World-writable FAIL/CRITICAL; too broad FAIL/HIGH; 0640 root:shadow accepted |
| `PERM-003` | sudoers and sudoers.d mode | World-writable file FAIL/CRITICAL; world-writable dir or broad ownership FAIL/HIGH |
| `PERM-004` | SSH key permissions | World-readable private key FAIL/CRITICAL; writable key material FAIL/HIGH |
| `PERM-005` | SUID/SGID baseline | Unexpected writable/non-root binary FAIL; safe unexpected binary WARNING; baseline PASS |
| `PERM-006` | Writable SUID/SGID binaries | Writable privileged binary FAIL (CRITICAL if world-writable) |
| `PERM-007` | Temporary directory sticky bit | Missing sticky bit FAIL/HIGH; symlink WARNING; /tmp with 1777 PASS |
| `PERM-008` | Unexpected world-writable paths | Sensitive FAIL; ordinary WARNING/LOW; truncated WARNING/MEDIUM |
| `PERM-009` | Symlinks handled safely | Link encountered WARNING/INFO; never followed, never a FAIL by itself |
| `PERM-010` | Package ownership and completeness | Unknown package or truncated scan WARNING; never PASS when unknown |
| `PERM-011` | Temporary mount options (advisory) | No/denied `findmnt` data SKIPPED/ERROR; all mounts with `nosuid`+`nodev` PASS; Debian-family defaults missing them SKIPPED/INFO (not a failure); other families WARNING/INFO; `noexec` never a failure |

Reference: `https://www.cisecurity.org/benchmark/distribution_independent_linux`.

Full check-by-check detail: [05 — SSH Auditor](05_SSH_AUDITOR.md),
[06 — Firewall Auditor](06_FIREWALL_AUDITOR.md),
[20 — User & Privilege Auditor](20_USER_AUDITOR.md), and
[21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md).

---

## 5. Statuses and severity

### Check statuses (`backend/src/utils/checks.js`)

| Status | Meaning | Affects check score? |
| --- | --- | --- |
| `PASS` | Baseline met | No |
| `FAIL` | Confirmed weakness | Yes |
| `WARNING` | Weaker than recommended | Yes |
| `ERROR` | Could not read or run | No |
| `SKIPPED` | Not performed; input missing | No |
| `NOT_APPLICABLE` | Does not apply on this host | No |

### Finding workflow statuses (`backend/src/constants.js`)

| Status | Meaning | Affects finding score? |
| --- | --- | --- |
| `open` | Default, unreviewed | Yes |
| `acknowledged` | Seen and understood | Yes |
| `accepted` | Risk consciously accepted | Yes |
| `resolved` | Considered fixed | No |
| `false_positive` | Not a real problem | No |

A new finding starts as `open`. On later scans, only `acknowledged`, `accepted`, and
`false_positive` are carried forward; `resolved` revisits start as `open`.

### Severity weights

| Severity | Finding score deduction | Check score deduction |
| --- | --- | --- |
| `CRITICAL` | 20 | 20 |
| `HIGH` | 10 | 10 |
| `MEDIUM` | 5 | 5 |
| `LOW` | 2 | 2 |
| `INFORMATIONAL` / `INFO` | 0 | 0 |

Both scores start at 100 and are clamped to 0–100. Findings are deduplicated by fingerprint;
`resolved` and `false_positive` findings do not deduct. Only `FAIL` and `WARNING` checks deduct.
See [08 — Security Scoring](08_SECURITY_SCORING.md).

---

## 6. Troubleshooting shortcuts

| Symptom | Likely cause | Quick action |
| --- | --- | --- |
| `./run.sh` says Node 20+ required | Old Node.js | Install Node 20 or newer, then rerun |
| Dashboard shows nothing; API unreachable | Backend not running | Check terminal output; `curl -s http://127.0.0.1:4780/api/health` |
| Port conflict at startup | `4780` or `5173` already in use | Stop the other program, or change `PORT` / Vite port |
| `403` with code `CORS` | Browser origin not allowed | Use the configured origin `http://127.0.0.1:5173`; check `CORS_ORIGIN` |
| `403` with code `LOCALHOST_ONLY` | Request from a non-loopback address | Use SSH tunnelling for remote viewing |
| `409` `SCAN_IN_PROGRESS` | Another scan is running | Wait for it to finish, then retry |
| `400` `VALIDATION` | Unexpected query/body field | Use only documented parameters; see the Zod schemas |
| `404` `MODULE_DISABLED` | Module not in `AUDIT_MODULES` | Keep `AUDIT_MODULES=ssh,firewall,users,permissions` |
| Checks show `ERROR` / permission denied | Root-only policy or validation | Retry with appropriate read access (`sudo -E npm run scan`); never disable the firewall to "pass" |
| `FW-008` `SKIPPED`, no listeners | `ss` missing or unreadable | Install `iproute2` and rerun |
| Many SSH checks `NOT_APPLICABLE` | SSH server not installed | Install `openssh-server` if remote administration is needed |
| Reports page empty | No completed audit yet | Run an audit from any module page first |
| Deleted audit still visible | Stale browser view | Click Refresh; deletion affects only local history |

Detailed help: [16 — Troubleshooting](16_TROUBLESHOOTING.md).

---

## 7. Related documents

| Need | Document |
| --- | --- |
| Term definitions | [GLOSSARY](GLOSSARY.md) |
| Full beginner tutorial | [18 — Beginner Guide](18_BEGINNER_GUIDE.md) |
| Internal execution trace | [19 — End-to-End Execution](19_END_TO_END_EXECUTION.md) |
| Account and privilege checks | [20 — User & Privilege Auditor](20_USER_AUDITOR.md) |
| File permission checks | [21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md) |
| Adding checks and contributing | [CONTRIBUTING](CONTRIBUTING.md) |
| Documentation audit | [DOCUMENTATION_VERIFICATION](DOCUMENTATION_VERIFICATION.md) |
| Full index | [INDEX](INDEX.md) |
