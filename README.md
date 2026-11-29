# NixShield

**NixShield is a local, read-only defensive security auditor for Linux hosts.** It inspects
effective OpenSSH configuration, the firewall actually enforcing policy, local accounts and
privileges, sensitive file permissions, and the services listening on the network. It stores
evidence in SQLite, explains each finding, and exports reports — but it never changes the host.

> **Read-only by construction:** the command runner invokes a small allow-list of executables
> with fixed argument arrays. There is no remediation path, no shell interpolation, and no
> code that edits SSH config, service state, firewall rules, user accounts, or file permissions.
>
> **Beginner? Start here:** [Complete Project Documentation](docs/PROJECT_DOCUMENTATION/INDEX.md)
> — a full, source-verified guide explaining the project, Linux concepts, every audit check,
> the API, database, scoring, reports, installation, testing, and troubleshooting.

---

## What NixShield does

| Capability | Details |
| --- | --- |
| SSH audit | 14 stable checks (`SSH-001`–`SSH-014`) covering installation, service state, `PermitRootLogin`, password/key auth, empty passwords, X11 forwarding, auth attempt limits, login grace time, config ownership/mode, effective ciphers/MACs/KEX, insecure directives, and `sshd -t` validation. |
| Firewall audit | 8 stable checks (`FW-001`–`FW-008`) covering tool presence, the implementation actually enforcing policy, default inbound treatment, unrestricted accepts, IPv6 policy, policy readability, outbound policy, and wildcard vs loopback listeners from `ss -tulpen`. |
| Users & privilege audit | 12 stable checks (`USR-001`–`USR-012`) covering account databases, UID 0 usage, duplicate UIDs, sudo/wheel/admin membership, interactive system shells, empty passwords, password hashes in passwd, sudoers readability, NOPASSWD rules, password aging, and unusual accounts. Password hashes are never exposed. |
| File permission audit | 11 stable checks (`PERM-001`–`PERM-011`) covering sensitive file modes/ownership, shadow and sudoers permissions, SSH key permissions, SUID/SGID baseline verification, writable privileged binaries, sticky-bit temp directories, symlinks, bounded package-ownership checks, and advisory mount options on shared temporary filesystems. Legitimate distribution binaries are not automatically flagged. |
| Evidence model | Every check records status, severity, description, raw evidence, impact, remediation, and reference. Statuses are `PASS`, `FAIL`, `WARNING`, `ERROR`, `SKIPPED`, or `NOT_APPLICABLE`. |
| No fabricated passes | Missing tools, permission failures, timeouts, and unreadable files become `ERROR`, `SKIPPED`, or `NOT_APPLICABLE`. They are never reported as passed. |
| Findings workspace | Filter stored findings by severity, status, module, and text; inspect evidence; record review status. |
| Audit history | Compare two audits by finding fingerprint, inspect both scores, and delete local audit records. |
| Reports | JSON, CSV, HTML, and PDF exports generated from a selected completed scan. |
| Safety | Loopback-only binding, CORS allow-list, Helmet CSP, 32 KiB body limit, rate limiting, strict Zod validation, `execFile` with fixed paths, timeouts, and output caps. |

### Dashboard pages

- **Overview** — score gauges, severity distribution, module status, system facts, scoring formula, and recent audits.
- **SSH Security** — check results with stable IDs, evidence detail, and stored findings.
- **Firewall Security** — check results plus the live listening-socket inventory.
- **Users & Privilege** — account, sudoers, password-status, and privilege checks.
- **File Permissions** — sensitive modes, SUID/SGID baseline checks, sticky-bit directories, symlink handling, and advisory temp-filesystem mount options.
- **Findings** — searchable evidence and workflow status.
- **Audit History** — comparison and deletion of stored audits.
- **Reports** — export JSON/CSV/HTML/PDF for a completed audit.
- **Settings** — read-only running configuration and host context.

---

## Requirements

- Linux — tested on Parrot Security OS; also works on Kali Linux and Ubuntu
- Node.js 20+ and npm
- Read access to `/etc/ssh`, firewall policy, account databases, sudoers, and `ss` output for complete results
- Root is optional. Checks that require elevated reads report insufficient permissions rather than passing.

Install the audit utilities on the host you intend to inspect:

```bash
sudo apt update
sudo apt install -y git curl build-essential openssh-server ufw iptables nftables iproute2
node --version   # v20 or newer
```

---

## Quick start

```bash
cd ~/NixShield
npm install
npm run dev
```

Open **<http://127.0.0.1:5173>** in a browser. Vite proxies `/api` to the backend at
`http://127.0.0.1:4780`.

One-command launcher (`run.sh`) installs missing dependencies, builds the frontend if needed,
frees ports 4780/5173 from stale processes, starts both services, and stops them on `Ctrl+C`:

```bash
./run.sh                 # normal (unprivileged) mode
./run.sh --elevated      # API as root via sudo for complete firewall/shadow/sudoers evidence
```

The dashboard always runs as your normal user; only the read-only API is elevated in
`--elevated` mode.

Run a one-off CLI audit instead of the dashboard:

```bash
npm run scan
```

With elevated read access, when firewall or SSH evidence is root-readable only:

```bash
sudo -E npm run scan
```

Do not run the Vite dev server as root. If you need elevated evidence in the dashboard,
start only the backend with `sudo -E npm run start -w backend` and keep the frontend under
your normal account.

---

## Production-style run

```bash
cd ~/NixShield
npm run build
npm start
```

Open **<http://127.0.0.1:4780>**. The Express server serves the built frontend and API from
one loopback-only process.

---

## HTTP API

All JSON endpoints use a consistent envelope:

```json
{ "success": true, "data": { } }
```

Errors use:

```json
{ "success": false, "error": { "message": "...", "code": "..." } }
```

Report downloads are the exception: `/api/reports/:id/json` returns the report document,
while CSV, HTML, and PDF return their native content types.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Liveness and service name |
| GET | `/api/system` | Host facts (legacy alias) |
| GET | `/api/system/info` | OS, kernel, CPU, RAM, disk, user, privilege status |
| GET | `/api/modules` | Enabled modules and last result |
| GET | `/api/audit/overview` | Score, counts, module status, system facts, history |
| GET | `/api/audit/ssh` | Latest SSH scan with stored checks |
| POST | `/api/audit/run/ssh` | Run a read-only audit and return SSH results |
| GET | `/api/audit/firewall` | Latest firewall scan, checks, and listeners |
| POST | `/api/audit/run/firewall` | Run a read-only audit and return firewall results |
| GET | `/api/audit/users` | Latest users and privilege scan with checks |
| POST | `/api/audit/run/users` | Run a read-only audit and return users results |
| GET | `/api/audit/permissions` | Latest file permission scan with checks |
| POST | `/api/audit/run/permissions` | Run a read-only audit and return permission results |
| POST | `/api/scans` | Run all enabled read-only modules |
| GET | `/api/scans` | Audit history |
| GET | `/api/scans/:id` | Audit detail with findings and checks |
| GET | `/api/findings` | Filter by scan, module, severity, status, or text |
| GET | `/api/findings/:id` | Finding detail |
| PATCH | `/api/findings/:id/status` | Update workflow status and rescore |
| GET | `/api/history` | Audit history list |
| GET | `/api/history/compare?left=&right=` | Compare two audits by finding fingerprint |
| DELETE | `/api/history/:id` | Delete one stored audit record |
| GET | `/api/settings` | Read-only running configuration |
| GET | `/api/reports/all/json` | Download every completed audit as one JSON file |
| GET | `/api/reports/all/html` | Download every completed audit as one HTML file |
| GET | `/api/reports/:id/json` | JSON report |
| GET | `/api/reports/:id/csv` | CSV findings export |
| GET | `/api/reports/:id/html` | HTML report |
| GET | `/api/reports/:id/pdf` | PDF report |

Verify the API is alive:

```bash
curl -s http://127.0.0.1:4780/api/health
curl -s http://127.0.0.1:4780/api/system/info
curl -s http://127.0.0.1:4780/api/audit/overview
```

---

## Scoring

Two scores are stored separately:

1. **Finding score** — starts at 100, deduplicates findings, then subtracts 20 per CRITICAL,
   10 per HIGH, 5 per MEDIUM, 2 per LOW, and 0 per INFORMATIONAL. Resolved and false-positive
   findings do not deduct. Clamped to 0–100.
2. **Check score** — starts at 100 and deducts only for `FAIL` and `WARNING` check results using
   the same severity weights. `ERROR`, `SKIPPED`, and `NOT_APPLICABLE` checks are excluded.

Both scores are heuristic and are not an industry certification. The dashboard shows the exact
formula and the live per-severity deduction.

---

## Project layout

```text
NixShield/
├── backend/
│   ├── src/
│   │   ├── app.js                 Express app, CORS, loopback guard, rate limit
│   │   ├── server.js              Process entry point
│   │   ├── cli.js                 One-off terminal audit
│   │   ├── config/                Validated environment configuration
│   │   ├── constants.js           Module registry and active module list
│   │   ├── controllers/           HTTP controllers and overview aggregate
│   │   ├── database/              SQLite schema and row mapping
│   │   ├── middleware/            Validation, errors, request logging, localhost guard
│   │   ├── modules/               Pure check engines (SSH, firewall, users, permissions)
│   │   ├── routes/                Express routes and strict Zod schemas
│   │   ├── scanners/              Read-only host inspection
│   │   ├── services/              Scan orchestration, system info, reports
│   │   └── utils/                 Command runner, scoring, redaction, paths
│   └── tests/                     Vitest unit and API tests
├── frontend/
│   ├── src/
│   │   ├── App.jsx                Route-level lazy loading
│   │   ├── layouts/AppShell.jsx   Sidebar and read-only notice
│   │   ├── pages/                 Overview, SSH, Firewall, Users, Permissions, Findings, History, Reports, Settings
│   │   ├── components/            Gauge, charts, cards, badges
│   │   ├── services/api.js        Axios client with envelope error handling
│   │   └── utils/format.js        Display helpers
│   └── vite.config.js             Dev proxy and Vitest config
├── docs/
│   ├── ARCHITECTURE.md            Design decisions and evidence model
│   ├── SETUP.md                   Parrot/Kali/Ubuntu installation commands
│   └── VERIFICATION.md            Scenario matrix and expected results
├── scripts/dev.js                 One-command backend + frontend development
├── .env.example                   All supported environment variables
└── package.json                   npm workspaces root
```

### Technology

- **Frontend:** React 19, Vite 6, Tailwind CSS 4, React Router 7, Axios, Recharts, Lucide icons, JavaScript/JSX only.
- **Backend:** Node.js ES modules, Express 4, better-sqlite3, Zod, Helmet, express-rate-limit, pdfkit.
- **Tests:** Vitest, Supertest, Testing Library. Fixtures only; production audits always inspect the real host.

---

## Configuration

Copy `.env.example` to `.env` and adjust before starting. Key options:

| Variable | Default | Meaning |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Bind address; only loopback values are accepted |
| `PORT` | `4780` | API port |
| `CORS_ORIGIN` | `http://127.0.0.1:5173` | Only this browser origin is allowed |
| `AUDIT_MODULES` | `ssh,firewall,users,permissions` | Enabled modules |
| `DB_PATH` | `data/nixshield.sqlite` | SQLite database location |
| `RATE_LIMIT_MAX` | `180` | API requests per minute |
| `MAX_SCAN_FILES` | `5000` | Maximum files inspected per module |
| `SCAN_TIMEOUT_MS` | `20000` | Overall scan time budget |
| `COMMAND_TIMEOUT_MS` | `8000` | Per-command timeout |

All four modules are enabled by default and appear in the API and UI. Set
`AUDIT_MODULES` to a subset if you only want specific engines to run.

---

## Testing

```bash
cd ~/NixShield
npm test          # backend + frontend
npm run build     # production frontend bundle
```

Current results: **90 backend tests** (12 files) and **9 frontend tests** (9 files) pass, and the
production build succeeds without large-chunk warnings thanks to route-level code splitting.
Captured output is retained in `report/evidence/npm-test.txt` and `report/evidence/npm-build.txt`.

For live host scenarios, use the disposable-host matrix in
[docs/VERIFICATION.md](docs/VERIFICATION.md). It documents SSH absent/inactive, root login,
weak algorithms, unreadable policy, default-allow policies, IPv6 gaps, wildcard listeners,
account and sudoers checks, and file-permission false-positive safeguards.

---

## Security model

- The API refuses to bind outside loopback at startup.
- CORS rejects unexpected origins with HTTP 403.
- Helmet sets a restrictive CSP; frames and object embedding are disabled.
- Request bodies are limited to 32 KiB and all inputs are validated with strict Zod schemas.
- Commands use `execFile` with fixed executable paths, argument arrays, timeouts, and output caps.
  The allow-list includes `dpkg-query` solely to verify package ownership of unexpected
  privileged binaries, and `findmnt` solely to read mount options for shared temporary
  directories (`findmnt -T <path> -o OPTIONS -n`).
- Evidence is redacted before storage; password hashes, private keys, and raw secrets are not saved.
- SQLite uses WAL mode and cascading deletes for audit records.
- No remediation command exists anywhere in the codebase.

---

## Status

All planned implementation phases are complete:

1. Dashboard shell, system information, overview, and verified frontend/backend communication.
2. SSH check-result engine with stable IDs and a full SSH page.
3. Firewall check-result engine, `ss` listener inventory, and a full firewall page.
4. Findings workspace, history comparison/deletion, settings, and transparent check scoring.
5. JSON/CSV/HTML/PDF exports and a report UI.
6. Scenario verification matrix and documentation.
7. Users & Privilege auditor — 12 checks (`USR-001`–`USR-012`), sudoers/NOPASSWD review,
   password status and aging, and a dedicated dashboard page.
8. File Permission auditor — 11 checks (`PERM-001`–`PERM-011`), SUID/SGID baseline verification,
   sticky-bit directories, bounded `dpkg-query` ownership checks, advisory `findmnt` mount-option
   review for shared temporary filesystems, and a dedicated page.

The file-permission engine deliberately avoids false positives: baseline distribution SUID/SGID
tools are not reported as vulnerabilities, `/tmp` with a sticky bit passes, unknown package
ownership produces `WARNING` rather than `FAIL`, and missing `nosuid`/`nodev` on Debian-family
default mounts is `SKIPPED`/INFO rather than a failure. `noexec` is recorded as evidence but is
never a failure condition for shared temporary directories.

---

## License

MIT — see [LICENSE](LICENSE).

Maintained by **Swaroop Wayadande**.
