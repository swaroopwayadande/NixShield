# Linux Security Auditor

A local, read-only Linux defensive security auditor. Phase 1 implements SSH and
firewall auditing, a real system-information API, persistent audit history, and
a dark security dashboard.

The auditor never changes SSH configuration, services, firewall rules, or file
permissions. Commands run with fixed executable paths and argument arrays,
timeouts, output limits, and loopback-only binding.

## Phase 1 scope

| Area | Status |
| --- | --- |
| System information API | Complete |
| Dashboard shell and Overview | Complete |
| SSH check-result engine (PASS/FAIL/WARNING/ERROR/SKIPPED/NOT_APPLICABLE) | Complete |
| SSH page with stable check IDs and evidence | Complete |
| Firewall check-result engine and network-exposure page | Complete |
| Findings workspace, history compare/delete, settings | Complete |
| Check-based scoring alongside finding score | Complete |
| JSON / CSV / HTML / PDF reports and report UI | Complete |
| User and file-permission engines | Code retained but disabled by `AUDIT_MODULES` |

Only `ssh` and `firewall` are scheduled by default. The user and permission
modules are kept for later phases but do not run or appear in the API.

## Architecture

```
backend/src/
  modules input -> scanners/        read-only SSH and firewall checks
  services/                        scan orchestration, system info, reports
  controllers/ + routes/           validated REST API with { success, data }
  middleware/                      loopback, CORS, rate limit, errors
  database/                        SQLite schema and row mapping
  utils/                           command runner, scoring, redaction, paths
frontend/src/
  layouts/AppShell.jsx             sidebar and read-only notice
  pages/OverviewPage.jsx           score, modules, charts, system info, history
  pages/SshPage.jsx                SSH evidence, findings, detail panel
  services/api.js                  Axios client for the API envelope
  components/                      gauge, severity chart, cards, badges
```

Key decisions:

- **Read-only by construction.** The command runner only invokes fixed
  executables with argument arrays. No shell interpolation and no remediation
  actions exist.
- **Actual host evidence only.** Failed commands produce `ERROR`, `partial`, or
  `insufficient permissions` states. Nothing is fabricated.
- **Effective SSH configuration.** The SSH scanner reads the config and
  includes, then prefers `sshd -T` for effective values. `sshd -t` and
  `ssh -Q` are used for validation and algorithm inspection.
- **Firewall independence.** UFW, iptables, and nftables are probed
  independently; the engine selects the implementation actually enforcing
  policy and avoids counting the same policy multiple times.
- **Scoring is transparent.** Start at 100, deduplicate findings, subtract 20
  per CRITICAL, 10 per HIGH, 5 per MEDIUM, 2 per LOW, and 0 per INFORMATIONAL.
  Resolved and false-positive findings do not deduct points.
- **Loopback only.** Non-loopback bind addresses are rejected at startup.
  CORS is restricted to the configured frontend origin.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/SETUP.md](docs/SETUP.md), and
[docs/VERIFICATION.md](docs/VERIFICATION.md) for details, exact Parrot OS
commands, and the scenario matrix.

## Requirements

- Linux (Parrot Security OS, Kali Linux, or Ubuntu)
- Node.js 20+ and npm
- Read access to `/etc/ssh`, firewall state, and `ss` output for full results
- Root is optional; checks that need it report insufficient permissions

## Quick start

```bash
cd linux-security-auditor
npm install
npm run dev
```

Open <http://127.0.0.1:5173>. The API listens on
<http://127.0.0.1:4780> and Vite proxies `/api` to it.

Run only the backend and a scan:

```bash
npm start                 # production-style API + built frontend
npm run scan              # CLI audit, prints score and comparison counts
```

Run with elevated privileges when you need firewall/SSH evidence that the
unprivileged user cannot read:

```bash
sudo -E npm run scan
```

Do not run the Vite dev server as root. If you need the dashboard with elevated
backend checks, run the backend separately with `sudo -E` and keep the frontend
under your normal account.

## API

All JSON responses use:

```json
{ "success": true, "data": {} }
```

Errors use:

```json
{ "success": false, "error": { "message": "...", "code": "..." } }
```

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Liveness |
| GET | `/api/system` | Host information (legacy alias) |
| GET | `/api/system/info` | OS, kernel, CPU, RAM, disk, user, privilege status |
| GET | `/api/modules` | Enabled modules and last result |
| GET | `/api/audit/overview` | Score, counts, module status, system, history |
| GET | `/api/audit/ssh` | Latest SSH scan with stored check results |
| POST | `/api/audit/run/ssh` | Run the read-only audit and return SSH results |
| GET | `/api/audit/firewall` | Latest firewall scan, checks, and listeners |
| POST | `/api/audit/run/firewall` | Run the read-only audit and return firewall results |
| POST | `/api/scans` | Run all enabled read-only audits |
| GET | `/api/scans` | Audit history |
| GET | `/api/scans/:id` | Audit detail with findings |
| GET | `/api/findings` | Filter findings by scan, module, severity, status, text |
| GET | `/api/findings/:id` | Finding detail |
| PATCH | `/api/findings/:id/status` | Update workflow status and rescore |
| GET | `/api/history` | Audit history list |
| GET | `/api/history/compare?left=&right=` | Compare two audits by finding fingerprint |
| DELETE | `/api/history/:id` | Delete one stored audit record |
| GET | `/api/settings` | Read-only running configuration |
| GET | `/api/reports/:id/json` | JSON report |
| GET | `/api/reports/:id/html` | HTML report |
| GET | `/api/reports/:id/pdf` | PDF report |
| GET | `/api/reports/:id/csv` | Findings CSV with formula-injection escaping |

`/api/history*` and CSV export arrive with Phases 4–5. The SSH engine stores 14
checks (`SSH-001`–`SSH-014`) and the firewall engine stores 8 checks
(`FW-001`–`FW-008`) plus a `ss -tulpen` listener inventory. A check that cannot
run is stored as `ERROR`, `SKIPPED`, or `NOT_APPLICABLE`; it is never reported as
a pass.

## Testing

```bash
npm test        # backend + frontend
npm run build   # production frontend bundle
```

Automated tests use fixtures. Production audits always inspect the actual host.

## Roadmap

1. **Phase 1:** dashboard shell, system information, overview, verification.
2. **Phase 2:** SSH check-result engine (PASS/FAIL/WARNING/ERROR/SKIPPED),
   stable IDs, full SSH page. ✅ Complete.
3. **Phase 3:** firewall check-result engine and network-exposure page. ✅ Complete.
4. **Phase 4:** findings integration, scoring transparency, history compare and
   delete. ✅ Complete.
5. **Phase 5:** JSON/CSV/PDF exports and report UI. ✅ Complete.
6. **Phase 6:** scenario testing, documentation, publication. Implementation
   and scenario matrix complete; repository publication is intentionally held
   until you ask for it.
