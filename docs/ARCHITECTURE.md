# Architecture

## Goals

The product is a local defensive audit tool. It observes the host, stores
evidence, and explains risk and remediation. It must never change the host.

## Request flow

```
React page
  -> Axios (/api, proxied by Vite in development)
  -> Express app
     -> CORS allow-list
     -> loopback guard
     -> request log
     -> rate limit
     -> Zod validation
     -> controller
     -> scan service / query service
        -> scanner command runner (execFile, fixed paths, timeout, output cap)
        -> SQLite
  -> { success: true, data: ... }
```

Errors use `{ success: false, error: { message, code } }`. Downloadable report
bodies are the exception: `/api/reports/:id/json` returns the report document,
and HTML/PDF return their content types.

## Backend layers

- `scanners/` — read-only SSH, firewall, user, and permission checks.
- `services/scanService.js` — orchestrates enabled modules, deduplicates
  findings, fingerprints them, persists the scan, and computes comparisons.
- `services/systemService.js` — `/etc/os-release`, kernel, hostname, CPU, RAM,
  disk usage via `statfs`, current user, and root/effective-uid status.
- `services/reportService.js` — JSON/HTML/PDF report rendering.
- `controllers/` — HTTP mapping and the overview aggregate.
- `routes/schemas.js` — strict Zod schemas. Unknown query keys and bodies are
  rejected.
- `database/db.js` — schema, WAL mode, module seeding, row mapping.
- `utils/command.js` — `execFile`-based runner with fixed executable resolution,
  timeout, output limit, and `permission_denied`/`missing`/`timeout` states.
- `utils/scoring.js` — one scoring and deduplication implementation.
- `utils/findings.js` — secret redaction, fingerprints, stable IDs.

## Phase boundaries

Phase 1 deliberately schedules only `ssh` and `firewall`. `AUDIT_MODULES`
defaults to `ssh,firewall`; the user and permission engines remain in the tree
but are not run or exposed. This prevents a Phase 1 dashboard from presenting
out-of-scope modules as finished product surface.

All seven dashboard pages (Overview, SSH, Firewall, Findings, History, Reports,
and Settings) are enabled. The sidebar component still contains a dormant
`upcoming` branch, but no navigation item currently uses it.

## SSH evidence model

The SSH scanner:

1. Resolves `sshd` (including `/usr/sbin/sshd`).
2. Reads `sshd_config` and recursively expands `Include` directives inside the
   config directory, with depth and file-count limits.
3. Records `Match` blocks as a limitation because `sshd -T` describes the
   default connection, not every match branch.
4. Prefers `sshd -T` for effective values and falls back to parsed file values
   and documented OpenSSH defaults.
5. Uses `sshd -t` for configuration validation. The currently shipped checks
   inspect algorithm lists from `sshd -T` or the parsed configuration file;
   `ssh -Q` is not in the command allow-list and is not executed.
6. Checks service state with `systemctl` and config mode/ownership with
   `lstat`.
7. Emits failures with evidence, risk, remediation, and a reference.

Phase 2 stores the required per-check records in the `checks` table with
stable IDs `SSH-001` through `SSH-014` and `PASS` / `FAIL` / `WARNING` /
`ERROR` / `SKIPPED` / `NOT_APPLICABLE` statuses. Each record carries evidence,
impact, remediation, severity, and a reference. The SSH page reads these
records from `GET /api/audit/ssh`; the legacy findings remain for workflow
status and report compatibility.

## Firewall evidence model

UFW, iptables, and nftables are probed independently. The engine selects the
implementation actually enforcing policy rather than treating an inactive UFW
as the host firewall. It:

- parses `ufw status verbose`, `iptables -S`, `ip6tables -S`, and
  `nft list ruleset`;
- records default policies and rules;
- identifies unrestricted inbound accepts;
- handles permission-denied and missing-tool states;
- avoids duplicate findings for the same policy.

Phase 3 stores eight firewall checks with stable IDs `FW-001` through
`FW-008`. It selects the implementation actually enforcing policy, records
default inbound and outbound policy, unrestricted accepts, IPv6 coverage, policy
readability, and wildcard versus loopback listeners from `ss -tulpen`. The
dedicated Firewall page reads `GET /api/audit/firewall`. Unreadable policy is
stored as `ERROR`, never as a pass.

## Phase 4 review layer

The Findings page filters stored evidence by severity, status, module, and text.
The Audit History page lists completed scans, compares two scans by finding
fingerprint through `GET /api/history/compare`, and deletes only local records
through `DELETE /api/history/:id`. The Settings page is read-only and reflects
the running configuration from `GET /api/settings`.

Two scores are stored separately: the legacy finding score and a check-based
score derived only from `FAIL` and `WARNING` checks. `ERROR`, `SKIPPED`, and
`NOT_APPLICABLE` checks are excluded from check deductions. This keeps the
legacy score and reports stable while making check-based scoring transparent.

## Scoring

- Base score: 100.
- Findings are deduplicated by fingerprint.
- Deductions: CRITICAL 20, HIGH 10, MEDIUM 5, LOW 2, INFORMATIONAL 0.
- Resolved and false-positive findings do not deduct.
- The result is clamped to 0–100.
- ERROR and SKIPPED checks are excluded from the completed-check denominator in
  the Phase 2/3 check-result engine.

The dashboard shows the formula and the current per-severity deduction.

## Phase 5 reporting

`buildReport` includes findings, checks, counts, comparison, module summaries,
and host facts. JSON returns the document; HTML and PDF are rendered from the
same report; CSV exports findings with quoted cells and a leading apostrophe on
values that could be interpreted as spreadsheet formulas. The Reports page
lists completed audits and links to all four formats. It never triggers a scan.

## Database

SQLite in WAL mode stores:

- `scans`: id, timestamps, status, score, summary JSON, comparison JSON, host.
- `findings`: scan id, fingerprint, module, severity, evidence JSON, resource,
  risk, remediation, reference, status.
- `modules`: seeded module metadata.
- `application_settings`: runtime configuration notes.

Password hashes, private keys, and raw secret material are not stored. Evidence
strings matching common hash formats are redacted before persistence.

## Frontend

- React 19 with Vite, JavaScript/JSX only.
- React Router for Overview and SSH routes.
- Axios service layer with centralized error extraction.
- Recharts for the score gauge and severity distribution.
- Tailwind CSS 4 with a dark charcoal palette and severity colors.
- No generic admin template; navigation is a fixed security workspace.

## Security controls

- Loopback-only bind validation at startup.
- CORS allow-list with a default of `http://127.0.0.1:5173`.
- Helmet CSP, frameless, no object embedding.
- Request body limit of 32 KiB.
- Rate limiting on all `/api` routes.
- Strict Zod validation of body, params, and query.
- `execFile`/`spawn` only, fixed executable paths, argument arrays, timeouts,
  and output caps.
- Sensitive path validation and excluded pseudo-filesystems.
- Read-only commands only; no remediation execution path exists.
