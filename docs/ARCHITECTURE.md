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

All four engines are enabled by default: `AUDIT_MODULES` defaults to
`ssh,firewall,users,permissions`. The user and permission engines now have their own
pure check engines, API routes, and dashboard pages, so they are no longer dormant. A
subset can still be selected through `AUDIT_MODULES`.

All nine dashboard pages (Overview, SSH, Firewall, Users & Privilege, File Permissions,
Findings, History, Reports, and Settings) are enabled. The sidebar component still contains
a dormant `upcoming` branch, but no navigation item currently uses it.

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

## Users and privilege evidence model

The user scanner reads `/etc/passwd`, `/etc/group`, and, when permitted,
`/etc/shadow` and bounded sudoers files. It never stores a password hash or raw shadow
entry. `parseShadowDetails()` keeps only state and aging integers.

Twelve checks (`USR-001`–`USR-012`) record account database readability, UID 0 usage,
duplicate UIDs, administrative group membership, system accounts in those groups,
interactive system shells, empty password fields, hashes in passwd, sudoers readability,
`NOPASSWD` rules, password aging, and unusual account indicators. Missing sudoers or shadow
information becomes `ERROR` or `SKIPPED`, never `PASS`. The Users page reads
`GET /api/audit/users`.

## File permission evidence model

The permission scanner uses `lstat` only and never follows symbolic links. It walks only
bounded roots and excludes `/proc`, `/sys`, `/dev`, and `/run`. It reads no file contents.

Eleven checks (`PERM-001`–`PERM-011`) cover sensitive file mode and ownership, shadow and
sudoers permissions, SSH key permissions, SUID/SGID baseline classification, writable
privileged binaries, sticky-bit temp directories, unexpected world-writable paths,
symlinks, package ownership verification, and advisory mount options on shared temporary
filesystems.

False-positive avoidance is central: baseline distribution SUID/SGID utilities are recorded
as `PASS` evidence, not findings. Unexpected privileged binaries are checked with
`dpkg-query -S`; a packaged, root-owned, non-writable binary becomes `WARNING`, and unknown
ownership also becomes `WARNING`. Only writable privileged binaries or unsafe ownership
become `FAIL`. `/tmp`, `/var/tmp`, and `/dev/shm` are `lstat`-checked directly; the sticky
bit yields `PASS` and its absence yields `FAIL` without walking `/dev`. The Permissions page
reads `GET /api/audit/permissions`.

`PERM-011` adds an advisory review of mount options. The scanner reads the distribution ID from
`/etc/os-release` (`debian`, `ubuntu`, `kali`, and `parrot` map to the `debian` family; every other
ID and unreadable files map to `other`) and, for real, non-symlink temp directories only, runs the
allow-listed `findmnt -T <path> -o OPTIONS -n`. No other command is executed for this check. No
data or unavailable `findmnt` yields `SKIPPED`; `permission_denied`, `timeout`, or `truncated`
output yields `ERROR`; if every inspected mount reports both `nosuid` and `nodev` the result is
`PASS`. On the Debian family, missing `nosuid`/`nodev` is `SKIPPED` with INFO severity because
those defaults are common and are explicitly **not treated as a failure**. On other families the
same finding is a `WARNING` with INFO severity and is still not a pass. `noexec` is recorded in
evidence but is never a failure condition.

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
- React Router for all nine workspace pages.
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
  and output caps. The allow-list includes `dpkg-query` only for package-ownership
  verification of unexpected privileged binaries and `findmnt` only for reading mount
  options of shared temporary directories.
- Sensitive path validation and excluded pseudo-filesystems.
- Read-only commands only; no remediation execution path exists.
- Password hashes, private key material, and raw shadow entries are never collected or stored.
