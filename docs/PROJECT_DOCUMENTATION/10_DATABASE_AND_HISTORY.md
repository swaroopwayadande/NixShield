# 10 — Database and History

| Section | Topic |
| --- | --- |
| 1 | Beginner overview: what is stored and where |
| 2 | Schema: the five tables |
| 3 | Entity-relationship diagram |
| 4 | Indexes, pragmas, and startup behavior |
| 5 | Object shapes returned by the API (`map*` functions) |
| 6 | Sample fictional records |
| 7 | How a scan is written |
| 8 | History comparison behavior |
| 9 | History deletion behavior |
| 10 | Status carry-over and rescoring |
| 11 | What the database does *not* do |

All schema details were verified against `backend/src/database/db.js`; persistence and comparison
logic against `backend/src/services/scanService.js`; API wiring against
`backend/src/controllers/apiController.js` and `backend/src/routes/api.js`. See
[09 — Backend and API](09_BACKEND_AND_API.md) for endpoint requests and responses, and
[12 — Report Generation](12_REPORT_GENERATION.md) for how stored rows become reports. The
[20 — User & Privilege Auditor](20_USER_AUDITOR.md) and
[21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md) describe the two newest modules
whose findings and checks use these same tables.

> **Illustrative examples.** All UUIDs, fingerprints, timestamps, and values in section 6 are
> fictional examples written to show the shape of a row. They are not extracted from a real database.

---

## 1. Beginner overview: what is stored and where

NixShield keeps its audit history in a single **SQLite** database file. SQLite is a database engine
that lives in one file on disk; there is no separate database server to install or manage.

The default file is `data/nixshield.sqlite` inside the project directory. The path comes from
`DB_PATH` in `backend/src/config/index.js` and is stored as an absolute path after resolution. On
startup, `openDatabase()` creates the parent directory if needed, opens the file, enables foreign
keys, switches to WAL mode, sets a busy timeout, creates tables/indexes if they do not exist, seeds
module definitions, and repairs interrupted scans.

| Concept | Where it lives | Meaning in plain language |
| --- | --- | --- |
| Module | `modules` row | Definition of an engine such as `ssh` or `firewall` |
| Scan / audit | `scans` row | One point-in-time audit run: when it started, its status, score, summary JSON, host facts |
| Finding | `findings` row | A security issue detected in that scan, with evidence and workflow status |
| Check | `checks` row | The result of one individual check (e.g. `SSH-003`), whether it passed or failed |
| Setting | `application_settings` row | Key/value metadata such as `schema_version` and effective config written at startup |

A scan is the parent record. Findings and checks belong to one scan; deleting the scan removes them
automatically.

```mermaid
flowchart LR
    A[POST /api/scans or Run Audit button] --> B[scanService.runScan]
    B --> C[Insert scans row: status = running]
    C --> D[Run enabled scanners]
    D --> E[Insert findings + checks rows]
    E --> F[Update scans row: completed + score + summary_json + comparison_json]
    F --> G[(SQLite data/nixshield.sqlite)]
    G --> H[GET /api/history, /api/scans, /api/findings]
    G --> I[GET /api/reports/:id/*]
```

---

## 2. Schema: the five tables

The exact DDL is in `backend/src/database/db.js` (`SCHEMA` constant). Column names below are the real
database column names; API responses use the camelCase names shown in [section 5](#5-object-shapes-returned-by-the-api-map-functions).

### `modules`

| Column | Type | Constraints | Meaning |
| --- | --- | --- | --- |
| `id` | TEXT | PRIMARY KEY | Stable module id: `ssh`, `firewall`, `users`, `permissions` |
| `name` | TEXT | NOT NULL | Human-readable name, e.g. `SSH Security` |
| `description` | TEXT | NOT NULL | Short description |

All four module definitions are seeded on every database open with `ON CONFLICT(id) DO UPDATE`,
so their names/descriptions stay in sync with `backend/src/constants.js`. Seeding the table does
not enable a module: scheduling comes from `AUDIT_MODULES`, which now defaults to
`ssh,firewall,users,permissions` through `DEFAULT_AUDIT_MODULES`.

### `scans`

| Column | Type | Constraints | Meaning |
| --- | --- | --- | --- |
| `id` | TEXT | PRIMARY KEY | UUID generated with `randomUUID()` |
| `started_at` | TEXT | NOT NULL | ISO 8601 timestamp of scan start |
| `completed_at` | TEXT | nullable | ISO 8601 timestamp of completion; `NULL` while running |
| `status` | TEXT | NOT NULL | `running`, `completed`, or `failed` in normal operation |
| `score` | INTEGER | nullable | Finding-based score 0–100; `NULL` until completion |
| `summary_json` | TEXT | NOT NULL DEFAULT `'{}'` | Serialized counts, check summaries, module details, methodology |
| `comparison_json` | TEXT | nullable | Serialized comparison against the previous completed scan |
| `error` | TEXT | nullable | Failure message; used for interrupted/failed scans |

### `findings`

| Column | Type | Constraints | Meaning |
| --- | --- | --- | --- |
| `id` | TEXT | PRIMARY KEY | UUID |
| `scan_id` | TEXT | NOT NULL, FK → `scans(id)` **ON DELETE CASCADE** | Owning scan |
| `fingerprint` | TEXT | NOT NULL | First 32 hex characters of SHA-256 of `module|title|affectedResource` |
| `module` | TEXT | NOT NULL, FK → `modules(id)` **NO ACTION** | Owning module; must be a seeded module id |
| `title` | TEXT | NOT NULL | Short issue title |
| `description` | TEXT | NOT NULL | What was observed |
| `severity` | TEXT | NOT NULL | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFORMATIONAL` |
| `evidence_json` | TEXT | NOT NULL | JSON object of collected evidence, with hash-like strings redacted |
| `affected_resource` | TEXT | nullable | Setting, file, or service involved |
| `risk` | TEXT | NOT NULL | Why the issue matters |
| `remediation` | TEXT | NOT NULL | Suggested manual fix (the app never applies it) |
| `reference` | TEXT | nullable | Documentation URL |
| `detected_at` | TEXT | NOT NULL | ISO 8601 detection time |
| `status` | TEXT | NOT NULL | `open`, `acknowledged`, `accepted`, `resolved`, or `false_positive` |
| — | — | **UNIQUE(`scan_id`, `fingerprint`)** | The same issue is stored once per scan |

### `checks`

| Column | Type | Constraints | Meaning |
| --- | --- | --- | --- |
| `id` | TEXT | PRIMARY KEY | UUID generated at persistence time |
| `scan_id` | TEXT | NOT NULL, FK → `scans(id)` **ON DELETE CASCADE** | Owning scan |
| `check_key` | TEXT | NOT NULL | Stable check id such as `SSH-003` or `FW-001` |
| `module` | TEXT | NOT NULL | Module id; unlike `findings.module`, this column has **no foreign key** |
| `title` | TEXT | NOT NULL | Check title |
| `severity` | TEXT | NOT NULL | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFO` |
| `status` | TEXT | NOT NULL | `PASS`, `FAIL`, `WARNING`, `ERROR`, `SKIPPED`, `NOT_APPLICABLE` |
| `description` | TEXT | NOT NULL | Observation text |
| `evidence` | TEXT | NOT NULL | Usually serialized JSON/string evidence |
| `impact` | TEXT | NOT NULL | Impact description |
| `remediation` | TEXT | NOT NULL | Suggested manual fix |
| `reference` | TEXT | nullable | Documentation URL |
| — | — | **UNIQUE(`scan_id`, `check_key`)** | One row per check per scan |

Note the two severity vocabularies: findings use `INFORMATIONAL`; checks use `INFO`. See
[07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md). A permissions scan now stores 11
`check_key` values, including `PERM-011`; its evidence contains mount path, availability, and
option names only. For the live scan captured in `report/evidence/scan.json`, that row is
`SKIPPED` at `INFO` severity because the Parrot host uses Debian-family defaults.

### `application_settings`

| Column | Type | Constraints | Meaning |
| --- | --- | --- | --- |
| `key` | TEXT | PRIMARY KEY | Setting name |
| `value` | TEXT | NOT NULL | String value |

`schema_version` is seeded to `'1'` with `ON CONFLICT DO NOTHING`. On server start, `server.js`
also writes `bind_host`, `audit_modules`, `max_scan_files`, `scan_timeout_ms`, `sensitive_paths`, and
`suid_paths` using an upsert. These rows are informational: the API reads effective settings from
the in-memory config, not from this table.

---

## 3. Entity-relationship diagram

```mermaid
erDiagram
    MODULES ||--o{ FINDINGS : "classifies (FK, NO ACTION)"
    SCANS ||--o{ FINDINGS : "contains (FK, ON DELETE CASCADE)"
    SCANS ||--o{ CHECKS : "contains (FK, ON DELETE CASCADE)"

    MODULES {
        TEXT id PK
        TEXT name
        TEXT description
    }
    SCANS {
        TEXT id PK
        TEXT started_at
        TEXT completed_at
        TEXT status
        INTEGER score
        TEXT summary_json
        TEXT comparison_json
        TEXT error
    }
    FINDINGS {
        TEXT id PK
        TEXT scan_id FK
        TEXT fingerprint
        TEXT module FK
        TEXT title
        TEXT severity
        TEXT evidence_json
        TEXT status
    }
    CHECKS {
        TEXT id PK
        TEXT scan_id FK
        TEXT check_key
        TEXT module
        TEXT severity
        TEXT status
    }
    APPLICATION_SETTINGS {
        TEXT key PK
        TEXT value
    }
```

`APPLICATION_SETTINGS` is intentionally standalone: no foreign keys point to it.

---

## 4. Indexes, pragmas, and startup behavior

### Eight named indexes

| Index | Columns | Helps with |
| --- | --- | --- |
| `idx_checks_scan` | `checks(scan_id)` | Loading all checks for one scan |
| `idx_checks_module` | `checks(module)` | Filtering checks by module |
| `idx_findings_scan` | `findings(scan_id)` | Loading all findings for one scan |
| `idx_findings_severity` | `findings(severity)` | Severity filters |
| `idx_findings_module` | `findings(module)` | Module filters |
| `idx_findings_fingerprint` | `findings(fingerprint)` | Status carry-over lookup by fingerprint |
| `idx_findings_status` | `findings(status)` | Status filters |
| `idx_scans_started` | `scans(started_at)` | Newest-first history list |

### Pragmas

| Pragma | Value | Why |
| --- | --- | --- |
| `foreign_keys` | `ON` | Makes `ON DELETE CASCADE` actually work |
| `journal_mode` | `WAL` | Write-ahead logging; better concurrency for readers |
| `busy_timeout` | `5000` | Waits up to five seconds if the DB is briefly locked |

### Interrupted scans

If the process is killed while a scan is `running`, the row would otherwise be stuck forever. On
every `openDatabase()` call, all `running` rows are updated to:

- `status = 'failed'`
- `completed_at = COALESCE(completed_at, started_at)`
- `error = 'Scan was interrupted before it finished.'`

The database lock used by `runScan()` is also checked in memory (`locked`) and in the database
(any `running` row), producing `409 SCAN_IN_PROGRESS` if a second scan starts.

---

## 5. Object shapes returned by the API (`map*` functions)

`db.js` provides three mappers that translate snake_case rows into the camelCase objects used by the
frontend.

### `mapFinding(row)`

| API field | Database column | Notes |
| --- | --- | --- |
| `id` | `id` | UUID |
| `scanId` | `scan_id` | Parent scan |
| `fingerprint` | `fingerprint` | 32-character hash prefix |
| `module` | `module` | `ssh`, `firewall`, etc. |
| `title`, `description` | `title`, `description` | Text |
| `severity` | `severity` | `CRITICAL` … `INFORMATIONAL` |
| `evidence` | `evidence_json` | Parsed JSON object (not a string) |
| `affectedResource` | `affected_resource` | May be `null` |
| `risk`, `remediation`, `reference` | same names | `reference` may be `null` |
| `detectedAt` | `detected_at` | ISO 8601 |
| `status` | `status` | Workflow status |

`mapFinding(null)` returns `null`.

### `mapCheck(row)`

| API field | Database column | Notes |
| --- | --- | --- |
| `id` | `id` | UUID |
| `checkId` | `check_key` | Note the rename: `check_key` → `checkId` |
| `scanId` | `scan_id` | Parent scan |
| `module`, `title`, `severity`, `status`, `description`, `evidence`, `impact`, `remediation`, `reference` | same names | `evidence` stays a string |

### `mapScan(row, findings, checks)`

Always present: `id`, `startedAt`, `completedAt`, `status`, `score`, `error`, `host` (parsed
`host_json`), `summary` (parsed `summary_json`), `comparison` (parsed `comparison_json` or `null`).

Conditionally present:

- `findings` appears **only** when a findings array is passed to `mapScan`.
- `checks` appears **only** when a checks array is passed.

This is why `GET /api/history` and `GET /api/scans` (which call `listScans()` → `mapScan(row)`) return
scan rows **without** `findings`/`checks`, while `GET /api/scans/:id` (which calls `getScan()` →
`mapScan(row, listFindings(id), listChecks(id))`) includes both. The Reports page relies on this:
history rows are small and report generation reads the full scan on demand.

---

## 6. Sample fictional records

The following rows are **illustrative** and use invented IDs. They show the real column names and
JSON conventions.

### `modules`

| id | name | description |
| --- | --- | --- |
| `ssh` | SSH Security | Reviews effective OpenSSH daemon settings, service state, and configuration file permissions. |
| `firewall` | Firewall | Detects the firewall that is actually enforcing policy and reviews inbound exposure. |
| `users` | User & Privilege | Reviews privileged accounts, administrative groups, shells, and empty password fields. |
| `permissions` | File Permissions | Reviews sensitive file modes, ownership, SUID and SGID binaries, and SSH private key permissions. |

### `scans`

| id | started_at | completed_at | status | score | summary_json (abridged) | comparison_json (abridged) | error |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `11111111-1111-4111-8111-111111111111` | `2026-11-27T09:00:00.000Z` | `2026-11-27T09:00:04.000Z` | `completed` | 84 | `{"counts":{"CRITICAL":0,"HIGH":1,...},"checkScore":90,"modules":{...},"methodology":"Heuristic score starts at 100..."}` | `{"previousScanId":"22222222-2222-4222-8222-222222222222","newCount":1,"persistentCount":2,"resolvedCount":0,...}` | `NULL` |
| `22222222-2222-4222-8222-222222222222` | `2026-11-26T09:00:00.000Z` | `2026-11-26T09:00:03.000Z` | `completed` | 86 | `{"counts":{"CRITICAL":0,"HIGH":1,...},...}` | `NULL` | `NULL` |
| `33333333-3333-4333-8333-333333333333` | `2026-11-25T09:00:00.000Z` | `2026-11-25T09:00:00.000Z` | `failed` | `NULL` | `{}` | `NULL` | `Scan was interrupted before it finished.` |

### `findings`

| id | scan_id | fingerprint | module | title | severity | evidence_json | affected_resource | status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa` | `1111…` | `3f9a1c77e0b24d6f8a1b0c2d3e4f5a6b` | `ssh` | Password authentication is enabled | `HIGH` | `{"keyword":"passwordauthentication","value":"yes"}` | `PasswordAuthentication` | `open` |
| `bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb` | `1111…` | `c1d2e3f4a5b60718293a4b5c6d7e8f90` | `firewall` | Active firewall implementation: nftables | `INFORMATIONAL` | `{"implementation":"nftables"}` | `nftables` | `acknowledged` |

Each row also has `description`, `risk`, `remediation`, `reference`, and `detected_at`. Evidence
hash-like strings such as `$6$abc...` are replaced with `[redacted]` before storage by
`scrubSecrets()` in `backend/src/utils/findings.js`.

### `checks`

| id | scan_id | check_key | module | severity | status | evidence |
| --- | --- | --- | --- | --- | --- | --- |
| `cccccccc-cccc-4ccc-8ccc-cccccccccccc` | `1111…` | `SSH-003` | `ssh` | `HIGH` | `FAIL` | `passwordauthentication=yes` |
| `dddddddd-dddd-4ddd-8ddd-dddddddddddd` | `1111…` | `FW-001` | `firewall` | `INFO` | `PASS` | `{"implementation":"nftables"}` |

### `application_settings`

| key | value |
| --- | --- |
| `schema_version` | `1` |
| `bind_host` | `127.0.0.1` |
| `audit_modules` | `ssh,firewall,users,permissions` |
| `max_scan_files` | `5000` |
| `scan_timeout_ms` | `20000` |
| `sensitive_paths` | `/etc/ssh,/etc/sudoers.d` |
| `suid_paths` | `/bin,/sbin,/usr/bin,/usr/sbin,/usr/local/bin,/usr/local/sbin` |

---

## 7. How a scan is written

`scanService.runScan()` in `backend/src/services/scanService.js` performs these steps:

1. Reject a concurrent run with `409 SCAN_IN_PROGRESS` if the in-memory lock or a `running` row exists.
2. Generate a UUID, capture `started_at`, and collect host facts via `getSystemInfo()`. Insert the
   `scans` row with `status = 'running'`, `summary_json = '{}'`, and `host_json`.
3. Run each enabled module (`ssh`, `firewall`, `users`, and `permissions` by default). A scanner that
   throws is converted into a `partial` result with one INFORMATIONAL finding instead of aborting
   the scan.
4. Finalize findings: scrub secrets, assign fingerprint/UUID/detected time, deduplicate, and carry
   over the previous workflow status for the same fingerprint.
5. Insert findings and checks in one transaction (`UNIQUE` constraints prevent duplicates within a scan).
6. Compare the new findings with the most recent completed scan's findings and store the result in
   `comparison_json`.
7. Compute `summary_json` (severity counts, scored counts, check summaries, check scores, per-module
   details, methodology) and the finding-based `score`.
8. Update the same `scans` row to `completed` with `completed_at`, `score`, `summary_json`, and
   `comparison_json`; return the full mapped scan. If any step throws, the row is marked `failed`
   with the error message and the scan is rethrown to the API as a 500.

---

## 8. History comparison behavior

`GET /api/history/compare?left=<uuid>&right=<uuid>` calls `compareFindings()` with the findings of
`left` as the **current** set and `right` as the **previous/baseline** set.

```mermaid
flowchart LR
    L[GET /api/history/compare?left=A&right=B] --> LA[Load scan A as current]
    L --> LB[Load scan B as baseline]
    LA --> P[Keep findings whose module is enabled]
    LB --> P
    P --> C[compareFindings current=left, previous=right]
    C --> N[newFindings: in left, not in right]
    C --> S[persistentFindings: fingerprint in both]
    C --> R[resolvedFindings: in right, not in left]
    C --> O[{ previousScanId: right.id, counts, arrays capped at 100 }]
```

| Field | Meaning |
| --- | --- |
| `previousScanId` | The `right` scan id — this is the baseline, despite the URL parameter order |
| `newCount`, `newFindings` | Findings present in `left` but not `right`, sorted by severity |
| `persistentCount`, `persistentFindings` | Fingerprints present in both scans |
| `resolvedCount`, `resolvedFindings` | Findings present in `right` but not `left` |
| Finding summary entries | `fingerprint`, `module`, `title`, `severity`, `affectedResource`, `status` |

Important details:

- Findings are filtered through `phaseFindings()`, which keeps only modules currently enabled in
  `AUDIT_MODULES`. If a module is later disabled, older findings from it are excluded from comparisons.
- The counts include all matches; each of the three detail arrays is sliced to the first **100**
  entries.
- Both scans must exist or the API returns `404 NOT_FOUND`; malformed UUIDs return
  `400 VALIDATION`.
- Comparison is computed on demand for the API and stored automatically at scan time in
  `scans.comparison_json` for the newest completed scan. The API comparison does not overwrite that
  stored value.

A practical `curl` example is in section 6.18 of [09 — Backend and API](09_BACKEND_AND_API.md).

---

## 9. History deletion behavior

`DELETE /api/history/:id` first checks that the scan row exists (`404 NOT_FOUND` otherwise), then
runs `DELETE FROM scans WHERE id = ?` and answers `{ "success": true, "data": { "deleted": id } }`.

Because `foreign_keys = ON` and both child tables use `ON DELETE CASCADE`:

- all `findings` rows for that scan are deleted;
- all `checks` rows for that scan are deleted;
- other scans and their rows are untouched;
- the `modules` table is untouched (the FK from `findings.module` is `NO ACTION`, so a referenced
  module cannot be removed while findings exist);
- the process is irreversible — there is no undo endpoint.

One honest limitation: `comparison_json` stored in **other** scans is not rewritten. If scan B's
stored comparison references scan A as `previousScanId`, deleting A leaves that historical pointer
in B's JSON even though A no longer exists. The on-demand comparison endpoint always resolves IDs
freshly and will return 404 if a deleted id is supplied.

---

## 10. Status carry-over and rescoring

Finding status is workflow metadata, not a host observation. At scan time,
`previousStatus` looks up the latest finding with the same fingerprint. Statuses
`acknowledged`, `accepted`, and `false_positive` are carried into the new scan; `open`, `resolved`,
and any other value restart as `open`. The fingerprint is
`sha256(module|title|affectedResource)` truncated to 32 hex characters, so a change in any of those
three fields is treated as a different finding.

`PATCH /api/findings/:id/status` updates one row and calls `rescore()` on its scan. `rescore()`
recomputes:

- `scans.score` via `scoreFindings()` (start at 100, subtract per severity; `resolved` and
  `false_positive` are excluded);
- `summary.counts` and `summary.scoredCounts`;
- `summary.checks`, `summary.checkScore`, and `summary.checkCounts`.

It does **not** recompute `summary.modules[*].findingCount` or `comparison_json`, so those fields
can briefly lag behind the new status. For the formulas, see
[08 — Security Scoring](08_SECURITY_SCORING.md).

---

## 11. What the database does *not* do

| Not implemented | Consequence |
| --- | --- |
| No scheduled audits | Nothing inserts scans automatically; a user or API call must trigger them |
| No database migrations/version upgrades | `schema_version = 1` is informational; schema changes require manual handling |
| No authentication or per-user data | All local users with loopback access can read and delete history |
| No audit log of deletions | Only request log lines on stdout record that a DELETE happened |
| No report files in the DB or `REPORTS_DIR` | Reports are regenerated from stored scans on demand |
| No retentions policy | Old scans accumulate until a user deletes them |

For the API surface that reads and writes these tables, see
[09 — Backend and API](09_BACKEND_AND_API.md). For the security reasoning behind local-only storage,
see [13 — Security Engineering](13_SECURITY_ENGINEERING.md). Return to the
[documentation index](INDEX.md) for the full reading order.
