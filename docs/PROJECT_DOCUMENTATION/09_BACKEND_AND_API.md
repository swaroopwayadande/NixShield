# 09 — Backend and API

| Section | Topic |
| --- | --- |
| 1 | What the backend is (beginner overview) |
| 2 | Request lifecycle and middleware order |
| 3 | Response and error conventions |
| 4 | Runtime configuration |
| 5 | Endpoint index: all 27 registered routes |
| 6 | Endpoint reference with working `curl` examples |
| 7 | Common mistakes and how to read an error |

This document is the complete HTTP API reference for NixShield. It was checked against the actual
source: `backend/src/app.js`, `backend/src/routes/api.js`, `backend/src/routes/schemas.js`,
`backend/src/controllers/apiController.js`, the middleware and utility files under
`backend/src/middleware/` and `backend/src/utils/`, and the frontend client in
`frontend/src/services/api.js`.

> **Illustrative examples.** Every UUID, hostname, score, and JSON payload shown below is fictional
> unless it is a literal default value from source. The commands are real and work against a running
> local backend. They assume the default bind address `127.0.0.1` and port `4780`.

For the data behind these endpoints, see [10 — Database and History](10_DATABASE_AND_HISTORY.md).
For report internals, see [12 — Report Generation](12_REPORT_GENERATION.md). For the security
controls around the API, see [13 — Security Engineering](13_SECURITY_ENGINEERING.md). Start with the
[documentation index](INDEX.md) if you are new to the project.

---

## 1. What the backend is (beginner overview)

The backend is a small **Express** web server written in JavaScript (Node.js). Express is a library
that maps an incoming HTTP request, such as `GET /api/health`, to a JavaScript function. That
function reads or writes local data and sends back a response.

NixShield's backend does three jobs:

1. **Runs read-only audits** of SSH, firewall, user/privilege, and file-permission configuration on
   the local machine (45 stable checks across four modules, with 27 API routes).
2. **Stores each audit** in a local SQLite database so it can be viewed later
   ([document 10](10_DATABASE_AND_HISTORY.md)).
3. **Serves the dashboard** and exports reports in four formats
   ([document 12](12_REPORT_GENERATION.md)).

### Source map

| File | Responsibility |
| --- | --- |
| `backend/src/server.js` | Process entry point: loads config, opens the database, starts `app.listen()` |
| `backend/src/app.js` | Builds the Express app, installs middleware, mounts `/api`, serves the built frontend |
| `backend/src/routes/api.js` | Registers the 27 API routes and attaches a Zod validation schema to each |
| `backend/src/routes/schemas.js` | Strict schemas describing allowed body, params, and query fields |
| `backend/src/middleware/validate.js` | Runs the schema and puts the parsed data in `req.valid` |
| `backend/src/controllers/apiController.js` | Request handlers; calls services and sends responses |
| `backend/src/services/scanService.js` | Runs scans, stores findings/checks, computes comparisons and rescoring |
| `backend/src/services/systemService.js` | Collects OS, CPU, memory, disk, user, and privilege facts |
| `backend/src/services/reportService.js` | Builds JSON/CSV/HTML/PDF reports |
| `backend/src/middleware/errorHandler.js` | 404 handler and the single JSON error formatter |
| `backend/src/utils/response.js` | `sendSuccess()` — the `{ success: true, data }` envelope |

### Request flow at a glance

```mermaid
flowchart LR
    A[Browser or curl on localhost] --> B[Helmet security headers]
    B --> C[express.json, 32kb limit]
    C --> D[CORS origin check + OPTIONS preflight]
    D --> E[requireLocalhost]
    E --> F[JSON request log]
    F --> G[Rate limit on /api]
    G --> H[Router: 27 routes]
    H --> I[validate: strict Zod schema]
    I --> J[Controller]
    J --> K[Services: scan, system, report]
    K --> L[(SQLite database)]
    J --> M[{ success: true, data }]
    H --> N[Static frontend + SPA fallback for non-API GETs]
```

---

## 2. Request lifecycle and middleware order

Order matters in Express: middleware runs top to bottom. The exact order is set in
`backend/src/app.js`.

| Order | Middleware | What it does | Consequence of order |
| --- | --- | --- | --- |
| 1 | `helmet(...)` | Sets HTTP security headers, including a Content Security Policy | Applied to every response, including errors |
| 2 | `express.json({ limit: '32kb' })` | Parses JSON bodies up to 32 KiB | An oversized or malformed body throws **before** the CORS and loopback checks |
| 3 | CORS middleware | Compares `Origin` to `config.corsOrigin` exactly; handles `OPTIONS` with `204` | A valid preflight is answered **before** rate limiting and the loopback guard |
| 4 | `requireLocalhost` | Rejects any client whose socket address is not `127.0.0.1` or `::1` | Runs on all paths, including the static frontend |
| 5 | `requestLog` | Logs one JSON line per finished request | Runs after the loopback guard, so rejected clients are not logged here |
| 6 | `rateLimit` mounted at `/api` | Default 180 requests per 60 000 ms per client | Does not apply to static frontend files, only `/api` paths |
| 7 | API router | Matches one of the 27 routes | Each route also calls `validate(schema)` |
| 8 | `notFound` on `/api` | Unknown `/api/...` path becomes a structured 404 | Prevents the SPA fallback from swallowing API typos |
| 9 | Static files + SPA fallback | Serves `frontend/dist` if `index.html` exists; non-API `GET`s return that file | This is why browser routes like `/history` work after a build |
| 10 | Final `notFound` + `errorHandler` | Catches unmatched requests and all errors | The only place a thrown error is formatted |

### Notes that are easy to miss

- **Preflight:** an `OPTIONS` request with an allowed `Origin` gets `204 No Content` at step 3. It
  never reaches the rate limiter or the loopback check. A request with **no** `Origin` header skips
  the CORS block entirely and continues down the chain.
- **Exact origin match:** the comparison is a plain string comparison against `CORS_ORIGIN`; it is
  not a wildcard or suffix match. The default is `http://127.0.0.1:5173`.
- **Body limit:** `32kb` is a JSON parsing limit, not an API feature. Because the global error
  handler only preserves `AppError` instances, a body-over-limit or malformed-JSON error is reported
  as `500 INTERNAL`, **not** `413`. See [section 3](#3-response-and-error-conventions).
- **Loopback:** the check uses `req.socket.remoteAddress`, strips an IPv4-mapped prefix `::ffff:`,
  and accepts only `127.0.0.1` and `::1`. It does **not** trust `X-Forwarded-For`.

---

## 3. Response and error conventions

### Success

`backend/src/utils/response.js` defines a single helper:

```js
export function sendSuccess(res, data, status = 200) {
  res.status(status).json({ success: true, data });
}
```

So almost every endpoint answers:

```json
{ "success": true, "data": { "example": "value" } }
```

The four report endpoints are intentional exceptions: `/api/reports/:id/json` returns the raw report
document (no `success` wrapper), and `/html`, `/csv`, `/pdf` return native content types.

### Errors

`backend/src/middleware/errorHandler.js` formats errors as:

```json
{
  "success": false,
  "error": {
    "message": "Request validation failed.",
    "code": "VALIDATION",
    "details": { "fieldErrors": {} }
  }
}
```

`details` is present only when the error is an `AppError` created by `validate()`.

| Status | Code | When it happens |
| --- | --- | --- |
| 200 | — | Normal success |
| 201 | — | `POST /api/scans`, `POST /api/audit/run/ssh`, `POST /api/audit/run/firewall`, `POST /api/audit/run/users`, `POST /api/audit/run/permissions` |
| 204 | — | Successful `OPTIONS` preflight with an allowed `Origin` |
| 400 | `VALIDATION` | Zod rejected body, params, or query (unknown keys or bad types included) |
| 403 | `CORS` | `Origin` header does not exactly match `CORS_ORIGIN` |
| 403 | `LOCALHOST_ONLY` | Remote socket address is not loopback |
| 404 | `NOT_FOUND` | Unknown API path or a record/scan that does not exist (a malformed UUID is 400) |
| 404 | `MODULE_DISABLED` | Audit module is known but not enabled in `AUDIT_MODULES` |
| 409 | `SCAN_IN_PROGRESS` | A scan is already running (in-memory lock or a `running` DB row) |
| 429 | `RATE_LIMIT` | More than `RATE_LIMIT_MAX` requests in 60 seconds |
| 500 | `INTERNAL` | Unexpected error, including oversized/malformed JSON bodies |

**Body-shape caveat (verified in source):** `LOCALHOST_ONLY` is produced directly by
`backend/src/middleware/localhost.js` and contains **only** `error` — no `success` field. The `CORS`
response in `backend/src/app.js` currently **does** include `success: false`. The `RATE_LIMIT`
message object also includes `success: false`. Do not write client code that assumes every error
body has a `success` key.

**Illustrative error — wrong UUID:**

```bash
curl -sS -i http://127.0.0.1:4780/api/scans/not-a-uuid
```

```json
{
  "success": false,
  "error": {
    "message": "Request validation failed.",
    "code": "VALIDATION",
    "details": {
      "formErrors": [],
      "fieldErrors": { "params": ["Invalid uuid"] }
    }
  }
}
```

---

## 4. Runtime configuration

`GET /api/settings` reports a read-only view of the running configuration. Defaults come from
`backend/src/config/index.js`.

| Setting | Default | Purpose / endpoint link |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Bind address. Only `127.0.0.1`, `localhost`, and `::1` are accepted; anything else aborts startup |
| `PORT` | `4780` | HTTP port; valid range 1–65535 |
| `CORS_ORIGIN` | `http://127.0.0.1:5173` | Exact `Origin` value allowed by the CORS middleware |
| `AUDIT_MODULES` | `ssh,firewall,users,permissions` | Modules scheduled by `runScan()`; all four are enabled by `DEFAULT_AUDIT_MODULES` |
| `RATE_LIMIT_MAX` | `180` | Requests per 60 seconds on `/api` (range 1–10000) |
| `MAX_SCAN_FILES` | `5000` | File cap used by the active permissions module's bounded walk |
| `SCAN_TIMEOUT_MS` | `20000` | Time budget for the permissions file walk |
| `COMMAND_TIMEOUT_MS` | `8000` | Per-command timeout in the safe command runner |
| `DB_PATH` | `data/nixshield.sqlite` (project-root relative) | SQLite file location, stored as an absolute path after resolution |
| `REPORTS_DIR` | `reports` | Parsed by config but **not used** anywhere; reports are never written to disk |

**Precedence:** `loadConfig()` first loads `.env` from the project root, but only assigns a value
when the same key is absent from `process.env`. In other words, **existing environment variables win
over the `.env` file**. Integer values are validated on load; a bad value stops the server at
startup rather than silently falling back.

---

## 5. Endpoint index: all 27 registered routes

These are the 27 `router.get/post/patch/delete(...)` calls in `backend/src/routes/api.js`, mounted at
`/api` by `backend/src/app.js`. There are 26 distinct method-and-path pairs because `/system` and
`/system/info` share a handler.

| # | Method | Path | Purpose | Frontend page | Source |
| --- | --- | --- | --- | --- | --- |
| 1 | GET | `/api/health` | Liveness probe | none (operational check) | `apiController.js` |
| 2 | GET | `/api/system` | Detailed host facts (alias) | Settings | `apiController.js`, `systemService.js` |
| 3 | GET | `/api/system/info` | Detailed host facts | Settings | `apiController.js`, `systemService.js` |
| 4 | GET | `/api/modules` | Enabled modules and last result | Settings, Findings | `apiController.js` |
| 5 | GET | `/api/audit/overview` | Dashboard aggregate | Overview | `apiController.js` |
| 6 | GET | `/api/audit/ssh` | Latest SSH scan + stored checks | SSH | `apiController.js`, `scanService.js` |
| 7 | POST | `/api/audit/run/ssh` | Run scan(s), return SSH slice | SSH | `apiController.js`, `scanService.js` |
| 8 | GET | `/api/audit/firewall` | Latest firewall scan + checks | Firewall | `apiController.js`, `scanService.js` |
| 9 | POST | `/api/audit/run/firewall` | Run scan(s), return firewall slice | Firewall | `apiController.js`, `scanService.js` |
| 10 | GET | `/api/audit/users` | Latest users scan + 12 checks | Users & Privilege | `apiController.js`, `scanService.js` |
| 11 | POST | `/api/audit/run/users` | Run scan(s), return users slice | Users & Privilege | `apiController.js`, `scanService.js` |
| 12 | GET | `/api/audit/permissions` | Latest permissions scan + 11 checks | File Permissions | `apiController.js`, `scanService.js` |
| 13 | POST | `/api/audit/run/permissions` | Run scan(s), return permissions slice | File Permissions | `apiController.js`, `scanService.js` |
| 14 | POST | `/api/scans` | Run all enabled modules | API helper only (`runScan`) | `apiController.js`, `scanService.js` |
| 15 | GET | `/api/scans` | Audit list | API helper only (`listScans`) | `apiController.js`, `scanService.js` |
| 16 | GET | `/api/scans/:id` | One audit with findings/checks | API helper only | `apiController.js`, `scanService.js` |
| 17 | GET | `/api/history` | Audit history list | History, Reports | `apiController.js`, `scanService.js` |
| 18 | GET | `/api/history/compare` | Compare two audits | History | `apiController.js`, `scanService.js` |
| 19 | DELETE | `/api/history/:id` | Delete one audit | History | `apiController.js`, `db.js` |
| 20 | GET | `/api/settings` | Read-only running config | Settings | `apiController.js` |
| 21 | GET | `/api/findings` | Filter/paginate findings | Findings | `apiController.js`, `scanService.js` |
| 22 | GET | `/api/findings/:id` | One finding | API helper only (`getFinding` in service) | `apiController.js`, `scanService.js` |
| 23 | PATCH | `/api/findings/:id/status` | Change workflow status, rescore | Findings, SSH, Users, Permissions | `apiController.js`, `scanService.js` |
| 24 | GET | `/api/reports/:id/json` | Raw JSON report | Reports | `apiController.js`, `reportService.js` |
| 25 | GET | `/api/reports/:id/html` | Self-contained HTML report | Reports | `apiController.js`, `reportService.js` |
| 26 | GET | `/api/reports/:id/csv` | Findings CSV download | Reports | `apiController.js`, `reportService.js` |
| 27 | GET | `/api/reports/:id/pdf` | PDF download | Reports | `apiController.js`, `reportService.js` |

### Setup for the examples

Start a backend from the project root (`npm start`) or with `npm run start -w backend`, then run the
following in a separate terminal on the **same machine**. The helpers below use Node.js, which the
project already requires.

```bash
BASE=http://127.0.0.1:4780/api

# Create a scan if you do not have one yet (see endpoint 14)
curl -sS -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/scans"

# Pick the newest scan ID and the first finding ID (illustrative helper)
SCAN_ID=$(curl -sS "$BASE/history?limit=1" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s);console.log(j.data.scans[0]?.id||"")})')
FINDING_ID=$(curl -sS "$BASE/findings?limit=1" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s);console.log(j.data.findings[0]?.id||"")})')
echo "scan=$SCAN_ID finding=$FINDING_ID"
```

If `SCAN_ID` is empty, run a scan first. All IDs shown in example responses below are fictional.

---

## 6. Endpoint reference with working `curl` examples

### 6.1 `GET /api/health`

- **Purpose:** prove the API process is alive.
- **Inputs:** none. `noInputSchema` rejects any body, params, or query keys.
- **Success (200):** `{ "success": true, "data": { "status": "ok", "service": "nixshield", "time": "2026-11-27T10:15:00.000Z" } }` (time is illustrative).
- **Errors:** global 400/403/404/429/500 rules apply.
- **Frontend:** no page; useful for scripts and troubleshooting.
- **Source:** `backend/src/controllers/apiController.js` → `health()`.

```bash
curl -sS "$BASE/health"
```

### 6.2 `GET /api/system` and 6.3 `GET /api/system/info`

- **Purpose:** return the same detailed host context: distribution, kernel, hostname, architecture, CPU, memory, disk usage of `/`, current user, and privilege state (`isRoot`, `uid`, `euid`, `sudoUser`, explanatory `message`).
- **Inputs:** none.
- **Success (200):** `{ "success": true, "data": { "system": { "distribution": "Example Linux 6", "hostname": "audittest", "privileges": { "isRoot": false }, "memory": { "totalHuman": "8.0 GiB" } } } }` (values fictional).
- **Errors:** 500 if host fact collection fails; otherwise global rules.
- **Frontend:** Settings page (`getSystemInfo()` calls `/system/info`).
- **Source:** `apiController.js` → `system()`; `systemService.js` → `getDetailedSystemInfo()`.

```bash
curl -sS "$BASE/system/info"
curl -sS "$BASE/system"   # identical handler
```

### 6.4 `GET /api/modules`

- **Purpose:** list only the enabled modules with their definitions and the last result from the most recent completed scan (searches the last 25 scans).
- **Inputs:** none.
- **Success (200):** `{ "success": true, "data": { "modules": [ { "id": "ssh", "name": "SSH Security", "description": "...", "lastResult": { "status": "completed", "findingCount": 2 } } ] } }` (illustrative).
- **Errors:** global rules only.
- **Frontend:** Settings and Findings pages.
- **Source:** `apiController.js` → `modules()`; module definitions in `backend/src/constants.js`. With the
  default configuration the response lists all four modules: `ssh`, `firewall`, `users`, and
  `permissions`.

```bash
curl -sS "$BASE/modules"
```

### 6.5 `GET /api/audit/overview`

- **Purpose:** one call for the dashboard: score, check score, severity totals, check counts, module states, host facts, recent audits, and the scoring explanation.
- **Inputs:** none.
- **Success (200):** `{ "success": true, "data": { "module": "OVERVIEW", "score": 86, "checkScore": 90, "lastAudit": { ... }, "totals": { "findings": 3, "CRITICAL": 0, "HIGH": 1 }, "modules": [ ... ], "system": { ... }, "recentAudits": [ ... ], "scoring": { "base": 100, "weights": { ... }, "formula": "...", "note": "..." } } }` (numbers fictional).
- **Errors:** 500 if system info or scan reads fail; otherwise global rules.
- **Frontend:** Overview page (`getOverview()`).
- **Source:** `apiController.js` → `overview()`.

```bash
curl -sS "$BASE/audit/overview"
```

### 6.6 `GET /api/audit/ssh`

- **Purpose:** return the most recent **completed scan whose checks include the SSH module**, filtered to SSH findings and checks.
- **Inputs:** none.
- **Success (200):** `{ "success": true, "data": { "module": { "id": "ssh", "name": "SSH Security", "description": "..." }, "scan": { "id": "...", "findings": [ ... ], "checks": [ ... ] }, "checks": [ ... ], "summary": { "total": 14, "passed": 10 }, "system": { ... } } }`. If no matching scan exists, `scan` is `null`, `checks` is `[]`, and `summary` is `null` — still 200.
- **Errors:** 404 `NOT_FOUND` if the module definition is missing (not reachable with the shipped constants); 404 `MODULE_DISABLED` if `ssh` is not in `AUDIT_MODULES`.
- **Frontend:** SSH page.
- **Source:** `apiController.js` → `moduleAudit('ssh')`; `scanService.js` → `getModuleAudit()`.

```bash
curl -sS "$BASE/audit/ssh"
```

### 6.7 `POST /api/audit/run/ssh`

- **Purpose:** run `scans.runScan()` — **all four enabled modules, not just SSH** — then return the SSH slice of the newest scan plus the full scan under `run`.
- **Inputs:** empty JSON body `{}`; no query or params.
- **Success (201):** `{ "success": true, "data": { "module": { "id": "ssh", ... }, "scan": { ... }, "checks": [ ... ], "summary": { ... }, "run": { "id": "...", "status": "completed", "score": 86, "findings": [ ... ] } } }` (fictional IDs).
- **Errors:** 400 `VALIDATION` for any body content; 409 `SCAN_IN_PROGRESS`; 404 `MODULE_DISABLED`.
- **Frontend:** SSH page "Run audit" button (`runSshAudit()`).
- **Source:** `apiController.js` → `runModuleAudit('ssh')`.

```bash
curl -sS -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/audit/run/ssh"
```

### 6.8 `GET /api/audit/firewall`

- **Purpose:** the firewall equivalent of 6.6, including the firewall checks and listener observations.
- **Inputs:** none.
- **Success (200):** `{ "success": true, "data": { "module": { "id": "firewall", ... }, "scan": { ... }, "checks": [ ... ], "summary": { ... }, "system": { ... } } }`; `scan: null` when there is no completed firewall scan.
- **Errors:** 404 `NOT_FOUND` or 404 `MODULE_DISABLED` under the same conditions as SSH.
- **Frontend:** Firewall page.
- **Source:** `apiController.js` → `moduleAudit('firewall')`.

```bash
curl -sS "$BASE/audit/firewall"
```

### 6.9 `POST /api/audit/run/firewall`

- **Purpose:** same full-scan behavior as 6.7, sliced for the firewall module.
- **Inputs:** empty JSON body `{}`.
- **Success (201):** `{ "success": true, "data": { "module": { "id": "firewall", ... }, "scan": { ... }, "checks": [ ... ], "summary": { ... }, "run": { ... } } }`.
- **Errors:** 400 `VALIDATION`, 409 `SCAN_IN_PROGRESS`, 404 `MODULE_DISABLED`.
- **Frontend:** Firewall page "Run audit" button.
- **Source:** `apiController.js` → `runModuleAudit('firewall')`.

```bash
curl -sS -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/audit/run/firewall"
```

### 6.10 `GET /api/audit/users`

- **Purpose:** return the most recent **completed scan whose checks include the users module**, filtered to user findings and the 12 `USR-*` checks. Password hashes are never included in the response.
- **Inputs:** none.
- **Success (200):** `{ "success": true, "data": { "module": { "id": "users", "name": "User & Privilege", "description": "..." }, "scan": { ... }, "checks": [ ... ], "summary": { "total": 12, "passed": 7 }, "system": { ... } } }` (numbers fictional). With no matching scan, `scan` is `null`, `checks` is `[]`, and `summary` is `null` — still 200.
- **Errors:** 404 `NOT_FOUND` if the module definition is missing; 404 `MODULE_DISABLED` if `users` is not in `AUDIT_MODULES`.
- **Frontend:** Users & Privilege page (`getUsersAudit()`).
- **Source:** `apiController.js` → `moduleAudit('users')`; `scanners/users.js`.

```bash
curl -sS "$BASE/audit/users"
```

### 6.11 `POST /api/audit/run/users`

- **Purpose:** same full-scan behavior as 6.7 — all four enabled modules run — sliced for the users module; the complete scan is returned under `run`.
- **Inputs:** empty JSON body `{}`; no query or params.
- **Success (201):** `{ "success": true, "data": { "module": { "id": "users", ... }, "scan": { ... }, "checks": [ ... ], "summary": { ... }, "run": { ... } } }`.
- **Errors:** 400 `VALIDATION`, 409 `SCAN_IN_PROGRESS`, 404 `MODULE_DISABLED`.
- **Frontend:** Users & Privilege page "Run read-only audit" button (`runUsersAudit()`).
- **Source:** `apiController.js` → `runModuleAudit('users')`.

```bash
curl -sS -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/audit/run/users"
```

### 6.12 `GET /api/audit/permissions`

- **Purpose:** return the most recent **completed scan whose checks include the permissions module**, filtered to permission findings and the 11 `PERM-*` checks. Evidence is metadata only — no file contents or key material; `PERM-011` adds read-only `findmnt` mount-option metadata.
- **Inputs:** none.
- **Success (200):** `{ "success": true, "data": { "module": { "id": "permissions", "name": "File Permissions", "description": "..." }, "scan": { ... }, "checks": [ ... ], "summary": { "total": 11, "passed": 8 }, "system": { ... } } }` (numbers fictional). With no matching scan, `scan` is `null`, `checks` is `[]`, and `summary` is `null` — still 200.
- **Errors:** 404 `NOT_FOUND` if the module definition is missing; 404 `MODULE_DISABLED` if `permissions` is not in `AUDIT_MODULES`.
- **Frontend:** File Permissions page (`getPermissionsAudit()`).
- **Source:** `apiController.js` → `moduleAudit('permissions')`; `scanners/permissions.js`.

```bash
curl -sS "$BASE/audit/permissions"
```

### 6.13 `POST /api/audit/run/permissions`

- **Purpose:** same full-scan behavior as 6.7 — all four enabled modules run — sliced for the permissions module; the complete scan is returned under `run`.
- **Inputs:** empty JSON body `{}`; no query or params.
- **Success (201):** `{ "success": true, "data": { "module": { "id": "permissions", ... }, "scan": { ... }, "checks": [ ... ], "summary": { ... }, "run": { ... } } }`.
- **Errors:** 400 `VALIDATION`, 409 `SCAN_IN_PROGRESS`, 404 `MODULE_DISABLED`.
- **Frontend:** File Permissions page "Run read-only audit" button (`runPermissionsAudit()`).
- **Source:** `apiController.js` → `runModuleAudit('permissions')`.

```bash
curl -sS -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/audit/run/permissions"
```

### 6.14 `POST /api/scans`

- **Purpose:** run every enabled module and store one complete audit record.
- **Inputs:** empty JSON body `{}` (strict schema).
- **Success (201):** `{ "success": true, "data": { "scan": { "id": "...", "status": "completed", "score": 86, "summary": { ... }, "comparison": { ... }, "findings": [ ... ], "checks": [ ... ] } } }`.
- **Errors:** 400 `VALIDATION` (for example `{"command":"rm -rf /"}` is rejected); 409 `SCAN_IN_PROGRESS`; 500 if the scan itself fails and rethrows.
- **Frontend:** no page currently calls it; the API helper `runScan()` exists.
- **Source:** `apiController.js` → `createScan()`; `scanService.js` → `runScan()`.

```bash
curl -sS -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/scans"
```

### 6.15 `GET /api/scans`

- **Purpose:** list audits, newest first.
- **Inputs (query):** `limit` integer 1–100 (default 20), `offset` integer 0–100000 (default 0). Unknown query keys are rejected.
- **Success (200):** `{ "success": true, "data": { "scans": [ ... ], "total": 7, "limit": 10, "offset": 0 } }`. Rows come from `mapScan(row)` **without** findings or checks.
- **Errors:** 400 `VALIDATION` (e.g. `limit=101`); global rules.
- **Frontend:** API helper `listScans()`; no page currently uses it directly.
- **Source:** `apiController.js` → `listScans()`; `scanService.js` → `listScans()`.

```bash
curl -sS "$BASE/scans?limit=10&offset=0"
```

### 6.16 `GET /api/scans/:id`

- **Purpose:** fetch one audit with its findings and checks.
- **Inputs:** path param `id` must be a UUID.
- **Success (200):** `{ "success": true, "data": { "scan": { "id": "...", "findings": [ ... ], "checks": [ ... ], "summary": { ... }, "comparison": { ... } } } }`.
- **Errors:** 400 `VALIDATION` for a non-UUID id; 404 `NOT_FOUND` for an unknown UUID.
- **Frontend:** no page currently calls it.
- **Source:** `apiController.js` → `getScan()`; `scanService.js` → `getScan()`.

```bash
curl -sS "$BASE/scans/$SCAN_ID"
```

### 6.17 `GET /api/history`

- **Purpose:** the history list used by the UI. Its controller code is identical to `GET /api/scans`.
- **Inputs (query):** `limit` (1–100, default 20), `offset` (0–100000, default 0).
- **Success (200):** `{ "success": true, "data": { "scans": [ ... ], "total": 7, "limit": 50, "offset": 0 } }`.
- **Errors:** 400 `VALIDATION`; global rules.
- **Frontend:** History page and Reports page (the latter asks for `limit=100`).
- **Source:** `apiController.js` → `history()`.

```bash
curl -sS "$BASE/history?limit=50&offset=0"
```

### 6.18 `GET /api/history/compare?left=&right=`

- **Purpose:** compare two stored audits by finding fingerprint.
- **Inputs (query, both required):** `left` and `right`, each a UUID. In the controller, **`left` is treated as the current scan and `right` as the baseline**; `comparison.previousScanId` is `right`.
- **Success (200):** `{ "success": true, "data": { "left": { ... }, "right": { ... }, "comparison": { "previousScanId": "...", "newCount": 2, "persistentCount": 3, "resolvedCount": 1, "newFindings": [ ... ], "persistentFindings": [ ... ], "resolvedFindings": [ ... ] } } }`. Each of the three finding arrays is capped at 100 entries; the counts reflect the full sets.
- **Errors:** 400 `VALIDATION` if either UUID is missing/malformed; 404 `NOT_FOUND` if one or both audits do not exist.
- **Frontend:** History page comparison view.
- **Source:** `apiController.js` → `compareHistory()`; `scanService.js` → `compareFindings()`.

```bash
mapfile -t IDS < <(curl -sS "$BASE/history?limit=2" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s);for(const x of j.data.scans)console.log(x.id)})')
curl -sS "$BASE/history/compare?left=${IDS[0]}&right=${IDS[1]}"
```

### 6.19 `DELETE /api/history/:id`

- **Purpose:** delete one stored audit. The database has `ON DELETE CASCADE`, so its findings and checks go with it.
- **Inputs:** path param `id` must be a UUID.
- **Success (200):** `{ "success": true, "data": { "deleted": "11111111-1111-4111-8111-111111111111" } }`.
- **Errors:** 400 `VALIDATION` for a non-UUID; 404 `NOT_FOUND` if no such scan exists.
- **Frontend:** History page delete action.
- **Source:** `apiController.js` → `deleteHistory()`; `backend/src/database/db.js` schema.

```bash
# Destructive: deletes the chosen audit and its findings/checks
curl -sS -X DELETE "$BASE/history/$SCAN_ID"
```

### 6.20 `GET /api/settings`

- **Purpose:** display the effective, read-only runtime configuration.
- **Inputs:** none.
- **Success (200):** `{ "success": true, "data": { "settings": { "bindHost": "127.0.0.1", "port": 4780, "corsOrigin": "http://127.0.0.1:5173", "auditModules": ["ssh", "firewall", "users", "permissions"], "rateLimitMax": 180, "maxScanFiles": 5000, "scanTimeoutMs": 20000, "commandTimeoutMs": 8000, "readOnly": true, "database": "/home/user/NixShield/data/nixshield.sqlite" } } }` (database path illustrative).
- **Errors:** global rules only. This endpoint is read-only; there is no settings write API.
- **Frontend:** Settings page.
- **Source:** `apiController.js` → `settings()`; values from `config/index.js`.

```bash
curl -sS "$BASE/settings"
```

### 6.21 `GET /api/findings`

- **Purpose:** search and paginate findings across all scans.
- **Inputs (query, all optional):** `scanId` UUID; `module` one of `ssh`, `firewall`, `users`, `permissions`; `severity` one of `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`; `status` one of `open`, `acknowledged`, `accepted`, `resolved`, `false_positive`; `q` text search up to 200 characters (title, affected resource, description; `%`, `_`, and `\` are escaped); `limit` 1–200 (default 50); `offset` 0–100000 (default 0). Unknown keys are rejected.
- **Success (200):** `{ "success": true, "data": { "findings": [ ... ], "total": 23, "limit": 50, "offset": 0 } }`.
- **Errors:** 400 `VALIDATION` for an unknown enum value or bad limit; global rules.
- **Frontend:** Findings page.
- **Source:** `apiController.js` → `listFindings()`; `scanService.js` → `queryFindings()`.

```bash
curl -sS "$BASE/findings?severity=HIGH&status=open&limit=10"
curl -sS "$BASE/findings?scanId=$SCAN_ID&q=PasswordAuthentication"
```

### 6.22 `GET /api/findings/:id`

- **Purpose:** fetch one finding by UUID.
- **Inputs:** path param `id` (UUID).
- **Success (200):** `{ "success": true, "data": { "finding": { "id": "...", "module": "ssh", "severity": "HIGH", "evidence": { ... }, "status": "open" } } }`.
- **Errors:** 400 `VALIDATION` for non-UUID; 404 `NOT_FOUND` for unknown id.
- **Frontend:** no page calls this endpoint directly; finding detail is available through the list.
- **Source:** `apiController.js` → `getOneFinding()`; `scanService.js` → `getFinding()`.

```bash
curl -sS "$BASE/findings/$FINDING_ID"
```

### 6.23 `PATCH /api/findings/:id/status`

- **Purpose:** set a finding's workflow status and immediately recompute that scan's score and summary counts.
- **Inputs:** path param `id` (UUID) and JSON body `{ "status": "..." }` with exactly one allowed key and one of the five statuses from 6.21.
- **Success (200):** `{ "success": true, "data": { "finding": { "id": "...", "status": "acknowledged" }, "scan": { "id": "...", "score": 96, "summary": { ... } } } }` (score illustrative). `resolved` and `false_positive` stop deducting from the finding score; other statuses keep the original deduction.
- **Errors:** 400 `VALIDATION` for an invalid status, unknown body key, or bad UUID; 404 `NOT_FOUND` for unknown finding id.
- **Frontend:** Findings page and SSH page status menus.
- **Source:** `apiController.js` → `patchStatus()`; `scanService.js` → `updateFindingStatus()` and `rescore()`.

```bash
curl -sS -X PATCH -H 'Content-Type: application/json' \
  -d '{"status":"acknowledged"}' "$BASE/findings/$FINDING_ID/status"
```

### 6.24 `GET /api/reports/:id/json`

- **Purpose:** raw JSON report for one scan. No success envelope.
- **Inputs:** path param `id` (UUID).
- **Success (200):** the report document itself: `{ "generatedAt": "...", "product": "NixShield", "methodology": "...", "scan": { ... }, "counts": { ... }, "comparison": { ... }, "modules": { ... }, "findings": [ ... ], "checks": [ ... ] }`. See [12 — Report Generation](12_REPORT_GENERATION.md).
- **Errors:** 400 `VALIDATION` for a non-UUID; 404 `NOT_FOUND` if the scan is missing.
- **Frontend:** Reports page link opens this URL directly.
- **Source:** `apiController.js` → `report('json')`; `reportService.js` → `buildReport()`.

```bash
curl -sS "$BASE/reports/$SCAN_ID/json"
```

### 6.25 `GET /api/reports/:id/html`

- **Purpose:** self-contained HTML report (inline styles, no external assets).
- **Inputs:** path param `id` (UUID).
- **Success (200):** `Content-Type: text/html`; escaped HTML document with counts, module cards, and findings. It does not render checks or the comparison.
- **Errors:** 400 `VALIDATION`; 404 `NOT_FOUND`.
- **Frontend:** Reports page link.
- **Source:** `apiController.js` → `report('html')`; `reportService.js` → `renderReportHtml()`.

```bash
curl -sS "$BASE/reports/$SCAN_ID/html" -o nixshield-report.html
```

### 6.26 `GET /api/reports/:id/csv`

- **Purpose:** findings spreadsheet with 12 fixed columns.
- **Inputs:** path param `id` (UUID).
- **Success (200):** `Content-Type: text/csv`, `Content-Disposition: attachment; filename="nixshield-<id>.csv"`, CRLF line endings, quoted cells with formula-injection prefixing.
- **Errors:** 400 `VALIDATION`; 404 `NOT_FOUND`.
- **Frontend:** Reports page link.
- **Source:** `apiController.js` → `report('csv')`; `reportService.js` → `renderReportCsv()`.

```bash
curl -sS "$BASE/reports/$SCAN_ID/csv" -o nixshield-findings.csv
```

### 6.27 `GET /api/reports/:id/pdf`

- **Purpose:** printable PDF built in memory with `pdfkit`.
- **Inputs:** path param `id` (UUID).
- **Success (200):** `Content-Type: application/pdf`, `Content-Disposition: attachment; filename="nixshield-<id>.pdf"`, A4 pages. Nothing is written to `REPORTS_DIR`.
- **Errors:** 400 `VALIDATION`; 404 `NOT_FOUND`; 500 if PDF generation throws.
- **Frontend:** Reports page link.
- **Source:** `apiController.js` → `report('pdf')`; `reportService.js` → `renderReportPdf()`.

```bash
curl -sS "$BASE/reports/$SCAN_ID/pdf" -o nixshield-report.pdf
```

---

## 7. Common mistakes and how to read an error

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| `403 LOCALHOST_ONLY` | Request came from another machine, a container, or a proxy address | Run `curl` on the same host; for remote viewing use an SSH tunnel |
| `403 CORS` | Browser `Origin` is not exactly `http://127.0.0.1:5173` (or your configured value) | Open the app at the configured origin, or set `CORS_ORIGIN` before starting the backend |
| `400 VALIDATION` with `details` | Extra body/query key, non-UUID id, out-of-range `limit`, or invalid status | Check [schemas.js](../../backend/src/routes/schemas.js) and remove the extra field |
| `500 INTERNAL` after a big paste | JSON body over 32 KiB or malformed JSON | Shrink/fix the body; do not expect a 413 in this version |
| `409 SCAN_IN_PROGRESS` | A scan is already running (in-memory lock or a `running` row) | Wait for it to finish; interrupted rows are marked failed when the DB is reopened |
| `404 NOT_FOUND` on a report | Scan id does not exist or was deleted | Pick an id from `GET /api/history` |
| Browser shows JSON instead of the SPA | You requested an `/api/...` path directly | That is expected; the SPA fallback only applies to non-API `GET`s |
| Empty `SCAN_ID` from the helper | No scans stored yet | `POST /api/scans` once first |

For the checks and scoring behind `score`, `counts`, and `summary`, see
[07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md) and
[08 — Security Scoring](08_SECURITY_SCORING.md). For why the server is loopback-only, see
[13 — Security Engineering](13_SECURITY_ENGINEERING.md).
