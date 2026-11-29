# 03 — Project Structure and File Responsibilities

| Section | Topic |
| --- | --- |
| 1 | How to use this reference |
| 2 | Repository at a glance |
| 3 | Import and dependency map |
| 4 | Root-level files and directories |
| 5 | Backend entry points, configuration, and HTTP layer |
| 6 | Backend services, scanners, engines, and utilities |
| 7 | Database files |
| 8 | Frontend files |
| 9 | Test files |
| 10 | Documentation and generated files |
| 11 | Change-impact quick reference |
| 12 | Cross-links |

This is a file-by-file map of the repository. Each entry gives the file name and location, its
purpose and why it exists, what it contains, which files use it, and what changes if you edit it.
The categories used in the tables are **frontend**, **backend**, **database**, **config**,
**testing**, and **docs**; a few repository-level items are marked **tooling**.

Because this is a beginner-focused guide: an **import** is a line where one file pulls in code
from another file. Following imports tells you how a change in one file can affect other parts of
the application.

---

## 1. How to use this reference

- Want to know where an API endpoint lives? Go to Section 5, `backend/src/routes/api.js`.
- Want to change a SSH check? Go to Section 6, `backend/src/modules/ssh/sshChecks.js`.
- Want to know which component draws the score gauge? Go to Section 8,
  `frontend/src/components/ScoreGauge.jsx`.
- Want to know if a change affects tests? Go to Section 9 and the quick reference in Section 11.

Paths in this document are relative to the repository root `NixShield/`.

---

## 2. Repository at a glance

```text
NixShield/
├── backend/
│   ├── package.json
│   ├── vitest.config.js
│   ├── src/
│   │   ├── app.js, server.js, cli.js, constants.js
│   │   ├── config/index.js
│   │   ├── routes/api.js, routes/schemas.js
│   │   ├── controllers/apiController.js
│   │   ├── middleware/*.js
│   │   ├── services/*.js
│   │   ├── scanners/*.js
│   │   ├── modules/{ssh,firewall,users,permissions}/*Checks.js
│   │   ├── database/db.js
│   │   └── utils/*.js
│   └── tests/*.test.js
├── frontend/
│   ├── package.json, index.html, vite.config.js
│   ├── dist/                    (generated build output)
│   └── src/
│       ├── main.jsx, App.jsx, index.css
│       ├── layouts/AppShell.jsx
│       ├── pages/*.jsx
│       ├── components/*.jsx
│       ├── services/api.js
│       ├── utils/format.js
│       └── test/*.test.jsx, test/setup.js
├── data/nixshield.sqlite        (runtime database)
├── docs/                        (setup, architecture, verification, full documentation)
├── report/                      (detailed project reports)
├── reports/                     (empty output directory reserved for exports)
├── scripts/dev.js
├── tests/                       (empty repository-level test directory)
├── .env.example
├── package.json, package-lock.json
├── run.sh, README.md, LICENSE
```

Only the four requested documentation files in `docs/PROJECT_DOCUMENTATION/` were added by this
documentation pass. Application source, other documentation, git state, and remotes were not
modified.

---

## 3. Import and dependency map

```mermaid
flowchart LR
    subgraph Root
        Run["run.sh"] --> BEStart["backend/src/server.js"]
        Run --> ViteDev["frontend vite dev server"]
    end

    subgraph BackendGraph["Backend source"]
        BEStart --> Cfg["config/index.js"]
        BEStart --> DB["database/db.js"]
        BEStart --> ScanSvc["services/scanService.js"]
        BEStart --> ScanReg["scanners/index.js"]
        BEStart --> App["app.js"]
        App --> Routes["routes/api.js"]
        Routes --> Ctrl["controllers/apiController.js"]
        Ctrl --> ScanSvc
        Ctrl --> ReportSvc["services/reportService.js"]
        Ctrl --> SysSvc["services/systemService.js"]
        ScanSvc --> DB
        ScanSvc --> Scoring["utils/scoring.js"]
        ScanSvc --> ChecksUtil["utils/checks.js"]
        ScanSvc --> FindingsUtil["utils/findings.js"]
        ScanReg --> Cmd["utils/command.js"]
        ScanReg --> SSHScan["scanners/ssh.js"]
        ScanReg --> FWScan["scanners/firewall.js"]
        ScanReg --> USRScan["scanners/users.js"]
        ScanReg --> PermScan["scanners/permissions.js"]
        SSHScan --> SSHChecks["modules/ssh/sshChecks.js"]
        FWScan --> FWChecks["modules/firewall/firewallChecks.js"]
        USRScan --> USRChecks["modules/users/userChecks.js"]
        PermScan --> PermChecks["modules/permissions/permissionChecks.js"]
    end

    subgraph FrontendGraph["Frontend source"]
        Main["src/main.jsx"] --> AppJSX["src/App.jsx"]
        AppJSX --> Shell["layouts/AppShell.jsx"]
        AppJSX --> Pages["pages/*.jsx"]
        Pages --> ApiJS["services/api.js"]
        Pages --> Components["components/*.jsx"]
        Pages --> Format["utils/format.js"]
    end

    ApiJS -->|"HTTP /api - Vite proxy in dev"| App
```

**Reading the map:** startup files wire the backend together; HTTP requests flow through
`app.js` and `routes/api.js` into controllers and services; services call scanners and the
database; scanners call the command runner and the check engines. On the frontend, `main.jsx`
mounts `App.jsx`, which lazily loads pages; pages call the Axios service, which talks to the same
`/api` prefix.

---

## 4. Root-level files and directories

| Item | Category | Purpose and why it exists | Contains | Used by | Effect of change |
| --- | --- | --- | --- | --- | --- |
| `package.json` | config | Declares npm workspaces (`backend`, `frontend`), scripts (`dev`, `start`, `build`, `test`, `scan`), Node 20+ engine, MIT license. One command can run the whole project. | JSON metadata and scripts. | npm commands, developers. | Changing a script changes how the project starts, builds, or tests. |
| `package-lock.json` | config | Pins the resolved dependency tree for reproducible installs. | Generated dependency versions. | `npm install`, CI environments. | Usually regenerated by npm; editing by hand can break installs. |
| `run.sh` | tooling | Verified one-command launcher. Installs dependencies if absent, builds the frontend if absent, starts API and Vite, waits for both, and stops both on exit. | Bash script with traps and readiness checks. | Operator running `./run.sh`. | Changes startup ports, build behaviour, or cleanup logic. |
| `scripts/dev.js` | tooling | Starts backend and frontend npm scripts in parallel via `spawn` with `shell: false`, and shuts both down on SIGINT/SIGTERM. | Node script. | `npm run dev` at the root. | Changes development startup/shutdown behaviour. |
| `.env.example` | config | Documents every supported configuration variable: host, port, CORS origin, DB path, modules, scan roots, timeouts, and rate limit. | Commented key/value template. | Operator copying it to `.env`. | New options must also be handled in `backend/src/config/index.js` and shown in `/api/settings`. |
| `README.md` | docs | Short product introduction, requirements, quick start, endpoint list, scoring summary, technology list, testing results, and security model. | Markdown. | Every reader. | Changes the public entry point; keep it consistent with source. |
| `LICENSE` | docs | MIT license text. | Legal text. | Redistributors. | Changes licensing terms. |
| `data/` and `data/nixshield.sqlite` | database | Runtime SQLite database directory and file; created automatically if missing. | Persistent audit records. | `database/db.js`, all query services. | Deleting the file removes local history; schema changes belong in `db.js`. |
| `reports/` | database | Empty directory reserved by configuration (`REPORTS_DIR`). Report endpoints stream responses directly and do not write files here. | No committed files. | `config/index.js` default `reportsDir`. | Changes the configured output location only. |
| `tests/` | testing | Empty repository-level test directory; the actual suites live under `backend/tests/` and `frontend/src/test/`. | No files. | Nothing currently. | Adding files here would not be picked up by either Vitest config without a config change. |
| `report/` | docs | Detailed project reports, including `FINAL_REPORT.md`, `EXECUTION_GUIDE.md`, `README.md`, and `VULNERABILITY_DETECTION.md`. | Markdown reports. | Human reviewers. | Documentation only; no runtime effect. |
| `docs/` | docs | Setup, architecture, verification notes, and the complete `PROJECT_DOCUMENTATION/` set. | Markdown. | Readers; documentation index. | No runtime effect. |
| `node_modules/` | tooling | Installed dependencies for root, backend, and frontend workspaces. Generated by npm. | Third-party packages. | All runtime and test commands. | Never hand-edit; regenerate with `npm install`. |
| `frontend/dist/` | frontend | Generated production bundle created by `npm run build`; served by Express when `index.html` exists. | Hashed JS/CSS assets and `index.html`. | `backend/src/app.js` static serving. | Rebuild rather than edit; changes here are overwritten. |

---

## 5. Backend entry points, configuration, and HTTP layer

| Item | Category | Purpose and why it exists | Contains | Used by | Effect of change |
| --- | --- | --- | --- | --- | --- |
| `backend/package.json` | config | Backend scripts (`dev`, `start`, `scan`, `test`) and dependencies: Express 4, better-sqlite3, Zod, Helmet, express-rate-limit, pdfkit, Vitest, Supertest. | JSON metadata. | npm workspaces, `run.sh`. | Changing dependencies or scripts changes backend startup and tests. |
| `backend/vitest.config.js` | testing | Configures the backend test runner. | Vitest configuration. | `npm run test -w backend`. | Changes which backend tests are discovered. |
| `backend/src/server.js` | backend | HTTP process entry point. Loads config, opens database, writes runtime settings, creates scanners and scan service, builds the app, starts `listen`, and closes cleanly on signals. | ~39 lines of wiring. | `npm start`, `npm run dev -w backend`, `run.sh`. | Changing wiring affects the entire running server; changing listen behaviour can break loopback-only guarantee. |
| `backend/src/cli.js` | backend | One-off terminal audit. Uses the same config/database/scanners/service as the server, prints a small JSON summary, and closes the database. | Async CLI script. | `npm run scan`. | Changes CLI output or which modules run. |
| `backend/src/app.js` | backend | Builds the Express app. Registers Helmet CSP, 32 KiB JSON limit, CORS origin check, loopback guard, request log, `/api` rate limit, API router, API 404 handler, static frontend serving, final 404, and error handler. | Middleware order and CSP directives. | `server.js`, API tests via Supertest. | Middleware order or CSP changes affect all HTTP requests. |
| `backend/src/config/index.js` | config | Loads `.env`, validates integers and absolute paths, rejects non-loopback `HOST`, resolves module IDs, and exposes defaults (port 4780, 180 req/min, 8 s command timeout, 20 s scan timeout, 5000 max files). | `loadConfig`, `projectRoot`, path helpers. | `server.js`, `cli.js`, API controller (through injected config). | Changes defaults, validation strictness, or allowed bind addresses. |
| `backend/src/constants.js` | backend | Single registry of the four active modules (`ssh`, `firewall`, `users`, `permissions`), `MODULE_IDS`, `DEFAULT_AUDIT_MODULES = ['ssh', 'firewall', 'users', 'permissions']`, and finding workflow statuses. | Constant arrays. | Config, database seeding, routes schemas, controller, scan service. | Adding a module here alone does not enable it; a scanner, check engine, and routes would also be needed. |
| `backend/src/routes/api.js` | backend | Registers exactly 27 routes under `/api` (health, system, modules, overview, read and run endpoints for SSH, firewall, users, and permissions, scans, findings, history, settings, four report formats) and attaches `validate(schema)` to each. | Express Router factory `createApiRouter`. | `app.js`. | Adding, removing, or renaming a route changes the public API and the frontend client contract. |
| `backend/src/routes/schemas.js` | config | Strict Zod schemas for every route's body, params, and query. Rejects unknown keys; coerces and bounds pagination; validates UUIDs and finding statuses. | Schema constants. | `routes/api.js`, `middleware/validate.js`. | Tightening a schema can break existing frontend calls; loosening one admits more input. |
| `backend/src/controllers/apiController.js` | backend | HTTP-facing functions: health, system, modules, overview aggregate, module audit read/run, scan create/list/detail, findings list/detail/status patch, history list/compare/delete, settings, and report format dispatch. | `createApiController`. | `routes/api.js`. | Changes response shapes and therefore frontend pages; overview filters findings to active modules. |
| `backend/src/middleware/validate.js` | backend | Runs a route's Zod schema against `body`, `params`, and `query`, then stores parsed data in `req.valid`. | `validate(schema)` factory. | Every route in `api.js`. | Changes validation failure behaviour for all endpoints. |
| `backend/src/middleware/errorHandler.js` | backend | Provides `notFound` and the final error handler that emits `{ success: false, error: { message, code, details } }`, hiding 500 details. | Two Express handlers. | `app.js`. | Changes all error responses; frontend Axios extracts `error.message`. |
| `backend/src/middleware/localhost.js` | backend | Rejects client addresses outside loopback with HTTP 403 and code `LOCALHOST_ONLY`. This response has an `error` field but no `success` field. | `requireLocalhost`. | `app.js`. | Weakening this guard would allow remote use of a local auditor. |
| `backend/src/middleware/requestLog.js` | backend | Logs method, path, status, and duration on `res.finish`. | `requestLog(logger)` factory. | `app.js`. | Changes operational logging only. |

---

## 6. Backend services, scanners, engines, and utilities

| Item | Category | Purpose and why it exists | Contains | Used by | Effect of change |
| --- | --- | --- | --- | --- | --- |
| `backend/src/services/scanService.js` | backend | The orchestration core: prevents concurrent scans, creates and updates scan rows, runs enabled modules, finalizes findings, persists findings/checks transactionally, scores results, compares with the previous scan, queries findings, updates statuses, and rescoring. | `createScanService`, `compareFindings`, `queryFindings`, `getFinding`, `updateFindingStatus`. | `server.js`, `cli.js`, `apiController.js`, backend tests. | Highest-impact backend file: changes audit results, history, comparison, and scores. |
| `backend/src/services/systemService.js` | backend | Reads OS distribution, kernel, hostname, CPU, memory, disk usage (`statfs`), user identity, and root/effective-UID status for `/api/system/info` and overview. | `getSystemInfo`, `getDetailedSystemInfo`, `formatBytes`. | `scanService.js`, `apiController.js`. | Changes host facts shown in the UI and stored in `host_json`. |
| `backend/src/services/reportService.js` | backend | Builds the shared report object and renders JSON, CSV, HTML, and PDF. Escapes CSV formula prefixes and HTML values; truncates PDF evidence strings. | `buildReport`, `renderReportCsv`, `renderReportHtml`, `renderReportPdf`. | `apiController.js` report handlers. | Changes report content or formatting; PDF uses `pdfkit` via `createRequire`. |
| `backend/src/scanners/index.js` | backend | Factory that creates the shared command runner and maps all four module IDs to their scanner functions. | `createScanners`; re-exports scanner functions. | `server.js`, `cli.js`, tests. | Adding a scanner here makes it callable, but `AUDIT_MODULES` still controls scheduling. |
| `backend/src/scanners/ssh.js` | backend | SSH evidence collection: resolve `sshd`, read config and safe includes, record `Match` limitations, run `sshd -T`/`sshd -t`, merge effective/file/default settings, inspect file metadata with `lstat` (symlinks not followed), query service state, and evaluate both findings and 14 checks. | Parsers (`parseSshdConfigText`, `parseSshdTestOutput`, `loadSshdFiles`, `mergeSshSettings`), `auditSsh`, `evaluateSsh`. | `scanners/index.js`, SSH tests. | Changes what SSH evidence is collected and which limitations are reported. |
| `backend/src/scanners/firewall.js` | backend | Firewall evidence collection: runs UFW/nft/iptables/ip6tables/ss commands in parallel, parses their output, selects the enforcing implementation, evaluates findings, and produces 8 checks plus a listener inventory. | Parsers (`parseUfwStatus`, `parseNftRuleset`, `parseIptablesSave`), `evaluateFirewall`, `auditFirewall`. | `scanners/index.js`, firewall tests. | Changes firewall selection, exposure detection, or listener parsing. |
| `backend/src/modules/ssh/sshChecks.js` | backend | Pure evaluation of parsed SSH evidence into `SSH-001`–`SSH-014` check records with status, severity, description, evidence, impact, remediation, and reference. No command execution. | `evaluateSshChecks`, insecure-directive/weak-algorithm lists. | `scanners/ssh.js`, `sshChecks.test.js`. | Editing thresholds or severities changes check outcomes and the check score. |
| `backend/src/modules/firewall/firewallChecks.js` | backend | Pure evaluation of parsed firewall evidence into `FW-001`–`FW-008` checks, including port-risk mapping and listener classification. | `evaluateFirewallChecks`, `parseSsListeners`, port risk table. | `scanners/firewall.js`, `firewallChecks.test.js`. | Editing port mapping or policy logic changes firewall check outcomes. |
| `backend/src/modules/users/userChecks.js` | backend | Pure evaluation of account evidence into `USR-001`–`USR-012` checks covering UID 0 accounts, empty passwords, shadow state, admin groups, shells, and sudoers readability. | `evaluateUserChecks`. | `scanners/users.js`, `userChecks.test.js`. | Editing account rules changes user/privilege outcomes and the check score. |
| `backend/src/modules/permissions/permissionChecks.js` | backend | Pure evaluation of file metadata into `PERM-001`–`PERM-011` checks covering sensitive file modes, SUID/SGID binaries, SSH key modes, sticky temp directories, and advisory mount options. | `evaluatePermissionChecks`. | `scanners/permissions.js`, `permissionChecks.test.js`. | Editing permission rules changes permission outcomes and the check score. |
| `backend/src/scanners/users.js` | backend | User/privilege evidence collection: reads passwd, group, and shadow state for UID 0 accounts, empty password fields, admin groups, and shells; parses sudoers metadata read-only. | `evaluateAccounts`, `auditUsers`. | `scanners/index.js`, `apiController.js`, `userChecks.test.js`, `users.test.js`. | Changes which account evidence is collected and how limitations are reported. |
| `backend/src/scanners/permissions.js` | backend | File-permission evidence collection: lstat-only inspection of sensitive files, SUID/SGID binaries, SSH key modes, sticky temp directories, and read-only mount options with bounded roots. | `auditPermissions`, expected SUID/SGID sets, mount collection. | `scanners/index.js`, `apiController.js`, `permissionChecks.test.js`, `permissions.test.js`. | Changes which file metadata is inspected and how false positives are avoided. |
| `backend/src/utils/command.js` | backend | Safety-critical command runner: allow-list of nine executables with fixed absolute paths, `ARG_PATTERN`, `execFile`, `shell: false`, timeout, output cap, and availability states (`ok`, `missing`, `permission_denied`, `timeout`, `truncated`). | `ALLOWED`, `ARG_PATTERN`, `resolveBinary`, `createRunner`. | `scanners/index.js`, safety/ssh/firewall/permission tests. | Changes which commands can run and how failures are classified; the main read-only guarantee lives here. |
| `backend/src/utils/scoring.js` | backend | Finding-score implementation: deduplicates findings, applies weights CRITICAL 20 / HIGH 10 / MEDIUM 5 / LOW 2 / INFORMATIONAL 0, clamps to 0–100, and counts severities. | `SEVERITY_WEIGHTS`, `scoreFindings`, `dedupeFindings`, `countSeverities`. | `scanService.js`, `apiController.js`, `findings.js`, scoring tests. | Changing weights changes stored scores and reports. |
| `backend/src/utils/checks.js` | backend | Check-score implementation: summarises check statuses and deducts only for `FAIL` and `WARNING` using CRITICAL 20 / HIGH 10 / MEDIUM 5 / LOW 2 / INFO 0. | `summarizeChecks`, `scoreChecks`, status/severity lists. | `scanService.js`, scoring tests. | Changing which statuses deduct changes the check score. |
| `backend/src/utils/findings.js` | backend | Finalizes findings: redacts hash-like secrets, assigns fingerprints and UUIDs, defaults status to `open`, deduplicates, and summarises for comparison. | `scrubSecrets`, `fingerprintFor`, `finalizeFindings`, `summarizeFinding`. | `scanService.js`, safety tests. | Changes fingerprint stability, which affects history comparison. |
| `backend/src/utils/paths.js` | backend | Path safety: rejects relative paths, null bytes, and `..` traversal; excludes `/proc`, `/sys`, `/dev`, `/run`; formats octal file modes. | `assertSafeAbsolutePath`, `isExcludedPath`, `isInsideRoot`, `formatMode`. | Config, SSH scanner, permission scanner, path tests. | Changes which filesystem paths the auditor may inspect. |
| `backend/src/utils/accounts.js` | backend | Parsers for colon-delimited account/group files used by the active user and permission engines; classifies shells and password fields without storing raw secrets. | `parseColonFile`, `parsePasswd`, `parseGroup`, `parseShadowStates`. | `scanners/users.js`, `scanners/permissions.js`, user tests. | Changes account parsing and therefore user/privilege and permission outcomes. |
| `backend/src/utils/html.js` | backend | `escapeHtml` helper for report HTML and CSV-adjacent text safety. | One function. | `reportService.js`. | Weak escaping would allow untrusted evidence into HTML reports. |
| `backend/src/utils/logger.js` | backend | JSON-lines logger to stdout/stderr with level, timestamp, message, and fields. | `createLogger`. | `server.js`, `cli.js`, `app.js` via request log, `scanService.js`. | Changes logs only, not audit results. |
| `backend/src/utils/errors.js` | backend | `AppError` class carrying HTTP status, message, code, and optional details. | One class. | Controller, config-adjacent code, validation, error handler. | Changes how application errors are classified. |
| `backend/src/utils/response.js` | backend | `sendSuccess` helper producing `{ success: true, data }` with an optional status code. | One function. | `apiController.js`. | Changes the standard JSON envelope for all normal responses. |
| `backend/src/utils/loopback.js` | backend | Recognises `127.0.0.1` and `::1` (including IPv4-mapped forms) for the runtime client guard. | `isLoopbackAddress`. | `middleware/localhost.js`, safety tests. | Weakening this helper would allow non-local clients. |

---

## 7. Database files

| Item | Category | Purpose and why it exists | Contains | Used by | Effect of change |
| --- | --- | --- | --- | --- | --- |
| `backend/src/database/db.js` | database | Defines the SQLite schema, enables WAL/foreign keys/busy timeout, seeds `modules` and `schema_version`, repairs interrupted `running` scans, writes runtime settings, and maps rows to camelCase objects. | `SCHEMA`, `openDatabase`, `writeSettings`, `mapFinding`, `mapCheck`, `mapScan`. | `server.js`, `cli.js`, `scanService.js`, tests. | Schema changes require care: existing databases keep their old tables unless migration logic is added. |
| `data/nixshield.sqlite` | database | Runtime database file; created automatically. Stores audit history, findings, checks, seeded modules, and settings. | Five tables plus indexes. | All persistence code. | Deleting it clears local history; do not edit by hand while the app runs. |

The five tables are `modules`, `scans`, `findings`, `checks`, and `application_settings`.
Findings and checks reference `scans(id)` with `ON DELETE CASCADE`; indexes cover scan, module,
severity, status, fingerprint, and start time. Full details are in
[10 — Database and History](10_DATABASE_AND_HISTORY.md).

---

## 8. Frontend files

| Item | Category | Purpose and why it exists | Contains | Used by | Effect of change |
| --- | --- | --- | --- | --- | --- |
| `frontend/package.json` | config | Frontend scripts and dependencies: React 19, React Router 7, Axios, Recharts, Lucide React, Vite 6, Tailwind CSS 4, Vitest, Testing Library, jsdom. | JSON metadata. | npm workspaces. | Changing dependencies affects the built bundle and tests. |
| `frontend/index.html` | frontend | HTML shell with the `#root` element that React mounts. | Minimal HTML. | Vite dev and build. | Changes page title or mount point. |
| `frontend/vite.config.js` | config | Configures React and Tailwind plugins, dev server at `127.0.0.1:5173`, `/api` proxy to `127.0.0.1:4780`, preview proxy, and Vitest jsdom environment. | Vite config object. | `npm run dev`, `npm run build`, frontend tests. | Changing the proxy breaks frontend-to-backend communication. |
| `frontend/src/main.jsx` | frontend | Browser entry point: finds `#root`, mounts `<App />` in React StrictMode, and imports global CSS. | ~12 lines. | Vite via `index.html`. | Changes React bootstrap or global CSS loading. |
| `frontend/src/App.jsx` | frontend | Defines all routes with route-level `lazy()` loading inside `Suspense`, so each page is fetched only when visited. Seven sidebar pages plus a not-found page. | `BrowserRouter`, `Routes`, lazy imports. | `main.jsx`. | Adding or renaming a route changes available URLs; lazy loading keeps build chunks small. |
| `frontend/src/index.css` | frontend | Imports Tailwind CSS and sets the dark page background, text color, and monospace font for `code`/`pre`. | CSS rules. | `main.jsx`. | Changes global theme. |
| `frontend/src/layouts/AppShell.jsx` | frontend | Persistent sidebar with all seven enabled pages, icons from Lucide, active-link styling, and a "Read-only mode" notice. Uses `Outlet` for page content. | `NAV` array and JSX layout. | `App.jsx`. | Adding/removing a nav item changes navigation but not the route itself. |
| `frontend/src/pages/OverviewPage.jsx` | frontend | Dashboard: score gauges, severity chart, stat cards, module cards, system info panel, scoring formula, and recent audits. Calls `getOverview`. | React page component. | `App.jsx`, overview test. | Changes the landing view and visual summary. |
| `frontend/src/pages/SshPage.jsx` | frontend | SSH workspace: 14 check results with details, evidence, stored findings, and review-status updates. Calls `getSshAudit`, `runSshAudit`, `updateFindingStatus`. | React page component. | `App.jsx`, SSH page test. | Changes how SSH results or findings are displayed/updated. |
| `frontend/src/pages/FirewallPage.jsx` | frontend | Firewall workspace: 8 check results, listener inventory table, stored findings. Calls `getFirewallAudit`, `runFirewallAudit`. | React page component. | `App.jsx`, firewall page test. | Changes firewall result presentation. |
| `frontend/src/pages/FindingsPage.jsx` | frontend | Searchable findings workspace with severity/status/module/text filters and status updates. Calls `getModules`, `listFindings`, `updateFindingStatus`. | React page component. | `App.jsx`, findings test. | Changes filtering or review workflow in the UI. |
| `frontend/src/pages/HistoryPage.jsx` | frontend | Audit history, two-audit comparison, and local record deletion. Calls `getHistory`, `compareHistory`, `deleteHistory`. | React page component. | `App.jsx`, history test. | Changes comparison or deletion UX. |
| `frontend/src/pages/ReportsPage.jsx` | frontend | Lists completed audits and links to `/api/reports/:id/{json,csv,html,pdf}`. Never starts a scan. | React page component. | `App.jsx`, reports test. | Changes export links or format labels. |
| `frontend/src/pages/SettingsPage.jsx` | frontend | Read-only view of running configuration, host context, and enabled modules. Calls `getSettings`, `getSystemInfo`, `getModules`. | React page component. | `App.jsx`, settings test. | Changes what configuration is displayed; no editing controls exist. |
| `frontend/src/pages/NotFoundPage.jsx` | frontend | Fallback page for unknown routes. | React page component. | `App.jsx`. | Changes the 404 view. |
| `frontend/src/components/ScoreGauge.jsx` | frontend | Recharts-based gauge for a 0–100 score. | React component. | `OverviewPage.jsx`. | Changes visual score presentation. |
| `frontend/src/components/SeverityChart.jsx` | frontend | Recharts-based severity distribution chart. | React component. | `OverviewPage.jsx`. | Changes severity visualisation. |
| `frontend/src/components/StatCard.jsx` | frontend | Reusable small metric card with tone-based colors. | React component. | `OverviewPage.jsx`. | Changes summary cards. |
| `frontend/src/components/ModuleCard.jsx` | frontend | Reusable module status card linking to a module page. | React component. | `OverviewPage.jsx`. | Changes module cards. |
| `frontend/src/components/SystemInfoPanel.jsx` | frontend | Displays host facts from `/api/system/info`. | React component. | `OverviewPage.jsx`. | Changes system information presentation. |
| `frontend/src/components/SeverityBadge.jsx` | frontend | Colored badge for finding/check severity. | React component. | SSH, Firewall, Findings pages. | Changes severity colour coding. |
| `frontend/src/components/CheckStatusBadge.jsx` | frontend | Badge for `PASS`, `FAIL`, `WARNING`, `ERROR`, `SKIPPED`, `NOT_APPLICABLE`. | React component. | SSH and Firewall pages. | Changes status colour coding. |
| `frontend/src/services/api.js` | frontend | Axios client with `/api` base URL, 60-second timeout, response error extraction, envelope unwrapping, and one function per endpoint used by the UI. | `client`, exported API functions. | All pages. | Changing a function name or path breaks the matching page; this is the frontend contract with the 23 backend routes. |
| `frontend/src/utils/format.js` | frontend | Display helpers: `formatTime`, `formatNumber`, `shortId`. | Three functions. | Several pages. | Changes timestamps, number formatting, or short scan IDs. |

---

## 9. Test files

All tests use fixtures or mocked services; production audits always inspect the real host.

| Item | Category | Purpose | Used by | Effect of change |
| --- | --- | --- | --- | --- |
| `backend/tests/api.test.js` | testing | Exercises the HTTP API, response envelope, history comparison, settings, and safe deletion through Supertest. | Backend Vitest run. | Changes API contract coverage. |
| `backend/tests/safety.test.js` | testing | Verifies CORS rejection, loopback guard, and other safety behaviour. | Backend Vitest run. | Changes safety regression coverage. |
| `backend/tests/scoring.test.js` | testing | Verifies severity weights, deduplication, and clamped scores. | Backend Vitest run. | Changes scoring regression coverage. |
| `backend/tests/ssh.test.js` | testing | SSH scanner behaviour with fixture output. | Backend Vitest run. | Changes SSH evidence coverage. |
| `backend/tests/sshChecks.test.js` | testing | Verifies individual SSH check outcomes. | Backend Vitest run. | Changes SSH check coverage. |
| `backend/tests/firewall.test.js` | testing | Firewall scanner parsing and implementation selection. | Backend Vitest run. | Changes firewall evidence coverage. |
| `backend/tests/firewallChecks.test.js` | testing | Verifies individual firewall check outcomes. | Backend Vitest run. | Changes firewall check coverage. |
| `backend/tests/users.test.js` | testing | User scanner fixture tests. | Backend Vitest run. | Changes user evidence coverage. |
| `backend/tests/userChecks.test.js` | testing | Verifies individual user/privilege check outcomes. | Backend Vitest run. | Changes user check coverage. |
| `backend/tests/permissions.test.js` | testing | Permission scanner fixture tests. | Backend Vitest run. | Changes permission evidence coverage. |
| `backend/tests/permissionChecks.test.js` | testing | Verifies individual permission check outcomes, including `PERM-011` mount scenarios. | Backend Vitest run. | Changes permission check coverage. |
| `backend/tests/checkScoring.test.js` | testing | Verifies PASS/WARNING/FAIL/ERROR/SKIPPED/NOT_APPLICABLE scoring and clamping. | Backend Vitest run. | Changes check-score regression coverage. |
| `frontend/src/test/setup.js` | testing | Shared jsdom test setup. | Frontend Vitest config. | Changes the component test environment. |
| `frontend/src/test/overviewPage.test.jsx` | testing | Renders the Overview page with mocked data. | Frontend Vitest run. | Changes overview test coverage. |
| `frontend/src/test/sshPage.test.jsx` | testing | Renders the SSH page with mocked data. | Frontend Vitest run. | Changes SSH page test coverage. |
| `frontend/src/test/firewallPage.test.jsx` | testing | Renders the Firewall page with mocked data. | Frontend Vitest run. | Changes firewall page test coverage. |
| `frontend/src/test/usersPage.test.jsx` | testing | Renders the Users & Privilege page with mocked data. | Frontend Vitest run. | Changes users page test coverage. |
| `frontend/src/test/permissionsPage.test.jsx` | testing | Renders the File Permissions page with mocked data. | Frontend Vitest run. | Changes permissions page test coverage. |
| `frontend/src/test/findingsPage.test.jsx` | testing | Renders the Findings page with mocked data. | Frontend Vitest run. | Changes findings test coverage. |
| `frontend/src/test/historyPage.test.jsx` | testing | Renders the History page with mocked data. | Frontend Vitest run. | Changes history test coverage. |
| `frontend/src/test/reportsPage.test.jsx` | testing | Renders the Reports page with mocked data. | Frontend Vitest run. | Changes reports test coverage. |
| `frontend/src/test/settingsPage.test.jsx` | testing | Renders the Settings page with mocked data. | Frontend Vitest run. | Changes settings test coverage. |

Verified result: 90 backend tests across 12 files, 9 frontend tests across 9 files, and a
successful production build. See [15 — Testing and Verification](15_TESTING_AND_VERIFICATION.md).

---

## 10. Documentation and generated files

| Item | Category | Purpose | Effect of change |
| --- | --- | --- | --- |
| `docs/ARCHITECTURE.md` | docs | High-level design notes and evidence model. | Documentation only. Note that some older lines describe phases in the past tense and mention `ssh -Q`, which is not in the current command allow-list; use the source-verified documents in `docs/PROJECT_DOCUMENTATION/` when in doubt. |
| `docs/SETUP.md` | docs | Installation commands for Parrot, Kali, and Ubuntu. | Documentation only. |
| `docs/VERIFICATION.md` | docs | Live scenario matrix and expected results. | Documentation only. |
| `docs/PROJECT_DOCUMENTATION/INDEX.md` | docs | Index and suggested reading order for the full documentation set. | Documentation only. |
| `docs/PROJECT_DOCUMENTATION/01`–`19` | docs | Source-verified documents covering overview, architecture, structure, Linux basics, modules, results, backend, data, frontend, reports, security, operations, and limitations. | Documentation only. |
| `report/FINAL_REPORT.md` | docs | Detailed narrative report with endpoints, check tables, test results, and observed host results. | Documentation only. Some counts in it differ from the current route count — see Section 11. |
| `frontend/dist/` | frontend | Generated build output, not hand-written source. | Replaced on every build. |

---

## 11. Change-impact quick reference

| If you change… | Directly affected files | Likely observable effect |
| --- | --- | --- |
| A severity weight in `utils/scoring.js` | Finding scores, Overview, history, reports. | Stored scores and exported reports change. |
| Check deduction rules in `utils/checks.js` | Check score in scan summaries and Reports page. | Check score changes; finding score does not. |
| An SSH check in `modules/ssh/sshChecks.js` | SSH page, SSH tests, check score. | Check ID outcome changes; host is still untouched. |
| A firewall severity mapping in `modules/firewall/firewallChecks.js` | Firewall page, firewall tests, check score. | FW-004/FW-008 severity and status change. |
| The command allow-list in `utils/command.js` | All scanners; safety tests. | New commands become possible or existing evidence becomes unavailable. |
| A route in `routes/api.js` | Frontend `services/api.js`, API tests, README endpoint table. | Frontend calls may break if names differ. |
| A Zod schema in `routes/schemas.js` | Every request using that schema. | Requests with new keys may be rejected or accepted. |
| The SQLite schema in `database/db.js` | All persistence, scan service, existing database file. | Requires a migration plan for existing databases. |
| `DEFAULT_AUDIT_MODULES` in `constants.js` | Scan orchestration, `/api/modules`, Overview, Settings. | Different modules run and appear in the dashboard. |
| A page component in `frontend/src/pages/` | That page's tests and the corresponding API calls. | UI presentation or workflow changes. |
| The Vite proxy in `frontend/vite.config.js` | Development frontend only. | Development API calls may fail; production Express serving is unaffected. |

Earlier revisions of `report/FINAL_REPORT.md` and `docs/ARCHITECTURE.md` contained
stale counts and "upcoming" page labels. Those statements were corrected during
the documentation audit: the route count is 23 and all seven sidebar pages are
enabled. Runtime behaviour was never affected.

---

## 12. Cross-links

- [01 — Project Overview](01_PROJECT_OVERVIEW.md)
- [02 — System Architecture](02_SYSTEM_ARCHITECTURE.md)
- [04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md)
- [05 — SSH Auditor](05_SSH_AUDITOR.md), [06 — Firewall Auditor](06_FIREWALL_AUDITOR.md)
- [09 — Backend and API](09_BACKEND_AND_API.md), [10 — Database and History](10_DATABASE_AND_HISTORY.md)
- [13 — Security Engineering](13_SECURITY_ENGINEERING.md)
- [17 — Limitations and Roadmap](17_LIMITATIONS_AND_ROADMAP.md)
