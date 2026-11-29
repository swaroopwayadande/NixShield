# 02 — System Architecture

| Section | Topic |
| --- | --- |
| 1 | How to read this document |
| 2 | Technology roles |
| 3 | Diagram 1 — high-level architecture |
| 4 | Diagram 2 — frontend-to-backend communication |
| 5 | Diagram 3 — audit execution flow |
| 6 | Diagram 4 — database interaction flow |
| 7 | Diagram 5 — report generation flow |
| 8 | Layer responsibilities and dependency direction |
| 9 | Security boundaries |
| 10 | Cross-links and further reading |

This document describes how NixShield is put together: which component does what, how a browser
request becomes an audit, where evidence is stored, and how a report is produced. It is based on
the actual source files in `backend/src/` and `frontend/src/`. Each of the five Mermaid
diagrams is followed by a short explanation in simple English. Mermaid is a diagram language:
the code blocks below are rendered as pictures by many Markdown viewers.

For a beginner-friendly introduction to the product, start with
[01 — Project Overview](01_PROJECT_OVERVIEW.md). For Linux concepts used here, see
[04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md).

---

## 1. How to read this document

NixShield has four main parts:

- a **frontend** (the browser dashboard),
- a **backend** (the HTTP API and audit engine),
- a **database** (local audit history),
- a **reporting layer** (exports generated from stored audits).

A useful mental model is a restaurant. The **frontend** is the menu and table, the **backend** is
the kitchen, the **database** is the filing cabinet of past orders, and the **reporting layer**
prints copies of a saved order. The kitchen never enters the dining room uninvited, and — in
this application — it never changes the ingredients: it only looks and records.

---

## 2. Technology roles

| Technology | Where it runs | Role in NixShield | Why it is used here |
| --- | --- | --- | --- |
| **JavaScript / JSX** | Frontend and backend | The single programming language of the project; JSX is JavaScript with HTML-like markup for React components. | Keeps the codebase consistent and lets both sides share conventions. |
| **React 19** | Browser | Builds the seven dashboard pages from small reusable components and manages what is displayed. | Makes an interactive workspace without full page reloads. |
| **React Router 7** | Browser | Maps URLs such as `/ssh` and `/reports` to pages. | Gives each workspace page a bookmarkable address. |
| **Vite 6** | Development and build | Serves the frontend on port 5173, proxies `/api` to the backend, and builds production files into `frontend/dist`. | Fast local development and a single-command production build. |
| **Tailwind CSS 4** | Browser build | Supplies the dark utility classes used for layout, colors, and spacing. | Consistent styling without a separate design system. |
| **Axios** | Browser | The HTTP client in `frontend/src/services/api.js`; calls `/api` and unwraps the `{ success, data }` envelope. | Centralizes error handling and request configuration. |
| **Recharts** | Browser | Renders the score gauge and severity distribution chart on the Overview page. | Turns numeric results into visual summaries. |
| **Lucide React** | Browser | Provides the small icons in the sidebar and page headers. | Clear visual cues without image assets. |
| **Node.js** | Server | Runs the backend as ES modules. | Provides filesystem access and child-process execution. |
| **Express 4** | Server | Defines the API routes and middleware chain under `/api`, and serves built frontend files. | A small, predictable HTTP framework. |
| **Helmet** | Server | Adds security HTTP headers, including a restrictive Content Security Policy (CSP). | Limits what a browser is allowed to load or embed. |
| **Zod** | Server | Validates request bodies, URL parameters, and query strings with strict schemas. | Prevents unexpected input from reaching application logic. |
| **express-rate-limit** | Server | Caps requests at 180 per minute by default on `/api`. | Reduces accidental or abusive request floods. |
| **better-sqlite3** | Server | Synchronous SQLite driver used by `database/db.js`. | Simple local persistence with no external database server. |
| **SQLite** | Server filesystem | Stores scans, findings, checks, module metadata, and settings in `data/nixshield.sqlite`. | A single local file is enough for a single-host auditor. |
| **pdfkit** | Server | Renders PDF reports on request. | Produces a printable report without a browser PDF step. |
| **Vitest / Supertest / Testing Library** | Test environment | Run backend/API tests and frontend component tests with fixtures. | Verifies behaviour without touching a real host. |

The whole list above is visible in `backend/package.json`, `frontend/package.json`, and the
imports in `backend/src/` and `frontend/src/`.

---

## 3. Diagram 1 — high-level architecture

```mermaid
flowchart TB
    subgraph Browser["Browser - local operator"]
        UI["React pages and components<br/>Tailwind styling, Recharts charts, Lucide icons"]
        APIClient["Axios client in services/api.js"]
        UI --> APIClient
    end

    subgraph Dev["Development mode - Vite 6"]
        Vite["Vite dev server at 127.0.0.1:5173<br/>proxies /api to 127.0.0.1:4780"]
    end

    subgraph Prod["Production-style mode - run.sh / npm start"]
        Static["Express serves frontend/dist<br/>dashboard on 127.0.0.1:4780"]
    end

    subgraph Backend["Backend - Node.js and Express 4"]
        MW["Middleware: CORS allow-list, loopback guard,<br/>request log, rate limit, Helmet CSP, Zod validation"]
        Routes["routes/api.js - 27 registered routes"]
        Ctrl["controllers/apiController.js"]
        Services["services/: scan, system info, reports"]
        Scanners["scanners/: read-only host inspection"]
        Engines["modules/: SSH, firewall, user, and permission check engines"]
        Utils["utils/: command runner, scoring, redaction, paths"]
        MW --> Routes --> Ctrl --> Services
        Services --> Scanners --> Engines
        Services --> Utils
    end

    subgraph Data["Local data"]
        DB[("SQLite - data/nixshield.sqlite<br/>scans, findings, checks, modules, settings")]
        Host["Linux host facts<br/>sshd, systemd, ufw, nft, iptables, ip6tables, ss,<br/>passwd, group, shadow, sudoers, file modes, mounts"]
    end

    APIClient -->|"dev: /api proxied"| Vite
    Vite --> MW
    APIClient -->|"production: same origin /api"| Static
    Static --> MW
    Services --> DB
    Scanners -->|"execFile - fixed paths, no shell"| Host
```

**In simple English:** the operator uses a browser page. In development, Vite forwards API calls
to the backend; in the production-style run, Express serves the built dashboard and the API from
one process. Every API request passes through the same safety middleware before it reaches a
controller. Controllers call services, services call scanners, scanners run a small set of
read-only commands, and the check engines turn that output into findings and checks. Results are
saved in the local SQLite file. Nothing in this chain writes to the inspected host.

---

## 4. Diagram 2 — frontend-to-backend communication

```mermaid
sequenceDiagram
    participant U as User in browser
    participant P as React page
    participant A as Axios service api.js
    participant E as Express middleware chain
    participant C as Controller
    participant S as Scan or query service
    participant D as SQLite

    U->>P: Click Run Audit or open a page
    P->>A: Call a function such as getOverview or runScan
    A->>E: HTTP request to /api with JSON body if needed
    E->>E: CORS check, loopback check, logging, rate limit, Helmet, Zod validation
    E->>C: Route handler with req.valid data
    C->>S: runScan or a query function
    S->>D: Insert or read rows
    D-->>S: Rows
    S-->>C: Scan, findings, checks, summary
    C-->>A: sendSuccess - { success: true, data }
    A-->>P: response.data.data
    P-->>U: Updated gauges, tables, and messages
```

**In simple English:** a click in a React page calls a function in the Axios service layer. The
browser sends an HTTP request to `/api`. The backend checks the origin, the client address, the
request size and shape, and the rate limit before any route runs. A controller then asks a
service for data, the service reads or writes SQLite, and the answer travels back as
`{ "success": true, "data": ... }`. The Axios layer removes the envelope so pages receive only
the data they need.

Two details are worth knowing. Report download endpoints return raw JSON, HTML, CSV, or PDF
content instead of the envelope. Also, the loopback guard writes a bare `{ error: { ... } }`
response without a `success` field; the CORS guard writes its own `{ success: false, error }`
response directly in `app.js`. Ordinary application errors do use
`{ success: false, error: { message, code, details } }` through the shared error handler.

The frontend uses route-level lazy loading in `frontend/src/App.jsx`: each page module is loaded
only when its route is visited. All seven sidebar pages in `frontend/src/layouts/AppShell.jsx`
are enabled. See [11 — Frontend and UI](11_FRONTEND_AND_UI.md) and
[09 — Backend and API](09_BACKEND_AND_API.md).

---

## 5. Diagram 3 — audit execution flow

```mermaid
flowchart TD
    A["POST /api/scans or /api/audit/run/*<br/>or npm run scan"] --> B["Zod validates empty input"]
    B --> C{"Another scan already running?"}
    C -->|Yes| D["HTTP 409 SCAN_IN_PROGRESS"]
    C -->|No| E["Insert scans row with status running<br/>and capture host facts"]
    E --> F["Load previous completed scan for comparison"]
    F --> G["For each active module in AUDIT_MODULES<br/>default: ssh, firewall, users, permissions"]

    G --> H["SSH scanner: resolve sshd; read config and includes;<br/>run sshd -T, sshd -t, systemctl is-active ssh then sshd"]
    G --> I["Firewall scanner: run ufw status verbose, nft list ruleset,<br/>iptables -S, ip6tables -S, ss -tulpen"]
    G --> U["User scanner: read passwd, group, shadow state,<br/>sudoers metadata, and login shells"]
    G --> P["Permission scanner: lstat sensitive files, SUID/SGID<br/>binaries, SSH key modes, temp dirs, and mount options"]

    H --> J["Parse output and record limitations<br/>for missing, denied, timeout, or truncated output"]
    I --> J
    U --> J
    P --> J
    J --> K["SSH check engine produces SSH-001 to SSH-014"]
    J --> L["Firewall check engine produces FW-001 to FW-008"]
    J --> K2["User check engine produces USR-001 to USR-012"]
    J --> L2["Permission check engine produces PERM-001 to PERM-011"]
    K --> M["Finalize findings: redact secrets, fingerprint,<br/>deduplicate, carry review status"]
    L --> M
    K2 --> M
    L2 --> M

    M --> N["Persist findings and checks in one transaction"]
    N --> O["Compute finding score and check score<br/>and compare with previous scan"]
    O --> P["Update scans row: completed, score,<br/>summary JSON, comparison JSON"]
    P --> Q["Return scan detail to caller"]
    H -.->|"Unexpected error"| R["Catch: status partial,<br/>record error finding, never change host"]
    I -.->|"Unexpected error"| R
    R --> N
```

**In simple English:** an audit starts only when something explicitly requests it. The service
refuses a second concurrent audit, creates a `running` record, runs the enabled modules one after
another, and executes only the allow-listed commands through the safe command runner. Parsers
turn command output into observations; the check engines turn observations into check records;
findings are redacted, fingerprinted, and deduplicated before being saved. Finally, both scores
and a comparison with the previous audit are stored, the scan is marked `completed`, and the
result is returned. If a module throws an unexpected error, the audit is marked `partial` and an
informational finding explains the failure — the host is still untouched.

The exact command list and limits are described in
[13 — Security Engineering](13_SECURITY_ENGINEERING.md); the per-check logic is in
[05 — SSH Auditor](05_SSH_AUDITOR.md), [06 — Firewall Auditor](06_FIREWALL_AUDITOR.md),
[20 — User Auditor](20_USER_AUDITOR.md), and
[21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md).

---

## 6. Diagram 4 — database interaction flow

```mermaid
flowchart TD
    A["server.js or cli.js startup"] --> B["loadConfig - validated DB_PATH"]
    B --> C["openDatabase in database/db.js"]
    C --> D["PRAGMA foreign_keys = ON<br/>PRAGMA journal_mode = WAL<br/>PRAGMA busy_timeout = 5000"]
    D --> E["Create tables if missing:<br/>modules, scans, findings, checks, application_settings"]
    E --> F["Seed module metadata and schema_version"]
    F --> G["Mark interrupted running scans as failed"]

    C --> H["scanService: INSERT scans row"]
    H --> I["scanService: INSERT findings and checks<br/>inside one transaction"]
    I --> J["scanService: UPDATE scans with status, score,<br/>summary_json, comparison_json"]

    K["GET /api/audit/overview, /api/scans,<br/>/api/findings, /api/history/compare"] --> L["Query helpers with indexes and filters"]
    L --> M["mapScan, mapFinding, mapCheck<br/>convert snake_case rows to camelCase objects"]
    M --> N["Controller wraps result in success envelope"]

    O["DELETE /api/history/:id"] --> P["DELETE FROM scans WHERE id = ?"]
    P --> Q["ON DELETE CASCADE removes that scan's<br/>findings and checks automatically"]
```

**In simple English:** at startup the backend opens one SQLite file, enables foreign keys and
Write-Ahead Logging (WAL, a journal mode that lets reads and writes coexist smoothly), creates
the five tables if needed, seeds module descriptions, and repairs any audit that was interrupted
by a restart. During an audit, the scan service inserts one scan row, then findings and checks in
a single transaction, then updates the scan with its final status and scores. Read endpoints use
indexed queries and convert raw database rows into the camelCase objects seen by the frontend.
Deleting an audit cascades to its findings and checks, so no orphan records remain.

The table columns, indexes, and row mappers are listed in full in
[10 — Database and History](10_DATABASE_AND_HISTORY.md).

---

## 7. Diagram 5 — report generation flow

```mermaid
flowchart TD
    A["Reports page lists completed audits<br/>GET /api/history"] --> B["User selects an audit and format"]
    B --> C["Browser opens /api/reports/:id/format<br/>json, csv, html, or pdf"]
    C --> D["Zod validates the scan id as a UUID"]
    D --> E{"Audit exists?"}
    E -->|No| F["404 NOT_FOUND error envelope"]
    E -->|Yes| G["scans.getScan loads scan, findings, checks"]
    G --> H["buildReport assembles one report object:<br/>generatedAt, scan, counts, comparison,<br/>modules, findings, checks, methodology"]

    H --> I{"Requested format"}
    I -->|json| J["res.json(report) - raw document"]
    I -->|csv| K["renderReportCsv - quoted cells,<br/>formula-leading values escaped"]
    I -->|html| L["renderReportHtml - escapeHtml on all values"]
    I -->|pdf| M["renderReportPdf via pdfkit<br/>evidence text truncated to 900 characters"]
    K --> N["Response with native content type<br/>and attachment filename"]
    L --> N
    M --> N
    J --> O["Operator receives the export"]
    N --> O
```

**In simple English:** the Reports page never starts an audit. It lists already completed audits
and links to four URL suffixes. The backend validates the id, loads the stored scan, and builds
one shared report object. The requested format decides how that object is rendered: JSON is
returned directly, CSV quotes every cell and neutralises spreadsheet-formula prefixes, HTML
escapes all inserted values, and PDF is generated with `pdfkit`. Only report endpoints return
raw content instead of the usual success envelope.

See [12 — Report Generation](12_REPORT_GENERATION.md) for rendering details and
[08 — Security Scoring](08_SECURITY_SCORING.md) for what the score in a report means.

---

## 8. Layer responsibilities and dependency direction

| Layer | Files | Responsibility | Depends on |
| --- | --- | --- | --- |
| Entry points | `backend/src/server.js`, `backend/src/cli.js` | Wire configuration, database, scanners, and service together; start HTTP or one-off scan. | Config, database, scanners, services, logger. |
| Configuration | `backend/src/config/index.js`, `backend/src/constants.js` | Read `.env`, validate values, reject non-loopback hosts, define module registry and defaults. | Constants and path utilities. |
| HTTP surface | `backend/src/routes/api.js`, `backend/src/routes/schemas.js` | Register 27 routes and attach strict Zod schemas. | Controller and schemas. |
| Middleware | `backend/src/middleware/*` | CORS, loopback enforcement, logging, rate limit, validation, error mapping. | Zod schemas, error types, loopback utility. |
| Controllers | `backend/src/controllers/apiController.js` | Translate HTTP requests into service calls and shape responses. | Services, scoring helpers, constants. |
| Services | `backend/src/services/*` | Orchestrate scans, query findings, collect system facts, render reports. | Database mappers, scanners, scoring, system info, report helpers. |
| Scanners | `backend/src/scanners/*` | Run allow-listed commands and parse their output; carry legacy finding evaluation. | Command runner, check engines, path utilities. |
| Check engines | `backend/src/modules/ssh/sshChecks.js`, `backend/src/modules/firewall/firewallChecks.js`, `backend/src/modules/users/userChecks.js`, `backend/src/modules/permissions/permissionChecks.js` | Pure evaluation of parsed evidence into stable check records. | No command execution; they receive data. |
| Persistence | `backend/src/database/db.js` | Schema, pragmas, seeding, row mapping. | `better-sqlite3`, constants. |
| Utilities | `backend/src/utils/*` | Command execution, scoring, redaction, path safety, HTML escaping, logging, errors, response envelope. | Node built-ins only. |
| Frontend shell | `frontend/src/main.jsx`, `frontend/src/App.jsx`, `frontend/src/layouts/AppShell.jsx` | Mount React, define lazy routes and the seven-page sidebar. | React, React Router. |
| Frontend pages | `frontend/src/pages/*` | Fetch data and render workspace views. | Axios service, components, format helpers. |
| Frontend support | `frontend/src/components/*`, `frontend/src/services/api.js`, `frontend/src/utils/format.js` | Reusable badges, cards, charts, API client, display helpers. | React, Recharts, Lucide, Axios. |

Dependencies point downward in this table: controllers do not run commands, scanners do not know
about HTTP, and check engines do not know about databases or browsers. This separation is why the
same check engine can be tested with fixtures while production audits still inspect the real
host. A file-by-file explanation is in [03 — Project Structure](03_PROJECT_STRUCTURE.md).

---

## 9. Security boundaries

| Boundary | Enforced by | Effect |
| --- | --- | --- |
| Network location | `config/index.js` rejects `HOST` outside `127.0.0.1`, `localhost`, and `::1`; `middleware/localhost.js` rejects non-loopback client addresses. | The API cannot be used as a remote service. |
| Browser origin | CORS allow-list in `app.js`, default `http://127.0.0.1:5173`. | Unexpected origins receive HTTP 403. |
| Request shape | 32 KiB JSON body limit plus strict Zod schemas. | Unknown keys and oversized bodies are rejected before logic runs. |
| Request volume | `express-rate-limit`, 180 requests per minute by default. | Reduces flooding of local endpoints. |
| Browser content | Helmet CSP, no frames, no object embedding. | Limits script sources and embedding. |
| Command execution | `utils/command.js` allow-list, fixed absolute paths, `ARG_PATTERN`, `shell: false`, 8-second default timeout, 512 KiB output cap. | An audit cannot run arbitrary commands or be redirected by a shell. |
| Evidence storage | Secret redaction and fingerprinting in `utils/findings.js`. | Password hashes and similar secrets are not stored. |
| Host mutation | No remediation code path exists. | The inspected host is never changed. |

---

## 10. Cross-links and further reading

- Product purpose and scope: [01 — Project Overview](01_PROJECT_OVERVIEW.md)
- Files and responsibilities: [03 — Project Structure](03_PROJECT_STRUCTURE.md)
- Linux background: [04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md)
- Audit details: [05 — SSH Auditor](05_SSH_AUDITOR.md), [06 — Firewall Auditor](06_FIREWALL_AUDITOR.md), [20 — User Auditor](20_USER_AUDITOR.md), [21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md)
- Results and scores: [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md), [08 — Security Scoring](08_SECURITY_SCORING.md)
- Implementation details: [09 — Backend and API](09_BACKEND_AND_API.md), [10 — Database and History](10_DATABASE_AND_HISTORY.md), [11 — Frontend and UI](11_FRONTEND_AND_UI.md), [12 — Report Generation](12_REPORT_GENERATION.md)
- Safety model: [13 — Security Engineering](13_SECURITY_ENGINEERING.md)
- What is not implemented: [17 — Limitations and Roadmap](17_LIMITATIONS_AND_ROADMAP.md)
- Internal click-by-click walkthrough: [19 — End-to-End Execution](19_END_TO_END_EXECUTION.md)
