# 11 — Frontend and UI

| Section | Topic |
| --- | --- |
| 1 | What the frontend does |
| 2 | Technology stack |
| 3 | Bootstrap, routing, and code splitting |
| 4 | The application shell and navigation |
| 5 | The API client layer |
| 6 | Shared components |
| 7 | Page-by-page guide |
| 8 | Loading, errors, and state patterns |
| 9 | Styling and charts |
| 10 | Production build output |
| 11 | Screenshot placement instructions |
| 12 | Verified details and known inconsistencies |
| 13 | Related documents |

This document explains the React dashboard from the entry point to each individual page. It was
written by reading `frontend/src/**`, `frontend/package.json`, `frontend/vite.config.js`, and
`frontend/index.html`. All function names, endpoints, routes, filters, and labels below are taken
from those files.

**No screenshots exist in this repository.** This document therefore does not embed any images.
Section 11 explains exactly where and how to add them later.

For installation, read [14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md) first. For the
commands behind every button described here, read
[09 — Backend and API](09_BACKEND_AND_API.md), listed in the [documentation index](INDEX.md).

---

## 1. What the frontend does

The frontend is a **single-page application** (SPA). A single HTML file loads JavaScript, and that
JavaScript renders different screens as the user clicks navigation links. It does not inspect the
host itself: it asks the loopback API for evidence and displays what the API returns.

```mermaid
flowchart LR
    U["User in browser"] --> UI["React dashboard<br/>127.0.0.1:5173"]
    UI -->|"Axios /api requests"| API["Express API<br/>127.0.0.1:4780"]
    API --> R["Read-only scanners"]
    API --> DB["SQLite database"]
    DB --> API
    API -->|"JSON envelope"| UI
    UI -->|"HTML, tables, charts"| U
```

Three ideas matter throughout this document:

| Idea | Meaning in NixShield |
| --- | --- |
| Read-only | The UI can run audits and change finding *workflow status*, but it never edits SSH config, firewall rules, services, or files. |
| Local only | The dashboard binds to `127.0.0.1`; the API refuses non-loopback bind addresses. |
| Evidence-first | Every check shows status, evidence, impact, remediation, and (when present) a reference link. Missing or unreadable evidence is never shown as a pass. |

---

## 2. Technology stack

Versions below are the ranges declared in `frontend/package.json`. The application uses
**JavaScript/JSX only** — there are no TypeScript files in `frontend/src`.

| Package | Declared version | Role |
| --- | --- | --- |
| `react` / `react-dom` | `^19.1.0` | Component rendering and DOM updates |
| `react-router-dom` | `^7.18.7` | Browser routing, layout route, lazy pages, navigation links |
| `axios` | `^1.21.1` | HTTP client with a base URL and response interceptor |
| `recharts` | `^3.11.1` | Score gauge and severity bar chart |
| `lucide-react` | `^0.487.0` | Icon set used in buttons, badges, and the sidebar |
| `vite` | `^6.3.2` | Dev server, proxy, and production build |
| `@vitejs/plugin-react` | `^4.4.1` | React JSX transform for Vite |
| `tailwindcss` / `@tailwindcss/vite` | `^4.1.4` | Utility CSS classes and Vite integration |
| `vitest` | `^3.1.1` | Frontend test runner |
| `@testing-library/react` | `^16.3.0` | Render components in tests |
| `jsdom` | `^26.1.0` | Browser-like environment for tests |

`frontend/index.html` is minimal: `<html lang="en">`, a viewport meta tag, the title `NixShield`,
`<div id="root"></div>`, and `<script type="module" src="/src/main.jsx">`.

---

## 3. Bootstrap, routing, and code splitting

### 3.1 Entry point

`frontend/src/main.jsx` looks up `#root`, throws `Error('Root element is missing.')` if it is
absent, then renders `<App />` inside React's `<StrictMode>` using `createRoot`. StrictMode is a
development aid that surfaces unsafe patterns; it does not add features.

### 3.2 Route tree

`frontend/src/App.jsx` wraps everything in `<BrowserRouter>`, then a single `<Suspense>` with the
fallback text **`Loading workspace…`**. Inside it is one layout route (`<AppShell />`) whose
`<Outlet />` renders exactly one of ten **lazily imported** pages.

```mermaid
flowchart TD
    A["main.jsx<br/>createRoot + StrictMode"] --> B["App.jsx"]
    B --> C["BrowserRouter"]
    C --> D["Suspense<br/>fallback: Loading workspace…"]
    D --> E["Routes → AppShell layout"]
    E --> F["Outlet"]
    F --> G["index → OverviewPage"]
    F --> H["ssh → SshPage"]
    F --> I["firewall → FirewallPage"]
    F --> I2["users → UsersPage"]
    F --> I3["permissions → PermissionsPage"]
    F --> J["findings → FindingsPage"]
    F --> K["history → HistoryPage"]
    F --> L["reports → ReportsPage"]
    F --> M["settings → SettingsPage"]
    F --> N["* → NotFoundPage"]
```

| URL | Page component | Lazy import source |
| --- | --- | --- |
| `/` | `OverviewPage` | `./pages/OverviewPage` |
| `/ssh` | `SshPage` | `./pages/SshPage` |
| `/firewall` | `FirewallPage` | `./pages/FirewallPage` |
| `/users` | `UsersPage` | `./pages/UsersPage` |
| `/permissions` | `PermissionsPage` | `./pages/PermissionsPage` |
| `/findings` | `FindingsPage` | `./pages/FindingsPage` |
| `/history` | `HistoryPage` | `./pages/HistoryPage` |
| `/reports` | `ReportsPage` | `./pages/ReportsPage` |
| `/settings` | `SettingsPage` | `./pages/SettingsPage` |
| anything else | `NotFoundPage` | `./pages/NotFoundPage` |

Each `lazy()` import uses `.then((module) => ({ default: module.PageName }))` because the pages are
**named exports**, not default exports. Vite turns these into separate chunks, so a first visit to
`/` does not download every page at once. See section 10.

---

## 4. The application shell and navigation

`frontend/src/layouts/AppShell.jsx` defines a `NAV` array and renders a two-column grid on medium
screens and wider: a 250 px sidebar plus the `<Outlet />`. On narrow screens the sidebar stacks
above the content.

The sidebar contains the `NS` shield mark, the word `NixShield`, a "Workspace" label, the enabled
links, and a notice stating **"Read-only mode — No SSH, firewall, service, or file changes are
made. The API binds to loopback only."**

| Sidebar link | Route | Icon | Active behaviour |
| --- | --- | --- | --- |
| Overview | `/` | `LayoutDashboard` | `end: true`, so it is active only on the exact root path |
| SSH Security | `/ssh` | `TerminalSquare` | Active on `/ssh` |
| Firewall Security | `/firewall` | `Flame` | Active on `/firewall` |
| Users & Privilege | `/users` | `Users` | Active on `/users` |
| File Permissions | `/permissions` | `FolderLock` | Active on `/permissions` |
| Findings | `/findings` | `ListChecks` | Active on `/findings` |
| Audit History | `/history` | `History` | Active on `/history` |
| Reports | `/reports` | `FileText` | Active on `/reports` |
| Settings | `/settings` | `Settings` | Active on `/settings` |

That is **nine enabled links**. The component also contains an `if (item.upcoming)` branch that
renders a disabled `<span>` with an `aria-disabled="true"` attribute and an "upcoming" badge.
**No item in the current `NAV` array has an `upcoming` property**, so that branch is dormant: it is
source code prepared for a future module but is never displayed.

The `NotFoundPage` is reachable only by typing an unknown URL. Its text says the screen is "not
part of Phase 5" and offers a `Return to overview` link.

---

## 5. The API client layer

All HTTP calls live in `frontend/src/services/api.js`. There is no data fetching inside `App.jsx`
or `AppShell.jsx`; pages call these functions directly.

```javascript
// Verified configuration in frontend/src/services/api.js
const client = axios.create({
  baseURL: '/api',
  timeout: 60000,
  headers: { Accept: 'application/json' },
});
```

| Export | HTTP call | Used by the UI? | What it returns |
| --- | --- | --- | --- |
| `getSystemInfo()` | `GET /system/info` | Yes — Overview, Settings | `data.system` |
| `getOverview()` | `GET /audit/overview` | Yes — Overview | `response.data.data` |
| `getModules()` | `GET /modules` | Yes — Overview indirectly, Findings, Settings | `data.modules` |
| `listScans(limit = 10, offset = 0)` | `GET /scans` with `limit`/`offset` params | **No** — unused helper | `response.data.data` |
| `listFindings(params = {})` | `GET /findings` with query params | Yes — Findings | `response.data.data` |
| `getHistory(limit = 50, offset = 0)` | `GET /history` with `limit`/`offset` params | Yes — History, Reports | `response.data.data` |
| `compareHistory(left, right)` | `GET /history/compare?left=&right=` | Yes — History | `response.data.data` |
| `deleteHistory(id)` | `DELETE /history/:id` | Yes — History | `response.data.data` |
| `getSettings()` | `GET /settings` | Yes — Settings | `data.settings` |
| `runScan()` | `POST /scans` with `{}` | **No** — unused helper | `data.scan` |
| `getSshAudit()` | `GET /audit/ssh` | Yes — SSH page | `response.data.data` |
| `runSshAudit()` | `POST /audit/run/ssh` with `{}` | Yes — SSH page | `response.data.data` |
| `getFirewallAudit()` | `GET /audit/firewall` | Yes — Firewall page | `response.data.data` |
| `runFirewallAudit()` | `POST /audit/run/firewall` with `{}` | Yes — Firewall page | `response.data.data` |
| `getUsersAudit()` | `GET /audit/users` | Yes — Users & Privilege page | `response.data.data` |
| `runUsersAudit()` | `POST /audit/run/users` with `{}` | Yes — Users & Privilege page | `response.data.data` |
| `getPermissionsAudit()` | `GET /audit/permissions` | Yes — File Permissions page | `response.data.data` |
| `runPermissionsAudit()` | `POST /audit/run/permissions` with `{}` | Yes — File Permissions page | `response.data.data` |
| `updateFindingStatus(id, status)` | `PATCH /findings/:id/status` with `{ status }` | Yes — SSH, Users, Permissions, Findings pages | `response.data.data` |

Two details explain how errors and data are handled:

1. `getData(path, config)` performs the `GET` and returns `response.data.data`, unwrapping the API's
   `{ success: true, data: ... }` envelope. The pages therefore work with plain objects and never
   see the envelope.
2. The response interceptor turns every failure into `new Error(message)`, choosing
   `error.response?.data?.error?.message` first, then `error.message`, then the fallback
   `'The request could not be completed.'`. This is why pages can safely call
   `cause instanceof Error ? cause.message : '…'` in their `catch` blocks.

The browser reaches the API through the Vite proxy. In `frontend/vite.config.js` both `server` and
`preview` bind to `127.0.0.1:5173` with `strictPort: true` (dev server) and forward `/api` to
`http://127.0.0.1:4780`. In production, Express serves the built frontend directly on port 4780,
so the same relative `/api` paths still work.

---

## 6. Shared components

All components are named exports in `frontend/src/components/`.

| Component | File | Behaviour |
| --- | --- | --- |
| `CheckStatusBadge` | `CheckStatusBadge.jsx` | Coloured badge for `PASS`, `FAIL`, `WARNING`, `ERROR`, `SKIPPED`, `NOT_APPLICABLE`; labels are `Pass`, `Fail`, `Warning`, `Error`, `Skipped`, `N/A`; unknown statuses fall back to `NOT_APPLICABLE` styling but print the raw value. |
| `SeverityBadge` | `SeverityBadge.jsx` | Coloured badge for `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, and `INFORMATIONAL`. `INFO` and `INFORMATIONAL` share the same grey styling; unknown values fall back to `INFORMATIONAL` styling. |
| `ScoreGauge` | `ScoreGauge.jsx` | Recharts `RadialBarChart` (180 × 180). Green at score ≥ 80, yellow at ≥ 60, red below 60, grey when the score is `null`/`undefined`; centre text shows the number or `—` with the label `Host score`. |
| `SeverityChart` | `SeverityChart.jsx` | Recharts `BarChart` (420 × 220) with one bar each for Critical, High, Medium, Low, Info; missing values become 0. |
| `StatCard` | `StatCard.jsx` | Small metric tile with `label`, `value`, optional `detail`, and a `tone` of `critical`, `high`, `medium`, `low`, `neutral` (default), or `success`. |
| `ModuleCard` | `ModuleCard.jsx` | Module status, description, finding count, observed checks, first limitation (if any), and an `Open module` link when `href` is supplied. |
| `SystemInfoPanel` | `SystemInfoPanel.jsx` | Nine host facts (distribution, kernel, hostname, architecture, CPU, memory, disk `/`, current user, privilege status) plus a `Running as root` / `Unprivileged user` pill; returns `null` when no system object is passed. |

`frontend/src/utils/format.js` provides three display helpers used across pages: `formatTime`
(returns `No audit yet` for a missing value, otherwise a localised date string), `formatNumber`
(thousands separator or `—`), and `shortId` (first eight characters or `—`).

---

## 7. Page-by-page guide

### 7.1 Overview (`/`)

Calls `getOverview()`. It renders, in order: a Refresh button and `Open SSH audit` link, a
"no completed audit stored yet" notice when needed, `ScoreGauge`, **ten `StatCard`s**, up to four
`ModuleCard`s (one per enabled module), `SeverityChart`, a transparent score-calculation list, `SystemInfoPanel`, and a
`Recent audit activity` table.

| Stat card | Value source |
| --- | --- |
| Critical / High / Medium / Low | `totals.CRITICAL`, `totals.HIGH`, `totals.MEDIUM`, `totals.LOW` |
| Passed checks / Failed checks / Warnings | `totals.passed`, `totals.failed`, `totals.warnings` |
| Checks not assessed | `totals.errors + totals.skipped + totals.notApplicable`, with the breakdown in the detail line |
| Total checks | `totals.checksObserved`, with `totals.findings` as the detail |
| Check-based score | `data.checkScore` |

The scoring list iterates `Object.entries(data.scoring.weights)` and prints
`<count> × −<points> = −<total>` for each severity, followed by `scoring.formula` and
`scoring.note`. When `data.checkCounts` exists, a cyan note explains that
`ERROR`, `SKIPPED`, and `NOT_APPLICABLE` checks are not counted as failures.

Module links are derived from module IDs: `ssh → /ssh`, `firewall → /firewall`,
`users → /users`, `permissions → /permissions`; anything else gets no `href`.

### 7.2 SSH Security (`/ssh`)

Calls `getSshAudit()` on load; the `Run read-only audit` button calls `runSshAudit()` and then
reloads. It shows four metrics (host, last audit, checks, not assessed), filter buttons, a check
list, a check detail pane, stored findings, and a workflow status control.

| Filter button | Matches |
| --- | --- |
| All checks | Every check |
| Needs attention | `FAIL`, `WARNING`, or `ERROR` |
| Failed | `FAIL` |
| Warnings | `WARNING` |
| Passed | `PASS` |
| Other | `SKIPPED` or `NOT_APPLICABLE` |

Selecting a check shows its `CheckStatusBadge`, optional `SeverityBadge` (hidden when severity is
`INFO`), stable `checkId`, title, description, raw evidence in a `<pre>` block, impact,
remediation, and an external `Reference` link when `reference` is present.

The findings section lists `data.scan.findings`. Selecting one shows description, risk,
remediation, evidence, and a `Workflow status` dropdown with `open`, `acknowledged`, `accepted`,
`resolved`, and `false_positive`. Changing it calls `updateFindingStatus(finding.id, status)` and
reloads; the UI explicitly says this records a review and does not change the host. When
`scan.comparison` has new or resolved findings, a one-line summary appears below.

### 7.3 Firewall Security (`/firewall`)

Calls `getFirewallAudit()` on load; `Run read-only audit` calls `runFirewallAudit()` and reloads.
The metric row, six check filters, check list, and check detail pane are the same design as the SSH
page.

Two sections are specific to this page:

| Section | Source | Notes |
| --- | --- | --- |
| Listening socket inventory | `data.scan.summary.modules.firewall.listeners` | Columns: Protocol, Address, Port, Scope, Process. Scope renders `Loopback`, `All interfaces` (wildcard), or `Interface`. The hint says the data comes from `ss -tulpen` and that process names may be absent without root. |
| Stored firewall findings | `data.scan.findings` | Severity badge, title, and affected resource. Unlike the SSH page, this list has no inline status editor; workflow statuses remain available from the findings API and the Findings page. |

If no listeners were parsed, the page suggests confirming that `ss` is installed and rerunning the
audit.

### 7.4 Users & Privilege (`/users`)

Calls `getUsersAudit()` on load; the `Run read-only audit` button calls `runUsersAudit()` and then
reloads through `getUsersAudit()`. Its header reads `Module 3 of 4`. It uses the same six check
filters, check list, evidence detail pane, stored findings list, and workflow-status dropdown as
the SSH page. The evidence strings come from the hash-free user check engine, so no password hash
can appear in the detail pane. See [20 — User & Privilege Auditor](20_USER_AUDITOR.md).

### 7.5 File Permissions (`/permissions`)

Calls `getPermissionsAudit()` on load; `Run read-only audit` calls `runPermissionsAudit()` and
reloads. Its header reads `Module 4 of 4`. It provides the same check filters, evidence detail,
stored findings, and workflow status control. Permission evidence is metadata only (path, mode,
owner, group, and flags), and the page presents warnings such as unexpected SUID binaries as
review items rather than proven attacks. `PERM-011` adds mount-option metadata from `findmnt`;
its Debian-family `SKIPPED`/INFO status is displayed like any other check and is not a failure.
See [21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md).

### 7.6 Findings (`/findings`)

Calls `getModules()` and `listFindings(...)` together with `Promise.all`, requesting
`limit: 200, offset: 0`. Empty filter values are converted to `undefined` so they are omitted from
the query string.

| Filter | Control | Options |
| --- | --- | --- |
| Severity | select | All severities, `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL` |
| Status | select | All statuses, `open`, `acknowledged`, `accepted`, `resolved`, `false_positive` |
| Module | select | All modules plus IDs/names from `getModules()` |
| Search | text input, `maxLength={200}` | Free text over title or resource (`q` parameter) |

The right pane shows the selected finding's severity, status, title, description, affected
resource, risk, remediation, JSON-formatted evidence, optional reference, and the same workflow
status dropdown used on the SSH page.

### 7.7 Audit History (`/history`)

Calls `getHistory(100, 0)`. The table shows checkbox, short audit ID, status, finding score, check
score, checks (`total (passed pass)`), completion time, and actions.

| Action | Behaviour |
| --- | --- |
| Compare selected | Enabled only when exactly two audits are checked; calls `compareHistory(selected[0], selected[1])`. Checking a third audit replaces the older of the two selections. |
| Refresh | Reloads history; keeps only selections that still exist. |
| Delete | Two-step: first click changes the row into `Confirm delete` and `Cancel`; only `Confirm delete` calls `deleteHistory(id)`. A successful delete clears the comparison and reloads. |

The comparison panel labels the left audit as the newer one and the right as the baseline, then
shows three metrics (`New findings`, `Persistent`, `Resolved`) and three lists containing
`severity · title` entries or `None`.

### 7.8 Reports (`/reports`)

Calls `getHistory(100, 0)` and keeps only scans whose `status === 'completed'`. A select lists the
completed audits as `<short id> · <time> · score <score>`, and three figures show finding score,
check score, and the total of `summary.counts`.

Four direct anchor links are generated from the selected scan ID — there is no in-app download
logic:

| Link | `href` | Hint |
| --- | --- | --- |
| JSON report | `/api/reports/:id/json` | Structured report data |
| CSV report | `/api/reports/:id/csv` | Findings spreadsheet |
| HTML report | `/api/reports/:id/html` | Human-readable report |
| PDF report | `/api/reports/:id/pdf` | Printable report |

When no completed audit exists, the page instructs the user to run an audit from the SSH or
Firewall page first. [12 — Report Generation](12_REPORT_GENERATION.md) explains how these files
are produced.

### 7.9 Settings (`/settings`)

Calls `getSettings()`, `getSystemInfo()`, and `getModules()` in parallel, then renders three
read-only sections: `Running configuration`, `Host context`, and `Registered modules`. The page
states that options must be changed in `.env` followed by an API restart.

| Row | Value shown |
| --- | --- |
| Bind host | `settings.bindHost`, with the note "Only loopback addresses are accepted." |
| API port | `settings.port` |
| Allowed browser origin | `settings.corsOrigin` |
| Enabled audit modules | `settings.auditModules.join(', ')` — by default `ssh, firewall, users, permissions` |
| Request limit per minute | `settings.rateLimitMax` |
| Command timeout | **`settings.scanTimeoutMs`** (see section 12) |
| File scan limit | `settings.maxScanFiles` or `Not reported` |
| Database | `settings.database` or `Not reported` |
| Host changes | `Disabled (read-only)` when `settings.readOnly` is truthy, otherwise `Unknown` |

### 7.10 Not found (`*`)

`NotFoundPage` is a small card with `404`, `Page not available`, a note that the screen is "not
part of Phase 5", and a link back to `/`.

---

## 8. Loading, errors, and state patterns

Every data page follows the same beginner-friendly pattern: a `useCallback` `load()` function, a
`useEffect` that calls it, `loading`/`error` state, and guarded rendering.

```mermaid
flowchart TD
    A["Page mounts"] --> B["useEffect calls load()"]
    B --> C["setLoading(true), setError(null)"]
    C --> D["await API function(s)"]
    D -->|"success"| E["setData(...)"]
    D -->|"Error"| F["setError(message)"]
    E --> G["setLoading(false)"]
    F --> G
    G --> H{"data present?"}
    H -->|"yes"| I["Render real results"]
    H -->|"no"| J["Show empty or error notice"]
```

| Page | Loading text | Refresh control |
| --- | --- | --- |
| Overview | `Loading host posture…` | Yes |
| SSH | `Loading the SSH audit…` | Runs a new audit instead of a plain refresh |
| Firewall | `Loading the firewall audit…` | Runs a new audit instead of a plain refresh |
| Users & Privilege | `Loading the users audit…` | Runs a new audit instead of a plain refresh |
| File Permissions | `Loading the permissions audit…` | Runs a new audit instead of a plain refresh |
| Findings | `Loading…` in the count line | Yes |
| History | `Loading…` in the count line | Yes |
| Reports | `Loading completed audits…` | Yes |
| Settings | `Loading configuration…` | Yes |

Errors are rendered as `role="alert"` paragraphs with a red border, using the message from the
API interceptor. Mutations (status updates, audit runs, deletes) use a `working`/`running` flag to
disable buttons while the request is in flight.

---

## 9. Styling and charts

`frontend/src/index.css` starts with `@import "tailwindcss";` and sets a dark background
(`#071018`), light text (`#e7eef6`), and system font stacks. Tailwind utility classes are used
directly in JSX; there is no separate component stylesheet.

The layout is responsive: the sidebar becomes a top bar below the `md` breakpoint, metric grids
move from one column to two or four as width grows, and tables are wrapped in `overflow-x-auto`
containers with `min-w-*` widths so columns stay readable on small screens.

Recharts is mocked in `frontend/src/test/overviewPage.test.jsx` with simple `<div>` replacements,
because SVG measurement is not available in jsdom. The real components use:

| Chart | Library pieces | Data |
| --- | --- | --- |
| `ScoreGauge` | `RadialBarChart`, `PolarAngleAxis`, `RadialBar` | One value on a 0–100 domain |
| `SeverityChart` | `BarChart`, `CartesianGrid`, `XAxis`, `YAxis`, `Tooltip`, `Bar`, `Cell` | Five severity counts from `data.severity` |

`frontend/src/test/setup.js` installs two test-only polyfills because those browser APIs are
absent in jsdom: a no-op `ResizeObserver` class and a `matchMedia()` stub returning
`matches: false`. It also calls `cleanup()` after each test.

---

## 10. Production build output

`npm run build` runs `vite build` in the `frontend` workspace. The captured local run in
`report/evidence/npm-build.txt` produced the following chunks (hashes and sizes change with
dependency versions; these are the recorded values, not a claim about your host):

| Chunk | Size (gzip) | Purpose |
| --- | --- | --- |
| `index-*.js` | 276.30 kB (87.67 kB) | React runtime, shell, and routing |
| `OverviewPage-*.js` | 464.97 kB (133.78 kB) | Overview plus its Recharts dependency |
| `api-*.js` | 61.23 kB (23.00 kB) | Axios and the API client |
| `SshPage-*.js` | 10.51 kB (3.23 kB) | SSH page |
| `FirewallPage-*.js` | 10.26 kB (3.22 kB) | Firewall page |
| `PermissionsPage-*.js` | 9.50 kB (3.01 kB) | File Permissions page |
| `UsersPage-*.js` | 9.47 kB (3.02 kB) | Users & Privilege page |
| `HistoryPage-*.js` | 7.95 kB (2.64 kB) | History page |
| `FindingsPage-*.js` | 7.03 kB (2.35 kB) | Findings page |
| `ReportsPage-*.js` | 5.55 kB (2.11 kB) | Reports page |
| `SettingsPage-*.js` | 4.66 kB (1.73 kB) | Settings page |
| `CheckStatusBadge-*.js` | 0.72 kB (0.42 kB) | Shared check status badge |
| `NotFoundPage-*.js` | 0.69 kB (0.42 kB) | 404 page |
| `SeverityBadge-*.js` | 0.54 kB (0.33 kB) | Shared severity badge |
| `format-*.js` | 0.19 kB (0.17 kB) | Date/number/ID display helpers |
| `index-*.css` | 24.36 kB (5.58 kB) | Tailwind CSS output |

The captured run transformed 2304 modules and completed in 2.78 s with the largest chunk below
Vite's default 500 kB warning threshold. The generated `frontend/dist/index.html` is what
`npm start` serves from Express.

---

## 11. Screenshot placement instructions

**There are no image files in this repository** (no `.png`, `.jpg`, `.jpeg`, `.gif`, or `.webp`
files outside dependencies), so this guide deliberately contains **no embedded images** and no
broken image links. The tables below are placement slots for a future contributor.

### 11.1 Where to put new images

1. Create a new directory `docs/PROJECT_DOCUMENTATION/assets/` when the first screenshot is added.
2. Save each image there with a lowercase, hyphenated name beginning with `11-` so it is clearly
   tied to this document.
3. Reference it from this file with a **relative** Markdown link such as
   `![Overview dashboard — illustrative example host]` followed by the path
   `assets/11-overview.png` in parentheses.
4. Add a caption line directly below: `Illustrative screenshot — example host, not live evidence.`
5. Keep HTTP 200 and API screenshots textual where possible; if a screenshot contains a hostname,
   username, IP address, or finding from a real machine, treat it as illustrative and redact
   sensitive values before saving.
6. Do not add images to `frontend/src` or to the repository root; they are documentation assets,
   not application assets.

### 11.2 Suggested capture procedure

1. Start the app with `./run.sh` or `npm run dev` (see
   [14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md)).
2. Open <http://127.0.0.1:5173> in a browser at roughly 1440 px width so the sidebar and the
   two-column layouts are visible.
3. Use the browser's full-page screenshot command (for example, developer tools → Capture full
   size screenshot) so tables and detail panes are not cut off.
4. For pages that need data, run a read-only audit first so evidence is present; otherwise capture
   the honest empty state and label it as such.
5. Save with the exact filename from the table below and add the Markdown reference at the
   matching section of this document.

### 11.3 Placement slots

| Section | Suggested filename | What to capture | Suggested caption |
| --- | --- | --- | --- |
| 4 — shell | `11-app-shell.png` | Sidebar with nine links and the read-only notice | Illustrative screenshot — navigation shell |
| 7.1 — Overview | `11-overview.png` | Gauge, all ten stat cards, module cards, and severity chart | Illustrative screenshot — overview with example audit data |
| 7.2 — SSH | `11-ssh-checks.png` | Filter row, check list, and evidence detail pane | Illustrative screenshot — SSH check evidence |
| 7.3 — Firewall | `11-firewall-listeners.png` | Listening socket inventory table | Illustrative screenshot — listener inventory |
| 7.4 — Users | `11-users-checks.png` | User check list, evidence, and stored findings | Illustrative screenshot — account check evidence |
| 7.5 — Permissions | `11-permissions-checks.png` | Permission check list and evidence detail | Illustrative screenshot — metadata-only check evidence |
| 7.6 — Findings | `11-findings.png` | Filters, results list, and JSON evidence | Illustrative screenshot — findings workspace |
| 7.7 — History | `11-history-compare.png` | Two selected audits and the comparison panel | Illustrative screenshot — audit comparison |
| 7.8 — Reports | `11-reports.png` | Completed-audit selector and four download links | Illustrative screenshot — report links |
| 7.9 — Settings | `11-settings.png` | Read-only configuration and host context | Illustrative screenshot — read-only settings |

Until an image is actually present, leave these as plain table rows. Do not insert an
empty image link pointing at a file that does not exist.

---

## 12. Verified details and known inconsistencies

These are observations from the source, recorded so readers are not surprised.

| Observation | Exact detail | Effect |
| --- | --- | --- |
| Dormant navigation branch | `AppShell.jsx` handles `item.upcoming`, but no `NAV` item sets `upcoming`. | No disabled sidebar item is visible today. |
| Unreachable fallback text | `ModuleCard.jsx` renders `Available in Phase 3` only when `href` is missing; Overview passes `/ssh` and `/firewall` for both current modules. | The fallback string exists in source but is not shown in the running UI. |
| Unused API helpers | `listScans()` and `runScan()` are exported but never imported by a page. | The UI uses `getHistory()` and the four module-specific run helpers (`runSshAudit`, `runFirewallAudit`, `runUsersAudit`, `runPermissionsAudit`) instead. |
| Settings label mismatch | The `Command timeout` row displays `settings.scanTimeoutMs`, while the API also returns `settings.commandTimeoutMs`. | With default configuration the row shows **20000 ms** (scan budget) rather than **8000 ms** (per-command timeout). The underlying API and `.env` options are both correct. |
| Mixed module labels | SSH still reads `Module 1 of 2` and Firewall `Module 2 of 2`, while Users reads `Module 3 of 4` and Permissions `Module 4 of 4`. Overview, Findings, History, and Settings use `Phase 1`/`Phase 4`; Reports and NotFound use `Phase 5`. | These are cosmetic header labels only. All nine workspace routes are enabled and working; the stale `of 2` labels do not mean those modules were removed. |
| Two INFO spellings | `SeverityBadge` styles `INFO` and `INFORMATIONAL` identically; `SeverityChart` plots `INFORMATIONAL`; SSH check detail hides the badge for `INFO`. | Both spellings are handled deliberately; they are not a missing severity. |
| Test-only polyfills | `ResizeObserver` and `matchMedia` are stubbed in `frontend/src/test/setup.js`. | They exist so chart components and browser APIs do not break under jsdom. |

---

## 13. Related documents

- [Documentation index](INDEX.md) — full reading order and document map.
- [04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md) — Linux terms used by the dashboard.
- [05 — SSH Security Auditor](05_SSH_AUDITOR.md) — meaning of every SSH check shown on `/ssh`.
- [20 — User & Privilege Auditor](20_USER_AUDITOR.md) — meaning of every check shown on `/users`.
- [21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md) — meaning of every check shown on `/permissions`.
- [14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md) — install, configure, and start the app.
- [15 — Testing and Verification](15_TESTING_AND_VERIFICATION.md) — the nine frontend tests and how to run them.
- [16 — Troubleshooting](16_TROUBLESHOOTING.md) — proxy, CORS, `EADDRINUSE`, and other UI failures.
- [Main README](../../README.md) — quick start and API endpoint list.
