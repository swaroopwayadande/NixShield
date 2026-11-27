# 19 — End-to-End Execution: From Click to Rendered Result

| Section | Topic |
| --- | --- |
| 1 | What this document traces |
| 2 | The 15 stages at a glance |
| 3 | SSH sequence diagram |
| 4 | SSH stage-by-stage explanation |
| 5 | Firewall sequence diagram |
| 6 | Firewall stage-by-stage explanation |
| 7 | Users and Permissions: the same path, different evidence |
| 8 | Where things can stop early |
| 9 | Terms used in this document |
| 10 | Source files that back the trace |

This document follows one action all the way through NixShield: you click **Run read-only audit**
and results appear on the screen. It does this twice — once for the SSH page and once for the
Firewall page — with a separate **Mermaid sequence diagram** for each. A sequence diagram draws
time going downwards and shows which part of the system talks to which other part.

Every claim below was checked against the source files listed in section 10. Illustrative examples
are labelled **Illustrative example**; the diagrams describe real code paths, not invented ones.

> **Key fact up front:** all four run buttons call the same backend orchestration function. The
> endpoints `/api/audit/run/ssh`, `/api/audit/run/firewall`, `/api/audit/run/users`, and
> `/api/audit/run/permissions` each run **all four enabled modules**
> (`ssh,firewall,users,permissions`) and then return the requested module's view (plus the full scan
> under `run`). The code path is identical in shape for every page; only the evidence collectors and
> check engines differ.

---

## 1. What this document traces

| Stage | Plain-English name | SSH page | Firewall page |
| --- | --- | --- | --- |
| 1 | User interaction | Click on SSH Security | Click on Firewall Security |
| 2 | React event handler | `onRun()` in `SshPage.jsx` | `onRun()` in `FirewallPage.jsx` |
| 3 | API request | `POST /api/audit/run/ssh` | `POST /api/audit/run/firewall` |
| 4 | Express route | `router.post` + Zod validation | Same route layer |
| 5 | Controller | `runModuleAudit('ssh')` | `runModuleAudit('firewall')` |
| 6 | Audit engine / orchestration | `scans.runScan()` | `scans.runScan()` |
| 7 | Linux command execution | `sshd -T`, `sshd -t`, `systemctl is-active` | `ufw`, `nft`, `iptables`, `ip6tables`, `ss` |
| 8 | Output collection | stdout, stderr, availability, file metadata | Five command snapshots |
| 9 | Parsing | effective settings, includes, Match blocks | UFW/nft/iptables/socket parsing |
| 10 | Security evaluation | 14 checks in `sshChecks.js` | 8 checks in `firewallChecks.js` |
| 11 | Finding creation | scrub, fingerprint, dedupe, carry status | Same finding utilities |
| 12 | Database persistence | `scans`, `findings`, `checks` tables | Same tables |
| 13 | API response | 201 envelope with `data` | 201 envelope with `data` |
| 14 | Frontend state update | `setData`, selected check and finding | `setData`, selected check |
| 15 | Dashboard rendering | check detail, evidence, findings | check detail, listener table |

**React** is the JavaScript library that builds the web page from small reusable **components**.
**Express** is the Node.js web server framework that receives HTTP requests. **SQLite** is a
database that stores data in a single local file. **Zod** is a library that validates the shape of
request data. All of these terms are defined in the [GLOSSARY](GLOSSARY.md).

---

## 2. The 15 stages at a glance

```mermaid
flowchart LR
    A[1 You click] --> B[2 React handler]
    B --> C[3 Axios request]
    C --> D[4 Express route and Zod]
    D --> E[5 Controller]
    E --> F[6 Scan orchestration]
    F --> G[7 Linux commands]
    G --> H[8 Collect output]
    H --> I[9 Parse text]
    I --> J[10 Evaluate checks]
    J --> K[11 Create findings]
    K --> L[12 Save to SQLite]
    L --> M[13 JSON response]
    M --> N[14 React state update]
    N --> O[15 Dashboard renders]
```

Stages 1–6 and 12–15 are shared by all four modules. Stages 7–11 are where the evidence
collectors diverge. The Users and Permissions pages use exactly the same stage sequence; their
differences are summarised in [section 7](#7-users-and-permissions-the-same-path-different-evidence).

---

## 3. SSH sequence diagram

```mermaid
sequenceDiagram
    participant You as You in browser
    participant React as SshPage React state
    participant Api as Axios client
    participant Express as Express router and middleware
    participant Ctrl as API controller
    participant Scan as Scan service
    participant Run as Scanner and fixed path runner
    participant Check as SSH check engine
    participant Find as Finding utilities
    participant Db as SQLite database

    You->>React: Stage 1 Click Run read-only audit
    React->>React: Stage 2 onRun sets running true and clears error
    React->>Api: Stage 3 runSshAudit posts empty JSON body
    Api->>Express: Stage 4 HTTP POST to /api/audit/run/ssh
    Note over Express: In dev Vite proxies /api to 127.0.0.1 port 4780
    Express->>Ctrl: Stage 5 Zod validates then runModuleAudit ssh
    Ctrl->>Scan: Stage 6 runScan checks lock and enabled modules
    Scan->>Db: Insert scan row with status running
    Scan->>Run: Stage 7 execFile sshd -T sshd -t systemctl is-active
    Run-->>Scan: Stage 8 stdout stderr availability code and file stats
    Scan->>Check: Stage 9 parse effective config includes and defaults
    Check->>Check: Stage 10 evaluate 14 checks with stable IDs
    Check-->>Scan: checks observations limitations meta
    Scan->>Find: Stage 11 scrub secrets fingerprint dedupe carry status
    Find-->>Scan: normalized findings
    Scan->>Db: Stage 12 insert findings and checks mark scan completed
    Scan-->>Ctrl: scan object with summary and comparison
    Ctrl-->>Express: Stage 13 sendSuccess with HTTP 201
    Express-->>Api: JSON success true data
    Api-->>React: response.data.data returned to onRun
    React->>Api: Follow up GET /api/audit/ssh through load
    Api-->>React: Stage 14 setData selected check selected finding running false
    React-->>You: Stage 15 metrics filters check detail evidence and findings panel
```

The follow-up `GET` in stage 14 is real: `onRun()` awaits `runSshAudit()` and then calls `load()`,
and `load()` calls `getSshAudit()`. The run endpoint returns data too, but the page deliberately
re-reads the latest stored audit afterwards so that what you see always comes from the database.

---

## 4. SSH stage-by-stage explanation

### Stage 1 — User interaction

You open the SSH Security page and click the button labelled **Run read-only audit**. It is a real
HTML button, not a link. While work is in progress its label changes to "Auditing…" and it is
disabled so you cannot start two audits at once from the same page.

### Stage 2 — React event handler

The button's `onClick` calls `onRun()`. That function sets the `running` state to `true`, clears
any previous `error`, and then performs two awaited calls. **State** means a value React remembers
between renders; changing it tells React to redraw the page. Nothing has contacted the server yet.

### Stage 3 — API request

`runSshAudit()` lives in `frontend/src/services/api.js`. It uses **Axios**, a browser library for
HTTP requests, to send `POST /api/audit/run/ssh` with an empty JSON body `{}`. The Axios client
has `baseURL: '/api'`, so the full path is built from that prefix. **POST** is the HTTP method used
to submit a request that starts work.

In development the frontend runs on port `5173` and Vite **proxies** (forwards) `/api` requests to
the backend on port `4780`. In production-style mode, Express serves both the page and the API on
`4780`, so no proxy is needed.

### Stage 4 — Express route

The backend's router matches `POST /api/audit/run/ssh` to a handler. Before the controller runs,
the `validate(noInputSchema)` middleware checks the request: body, params, and query must all be
empty objects. **Middleware** is a function that runs before the main handler. **Zod** performs the
check; an unexpected key produces HTTP `400` with code `VALIDATION`.

Other middleware has already run at the application level: Helmet security headers, the 32 KiB
body limit, the CORS origin check, the localhost guard, request logging, and the rate limiter.

### Stage 5 — Controller

`runModuleAudit('ssh')` in `backend/src/controllers/apiController.js` looks up the module
definition, confirms SSH is enabled, calls `scans.runScan()`, and then calls
`scans.getModuleAudit('ssh')`. A **controller** translates an HTTP request into application work
and shapes the response.

### Stage 6 — Audit engine / orchestration

`backend/src/services/scanService.js` is the conductor. It refuses a second concurrent scan with
HTTP `409` (`SCAN_IN_PROGRESS`), creates a `randomUUID()` scan id, records host facts, and inserts a
`scans` row with status `running`. It then runs each enabled module (SSH, firewall, users, and
permissions) and gathers findings, checks, observations, and limitations. A **service** is a layer that coordinates work
between controllers, scanners, and the database.

### Stage 7 — Linux command execution

The SSH scanner (`backend/src/scanners/ssh.js`) asks the fixed-path runner in
`backend/src/utils/command.js` to execute:

| Command | Purpose |
| --- | --- |
| `sshd -T` | Print the effective configuration after defaults and includes |
| `sshd -t` | Validate configuration syntax |
| `systemctl is-active ssh` then `sshd` | Discover the service state |

**`execFile`** is Node's "run this one program with these exact arguments" function. The runner
accepts only an **allow-list** of program names, resolves each to one of a few fixed absolute
paths, checks every argument against a safe pattern, and runs with `shell: false`. There is no
shell interpolation (no string pasted into a command line), so user input cannot become a command.
Each call has a timeout and an output cap.

### Stage 8 — Output collection

Each command returns an object such as `availability: 'ok' | 'missing' | 'permission_denied' |
'timeout' | 'truncated'`, plus `stdout`, `stderr`, and an exit `code`. The scanner also reads
`sshd_config`, follows safe `Include` paths, records file mode and owner, and notes `Match` blocks.
Missing tools and permission failures become limitations — never passes. **stdout** is normal
output; **stderr** is error output.

### Stage 9 — Parsing

**Parsing** means turning raw text into structured values. `parseSshdTestOutput()` turns `sshd -T`
lines into a keyword/value map. `loadSshdFiles()` parses the config file and includes, strips
comments, and records line numbers. `mergeSshSettings()` chooses the best source for each keyword:
first `sshd -T`, then the file value, then a documented OpenSSH default, and records where the
value came from.

### Stage 10 — Security evaluation

The pure check engine `evaluateSshChecks()` in `backend/src/modules/ssh/sshChecks.js` evaluates
14 checks with **stable IDs** (`SSH-001`–`SSH-014`). "Pure" means it only inspects the data it was
given; it never runs commands or touches the host. Each check result has a status, severity,
description, evidence string, impact, remediation, and reference. Separately,
`evaluateSsh()` in the scanner produces findings for risky settings and informational notes.

### Stage 11 — Finding creation

`finalizeFindings()` in `backend/src/utils/findings.js` prepares each finding: it runs
`scrubSecrets()` to redact password hashes and secrets in evidence, computes a SHA-256
**fingerprint** (a short fixed-length hash string) from module + title + affected resource,
assigns a UUID, and deduplicates by fingerprint. A prior workflow status of `acknowledged`,
`accepted`, or `false_positive` is carried forward; everything else starts as `open`.

### Stage 12 — Database persistence

Inside one database transaction, the service inserts the findings and the 14 checks, then updates
the `scans` row to `completed` with the finding score, a JSON summary, and a comparison with the
previous completed scan. SQLite uses **WAL** (write-ahead logging) mode and cascading deletes;
foreign keys link findings and checks to their scan.

### Stage 13 — API response

`sendSuccess()` wraps the payload as `{ success: true, data }` and returns HTTP `201` (Created).
The `data` contains `module`, `scan`, `checks`, `summary`, and `run`. Errors instead use
`{ success: false, error: { message, code, details } }` through the error-handling middleware.

### Stage 14 — Frontend state update

Axios returns `response.data.data` to `onRun()`. Then `onRun()` awaits `load()`, which calls
`getSshAudit()` (`GET /api/audit/ssh`) and stores the result with `setData(next)`. It also selects
a check — preferring the current one if still present, otherwise the first check needing
attention — and a finding. Finally `setRunning(false)` re-enables the button. An error banner is
shown if any call fails.

### Stage 15 — Dashboard rendering

React re-renders `SshPage`: four metric cards (host, last audit, checks, not assessed), filter
buttons such as "Needs attention", the check list with status badges and stable IDs, and a detail
panel containing description, **evidence** in a monospace block, impact, remediation, and a
reference link. The **Stored SSH findings** panel lists findings with a workflow-status dropdown.
The comparison line at the bottom reports new, persistent, and resolved counts from the scan's
comparison data.

---

## 5. Firewall sequence diagram

```mermaid
sequenceDiagram
    participant You as You in browser
    participant React as FirewallPage React state
    participant Api as Axios client
    participant Express as Express router and middleware
    participant Ctrl as API controller
    participant Scan as Scan service
    participant Run as Scanner and fixed path runner
    participant Check as Firewall check engine
    participant Find as Finding utilities
    participant Db as SQLite database

    You->>React: Stage 1 Click Run read-only audit
    React->>React: Stage 2 onRun sets running true and clears error
    React->>Api: Stage 3 runFirewallAudit posts empty JSON body
    Api->>Express: Stage 4 HTTP POST to /api/audit/run/firewall
    Note over Express: In dev Vite proxies /api to 127.0.0.1 port 4780
    Express->>Ctrl: Stage 5 Zod validates then runModuleAudit firewall
    Ctrl->>Scan: Stage 6 runScan checks lock and enabled modules
    Scan->>Db: Insert scan row with status running
    Scan->>Run: Stage 7 execFile ufw nft iptables ip6tables ss
    Run-->>Scan: Stage 8 five snapshots plus socket text
    Scan->>Check: Stage 9 parse UFW nftables iptables and listeners
    Check->>Check: Stage 10 evaluate 8 checks with stable IDs
    Check-->>Scan: checks findings limitations listeners
    Scan->>Find: Stage 11 scrub secrets fingerprint dedupe carry status
    Find-->>Scan: normalized findings
    Scan->>Db: Stage 12 insert findings and checks mark scan completed
    Scan-->>Ctrl: scan object with summary and comparison
    Ctrl-->>Express: Stage 13 sendSuccess with HTTP 201
    Express-->>Api: JSON success true data
    Api-->>React: response.data.data returned to onRun
    React->>Api: Follow up GET /api/audit/firewall through load
    Api-->>React: Stage 14 setData selected check running false
    React-->>You: Stage 15 metrics check detail listener table and findings
```

The firewall page follows up with `GET /api/audit/firewall`. Its listener table reads from
`data.scan.summary.modules.firewall.listeners` — the parsed output of `ss -tulpen` stored with the
scan summary.

---

## 6. Firewall stage-by-stage explanation

### Stage 1 — User interaction

On **Firewall Security**, the button looks the same as on the SSH page (a shield/flame icon and the
text "Run read-only audit"). Clicking it starts the flow. The page itself does not change any
firewall rule.

### Stage 2 — React event handler

`FirewallPage.onRun()` sets `running` to `true`, clears `error`, awaits `runFirewallAudit()`, then
awaits `load()`. The `finally` block always sets `running` back to `false`, even if a call fails.

### Stage 3 — API request

`runFirewallAudit()` in `frontend/src/services/api.js` posts an empty body to
`POST /api/audit/run/firewall`. The Axios timeout is 60 seconds; the backend's own command timeout
is 8 seconds per command by default.

### Stage 4 — Express route

The router matches the path to `runModuleAudit('firewall')` after `validate(noInputSchema)`. The
same CORS, localhost, Helmet, rate-limit, and body-limit middleware applies. A request from an
unexpected browser **origin** gets HTTP `403`; a request from a non-loopback IP also gets `403`.

### Stage 5 — Controller

The controller confirms that `firewall` is in the enabled module list, calls `scans.runScan()`, and
then fetches the latest completed scan that contains firewall checks via
`scans.getModuleAudit('firewall')`.

### Stage 6 — Audit engine / orchestration

The same service as for SSH: lock check, `running` row, module execution, findings and checks
gathered, summary and comparison prepared. The important difference is which scanner is invoked
in the next stages.

### Stage 7 — Linux command execution

`backend/src/scanners/firewall.js` runs five commands **in parallel** using `Promise.all`:

| Command | Purpose |
| --- | --- |
| `ufw status verbose` | UFW status, defaults, rules |
| `nft list ruleset` | nftables chains, hooks, policies, accepts |
| `iptables -S` | IPv4 policies and rules |
| `ip6tables -S` | IPv6 policies and rules |
| `ss -tulpen` | Listening TCP/UDP sockets and process names |

They go through the very same fixed-path `execFile` runner as SSH, so the same safety guarantees
apply: allow-listed programs, fixed argument arrays, timeouts, and output caps.

### Stage 8 — Output collection

`commandText()` builds a snapshot for each command with `availability`, `text`, and `stdout`.
Missing tools, permission denials, timeouts, and truncated output are recorded explicitly and
turned into limitations. The scanner also collects the raw `ss` output for later parsing.

### Stage 9 — Parsing

`parseUfwStatus()` extracts status, default incoming/outgoing/routed policy, and rules.
`parseNftRuleset()` extracts chains, hooks, policies, and input exposures. `parseIptablesSave()`
extracts `-P` policies and `-A` rules, marking Docker rules separately. `parseSsListeners()`
extracts protocol, address, port, process name, and whether the address is wildcard or loopback.
The result is a `parsed` object plus a `listeners` array.

### Stage 10 — Security evaluation

The pure engine `evaluateFirewallChecks()` in
`backend/src/modules/firewall/firewallChecks.js` evaluates 8 checks (`FW-001`–`FW-008`). It first
selects the implementation actually enforcing policy — active UFW, otherwise a non-accepting
nftables input hook, otherwise non-accepting iptables policy. Inactive UFW alone is not treated as
a host firewall. The scanner's `evaluateFirewall()` function also creates findings for specific
exposures, such as an ACCEPT input policy or an unrestricted accept on a sensitive port.

### Stage 11 — Finding creation

The same `finalizeFindings()` utilities apply: secret redaction, deterministic fingerprint,
UUID, deduplication, and carried workflow status. Firewall findings include informational notes
such as which implementation was selected, plus risk-rated exposure findings.

### Stage 12 — Database persistence

Identical mechanics to SSH: one transaction inserts findings and the 8 checks, then the scan is
marked `completed` with scores and comparison. The listener inventory is stored inside the
module summary JSON so the page can show it later.

### Stage 13 — API response

HTTP `201` with `{ success: true, data }` containing `module`, `scan`, `checks`, `summary`, and
`run`. Reports are the exception to the envelope rule, but this is not a report endpoint.

### Stage 14 — Frontend state update

`runFirewallAudit()` resolves, `load()` calls `getFirewallAudit()`, and `setData(next)` stores the
result. A selected check is chosen from the returned checks, preferring a `FAIL`, `WARNING`, or
`ERROR` check. The `running` flag is cleared in `finally`.

### Stage 15 — Dashboard rendering

React renders four metric cards, filter buttons, the check list, the selected check's detail panel
with evidence/impact/remediation, the **Listening socket inventory** table (protocol, address,
port, scope, process), and the stored firewall findings list. Unlike the SSH page, the firewall
page's findings are read-only here; workflow changes are made on the Findings page.

---

## 7. Users and Permissions: the same path, different evidence

The two newer pages follow the identical 15 stages; only stages 7–10 change. Their headers read
`Module 3 of 4` and `Module 4 of 4` (the SSH and Firewall headers still use the older `of 2`
wording — a cosmetic label only).

| Page | Run endpoint | Follow-up GET | Evidence at stages 7–9 | Stage 10 engine |
| --- | --- | --- | --- | --- |
| Users & Privilege (`/users`) | `POST /api/audit/run/users` | `GET /api/audit/users` | Reads `/etc/passwd`, `/etc/group`, `/etc/shadow` (state and aging only), and sudoers files via `lstat`; no external command | `evaluateUserChecks()` — 12 `USR-*` checks |
| File Permissions (`/permissions`) | `POST /api/audit/run/permissions` | `GET /api/audit/permissions` | Reads metadata with `lstat`/`readdir`, bounded file walk, tmp-dir sticky bits, and `dpkg-query -S` only for unexpected privileged binaries | `evaluatePermissionChecks()` — 10 `PERM-*` checks |

Both pages use the same check filters, evidence detail pane, stored findings list, and workflow
status control as the SSH page. Changing a finding's status calls
`PATCH /api/findings/:id/status` and re-scores the scan; it never changes the host.

Privacy differences worth remembering: the user engine never prints password hashes and its
sudoers parser keeps only normalized NOPASSWD rules; the permission engine reads no file contents
and never follows a symlink. Full details are in
[20 — User & Privilege Auditor](20_USER_AUDITOR.md) and
[21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md).

---

## 8. Where things can stop early

| Condition | Stage | Result |
| --- | --- | --- |
| Unknown or unexpected request fields | 4 | HTTP `400`, code `VALIDATION` |
| Origin not in the allow-list | Application middleware | HTTP `403`, code `CORS` |
| Request from a non-loopback address | Application middleware | HTTP `403`, code `LOCALHOST_ONLY`, body has `error` but no `success` field |
| Another scan already running | 6 | HTTP `409`, code `SCAN_IN_PROGRESS` |
| Module disabled | 5 | HTTP `404`, code `MODULE_DISABLED` |
| Command missing or permission denied | 7–8 | `SKIPPED`, `NOT_APPLICABLE`, or `ERROR` check result — not a fabricated pass |
| Unknown audit id on history/report routes | 5 / 13 | HTTP `404`, code `NOT_FOUND` |

> **Precision note:** the CORS rejection body includes `success: false`; the loopback rejection
> body contains only an `error` object (no `success` key). Normal JSON replies always use
> `{ success: true, data }`. Report downloads return raw report content instead of the envelope.

---

## 9. Terms used in this document

| Term | Short meaning here |
| --- | --- |
| Browser | Program that displays the dashboard and sends your clicks as HTTP requests |
| Component | Reusable piece of React user interface |
| State | A value React remembers that triggers a redraw when changed |
| HTTP method | Verb such as GET (read) or POST (start work) |
| Endpoint | A URL that the backend exposes, such as `/api/audit/run/ssh` |
| Envelope | Consistent JSON wrapper `{ success: true, data }` |
| Middleware | Code that runs before the main request handler |
| Controller | Function that maps a request to application work |
| Service | Layer that orchestrates scanners, findings, and persistence |
| Scanner | Module that collects real host evidence |
| Pure check engine | Function that evaluates supplied data without side effects |
| `execFile` | Node function that runs a named program with an argument array |
| Allow-list | Explicit list of programs that may be executed |
| Fingerprint | Short SHA-256 hash used to identify the same finding across scans |
| WAL | SQLite write-ahead logging mode |
| `201` | HTTP status meaning "created" — used by the run endpoints |

The full definitions are in the [GLOSSARY](GLOSSARY.md).

---

## 10. Source files that back the trace

| File | Role in this document |
| --- | --- |
| `frontend/src/pages/SshPage.jsx` | Stages 1, 2, 14, 15 for SSH |
| `frontend/src/pages/FirewallPage.jsx` | Stages 1, 2, 14, 15 for firewall |
| `frontend/src/pages/UsersPage.jsx` | Stages 1, 2, 14, 15 for users (section 7) |
| `frontend/src/pages/PermissionsPage.jsx` | Stages 1, 2, 14, 15 for permissions (section 7) |
| `frontend/src/services/api.js` | Stage 3 and the follow-up GET |
| `frontend/src/App.jsx` | Route-level page loading |
| `backend/src/app.js` | Middleware chain, CORS, Helmet, rate limit, static files |
| `backend/src/routes/api.js` | Stage 4 route table (27 routes) |
| `backend/src/routes/schemas.js` | Zod schemas used by validation |
| `backend/src/middleware/validate.js` | Zod validation middleware |
| `backend/src/controllers/apiController.js` | Stages 5 and 13 |
| `backend/src/services/scanService.js` | Stages 6, 11, 12 |
| `backend/src/scanners/ssh.js` | SSH stages 7–10 |
| `backend/src/scanners/firewall.js` | Firewall stages 7–10 |
| `backend/src/scanners/users.js` | Users stages 7–10 (section 7) |
| `backend/src/scanners/permissions.js` | Permissions stages 7–10 (section 7) |
| `backend/src/utils/command.js` | Fixed-path `execFile` runner |
| `backend/src/modules/ssh/sshChecks.js` | 14 SSH check definitions |
| `backend/src/modules/firewall/firewallChecks.js` | 8 firewall check definitions |
| `backend/src/modules/users/userChecks.js` | 12 user check definitions |
| `backend/src/modules/permissions/permissionChecks.js` | 10 permission check definitions |
| `backend/src/utils/findings.js` | Stage 11 secret redaction and fingerprints |
| `backend/src/utils/scoring.js` | Finding score weights and deduplication |
| `backend/src/utils/checks.js` | Check score weights and status summary |
| `backend/src/database/db.js` | Stage 12 schema and row mapping |
| `backend/src/utils/response.js` | Stage 13 envelope helper |

For architecture context see [02 — System Architecture](02_SYSTEM_ARCHITECTURE.md); for the API
reference see [09 — Backend and API](09_BACKEND_AND_API.md); for the full beginner walkthrough see
[18 — Beginner Guide](18_BEGINNER_GUIDE.md).
