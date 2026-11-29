# Contributing to NixShield

| Section | Topic |
| --- | --- |
| 1 | First principles: read-only by construction |
| 2 | Understand the codebase |
| 3 | Set up a development environment |
| 4 | Run the tests |
| 5 | Add a new SSH check |
| 6 | Add a new firewall check |
| 7 | Modify the frontend |
| 8 | Coding conventions |
| 9 | Submit contributions |
| 10 | Related documents |

This guide explains how to make safe, source-consistent changes to NixShield. It is written for
developers who have read the [18 — Beginner Guide](18_BEGINNER_GUIDE.md) and the
[19 — End-to-End Execution](19_END_TO_END_EXECUTION.md) trace, or who are comfortable exploring
the source directly. Terms are defined in the [GLOSSARY](GLOSSARY.md).

---

## 1. First principles: read-only by construction

Before changing anything, internalise the project's core rule: **NixShield never modifies the
host it inspects**.

| Rule | Why it matters |
| --- | --- |
| Only allow-listed executables may run, by fixed absolute path | Prevents arbitrary command execution |
| Arguments are passed as arrays, with `shell: false` | Prevents shell interpolation of user-controlled text |
| Every command has a timeout and output cap | A broken tool cannot hang or exhaust the auditor |
| Missing tools, permission errors, and timeouts become `ERROR`, `SKIPPED`, or `NOT_APPLICABLE` | Never convert unreadable evidence into a pass |
| Check engines are pure functions | Evaluation logic stays testable and separate from command execution |
| Evidence is redacted before storage | Password hashes, private keys, and secrets are not persisted |
| There is no remediation code path | Auditing a production host cannot cause an outage |

If a proposed feature needs to change SSH config, service state, firewall rules, or permissions,
it does not belong in NixShield.

---

## 2. Understand the codebase

### Repository layout

NixShield is an npm **workspace** root with two packages: `backend` and `frontend`. Both use
JavaScript ES modules (`"type": "module"`).

| Layer | Directory | Responsibility |
| --- | --- | --- |
| Routes | `backend/src/routes/` | 27 Express routes and strict Zod schemas |
| Middleware | `backend/src/middleware/` | Validation, errors, request logging, localhost guard |
| Controllers | `backend/src/controllers/` | HTTP mapping, envelope responses, overview aggregate |
| Services | `backend/src/services/` | Scan orchestration, system facts, report rendering |
| Scanners | `backend/src/scanners/` | Read-only host inspection and text parsing |
| Check engines | `backend/src/modules/` | Pure SSH, firewall, user/privilege, and file-permission check definitions |
| Utils | `backend/src/utils/` | Command runner, scoring, redaction, path checks, responses |
| Database | `backend/src/database/` | SQLite schema, WAL mode, row mapping |
| Tests | `backend/tests/` | 12 files, 90 passing tests |
| Pages | `frontend/src/pages/` | Overview, SSH, Firewall, Users & Privilege, File Permissions, Findings, History, Reports, Settings |
| Components | `frontend/src/components/` | Gauges, charts, cards, badges |
| API client | `frontend/src/services/api.js` | Axios client and envelope handling |
| Tests | `frontend/src/test/` | 9 files, 9 passing tests |

### Read the data flow first

```mermaid
flowchart LR
    B[Browser click] --> AC[Axios API client]
    AC --> R[Express route + Zod]
    R --> C[Controller]
    C --> S[Scan service]
    S --> SC[Scanner]
    SC --> X[Fixed path execFile]
    X --> SC
    SC --> E[Pure check engine]
    E --> F[Finding utilities]
    F --> D[(SQLite)]
    D --> C
    C --> B
```

The key separation to preserve:

- **Scanners** run commands and parse output. They know about Linux.
- **Check engines** receive structured evidence and return verdicts. They know nothing about Linux commands.
- **Finding utilities** redact, fingerprint, deduplicate, and assign workflow status.

See [02 — System Architecture](02_SYSTEM_ARCHITECTURE.md) and
[03 — Project Structure](03_PROJECT_STRUCTURE.md) for deeper orientation.

---

## 3. Set up a development environment

### Requirements

- Linux (tested on Parrot Security OS; also works on Kali Linux and Ubuntu)
- Node.js 20+
- npm
- Read access to `/etc/ssh`, firewall policy, and `ss` output for full results
- Optional: `openssh-server`, `ufw`, `iptables`, `nftables`, `iproute2`

### Steps

```bash
cd ~/NixShield
npm install
npm run dev
```

`npm run dev` uses `scripts/dev.js` to start two child processes:

| Workspace | Development command | Behaviour |
| --- | --- | --- |
| backend | `node --watch src/server.js` | Restarts the API when source files change |
| frontend | `vite` | Serves the dashboard with hot reload |

Dashboard: <http://127.0.0.1:5173> · API: <http://127.0.0.1:4780>. Vite proxies `/api` to the
backend during development.

Alternatives:

| Command | Use |
| --- | --- |
| `./run.sh` | Start everything once, wait for readiness, stop with Ctrl+C |
| `npm run build` | Verify the production frontend build |
| `npm start` | Serve built frontend and API together on port 4780 |
| `npm run scan` | Exercise the scan pipeline from the terminal |

Copy `.env.example` to `.env` if you need to change settings. `HOST` must remain a loopback value
(`127.0.0.1`, `localhost`, or `::1`); the config loader refuses anything else at startup. Keep
`AUDIT_MODULES=ssh,firewall` unless you are deliberately enabling a disabled engine. See
[14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md).

---

## 4. Run the tests

```bash
npm test          # backend + frontend
```

Equivalent per-package commands:

```bash
npm run test -w backend
npm run test -w frontend
```

Current verified results:

| Suite | Files | Tests |
| --- | --- | --- |
| Backend | 12 | 90 passed |
| Frontend | 7 | 7 passed |
| Production build | — | passes |

Tests use fixtures; production audits always inspect the real host. Add or update tests whenever
you change evaluation logic, parsing, or page rendering. See
[15 — Testing and Verification](15_TESTING_AND_VERIFICATION.md).

---

## 5. Add a new SSH check

All 14 SSH checks live in `backend/src/modules/ssh/sshChecks.js`, produced by
`evaluateSshChecks({ settings, effective, fileValues, service, files, validation, sshdPath, configPath })`.
Each result is built with the local `result()` helper, which supplies `module: 'SSH'`, the
OpenSSH reference URL, a default severity of `INFO`, and a stringified `evidence` field.

```mermaid
flowchart TD
    A[Propose new check with a new stable ID] --> B{Does it need a new keyword or command}
    B -- No existing evidence --> C[Edit sshChecks.js to add the check]
    B -- New keyword --> D[Add keyword to KEYS and DEFAULTS in scanners/ssh.js]
    D --> C
    B -- New command --> E[Add fixed path to ALLOWED in utils/command.js and call via run in scanner]
    E --> C
    C --> F[Add unit tests in backend/tests/sshChecks.test.js]
    F --> G[Add scanner tests in backend/tests/ssh.test.js if parsing changed]
    G --> H[Update docs 05 and 07 and 08]
    H --> I[npm test and npm run build]
```

### Procedure

1. **Choose a stable ID.** The existing series is `SSH-001`–`SSH-014`. A new check must have a
   new ID (for example `SSH-015` in a proposal); never reuse or renumber an existing ID, because
   IDs are stored on every check row and referenced by dashboards and documentation.
2. **Edit `backend/src/modules/ssh/sshChecks.js`.** Add a `result({...})` entry to the array
   returned by `evaluateSshChecks()`. Fill in `id`, `title`, `status`, `severity`, `description`,
   `evidence`, `impact`, and `remediation`.
3. **Handle uncertainty honestly.** If the needed value is unavailable, return `NOT_APPLICABLE`,
   `SKIPPED`, or `ERROR` — never `PASS`. Mirror the existing patterns for missing values and
   permission failures.
4. **Make sure the scanner supplies the evidence.** `evaluateSshChecks()` receives only what
   `backend/src/scanners/ssh.js` passes it:
   - For a new `sshd_config` keyword, add it to the `KEYS` array and, if a fallback is appropriate,
     to `DEFAULTS`, so `mergeSshSettings()` produces `settings[key]`.
   - For a new parsed value, add it to `parseSshdTestOutput()` or `loadSshdFiles()` and include it
     in the object passed to `evaluateSshChecks`.
   - For a new raw file property, extend `describeFiles()`.
   - For a genuinely new Linux command, add a fixed path to the `ALLOWED` map in
     `backend/src/utils/command.js`, invoke it through the `run()` callback in the scanner, and
     document the new command. Do not bypass the runner with `child_process` calls elsewhere.
5. **Add unit tests in `backend/tests/sshChecks.test.js`.** Cover at least the pass case, the fail
   case with its expected severity, and a missing/unreadable case. If you changed parsing, add
   fixtures to `backend/tests/ssh.test.js` too.
6. **Update documentation.** Add the ID to `docs/PROJECT_DOCUMENTATION/05_SSH_AUDITOR.md`, the
   status/severity notes in `07_FINDINGS_AND_SEVERITY.md`, and any scoring implications in
   `08_SECURITY_SCORING.md`. Update the counts in README and `QUICK_REFERENCE.md` if the number of
   checks changes.
7. **Run verification.** `npm test` and `npm run build` must pass.

Keep the check engine pure: it should read the arguments it receives and return plain objects. It
must not import the runner, read files, or execute commands.

---

## 6. Add a new firewall check

The 8 firewall checks live in `backend/src/modules/firewall/firewallChecks.js`, produced by
`evaluateFirewallChecks({ ufw, nft, iptables, ip6tables, parsed, listeners })`. Results are built
with the local `check()` helper (`module: 'FIREWALL'`, nftables reference URL, default `INFO`
severity, stringified evidence).

### Procedure

1. **Choose a new stable ID.** The existing series is `FW-001`–`FW-008`.
2. **Edit `backend/src/modules/firewall/firewallChecks.js`.** Add a `check({...})` entry to the
   returned array, with the same fields as an SSH check. Follow the existing implementation
   selection logic: `activeImplementation()` chooses UFW, nftables, or iptables — an inactive UFW
   is not the host firewall.
3. **Ensure the scanner supplies the parsed evidence.** `backend/src/scanners/firewall.js`
   builds `parsed = { ufw, nft, ip4, ip6 }` and a `listeners` array from `parseUfwStatus()`,
   `parseNftRuleset()`, `parseIptablesSave()`, and `parseSsListeners()`. Extend the relevant
   parser if your check needs a value that is not yet extracted. A new command again requires an
   entry in the `ALLOWED` map in `backend/src/utils/command.js` and a call through `run()` inside
   the `Promise.all` block.
4. **Add unit tests in `backend/tests/firewallChecks.test.js`.** Include pass, fail, and
   unreadable/missing cases. Add parser fixtures in `backend/tests/firewall.test.js` if you
   changed a parser.
5. **Update documentation.** Add the ID to `docs/PROJECT_DOCUMENTATION/06_FIREWALL_AUDITOR.md`
   and update counts in README and `QUICK_REFERENCE.md`.
6. **Run verification.** `npm test` and `npm run build`.

Port-risk decisions are centralised: the check engine uses `PORT_RISKS`, while the scanner uses
`SENSITIVE_PORTS`. If you add a port rating, decide whether both maps need updating and note that
they are intentionally separate today.

---

## 7. Modify the frontend

| Change | Files to touch |
| --- | --- |
| Add or change a page | `frontend/src/pages/<Name>Page.jsx`; add the route in `frontend/src/App.jsx` |
| Add a sidebar link | `NAV` array in `frontend/src/layouts/AppShell.jsx` |
| Add a new API call | `frontend/src/services/api.js` (keep the `response.data.data` envelope handling) |
| Add a visual element | `frontend/src/components/` (badges, gauge, charts, cards) |
| Change wording or status labels | The relevant page and `frontend/src/utils/format.js` |
| Add a test | `frontend/src/test/<page>.test.jsx` using Testing Library |

Pages follow a consistent pattern: local state for `data`, `error`, `loading`, and a `load`
callback in `useEffect`; an async action that calls the API and then calls `load()` again; and
guard clauses for loading, error, and empty data. Keep that pattern so the UI stays predictable.

After a frontend change run:

```bash
npm run test -w frontend
npm run build
```

Do not make the browser talk directly to the Linux host or to any non-loopback service. The
frontend only talks to `/api`, which is proxied in development and served by Express in production.

---

## 8. Coding conventions

| Convention | Details |
| --- | --- |
| Language | JavaScript only; ES modules with `import` / `export`; no TypeScript in this codebase |
| Formatting | Two-space indentation, single quotes, semicolons in backend source, trailing commas in multiline literals |
| Naming | `camelCase` for functions and variables, `PascalCase` for React components, UPPER_SNAKE for constants such as `KEYS` and `PORT_RISKS` |
| Check engines | Pure functions in `backend/src/modules/`; no command execution, no database access |
| Scanners | Read-only evidence collection in `backend/src/scanners/`; all commands through the fixed-path runner |
| IDs | Check IDs are stable strings (`SSH-###`, `FW-###`); never renumber |
| API shape | Success `{ success: true, data }`, errors `{ success: false, error }`; reports are the documented exception |
| Validation | Strict Zod schemas; unknown body, params, or query keys are rejected |
| Safety | No shell interpolation, no new executables outside the allow-list, redact before storage |
| Styling | Tailwind utility classes; dark theme; Lucide icons; Recharts for charts |
| Tests | Fixtures only; cover missing, permission-denied, and timeout paths as well as happy paths |
| Documentation | Update the numbered doc, README/quicksheet counts, and cross-links when behaviour changes |

---

## 9. Submit contributions

There is **no CI configuration or documented branch policy in this repository at the time of
writing**. The project report records `master` as the repository branch, but that is an observed
state, not a contribution rule. Agree on the review workflow with the maintainer rather than
assuming one.

Before sharing a change:

1. Run `npm test` and `npm run build` locally and report the results.
2. If you changed a check, report the old and new ID lists and the evidence source you used.
3. If you changed safety code (command runner, CORS, loopback guard, validation, redaction),
   explain why the read-only guarantee still holds.
4. Update the relevant documentation files and relative links in the same change.
5. Describe what you verified on a real host, and clearly label anything that was only tested
   with fixtures.
6. Do not include secrets, personal configuration files, or database contents in a contribution.

For background on what is intentionally out of scope, read
[17 — Limitations and Roadmap](17_LIMITATIONS_AND_ROADMAP.md).

---

## 10. Related documents

| Need | Document |
| --- | --- |
| Beginner walkthrough | [18 — Beginner Guide](18_BEGINNER_GUIDE.md) |
| Internal execution trace | [19 — End-to-End Execution](19_END_TO_END_EXECUTION.md) |
| Term definitions | [GLOSSARY](GLOSSARY.md) |
| Commands, endpoints, and files | [QUICK_REFERENCE](QUICK_REFERENCE.md) |
| Testing details | [15 — Testing and Verification](15_TESTING_AND_VERIFICATION.md) |
| Documentation index | [INDEX](INDEX.md) |
