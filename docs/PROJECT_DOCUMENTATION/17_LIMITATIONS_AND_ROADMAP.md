# 17 — Limitations, Unsupported Scope, and Roadmap

| Section | Topic |
| --- | --- |
| 1 | How to read this document |
| 2 | Current functionality — what is implemented |
| 3 | Known limitations — what works but with boundaries |
| 4 | Unsupported and out of scope |
| 5 | Evidence availability and why a check may be incomplete |
| 6 | Roadmap — future possibilities, all NOT implemented |
| 7 | How to verify the current state yourself |
| 8 | Cross-links |

This document separates three things that are often confused:

1. **Current functionality** — behaviour that exists in the source today.
2. **Known limitations** — boundaries of that behaviour, including cases where NixShield
   deliberately refuses to guess.
3. **Future possibilities** — ideas that are **NOT implemented** and have no code in this
   repository.

Every item below was checked against the source. Where a limitation is intentional, the reason is
given. No feature is described as available unless it can be found in the code.

For the product purpose, see [01 — Project Overview](01_PROJECT_OVERVIEW.md). For the safety
model, see [13 — Security Engineering](13_SECURITY_ENGINEERING.md).

---

## 1. How to read this document

A **limitation** is not necessarily a bug. NixShield is designed to report uncertainty rather
than invent a result. For example, if a firewall policy can only be read by root and the auditor
is running as a normal user, the correct answer is `ERROR` or `SKIPPED` — not `PASS`.

The tables use these status labels:

| Label | Meaning |
| --- | --- |
| **Implemented** | Present and verified in the current source. |
| **Known limitation** | Present, but with a documented boundary or reduced coverage. |
| **NOT implemented** | No code exists; mentioned only as a possible future direction. |

---

## 2. Current functionality — what is implemented

| Area | Implemented behaviour | Source of truth |
| --- | --- | --- |
| SSH checks | 14 stable checks, `SSH-001`–`SSH-014`. | `backend/src/modules/ssh/sshChecks.js` |
| Firewall checks | 8 stable checks, `FW-001`–`FW-008`. | `backend/src/modules/firewall/firewallChecks.js` |
| User & privilege checks | 12 stable checks, `USR-001`–`USR-012`, with hash-free evidence. | `backend/src/modules/users/userChecks.js`, `backend/src/scanners/users.js` |
| File permission checks | 11 stable checks, `PERM-001`–`PERM-011`, from metadata only. | `backend/src/modules/permissions/permissionChecks.js`, `backend/src/scanners/permissions.js` |
| Evidence sources | `sshd -T`, `sshd -t`, `systemctl is-active ssh` then `sshd`, `ufw status verbose`, `nft list ruleset`, `iptables -S`, `ip6tables -S`, `ss -tulpen`, read-only account databases/sudoers, `lstat`/`readdir` file metadata, `dpkg-query -S` for unexpected privileged binaries, and `findmnt -T <path> -o OPTIONS -n` for shared temporary mount options. | `backend/src/utils/command.js`, `backend/src/scanners/` |
| Command safety | Fixed executable paths, argument pattern `/^[\w./:=@,-]+$/`, `execFile`, `shell: false`, 8-second default timeout (`COMMAND_TIMEOUT_MS`), 512 KiB output cap. | `backend/src/utils/command.js`, `backend/src/config/index.js` |
| API | 27 registered routes under `/api` (26 distinct method/path pairs). | `backend/src/routes/api.js` |
| Response format | `{ success: true, data }` for normal JSON; raw content for reports; middleware-specific error bodies. | `backend/src/utils/response.js`, `backend/src/app.js`, `backend/src/middleware/localhost.js` |
| Scores | Finding score and separate check score, both clamped to 0–100. | `backend/src/utils/scoring.js`, `backend/src/utils/checks.js` |
| Persistence | SQLite tables `modules`, `scans`, `findings`, `checks`, `application_settings`; WAL mode; foreign keys on; cascade delete from scans to findings/checks. | `backend/src/database/db.js` |
| Frontend | React 19 with Vite 6, Tailwind 4, React Router 7, Axios, Recharts, Lucide; JavaScript/JSX only; route-level lazy loading. | `frontend/src/App.jsx`, `frontend/package.json` |
| Dashboard pages | Nine enabled pages: Overview, SSH, Firewall, Users & Privilege, File Permissions, Findings, History, Reports, Settings. | `frontend/src/layouts/AppShell.jsx` |
| Reports | JSON, CSV, HTML, and PDF exports from a completed stored scan. | `backend/src/services/reportService.js`, `frontend/src/pages/ReportsPage.jsx` |
| Launchers | `run.sh` starts the whole project; `npm run scan` runs a one-off CLI audit. | `run.sh`, `backend/src/cli.js` |
| Tests | 90 backend tests in 12 files and 9 frontend tests in 9 files pass; production build succeeds. | `backend/tests/`, `frontend/src/test/`, `report/evidence/npm-test.txt`, `report/evidence/npm-build.txt` |

---

## 3. Known limitations — what works but with boundaries

| Limitation | Status | What the code actually does | Practical effect |
| --- | --- | --- | --- |
| All four modules run on every scan | Known behaviour (intentional) | `DEFAULT_AUDIT_MODULES = ['ssh', 'firewall', 'users', 'permissions']` in `constants.js`. Four module run endpoints and two dashboard pages are registered. | A run from any module page collects all 45 checks; the page shows only its own slice. Cost grows with the bounded permission walk. |
| Account checks depend on readable databases | Known limitation | Unreadable passwd/group make dependent checks `ERROR`; unreadable/missing shadow makes empty-password and aging checks `ERROR`; missing sudoers is `SKIPPED`, never `PASS`. | An unprivileged audit can report gaps instead of a clean account posture. See [20 — User & Privilege Auditor](20_USER_AUDITOR.md). |
| Password hashes are deliberately omitted | Known limitation (by design) | The user scanner stores only password-field states; `parseShadowDetails()` drops the hash and the check engine redacts hash-like tokens. | Evidence is safe to display, but the auditor cannot validate a hash's algorithm strength. |
| Permission walk is bounded | Known limitation | `MAX_SCAN_FILES` (5000) and `SCAN_TIMEOUT_MS` (20 000 ms) stop the walk; truncation is a `WARNING` in `PERM-008`/`PERM-010`, not a pass. `/proc`, `/sys`, `/dev`, and `/run` are excluded. | Very large trees are only partially inspected; the summary reports the limits. |
| Metadata-only permission evidence | Known limitation (by design) | The scanner uses `lstat`, never follows links, and never opens file contents; SUID/SGID baseline binaries are not flagged, and unknown package ownership yields `WARNING`. | A correct mode does not prove that file contents are safe, and unknown ownership stays a review item. See [21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md). |
| Mount options are advisory only | Known limitation (by design) | `PERM-011` reads only `findmnt` option names. Missing data is `SKIPPED`, denied/timeout/truncated data is `ERROR`, and Debian-family defaults lacking `nosuid`/`nodev` are `SKIPPED` at `INFO` severity, explicitly not a failure. Non-Debian defaults are `WARNING`/INFO, and `noexec` is never a failure. | NixShield reports mount hardening posture for review; it does not enforce mounts or treat common Debian defaults as weaknesses. |
| `Match` blocks are not expanded | Known limitation | The SSH scanner records every `Match` directive as a limitation and notes that `sshd -T` describes the default connection, not every match branch. | A setting that applies only to a specific user, group, or source address is not individually assessed. |
| First-value parsing | Known limitation | `loadSshdFiles`, `parseSshdTestOutput`, and `mergeSshSettings` keep the first value seen for a keyword (`if (!values[key])`). | This follows OpenSSH's usual first-obtained-value rule for ordinary directives, but a later conflicting line is not evaluated as a separate case, and values inside `Match` branches are not merged. |
| Symlinks are not followed for metadata | Known limitation | `describeFiles` uses `lstat`. If a path is a symbolic link, the scanner records the link and its own metadata, sets no group/world-writable flags for the target, and adds a limitation. | The mode and ownership of the file a symlink points to are not assessed by SSH-010/SSH-011. |
| `Include` expansion is bounded | Known limitation | Includes stay inside the config directory; recursion stops above depth 8 or 40 files, with a recorded limitation. Unreadable or empty includes are also recorded. | Very large or unusual include trees may be only partially inspected. |
| Informational severities deduct zero | Known limitation (by design) | Finding-score weights give `INFORMATIONAL` a value of 0; check-score weights give `INFO` a value of 0. The check engine defaults to `INFO`; FW-007 records outbound policy as an informational PASS. | Informational findings are visible in reports but do not lower either score. A host with several informational records can still score 100. |
| `ERROR`, `SKIPPED`, `NOT_APPLICABLE` checks do not deduct | Known limitation (by design) | `scoreChecks` deducts only for `FAIL` and `WARNING`. | The check score is a score of *assessed* checks, not a measure of how much of the host was successfully inspected. Read the check summary alongside the score. |
| Some evidence needs root privileges | Known limitation | `sshd -T`, `sshd -t`, firewall policy reads, ip6tables policy, and file ownership metadata can fail with `permission_denied`. The runner classifies this explicitly. | Those checks become `ERROR` or `SKIPPED`, and limitations are stored. The README records that `sudo -E npm run scan` can provide elevated read access for the CLI, while the Vite dev server should not be run as root. |
| Loopback-only operation | Known limitation (intentional security boundary) | `loadConfig` rejects `HOST` outside `127.0.0.1`, `localhost`, and `::1`; `requireLocalhost` rejects non-loopback client addresses with `LOCALHOST_ONLY`. | NixShield cannot be exposed as a remote or multi-user network service. The suggested workaround for remote viewing is an SSH tunnel, not a bind-address change. |
| Heuristic scores, not certification | Known limitation (explicitly documented) | The scan summary states that the score is heuristic and "not an industry-certified rating"; the Overview page repeats this note. | Scores are for comparison and discussion, not for compliance attestation. |
| Text-oriented firewall parsers | Known limitation | UFW output is split into columns; nftables parsing recognises chain/hook/policy, `dport`, `decision`, and `saddr`; iptables parsing recognises `-P` and `-A` lines. There is no full rule-order simulation. | Unusual syntax, complex sets, or rules in non-standard chains may be interpreted only partially. The auditor still records what it could read. |
| Docker-related iptables rules are scoped separately | Known limitation (deliberate) | `activeImplementation` ignores rules whose raw text matches Docker when deciding whether iptables is enforcing host policy; findings note when observed rules are Docker-only. | Container-managed rules are not presented as the host firewall policy. |
| Listener inventory is a snapshot | Known limitation | `parseSsListeners` parses one `ss -tulpen` result with a line-oriented regular expression and extracts the process name from `users:(("..."))`. | A listener that starts or stops during the audit may be missed; process attribution depends on `ss` output format and permissions. |
| History comparison is capped | Known limitation | `compareFindings` stores at most 100 items in each of the new, persistent, and resolved lists. | Very large audits show truncated comparison lists, though counts remain accurate. |
| PDF evidence is shortened | Known limitation | `renderReportPdf` truncates each finding's evidence string to 900 characters with an ellipsis. | The PDF is a readable summary; the JSON/HTML reports and the database keep the fuller evidence. |
| No formal schema migration | Known limitation | `db.js` uses `CREATE TABLE IF NOT EXISTS` and seeds settings; there is no versioned migration framework. | Schema evolution requires manual planning for existing database files. |
| No API authentication or per-user permissions | Known limitation | The API has no login, tokens, or roles; access control is the loopback boundary plus CORS. | Any process on the local host that can reach the port can call the API. This is acceptable only for a single-operator local tool. |
| Tests use fixtures | Known limitation | Backend and frontend tests mock commands and data; they do not inspect a real host. | Passing tests verify logic, not that a particular host has safe settings. |
| No screenshots in the repository | Known limitation | A search of the repository finds no PNG, JPEG, GIF, or WebP image files. Documentation uses text, tables, and Mermaid diagrams only. | Readers must run the dashboard to see the interface; there are no embedded visual previews. |

The project report `report/FINAL_REPORT.md` records an observed development-host example that
illustrates honest reporting: with no `sshd` installed and firewall policy readable only by root,
SSH-001 passed and 13 daemon checks were `NOT_APPLICABLE`, while FW-002, FW-005, and FW-006 were
`ERROR`. That behaviour is intentional: unreadable evidence is never converted into a pass.

A later live check on the same Parrot host produced 12 user checks (7 pass, 1 warning, 4 errors,
typically from root-only shadow/sudoers evidence) and 11 permission checks (8 pass, 2 warnings,
1 skipped). The skipped result is `PERM-011`, recorded at `INFO` severity because Debian-family
defaults commonly omit `nosuid`/`nodev`; this is explicitly not a failure. No password hash or key
material appeared in either API response. These are observations from one host, not a claim about
every Linux system; the captured output is in `report/evidence/live-summary.txt` and
`report/evidence/scan.json`.

---

## 4. Unsupported and out of scope

| Item | Status | Explanation |
| --- | --- | --- |
| Automated hardening or remediation | NOT implemented | No remediation command exists. Findings include suggested remediation text for a human to apply. |
| Scheduled or recurring audits | NOT implemented | Audits start only from `POST /api/scans`, the four `POST /api/audit/run/*` endpoints, the dashboard, or `npm run scan`. |
| Remote or non-loopback deployment | NOT implemented | Explicitly rejected at startup and at request time. |
| Industry certification or compliance scoring | NOT implemented | The score is heuristic; no CIS, STIG, or other compliance mapping is implemented. |
| Full sudo-policy simulation (effective rights after all rules) | NOT implemented | The user module inventories group membership and normalized NOPASSWD rules; it does not evaluate the full sudoers grammar. |
| Multi-user access control | NOT implemented | There are no accounts, roles, or tokens in the API. |
| Remote host scanning | NOT implemented | All evidence comes from the local machine; there is no SSH client scan path. |
| Screenshots or visual assets | NOT implemented | No image files are committed. |
| Schema migration tooling | NOT implemented | Only idempotent table creation and seeding exist. |

---

## 5. Evidence availability and why a check may be incomplete

```mermaid
flowchart TD
    A["Command or file access attempted"] --> B{"Executable present?"}
    B -->|No| C["availability: missing<br/>check: SKIPPED or NOT_APPLICABLE"]
    B -->|Yes| D{"Permission denied?"}
    D -->|Yes| E["availability: permission_denied<br/>check: ERROR plus limitation"]
    D -->|No| F{"Timed out or output too large?"}
    F -->|Yes| G["availability: timeout or truncated<br/>check: ERROR/SKIPPED plus limitation"]
    F -->|No| H["availability: ok<br/>parse output and evaluate check"]
    H --> I["PASS, FAIL, or WARNING"]
    C --> J["No fabricated pass is recorded"]
    E --> J
    G --> J
```

**In simple English:** before a check can conclude anything, NixShield must be able to read its
evidence. If a tool is missing, permission is denied, or output is incomplete, the runner labels
that state and the check engine records `SKIPPED`, `NOT_APPLICABLE`, or `ERROR`. Only successfully
read evidence can produce `PASS`, `FAIL`, or `WARNING`. This is why a low-privilege audit can show
a high score while still listing several errors: the score covers assessed checks, while the
limitations describe the gaps.

The same rule applies to findings: a missing or unreadable source does not become "no problem".

---

## 6. Roadmap — future possibilities, all NOT implemented

> **Important:** every item in this section is a possible future direction only. There is no
> implementation in the repository, no scheduled work item in the code, and no API route or UI
> page for any of them. They are listed so readers can distinguish "planned" from "delivered".

| Possible future direction | Status | What would be required before it could exist |
| --- | --- | --- |
| Analyse symlink targets in permission checks | **NOT implemented** | Safe target resolution with explicit rules; today every inspected path uses `lstat` and links are only recorded. |
| Non-Debian package ownership verification (for example RPM) | **NOT implemented** | A second allow-listed query tool and a portable ownership model; today only `dpkg-query -S` is used, and unknown stays `WARNING`. |
| Follow-up verification of SUID/SGID changes over time | **NOT implemented** | Stored baselines per host and historical diffing; today each scan compares against a fixed built-in baseline. |
| Scheduled or recurring audits with stored results over time | **NOT implemented** | A scheduler, job persistence, and a UI for configuring frequency. No scheduler code exists. |
| Guided remediation or one-click hardening | **NOT implemented** | A deliberate design change to the read-only guarantee. This would need strict approval and rollback controls; it is contrary to the current product principle. |
| Full evaluation of every `Match` branch in `sshd_config` | **NOT implemented** | Branch-aware configuration simulation in addition to `sshd -T`. Currently `Match` blocks are recorded only as a limitation. |
| Review of repeated and alternative directive values | **NOT implemented** | Multi-value parsing and per-occurrence check records. Current parsers keep the first value per keyword. |
| Following symlinks for configuration file metadata checks | **NOT implemented** | Target resolution with explicit safety rules. Current `lstat` pass records links but does not assess target mode/ownership. |
| Semantic firewall evaluation across chains, sets, and rule order | **NOT implemented** | A full policy model rather than the current line-oriented parsers. |
| Compliance mapping (for example CIS benchmarks) | **NOT implemented** | A mapping layer from checks to external controls and an explicit disclaimer update. No compliance profile exists. |
| Authentication, roles, and multi-user operation | **NOT implemented** | An identity system and a revised network-boundary model; the current design is loopback-only and single-operator. |
| Screenshots or recorded UI walkthroughs | **NOT implemented** | Image or video assets committed to the repository; none currently exist. Documentation uses Mermaid diagrams instead. |
| Versioned database migrations | **NOT implemented** | Migration scripts and version tracking to evolve existing SQLite files safely. |
| New modules such as package vulnerability or malware checks | **NOT implemented** | New scanners, check engines, routes, pages, and tests. No such modules exist. |
| Remote viewing via a documented SSH tunnel workflow | **NOT implemented as a feature** | The loopback guard's error message suggests an SSH tunnel for remote viewing, but the project provides no tunnel setup script or documentation page for it. |

---

## 7. How to verify the current state yourself

| Question | Command or file to inspect |
| --- | --- |
| Which modules are active by default? | `backend/src/constants.js` — `DEFAULT_AUDIT_MODULES`. |
| Which commands can the auditor run? | `backend/src/utils/command.js` — the `ALLOWED` map. |
| How many routes exist? | `backend/src/routes/api.js` — count the `router.*` calls (27). |
| Which checks exist? | The four engines under `backend/src/modules/`: `sshChecks.js` (14), `firewallChecks.js` (8), `users/userChecks.js` (12), and `permissions/permissionChecks.js` (11). |
| What are the score weights? | `backend/src/utils/scoring.js` and `backend/src/utils/checks.js`. |
| Which tables exist? | `backend/src/database/db.js` — the `SCHEMA` string. |
| Which pages are enabled? | `frontend/src/layouts/AppShell.jsx` — the `NAV` array. |
| Do tests still pass? | `npm test` from the repository root; captured output in `report/evidence/npm-test.txt` and `report/evidence/npm-build.txt`. |
| Are there any screenshots? | Search the repository for image files; none are committed. |

See [15 — Testing and Verification](15_TESTING_AND_VERIFICATION.md) and
[16 — Troubleshooting](16_TROUBLESHOOTING.md) for operating procedures.

---

## 8. Cross-links

- [01 — Project Overview](01_PROJECT_OVERVIEW.md) — scope and use cases.
- [02 — System Architecture](02_SYSTEM_ARCHITECTURE.md) — how the parts connect.
- [03 — Project Structure](03_PROJECT_STRUCTURE.md) — where each behaviour lives.
- [05 — SSH Auditor](05_SSH_AUDITOR.md), [06 — Firewall Auditor](06_FIREWALL_AUDITOR.md),
  [20 — User & Privilege Auditor](20_USER_AUDITOR.md), and
  [21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md) — check details for all four modules.
- [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md) and [08 — Security Scoring](08_SECURITY_SCORING.md) — interpreting results.
- [13 — Security Engineering](13_SECURITY_ENGINEERING.md) — the read-only guarantee.
- [INDEX](INDEX.md) — the full documentation set.
