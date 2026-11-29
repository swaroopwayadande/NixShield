# 18 — Complete Beginner Guide to NixShield

| Section | Topic |
| --- | --- |
| 1 | What NixShield is (and what it is not) |
| 2 | Before you begin |
| 3 | Start the application with `run.sh` |
| 4 | Open the dashboard and find your way around |
| 5 | Understand the security score |
| 6 | Run your first SSH audit |
| 7 | Understand SSH findings and check results |
| 8 | Run a firewall audit |
| 9 | Understand exposed ports |
| 10 | Audit user accounts and file permissions |
| 11 | Open a finding, read evidence, and plan remediation |
| 12 | Review history and compare audits |
| 13 | Export reports |
| 14 | Stop NixShield safely |
| 15 | What to read next |

This is a complete walkthrough for someone who has never used NixShield. It assumes no prior
knowledge of security auditing. Every technical term is explained the first time it appears;
the full alphabetical list is in the [GLOSSARY](GLOSSARY.md).

> **Illustrative examples:** Example scores, evidence snippets, command output, and port tables
> in this guide are marked **Illustrative example**. They demonstrate the *shape* of the data;
> they are not real findings from your computer. NixShield never shows invented results — it
> always reports what it actually read from the host, or reports that it could not read it.

---

## 1. What NixShield is (and what it is not)

**NixShield** is a **local** (runs on your own machine), **read-only** (looks but does not change
anything) **defensive security auditor** for **Linux** (an operating system such as Parrot
Security OS, Kali Linux, or Ubuntu). Its job is to inspect five things:

1. The effective **SSH** (Secure Shell — encrypted remote login) server configuration.
2. The **firewall** (software that decides which network traffic is allowed) that is actually
   enforcing policy.
3. The **sockets** (network endpoints) listening on the host.
4. Local **user accounts and privilege** — who is root, which accounts have empty passwords,
   who belongs to admin groups, and whether sudoers can be read.
5. **File permissions** — sensitive file modes, SUID/SGID binaries, SSH private-key modes,
   sticky temporary directories, and advisory mount options.

It stores what it finds in a **database**, explains every conclusion in a local web **dashboard**,
and can export **reports**.

### The single most important rule: read-only

NixShield **never changes the host**. There is no "fix" button and no repair command anywhere in
the codebase. It runs a small, fixed list of inspection commands through a restricted runner,
records the output, and draws conclusions. If it cannot read something — because a tool is
missing or because your account lacks permission — it records an honest `ERROR`, `SKIPPED`, or
`NOT_APPLICABLE` result instead of pretending the check passed.

| NixShield does | NixShield does not |
| --- | --- |
| Read the effective SSH configuration with `sshd -T` | Edit `sshd_config` or restart SSH |
| Read firewall policy with `ufw`, `nft`, `iptables`, `ip6tables` | Add or remove firewall rules |
| List listening sockets with `ss` | Start or stop services |
| Read account and sudoers metadata without exposing hashes | Change passwords, groups, or sudoers |
| Read file modes and mount options with `lstat` and `findmnt` | Change permissions, ownership, or mount options |
| Store evidence in SQLite and explain it | Change files, permissions, or accounts |
| Suggest remediation for you to apply | Apply remediation itself |

Four modules are active: **SSH** (14 checks, `SSH-001`–`SSH-014`), **Firewall** (8 checks,
`FW-001`–`FW-008`), **Users & Privilege** (12 checks, `USR-001`–`USR-012`), and **File
Permissions** (11 checks, `PERM-001`–`PERM-011`) — 45 checks in total. All four are enabled by
default and appear in the dashboard. See [01 — Project Overview](01_PROJECT_OVERVIEW.md),
[05 — SSH Auditor](05_SSH_AUDITOR.md), [06 — Firewall Auditor](06_FIREWALL_AUDITOR.md),
[20 — User Auditor](20_USER_AUDITOR.md), and
[21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md).

---

## 2. Before you begin

### What you need

| Requirement | Why | How to check |
| --- | --- | --- |
| A Linux host | NixShield inspects Linux behaviour | `cat /etc/os-release` |
| Node.js 20 or newer | Runs the backend (server) and frontend build tools | `node --version` |
| npm | Installs JavaScript packages and runs scripts | `npm --version` |
| Read access to SSH config and firewall policy | Otherwise those checks are honestly reported as unreadable | `id` shows your user and groups |

### Install the inspection utilities

NixShield does not bundle the Linux tools it inspects. Install them on the host you want to audit:

```bash
sudo apt update
sudo apt install -y git curl build-essential openssh-server ufw iptables nftables iproute2
node --version   # must print v20 or newer
```

- `sudo` runs a command with **root** (administrator) privileges. Root is **optional** here.
- If SSH or firewall policy is only readable by root, NixShield reports that limitation rather
  than guessing. For a one-off command-line audit you can use `sudo -E npm run scan`.
- Do **not** run the whole Vite dev server as root. See [14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md).

### Get the code and install packages

```bash
cd ~/NixShield
npm install
```

**npm** is Node's package manager. `npm install` downloads the libraries listed in
`package.json` into `node_modules` (a folder of third-party code). This only happens once; the
launcher also does it automatically if the folder is missing.

---

## 3. Start the application with `run.sh`

`run.sh` is the one-command launcher. From the project root, run:

```bash
cd ~/NixShield
./run.sh
```

Here is exactly what it does, in order:

| Step | Action | What it means for you |
| --- | --- | --- |
| 1 | Finds the project directory | You can start it from any directory using the script's path |
| 2 | Checks that Node.js exists and is version 20+ | An older Node stops the launch with a clear message |
| 3 | Runs `npm install` if `node_modules` is missing | Dependencies are installed for you |
| 4 | Runs `npm run build` if `frontend/dist/index.html` is missing | The web app is compiled once |
| 5 | Starts the **backend** (API server) with `node src/server.js` | API listens on `127.0.0.1:4780` |
| 6 | Starts the **frontend** (web page) with Vite | Dashboard listens on `127.0.0.1:5173` |
| 7 | Waits up to 30 seconds for both to answer | You see "NixShield is running" when both are ready |
| 8 | Waits until you press Ctrl+C | One keystroke stops both processes cleanly |

**Backend** is the server-side program: it runs the audit commands and talks to the database.
**Frontend** is the web page in your browser: it shows results and sends your clicks to the
backend. **API** (Application Programming Interface) is the set of URLs the frontend uses to ask
the backend for data.

`127.0.0.1` is **localhost** — a special address that means "this same computer". NixShield
only binds (listens) on loopback addresses; it refuses to be reachable from other machines.

When startup succeeds you will see:

```text
NixShield is running.
  Dashboard : http://127.0.0.1:5173
  API health: http://127.0.0.1:4780/api/health
  Overview  : http://127.0.0.1:4780/api/audit/overview

Press Ctrl+C to stop both services.
```

### Alternative ways to start

| Command | Use case |
| --- | --- |
| `./run.sh` | Recommended; starts everything and waits for readiness |
| `npm run dev` | Development mode: backend auto-restarts on file changes (`node --watch`), frontend uses Vite hot reload |
| `npm run build` then `npm start` | Production-style: Express serves the built frontend **and** the API together on `http://127.0.0.1:4780` |
| `npm run scan` | One-off terminal audit; prints a small JSON summary and exits |
| `sudo -E npm run scan` | Same, with root read access when policy files are root-only |

> **Note:** `POST /api/audit/run/ssh` and `POST /api/audit/run/firewall` both run the full set of
> enabled modules (`ssh,firewall`) and then return the requested module's view. This is why a
> "Run read-only audit" click can take a moment even if you only want one page's results.

---

## 4. Open the dashboard and find your way around

Open <http://127.0.0.1:5173> in a browser on the same computer. If you used the production-style
start instead, open <http://127.0.0.1:4780>.

The left sidebar has nine pages. A **page** here is one screen of the web app; the address
changes when you click it (`/ssh`, `/firewall`, and so on).

| Page | What you see |
| --- | --- |
| **Overview** | Security score gauges, severity counts, module cards, host facts, scoring formula, recent audits |
| **SSH Security** | The 14 SSH check results, their evidence, and stored SSH findings |
| **Firewall Security** | The 8 firewall check results, the listening-socket table, and stored firewall findings |
| **Users & Privilege** | The 12 account and privilege check results with hash-free evidence |
| **File Permissions** | The 11 file-mode, SUID/SGID, SSH-key, temp-directory, and mount-option check results |
| **Findings** | Searchable list of all stored findings with workflow status |
| **Audit History** | List of audits; select two to compare, or delete a local record |
| **Reports** | Choose a completed audit and download JSON, CSV, HTML, or PDF |
| **Settings** | Read-only view of running configuration and host context |

On the first visit, Overview says no completed audit is stored yet. That is normal. Go to any
module page and run an audit to collect the first real results.

You can confirm the backend is alive without a browser:

```bash
curl -s http://127.0.0.1:4780/api/health
```

**Illustrative example** (actual response has a real timestamp):

```json
{"success":true,"data":{"status":"ok","service":"nixshield","time":"2026-11-27T10:00:00.000Z"}}
```

The `{ "success": true, "data": ... }` shape is called the **response envelope**: every normal
JSON reply wraps its payload the same way. Errors use `{ "success": false, "error": ... }`.

---

## 5. Understand the security score

The Overview page shows **two separate numbers**. Both start at 100 and are clamped between 0 and
100. **Severity** means how serious a problem is.

### Finding score (the big gauge)

A **finding** is a recorded issue with a title, severity, evidence, risk, and remediation. The
finding score starts at 100 and subtracts points for each *unique* finding:

| Severity | Points subtracted |
| --- | --- |
| `CRITICAL` | 20 |
| `HIGH` | 10 |
| `MEDIUM` | 5 |
| `LOW` | 2 |
| `INFORMATIONAL` | 0 |

Two rules matter:

- **Deduplication:** the same finding found twice counts once. NixShield identifies duplicates by
  a **fingerprint** — a short hash (a fixed-length digital "summary" string) made from the
  module, title, and affected resource.
- **Workflow status:** findings marked `resolved` or `false_positive` do not deduct points. The
  other statuses (`open`, `acknowledged`, `accepted`) still count.

**Illustrative example:** 1 CRITICAL (20) + 2 MEDIUM (5 each) + 1 LOW (2) = 32 points removed, so
100 − 32 = **68**. This is only an arithmetic demonstration, not a real audit result.

### Check score

A **check** is one individual test (for example, "is root login enabled?"). The check score also
starts at 100, but deducts only for check results whose status is `FAIL` or `WARNING`, using the
same weights. `ERROR`, `SKIPPED`, and `NOT_APPLICABLE` checks are **excluded** — an unreadable
check never counts as a failure and never counts as a pass.

Both scores are **heuristic** (rules of thumb). They are not an industry certification or
compliance grade. The Overview page prints the exact formula used by the backend so you can
verify the maths yourself. See [08 — Security Scoring](08_SECURITY_SCORING.md).

---

## 6. Run your first SSH audit

1. Click **SSH Security** in the sidebar.
2. Click the **Run read-only audit** button at the top right. While it works, the button changes
   to "Auditing…" and the page shows a spinner.
3. Wait for the button to return to normal. The page then reloads its data and shows real results.

What happened behind the click, in plain language: the browser sent an `HTTP POST` request (a
"submit" request) to `/api/audit/run/ssh`; the backend ran its fixed inspection commands,
evaluated 14 checks, saved the evidence to SQLite, and sent the results back. The frontend then
asked for `/api/audit/ssh` to display the latest stored SSH audit. The full trace with diagrams is
in [19 — End-to-End Execution](19_END_TO_END_EXECUTION.md).

If you see an error banner instead, common causes are: the backend is not running, a scan is
already in progress (`409`), or port `4780` is already used by another program. See
[16 — Troubleshooting](16_TROUBLESHOOTING.md).

---

## 7. Understand SSH findings and check results

**SSH** (Secure Shell) is a protocol for encrypted remote login. The **SSH daemon** (`sshd`, a
daemon is a background service) listens for connections. NixShield audits the **server** side:
the effective configuration printed by `sshd -T` (the authoritative view after defaults and
included files are applied), syntax validation from `sshd -t`, the service state from `systemctl
is-active ssh` (or `sshd`), and file ownership/mode.

Every check has a **status**. Learn these six; they appear everywhere:

| Status | Meaning in plain language |
| --- | --- |
| `PASS` | The control met the expected baseline |
| `FAIL` | A concrete weakness was confirmed |
| `WARNING` | Something is weaker than recommended but not a hard failure |
| `ERROR` | The auditor could not read or run what it needed — not a pass |
| `SKIPPED` | The check was not performed because required input was absent |
| `NOT_APPLICABLE` (shown as `N/A` in the UI) | The check does not apply, e.g. the server is not installed |

The 14 SSH checks and the question each asks:

| ID | Question it answers |
| --- | --- |
| `SSH-001` | Is the OpenSSH server installed? |
| `SSH-002` | Is the service active, inactive, failed, or unreadable? |
| `SSH-003` | Is direct root login restricted? |
| `SSH-004` | Is password authentication disabled? |
| `SSH-005` | Is public-key authentication enabled? |
| `SSH-006` | Are empty passwords refused? |
| `SSH-007` | Is X11 graphical forwarding disabled? |
| `SSH-008` | Is `MaxAuthTries` within a safe range? |
| `SSH-009` | Is `LoginGraceTime` short enough? |
| `SSH-010` | Are configuration files not group- or world-writable? |
| `SSH-011` | Are configuration files owned by root? |
| `SSH-012` | Are ciphers, MACs, and key-exchange algorithms current? |
| `SSH-013` | Are extra insecure directives disabled? |
| `SSH-014` | Does `sshd -t` accept the configuration? |

A **finding** is different from a check: a check always exists (one row per ID per scan), while a
finding only exists when there is something worth recording, such as a risky setting or — for
information — the fact that the service is running. Findings have a `severity` of `CRITICAL`,
`HIGH`, `MEDIUM`, `LOW`, or `INFORMATIONAL`. See
[05 — SSH Auditor](05_SSH_AUDITOR.md) and [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md).

If the server is not installed, `SSH-001` is recorded and the remaining daemon checks are
`NOT_APPLICABLE`. That is honest behaviour, not a silent skip.

---

## 8. Run a firewall audit

1. Click **Firewall Security** in the sidebar.
2. Click **Run read-only audit**.
3. When it finishes, the page shows the 8 firewall checks and a **Listening socket inventory**.

A **firewall** filters network traffic. NixShield deliberately looks for the implementation that
is **actually enforcing** policy: an installed but *inactive* UFW is not treated as your firewall
if `nftables` or `iptables` is enforcing rules. The inspection commands are:

| Command | What it reports |
| --- | --- |
| `ufw status verbose` | UFW status, default allow/deny policy, allow/deny rules |
| `nft list ruleset` | nftables chains, hooks, policies, accept rules |
| `iptables -S` | IPv4 policies and rules |
| `ip6tables -S` | IPv6 policies and rules |
| `ss -tulpen` | TCP/UDP listening sockets, bind addresses, process names |

The 8 firewall checks:

| ID | Question it answers |
| --- | --- |
| `FW-001` | Is at least one supported firewall tool installed? |
| `FW-002` | Is a policy actually being enforced, and by which tool? |
| `FW-003` | Is the default inbound policy deny (not allow)? |
| `FW-004` | Are there unrestricted inbound accept rules? |
| `FW-005` | Is the IPv6 inbound policy restrictive too? |
| `FW-006` | Was the installed policy readable? |
| `FW-007` | What is the default outbound policy (visibility only)? |
| `FW-008` | Are non-loopback listeners present on risky ports? |

If policy files are readable only by root, several checks show `ERROR` and the finding says
"insufficient permissions". The correct response is to rerun with appropriate read access —
**not** to disable the firewall to make a check pass. See
[06 — Firewall Auditor](06_FIREWALL_AUDITOR.md).

---

## 9. Understand exposed ports

The **Listening socket inventory** table on the Firewall page comes from `ss -tulpen`. A
**socket** is an endpoint for network communication; a **listener** is a socket waiting for
incoming connections; a **port** is a number (like 22 for SSH or 443 for HTTPS) that identifies a
service; **TCP** and **UDP** are the two main transport protocols.

| Column | Meaning |
| --- | --- |
| Protocol | `tcp`, `tcp6`, `udp`, or `udp6` |
| Address | Where the socket is bound (`127.0.0.1`, `0.0.0.0`, `::`, a specific interface address) |
| Port | The numeric service port |
| Scope | `Loopback` (local only), `All interfaces` (wildcard), or `Interface` |
| Process | Program name, when the OS allows the auditor to see it |

**Loopback** (`127.0.0.1`, also called `localhost`, or `::1` for IPv6) means "only this machine can
connect". A **wildcard** address such as `0.0.0.0` (all IPv4 interfaces) or `::` (all IPv6
interfaces) means "any network interface can connect". A service bound to a wildcard is reachable
from any network that can route to the host and is not blocked by the firewall.

`FW-008` rates exposed ports using a built-in mapping. **Illustrative example** of the mapping:
`2375` (Docker API) is `CRITICAL`; `21`, `23`, `3306`, `3389`, `5432`, `6379` are `HIGH`; `22`
(SSH) is `MEDIUM`; `53`, `80`, `443` are `LOW`. A non-loopback listener on a high-risk port
produces a `FAIL`; a lower-risk one produces a `WARNING`. If nothing is listening beyond
loopback, `FW-008` is `PASS`.

Process names may show "Not reported" without root privileges — `ss` only reveals the owning
process when the OS permits it.

---

## 10. Audit user accounts and file permissions

The last two module pages work the same way. Open **Users & Privilege** and **File Permissions**
and click **Run read-only audit** on each, or call `POST /api/audit/run/users` and
`POST /api/audit/run/permissions`.

| Module | What it inspects | Checks |
| --- | --- | --- |
| **Users & Privilege** | UID 0 accounts, empty password fields, shadow state, admin group membership, login shells, and sudoers readability | `USR-001`–`USR-012` |
| **File Permissions** | Sensitive file modes, SUID/SGID binaries, SSH private-key modes, sticky temporary directories, and advisory mount options | `PERM-001`–`PERM-011` |

The user audit never returns password hashes. It records whether a password field is empty,
locked, or present — not the hash itself. The permission audit uses `lstat` metadata only and
never reads file contents.

Some of this evidence needs root. If shadow, sudoers, or another protected file cannot be read,
the result is `ERROR`, `SKIPPED`, or `NOT_APPLICABLE` with an explanation — never a pass. That is
the honest behaviour you want: an unreadable check is not a secure check.

`PERM-011` is advisory. On Debian-family systems such as Parrot, Kali, and Ubuntu, a missing
`nosuid` or `nodev` option on `/tmp` is reported as `SKIPPED`/`INFO`, not a failure, because that
is a common default. Sticky-bit protection is assessed separately by `PERM-007`, and `noexec` is
recorded but never required for shared temporary directories.

See [20 — User Auditor](20_USER_AUDITOR.md) and
[21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md) for every check and its exact
failure condition.

---

## 11. Open a finding, read evidence, and plan remediation

### Open a check

On the SSH or Firewall page, click any row in **Check results**. A detail panel appears showing:

| Field | What it tells you |
| --- | --- |
| Status badge | `PASS`, `FAIL`, `WARNING`, `ERROR`, `SKIPPED`, or `N/A` |
| Severity badge | How serious the result is |
| Check ID | Stable identifier such as `SSH-003` |
| Description | What the auditor concluded |
| **Evidence** | The actual raw observation (command output or parsed values) |
| Impact | Why it matters |
| Remediation | Suggested safe change for an operator to consider |
| Reference | Link to upstream documentation (for example the OpenSSH manual) |

**Illustrative example** of evidence text for an SSH check (not real host data):

```text
PermitRootLogin yes; PasswordAuthentication yes
```

That evidence would drive a `FAIL` at `CRITICAL` severity, because direct root login with a
password is the highest-risk combination the SSH engine recognises.

### Open a finding and record a review decision

On the SSH page, the **Stored SSH findings** panel lists findings for the latest scan. Click one
to see its description, risk, and remediation. The **Workflow status** dropdown lets you set:

| Status | Meaning |
| --- | --- |
| `open` | Not yet reviewed (default for a new finding) |
| `acknowledged` | Seen and understood |
| `accepted` | Reviewed and consciously accepted |
| `resolved` | Considered fixed; stops deducting from the finding score |
| `false_positive` | Not a real problem; stops deducting from the finding score |

Changing this status only saves a review decision in the local database. It does **not** touch the
host. On the **Findings** page you can also filter by severity, status, module, and free text.

### Remediation — what NixShield will not do for you

NixShield **suggests** remediation but never applies it. You decide whether a change is
appropriate, then make it with your normal administration process and run the audit again to see
whether the finding disappears.

**Illustrative examples** of guidance the tool can print (verify against your own policy first):

| Finding | Example guidance |
| --- | --- |
| `SSH-003` root login enabled | Set `PermitRootLogin no` and use a named administrative account |
| `SSH-004` passwords enabled | Set `PasswordAuthentication no` after confirming key access |
| `SSH-008` `MaxAuthTries` too high | Set `MaxAuthTries 4` |
| `FW-003` inbound default allow | Change the default inbound policy to deny and add explicit allows |
| `FW-008` wildcard listener | Bind the service to loopback or add a source-limited firewall rule |

After a real change, click **Run read-only audit** again and compare the new result with the old
one on the History page. See [17 — Limitations and Roadmap](17_LIMITATIONS_AND_ROADMAP.md) for the
boundaries of what can be detected.

---

## 12. Review history and compare audits

Every completed audit is stored locally in SQLite. Click **Audit History** in the sidebar.

- The table lists audits with status (`completed`, `partial`, `failed`, `running`), finding score,
  check score, number of checks, and completion time.
- Tick up to two checkboxes and click **Compare selected**.
- The comparison groups findings by **fingerprint**:

| Group | Meaning |
| --- | --- |
| New | In the right (baseline) audit's comparison view, present in the newer audit but not the older |
| Persistent | Present in both audits — the same fingerprint on both sides |
| Resolved | Present in the older audit but not the newer one |

The page labels the **left** selection as the newer audit and the **right** as the baseline. A
fingerprint is stable across scans because it is derived from module + title + affected resource,
so a resolved problem really does disappear from the comparison.

**Delete** asks for confirmation and removes only the local audit record; its findings and checks
are removed with it through a database **cascade** (automatic deletion of related rows). Deleting
history never changes the host. See [10 — Database and History](10_DATABASE_AND_HISTORY.md).

---

## 13. Export reports

Click **Reports** in the sidebar. Only **completed** audits can be exported. Choose an audit from
the dropdown, then click one of four links:

| Format | What you get |
| --- | --- |
| **JSON** | A structured report document shown in the browser |
| **CSV** | A spreadsheet-style list of findings, downloaded as a file |
| **HTML** | A human-readable report page |
| **PDF** | A printable report downloaded as a file |

Reports are built from the **stored** audit — the Reports page never runs a new scan. A report
includes every module that ran: SSH, firewall, users, and permissions. The JSON endpoint is the
one exception to the usual envelope: it returns the report document directly. CSV, HTML, and PDF
come back as their native content types, with CSV and PDF offered as file downloads. See
[12 — Report Generation](12_REPORT_GENERATION.md).

---

## 14. Stop NixShield safely

Go back to the terminal where you started `./run.sh` and press **Ctrl+C**.

The launcher catches that signal and its cleanup routine:

1. Sends a termination signal to the backend process.
2. Sends a termination signal to the frontend process.
3. Waits for both to exit.

Closing the browser tab does **not** stop the services. Reopening the same URL while they are
still running simply shows the dashboard again. If you started the backend separately with
`sudo -E npm run start -w backend`, stop that process too; the server itself also handles Ctrl+C
by closing the database cleanly.

Nothing you did — running audits, changing workflow status, exporting reports, or deleting
history — changed the audited host. Only the local SQLite database under `data/` changed.

---

## 15. What to read next

| Want to understand… | Read |
| --- | --- |
| The Linux ideas behind the commands | [04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md) |
| Every SSH check in detail | [05 — SSH Auditor](05_SSH_AUDITOR.md) |
| Every firewall check in detail | [06 — Firewall Auditor](06_FIREWALL_AUDITOR.md) |
| Every user/privilege check in detail | [20 — User Auditor](20_USER_AUDITOR.md) |
| Every file-permission check in detail | [21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md) |
| Findings and status meanings | [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md) |
| Score arithmetic with worked examples | [08 — Security Scoring](08_SECURITY_SCORING.md) |
| The API and every endpoint | [09 — Backend and API](09_BACKEND_AND_API.md) |
| The click-to-result internals | [19 — End-to-End Execution](19_END_TO_END_EXECUTION.md) |
| A term you do not recognise | [GLOSSARY](GLOSSARY.md) |
| Commands and endpoints at a glance | [QUICK_REFERENCE](QUICK_REFERENCE.md) |
| Problems starting or running the app | [16 — Troubleshooting](16_TROUBLESHOOTING.md) |
| The full documentation index | [INDEX](INDEX.md) |
