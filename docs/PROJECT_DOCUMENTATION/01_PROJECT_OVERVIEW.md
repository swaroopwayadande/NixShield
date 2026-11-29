# 01 — Project Overview: What NixShield Is and Why It Exists

| Section | Topic |
| --- | --- |
| 1 | What NixShield is |
| 2 | Why it was created — the problem statement |
| 3 | Key ideas: Linux security auditing, system hardening, and the difference |
| 4 | Who should use NixShield |
| 5 | Supported operating systems and requirements |
| 6 | What NixShield checks |
| 7 | What NixShield does not check or do |
| 8 | Main features |
| 9 | Typical use cases |
| 10 | Simple examples of insecure configurations |
| 11 | Getting started and documentation map |

This document is written for a reader who is new to Linux security. Every technical term is
explained the first time it is used. All facts were checked against the source code; the
examples in Section 10 are marked **Illustrative** because they show made-up configuration
values, not evidence from a real audit.

For the concepts behind this document, see [04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md).
For the complete design, see [02 — System Architecture](02_SYSTEM_ARCHITECTURE.md). For the
honest list of what is missing, see [17 — Limitations and Roadmap](17_LIMITATIONS_AND_ROADMAP.md).

---

## 1. What NixShield is

**NixShield** is a local, **read-only** defensive security auditor for Linux hosts.

- **Local** means it runs on the same computer it inspects. It does not connect to remote
  machines.
- **Read-only** means it observes the computer but never changes it. It does not edit
  configuration files, restart services, add firewall rules, or change file permissions.
- **Defensive** means it helps the owner understand and improve their own system. It is not an
  attack tool.

The application does four things:

1. **Collects evidence** from the real host: the effective OpenSSH daemon configuration, the
   firewall implementation that is actually enforcing policy, network sockets listening for
   connections, account databases and sudoers rules, and file ownership and mode metadata.
2. **Evaluates that evidence** through 45 stable checks — 14 SSH, 8 firewall, 12 user and
   privilege, and 11 file-permission checks — and records a status, severity, explanation,
   evidence, impact, and remediation for each.
3. **Stores the results** in a local SQLite database so audits can be reviewed and compared over
   time.
4. **Presents and exports** the results through a browser dashboard and JSON, CSV, HTML, or PDF
   reports.

The central promise is stated in the project README and enforced in code: *read-only by
construction*. The command runner uses a small allow-list of executables and fixed argument
arrays, so an audit cannot be turned into a configuration change.

> **Term — daemon:** a program that runs in the background and provides a service. `sshd` is the
> OpenSSH daemon that accepts incoming SSH connections.
>
> **Term — evidence:** the raw observation behind a conclusion, such as the line
> `PermitRootLogin yes` printed by `sshd -T`.

---

## 2. Why it was created — the problem statement

Security checks on a Linux host are often performed by typing commands by hand. That approach
has several weaknesses, all of which NixShield is designed to address.

| Problem with ad-hoc checks | How NixShield addresses it |
| --- | --- |
| Command output is read once and forgotten, so there is no repeatable evidence. | Every audit is stored as a record with findings, checks, host facts, and scores. |
| The same configuration value can be judged inconsistently, especially when `Match` blocks, included files, and effective `sshd -T` values differ from the file on disk. | Stable check IDs (`SSH-001`–`SSH-014`, `FW-001`–`FW-008`, `USR-001`–`USR-012`, `PERM-001`–`PERM-011`) and one evaluation implementation per module produce consistent results. |
| Installed-but-inactive tools create false confidence — for example, treating UFW as the host firewall merely because the `ufw` command exists. | NixShield selects the implementation actually enforcing policy and reports unreadable or missing state honestly. |
| Hardening scripts can break a production host. | No remediation command exists anywhere in the codebase. The auditor only observes. |
| A single security score without its calculation cannot be reviewed. | Two scores are shown with their exact weights and deductions. |
| Findings need to be searchable and comparable across time. | A findings workspace, audit history, fingerprint-based comparison, and local deletion are provided. |

The intended result is an audit trail that a beginner can read, an administrator can defend, and
a reviewer can reproduce — without risking a configuration change.

---

## 3. Key ideas: Linux security auditing and system hardening

### What Linux security auditing means

A **security audit** is a structured examination of how a system is configured and exposed.
Instead of asking "is everything perfect?", an audit asks specific, repeatable questions:

- Is the SSH daemon installed, running, and configured safely?
- Does a firewall exist, and is it actually enforcing a default-deny inbound policy?
- Which services are listening on the network, and on which addresses?
- Are configuration files readable and owned by the expected account?
- Are there unexpected UID 0 accounts, empty password fields, or passwordless sudo rules?
- Are sensitive files, SSH keys, and privileged binaries protected by safe modes?

NixShield answers these questions from observable facts. A check result can be `PASS`, `FAIL`,
`WARNING`, `ERROR`, `SKIPPED`, or `NOT_APPLICABLE`. An unreadable check is never reported as a
pass — this is one of the project's most important design rules.

### What system hardening means

**System hardening** is the follow-up work of reducing a system's attack surface: disabling
unnecessary services, restricting login methods, tightening default firewall policy, and
removing weak algorithms.

The word **attack surface** means the sum of all ways an attacker could interact with the host —
for example, an open port, a permitted root login, or a weak cipher.

### Auditing versus automated hardening

| Aspect | Auditing (what NixShield does) | Automated hardening (what NixShield does not do) |
| --- | --- | --- |
| Goal | Discover and explain the current state. | Change the state to a desired configuration. |
| Actions | Run read-only commands, parse output, store evidence. | Edit `sshd_config`, restart `sshd`, add firewall rules, change file modes. |
| Risk to the host | Very low: no host state is modified. | Higher: a wrong rule or restart can cause an outage or lock out administrators. |
| Output | Findings, checks, scores, reports, and remediation * advice*. | Applied configuration changes. |
| Reversibility | Nothing to undo on the host. | Changes may need to be rolled back manually. |

NixShield deliberately stops at the first column. Each finding includes **remediation** text —
a human-readable suggestion — but the application never executes that suggestion. The operator
decides whether and when to make changes, using the documented Linux concepts in
[04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md).

---

## 4. Who should use NixShield

| Reader | Why it is useful | What to read first |
| --- | --- | --- |
| Beginners learning Linux security | Shows real effective configuration and explains each conclusion in plain language. | [04](04_LINUX_FUNDAMENTALS.md), then this document. |
| Students and hobbyists on Parrot, Kali, or Ubuntu | Provides a safe way to practise reading SSH, firewall, account, and file-permission state without modifying the host. | [01](01_PROJECT_OVERVIEW.md), [05](05_SSH_AUDITOR.md), [06](06_FIREWALL_AUDITOR.md), [20](20_USER_AUDITOR.md), [21](21_FILE_PERMISSIONS_AUDITOR.md). |
| System administrators | Gives repeatable evidence, historical comparison, and exports for review. | [02](02_SYSTEM_ARCHITECTURE.md), [08](08_SECURITY_SCORING.md), [10](10_DATABASE_AND_HISTORY.md). |
| Security reviewers and trainers | Provides a transparent scoring formula and stable check IDs that can be discussed and verified. | [07](07_FINDINGS_AND_SEVERITY.md), [08](08_SECURITY_SCORING.md). |
| Developers extending the project | Documents the layers, file responsibilities, and test suites. | [02](02_SYSTEM_ARCHITECTURE.md), [03](03_PROJECT_STRUCTURE.md), [15](15_TESTING_AND_VERIFICATION.md). |

NixShield is **not** intended as a remote multi-user security service, a compliance certification
tool, or a replacement for a full vulnerability scanner. It is a focused local auditor for SSH,
firewall, account privilege, and file-permission posture.

---

## 5. Supported operating systems and requirements

The README reports that NixShield is tested on **Parrot Security OS** and also works on **Kali
Linux** and **Ubuntu**. The tool reads standard Linux paths such as `/etc/ssh/sshd_config` and
uses standard utilities, so these distributions share the same evidence sources.

| Requirement | Reason |
| --- | --- |
| Linux host (Parrot, Kali, or Ubuntu) | The audited commands and paths are Linux-specific. |
| Node.js 20 or newer, with npm | The backend and frontend are JavaScript applications. |
| OpenSSH server and firewall utilities installed on the host | Without them, checks report `SKIPPED` or `NOT_APPLICABLE` rather than inventing results. |
| Read access to `/etc/ssh`, firewall policy, `ss` output, account databases, sudoers, and file metadata | Complete evidence needs permission to read these sources; otherwise checks report errors or skips. |
| Root access — optional | Some checks need elevated read access. Without it, they report an error or limitation instead of a pass. |

The README explicitly advises **not** running the Vite development server as root. If elevated
evidence is needed in the dashboard, only the backend should be started with elevated read
access. See [14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md) for commands.

---

## 6. What NixShield checks

### SSH — 14 checks (`SSH-001`–`SSH-014`)

The SSH engine inspects the **effective** OpenSSH configuration. "Effective" means the value the
daemon would actually use after defaults and included files, obtained primarily with
`sshd -T`.

| Area | Examples of what is inspected |
| --- | --- |
| Installation and service state | Is `sshd` present? Does systemd report the unit as active, inactive, or failed? |
| Authentication policy | `PermitRootLogin`, `PasswordAuthentication`, `PubkeyAuthentication`, `PermitEmptyPasswords`, keyboard-interactive authentication. |
| Session limits and forwarding | `MaxAuthTries`, `LoginGraceTime`, `X11Forwarding`. |
| File safety | Configuration file mode, group/world writability, and ownership. |
| Cryptography | Deprecated CBC ciphers, RC4/3DES, MD5/SHA1 MACs, and weak key exchange methods. |
| Additional directives | `PermitUserEnvironment`, `GatewayPorts`, `StrictModes no`, host-based authentication, and others. |
| Validation | Does `sshd -t` accept the configuration? |

The complete check-by-check reference is in [05 — SSH Security Auditor](05_SSH_AUDITOR.md).

### Firewall — 8 checks (`FW-001`–`FW-008`)

The firewall engine identifies which implementation is **actually enforcing** inbound policy —
UFW, nftables, or iptables — rather than trusting the mere presence of a tool.

| Area | Examples of what is inspected |
| --- | --- |
| Tool availability | Are `ufw`, `nft`, `iptables`, or `ip6tables` present? |
| Enforcing implementation | Is a policy actively applied, and which backend is it? |
| Default inbound policy | Is unmatched inbound traffic denied or accepted by default? |
| Unrestricted accepts | Are any inbound allow rules open to any source, and on which ports? |
| IPv6 policy | Is IPv6 inbound traffic subject to the same posture as IPv4? |
| Readability | Can the installed policy be read with the current privileges? |
| Outbound policy | Recorded for visibility; not treated as a weakness by itself. |
| Listening sockets | Are services bound to wildcard/non-loopback addresses or only to loopback? |

The complete check-by-check reference is in [06 — Firewall Security Auditor](06_FIREWALL_AUDITOR.md).

### Users and privileges — 12 checks (`USR-001`–`USR-012`)

This engine reads `/etc/passwd`, `/etc/group`, `/etc/shadow`, and sudoers files to review
privileged accounts, administrative group membership, shells, empty password fields, password
aging, and NOPASSWD rules. Password hashes are never printed or stored.

| Area | Examples of what is inspected |
| --- | --- |
| Account databases | Are passwd and group readable? Is there exactly one UID 0 account named `root`? Are UIDs unique? |
| Privilege | Who belongs to `sudo`, `wheel`, or `admin`, and are any of them system accounts? |
| Shells and passwords | Do system accounts have interactive shells? Are password fields empty or stored in passwd? |
| Sudoers | Are the files present/readable, and do they contain NOPASSWD rules? Missing sudoers is never a pass. |
| Aging and anomalies | Do interactive accounts have a bounded maximum password age? Are there unknown admin members or odd home paths? |

The complete check-by-check reference is in [20 — User & Privilege Auditor](20_USER_AUDITOR.md).

### File permissions — 11 checks (`PERM-001`–`PERM-011`)

This engine reads **metadata only** — path, mode, owner, group, and flags — using `lstat`. It never
follows links, never opens key material, and never changes a mode.

| Area | Examples of what is inspected |
| --- | --- |
| Sensitive files | Ownership and modes of passwd, group, shadow, gshadow, sudoers, crontab, and `sshd_config` |
| SSH key material | Host keys, user private keys, and `authorized_keys` permissions |
| Privileged binaries | SUID/SGID baseline, unexpected binaries, and writable privileged programs |
| Shared directories | Sticky bit on `/tmp`, `/var/tmp`, and `/dev/shm`; unexpected world-writable paths |
| Completeness | Symlinks, package ownership of unexpected binaries, and bounded-scan truncation |
| Temporary mount options | Advisory `findmnt` options for `/tmp`, `/var/tmp`, and `/dev/shm`; `nosuid`/`nodev` absence on Debian-family defaults is `SKIPPED`/INFO and not a failure, and `noexec` is recorded but never required |

The complete check-by-check reference is in
[21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md).

### Supporting capabilities

In addition to the 45 checks, NixShield provides system information collection, a findings
workspace, two transparent scores, audit history with comparison and deletion, a read-only
settings page, and four report formats. These are described in
[07](07_FINDINGS_AND_SEVERITY.md)–[12](12_REPORT_GENERATION.md).

---

## 7. What NixShield does not check or do

Being clear about scope is as important as listing features.

| Not included | What the code actually does |
| --- | --- |
| Automatic hardening of accounts or file modes | The user and permission engines produce advice only; no mode, owner, password, or account is changed by the auditor. |
| Automatic hardening or remediation | No code edits configuration, service state, firewall rules, or permissions. Remediation text is advice only. |
| Remote host scanning | The API binds to loopback and rejects non-loopback client addresses. All evidence comes from the local host. |
| Industry certification or compliance scoring | Both scores are explicitly described in the source as heuristic and "not an industry-certified rating". |
| Multi-user network service | There is no login or per-user access control in the API; it is designed for a single local operator. |
| Scheduled audits | There is no scheduler or cron integration; audits are started explicitly from the dashboard, the API, or the CLI. |

Further details are in [17 — Limitations and Roadmap](17_LIMITATIONS_AND_ROADMAP.md).

---

## 8. Main features

| Feature | What it means for the user |
| --- | --- |
| Read-only by construction | A fixed command allow-list, argument validation, no shell interpolation, and no remediation path. |
| 45 stable checks across four modules | Consistent IDs make results comparable across audits. |
| Honest evidence states | Missing tools, permission failures, timeouts, and unreadable files become `ERROR`, `SKIPPED`, or `NOT_APPLICABLE`, never a fabricated pass. |
| Findings workspace | Filter by severity, status, module, and text; inspect evidence; record a review status. |
| Audit history | Compare two audits by finding fingerprint and delete local audit records. |
| Two scores | A finding score and a separate check score, each with published weights. |
| Reports | JSON, CSV, HTML, and PDF exports built from a selected completed audit. |
| Local dashboard | Nine enabled pages: Overview, SSH, Firewall, Users & Privilege, File Permissions, Findings, History, Reports, and Settings. |
| Safety controls | Helmet CSP, CORS allow-list, loopback guard, 32 KiB body limit, rate limiting, strict Zod validation, timeouts, and output caps. |
| Verified test suite | 90 backend tests across 12 files and 9 frontend tests across 9 files pass; the production build succeeds. Captured output is in `report/evidence/npm-test.txt` and `report/evidence/npm-build.txt`. |

---

## 9. Typical use cases

1. **Baseline a new machine.** Run an audit after installing Linux, record the score and
   findings, then repeat after making changes.
2. **Prepare for a configuration review.** Export a PDF or HTML report that shows the exact
   evidence behind each conclusion.
3. **Investigate an exposure alert.** Open the Firewall page to see whether a listener is bound
   to all interfaces (`0.0.0.0` or `::`) and whether a matching unrestricted accept rule exists.
4. **Learn SSH configuration safely.** Change a directive on a test host, rerun the audit, and
   observe which check ID changes — without the auditor making any change itself.
5. **Track remediation work over time.** Mark findings as acknowledged or resolved in the local
   workspace and compare audits to see persistent versus resolved items.

---

## 10. Simple examples of insecure configurations

The values below are **illustrative** — they are examples constructed to show how a check
reacts, not output from a real scan of your computer.

| Illustrative configuration or state | What NixShield identifies | Result |
| --- | --- | --- |
| `PermitRootLogin yes` together with `PasswordAuthentication yes` | SSH-003 sees direct root password login. | `FAIL`, `CRITICAL`, plus a critical finding. |
| `PasswordAuthentication yes` | SSH-004 sees password guessing is possible. | `FAIL`, `MEDIUM`. |
| `PermitEmptyPasswords yes` | SSH-006 sees accounts with no password could authenticate. | `FAIL`, `CRITICAL`. |
| `X11Forwarding yes` | SSH-007 sees graphical forwarding enabled. | `WARNING`, `LOW`. |
| `MaxAuthTries 20` | SSH-008 sees more than 10 authentication attempts. | `FAIL`, `MEDIUM`. |
| `LoginGraceTime 0` | SSH-009 sees no time limit for unauthenticated connections. | `FAIL`, `MEDIUM`. |
| `/etc/ssh/sshd_config` is world-writable | SSH-010 sees any local user can modify SSH policy. | `FAIL`, `CRITICAL`, plus a critical finding. |
| UFW is active with `Default: allow (incoming)` | FW-003 sees that unmatched inbound traffic is accepted by default. | `FAIL`, `HIGH`. |
| iptables is the selected enforcing implementation and an INPUT accept rule allows TCP/2375 from any source | FW-004 maps port 2375 to the unauthenticated Docker API. | `FAIL`, `CRITICAL`. |
| `ip6tables` INPUT policy `ACCEPT` while IPv4 is restricted | FW-005 sees IPv6 bypassing the IPv4 posture. | `FAIL`, `HIGH`. |
| A listener on `0.0.0.0:3306` (MySQL) | FW-008 sees a wildcard listener on a high-risk port. | `FAIL`, `HIGH`. |
| Effective ciphers include `arcfour` or `3des-cbc` | SSH-012 flags deprecated algorithms. | `FAIL`, `HIGH`; other CBC suites such as `aes128-cbc` produce `WARNING`, `MEDIUM`. |
| Invalid directive causing `sshd -t` to exit non-zero | SSH-014 sees the daemon would reject the configuration. | `FAIL`, `HIGH`. |

Notice that informational observations — for example, recording the default outbound policy or
the active firewall implementation — do **not** lower the score. This is explained in
[08 — Security Scoring](08_SECURITY_SCORING.md).

---

## 11. Getting started and documentation map

The simplest verified way to start the whole project is:

```bash
cd ~/NixShield
./run.sh
```

`run.sh` installs dependencies if needed, builds the frontend if needed, starts the API on
`127.0.0.1:4780` and the dashboard on `127.0.0.1:5173`, and waits until both are ready. A one-off
command-line audit is also available with `npm run scan`. See
[14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md) and
[18 — Complete Beginner Walkthrough](18_BEGINNER_GUIDE.md).

| Document | Use it when you want to… |
| --- | --- |
| [02 — System Architecture](02_SYSTEM_ARCHITECTURE.md) | Understand how the browser, API, engines, database, and reports fit together. |
| [03 — Project Structure](03_PROJECT_STRUCTURE.md) | Find which file is responsible for what. |
| [04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md) | Learn the Linux terms used by NixShield. |
| [05 — SSH Auditor](05_SSH_AUDITOR.md) / [06 — Firewall Auditor](06_FIREWALL_AUDITOR.md) | Read every SSH and firewall check and its exact failure condition. |
| [20 — User Auditor](20_USER_AUDITOR.md) / [21 — Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md) | Read the account and file-mode checks, privacy guarantees, and false-positive rules. |
| [07 — Findings](07_FINDINGS_AND_SEVERITY.md) / [08 — Scoring](08_SECURITY_SCORING.md) | Interpret results and scores. |
| [09 — Backend and API](09_BACKEND_AND_API.md) / [10 — Database](10_DATABASE_AND_HISTORY.md) | Work with endpoints and stored data. |
| [11 — Frontend](11_FRONTEND_AND_UI.md) / [12 — Reports](12_REPORT_GENERATION.md) | Understand the UI and exports. |
| [13 — Security Engineering](13_SECURITY_ENGINEERING.md) | Review the read-only safety model. |
| [17 — Limitations and Roadmap](17_LIMITATIONS_AND_ROADMAP.md) | Know exactly what is not implemented. |
