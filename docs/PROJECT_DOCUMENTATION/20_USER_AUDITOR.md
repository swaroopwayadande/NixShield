# 20 — User & Privilege Auditor

| Section | Topic |
| --- | --- |
| 1 | What this module is for (beginner explanation) |
| 2 | Linux account basics: passwd, group, shadow, and sudoers |
| 3 | What NixShield reads — and what it never reads |
| 4 | Audit flowchart |
| 5 | Check-by-check reference (USR-001–USR-012) |
| 6 | Honest cases: errors, skips, and false positives |
| 7 | Privacy guarantees |
| 8 | Limits, related documents, and source files |

This document explains the **User & Privilege** audit module from first principles and then lists
every check in it. It is written for a reader who has never administered Linux accounts.

Everything below was verified against `backend/src/scanners/users.js`,
`backend/src/modules/users/userChecks.js`, `backend/src/utils/accounts.js`,
`backend/src/constants.js`, `frontend/src/pages/UsersPage.jsx`, and
`frontend/src/services/api.js`. The module is **Module 3 of 4** and is enabled by default through
`DEFAULT_AUDIT_MODULES = ['ssh', 'firewall', 'users', 'permissions']`.

---

## 1. What this module is for (beginner explanation)

A Linux host is only as secure as the accounts on it. A single unexpected account with **UID 0**
has full administrator power; a service account in an administrative group gives an attacker a
shortcut to that power; and an empty password field can let someone log in without a secret.

The user auditor asks twelve repeatable questions about those risks. It does **not** log in as any
account, change any password, or lock anything. It reads account databases, computes check
results, and explains what it saw. Any remediation text is advice for a human operator.

Two important words:

- **Account** — a named identity that can own files and run processes, such as `root`, `alice`, or
  `www-data`.
- **Privilege** — the permission to do administrative things. On Linux, privilege usually comes
  from UID 0, membership of a group such as `sudo` or `wheel`, or a sudoers rule.

---

## 2. Linux account basics: passwd, group, shadow, and sudoers

### 2.1 `/etc/passwd` — the account list

`/etc/passwd` is a plain-text list of all accounts. A simplified line looks like:

```text
alice:x:1000:1000:Alice:/home/alice:/bin/bash
```

The fields used by this auditor are the name (`alice`), the user ID (`1000`), the group ID
(`1000`), the home directory, the shell, and the password-field **state**. The auditor does not
need the password value itself: it classifies the field as `empty`, `shadow`, `locked`, or
`hash-present` and discards the rest.

A **UID** (user ID) is the number the kernel uses for access checks. `root` is UID 0. Linux
conventionally uses UIDs below 1000 for **system accounts** (services such as `www-data`) and
1000 or above for **interactive users**. UID 65534 is normally the `nobody` account and is not
treated as an interactive user.

### 2.2 `/etc/group` — group membership

`/etc/group` lists groups and their members. Three groups matter here: `sudo` (Debian/Ubuntu),
`wheel` (Red Hat family), and `admin` (some older distributions). Members of these groups can
normally run administrative commands through `sudo`.

Finding an administrator is **not** a verdict: a named human account with administrative rights
may be exactly what the operator intended. The auditor records an inventory so a reviewer can
confirm it.

### 2.3 `/etc/shadow` — password state and aging

`/etc/shadow` stores password hashes and aging data, and is usually readable only by root. The
auditor only needs two facts from it:

- whether the password field is **empty** (a serious weakness);
- the password **aging** fields: `maxDays` (maximum lifetime) and `lastChange` (when the password
  was last changed). A bounded lifetime is 365 days or less together with a recorded last-change
  day.

If shadow is unreadable, the auditor reports an error or a skip rather than claiming that no
empty passwords exist.

### 2.4 Sudoers and NOPASSWD

`/etc/sudoers` and the files under `/etc/sudoers.d` define who may run which commands as another
user. A rule containing `NOPASSWD:` allows a command without re-entering a password. A broad rule
(one containing `ALL` or `*`) is more consequential than a narrow rule for one command.

Sudoers files can be absent or unreadable to an unprivileged auditor. That is reported honestly:
missing sudoers is `SKIPPED`, never `PASS`.

---

## 3. What NixShield reads — and what it never reads

### 3.1 Evidence collected

| Source | What the scanner does with it |
| --- | --- |
| `/etc/passwd` | Parses accounts into name, UID, GID, home, shell, interactive flag, and password-field state |
| `/etc/group` | Parses groups and members; also treats accounts whose primary GID matches a group as members |
| `/etc/shadow` | Parses password **state** and aging fields only; hash values are not retained |
| `/etc/sudoers` | Reads text, keeps only normalized `NOPASSWD` rules, and strips comments |
| `/etc/sudoers.d` | Lists names, skips dot-files and links, and reads up to 50 files in sorted order |
| Check engine | Turns those hash-free snapshots into twelve stable check results |

### 3.2 Boundaries the scanner enforces

- Sudoers candidates are checked with `lstat`; a symbolic link is skipped and recorded as a
  limitation, so no link target is followed.
- Sudoers processing is capped at 50 drop-in files and 20 `NOPASSWD` evidence entries; each rule
  is normalized to whitespace-separated text and truncated to 180 characters.
- Comment text after `#` is removed before a rule is recorded.
- A missing sudoers file/directory is never reported as a pass; unreadable files produce `ERROR`.
- Unreadable passwd or group databases make all dependent checks `ERROR`.

No account is contacted, no password is tested, no shell is spawned, and no file is modified.

---

## 4. Audit flowchart

```mermaid
flowchart TD
    A["Run full scan: POST /api/scans or a module run endpoint"] --> B["Read passwd and group databases"]
    B --> C{"Both readable?"}
    C -- "No" --> D["Record ERROR checks and an incomplete finding"]
    C -- "Yes" --> E["Parse accounts, UIDs, shells, homes, and password-field states"]
    E --> F["Read shadow: states and aging only, never hashes"]
    E --> G["Read sudoers and sudoers.d with lstat, bounded and symlink-safe"]
    F --> H["Find UID 0, duplicate UIDs, admin groups, empty fields, aging"]
    G --> I["Extract normalized NOPASSWD rules only"]
    H --> J["evaluateUserChecks: 12 stable checks"]
    I --> J
    D --> J
    J --> K["Persist findings and checks in SQLite"]
    K --> L["GET /api/audit/users or UsersPage renders the slice"]
```

The same flowchart applies whatever page started the scan: `/api/audit/run/users`, like every
other module run endpoint, calls `scans.runScan()` for **all four enabled modules** and then returns
the users slice. The response also contains the complete scan under `run`.

---

## 5. Check-by-check reference (USR-001–USR-012)

Statuses follow the shared vocabulary: `PASS`, `WARNING`, `FAIL`, `ERROR`, `SKIPPED`, and
`NOT_APPLICABLE`. Only `FAIL` and `WARNING` affect the check score. Severity shown in parentheses
is the check severity assigned by the engine; a severity of `INFO` deducts zero.

| ID | Title / objective | Status conditions | Evidence shown | Remediation |
| --- | --- | --- | --- | --- |
| `USR-001` | **Account databases readable** — confirm the two base databases can be inspected. | `ERROR` if passwd or group is missing/unreadable; otherwise `PASS`. | `passwd: readable; group: readable` (or the unavailable state). | Grant read access to `/etc/passwd` and `/etc/group` and rerun. Unreadable databases are never a pass. |
| `USR-002` | **UID 0 accounts** — exactly one `root` account should hold UID 0. | `PASS` when exactly one UID 0 account is named `root`; `FAIL` (HIGH) when several share UID 0; `WARNING` (MEDIUM) when none or a non-`root` account holds it; `ERROR` if databases are unavailable. | Names of the UID 0 accounts, or the unreadable state. | Keep one root account; remove or renumber other UID 0 accounts after confirming they are not required. |
| `USR-003` | **Duplicate UIDs** — every account should have a distinct UID. | `PASS` when all UIDs are unique; `FAIL` (HIGH if UID 0 is shared, otherwise MEDIUM) when duplicates exist; `ERROR` if databases are unavailable. | `uid=<n>: name1, name2`, or `no duplicate UIDs found`. | Give every retained account a unique UID, starting with any shared UID 0. |
| `USR-004` | **Administrative group membership** — inventory `sudo`, `wheel`, and `admin`. | `PASS` (informational inventory) when databases are readable; `ERROR` otherwise. This check is not a verdict about the listed people. | `sudo: <members>; wheel: <members>; admin: <members>`, with `not defined` or `no members` where applicable. | Review the listed members periodically and confirm each still needs administrative rights. |
| `USR-005` | **System accounts in administrative groups** — service accounts should not administer the host. | `FAIL` (HIGH) when an account below UID 1000, other than root, is in an admin group; `PASS` when none are; `ERROR` if databases are unavailable. | `<name> (uid=<n>) in <group>`. | Remove the service account from the admin group unless a documented duty requires it. |
| `USR-006` | **Interactive shells on system accounts** — service accounts should not be able to log in interactively. | `WARNING` (MEDIUM) when an account with UID 1–999 has an interactive shell; `PASS` when none do; `ERROR` if databases are unavailable. | `<name> (uid=<n>, shell=<path>)`. | Set unused service shells to `nologin`; keep an interactive shell only where documentation requires it. |
| `USR-007` | **Empty password fields** — no account should have an empty password. | `FAIL` (CRITICAL) when passwd or shadow has an empty field; `PASS` when none are found in readable databases; `ERROR` if passwd or shadow is unreadable/missing. | Names tagged `(passwd)` or `(shadow)`, or `no empty password fields`. Hash values are never shown. | Lock the listed accounts and set a real authentication method. Never copy password fields into a report. |
| `USR-008` | **Password hashes stored in passwd** — `/etc/passwd` is world-readable, so hashes there are exposed. | `FAIL` (CRITICAL) when a hash is present in passwd; `PASS` when none are; `ERROR` if passwd is unreadable. | Account names only, with `password hash in passwd: <names>` or `no password hashes stored in passwd`. | Move authentication to `/etc/shadow` and lock or reset any exposed credential. |
| `USR-009` | **Sudoers configuration present and readable** — privilege rules must be inspectable. | `PASS` when sudoers files were read without following links; `SKIPPED` when sudoers is missing; `ERROR` when unreadable or only partially readable. | List of readable sudoers files, or the availability state plus limitations. | Keep sudoers readable by the auditor and rerun with sufficient privileges. Missing sudoers is never a pass. |
| `USR-010` | **NOPASSWD privileges in sudoers** — passwordless rules need review. | `WARNING` (HIGH for broad rules, otherwise MEDIUM) when rules exist; `PASS` when none exist in readable files; `ERROR` if sudoers is unreadable/partial; `SKIPPED` if sudoers is unavailable. | Normalized rules with source file, line, and `broad` or `specific` classification; comments and hashes omitted. | Require a password for administrative commands, or narrow any NOPASSWD rule to the smallest specific command and account. |
| `USR-011` | **Password aging policy on interactive accounts** — credentials should have a bounded lifetime. | `WARNING` (`INFO`, zero deduction) when an interactive account lacks a bounded age; `PASS` when `maxDays` ≤ 365 and `lastChange` is recorded; `ERROR` if shadow is unreadable/missing; `SKIPPED` if aging data was not supplied. | `name (maxDays=<n>, lastChange=<n>)`, labelled weak or bounded; or the shadow state. | Set a maximum password age of 365 days or less and keep last-change fields current. |
| `USR-012` | **Unusual account indicators** — look for stale or odd account data. | `WARNING` (MEDIUM) when an admin group lists an unknown account, an interactive UID is outside 1000–65533, or a home path is anomalous; `PASS` when none are; `ERROR` if databases are unavailable. | `unknown admin member`, `interactive UID outside range`, or `home anomaly` entries. | Confirm each indicator is intentional; remove stale members or correct anomalous home directories. |

The reference for this module is the Linux `passwd(5)` manual page
(`https://man7.org/linux/man-pages/man5/passwd.5.html`), stored on each check as a documentation
link that the application never fetches.

---

## 6. Honest cases: errors, skips, and false positives

### 6.1 Why a result may be incomplete

| Situation | Check behaviour | Correct reading |
| --- | --- | --- |
| passwd or group cannot be read | Dependent checks become `ERROR` | Privileged or empty-password accounts may exist; rerun with read access |
| shadow is root-only | `USR-007` and `USR-011` become `ERROR` (or `SKIPPED` for aging data) | The auditor cannot clear those accounts; it does not guess |
| No sudoers file found | `USR-009` and `USR-010` become `SKIPPED` | Privileges could not be inspected; not a clean result |
| Sudoers file is a symlink | Link skipped, limitation recorded | No target content is read or reported |
| No interactive users | `USR-011` evidence says so, with `PASS` if aging data was available | No account needed a bounded lifetime on this host |
| More than 50 drop-ins or 20 rules | Remainder omitted, limitation recorded | The result covers the bounded sample only |

### 6.2 False-positive awareness

Some observations are deliberately **not** failures:

- **Administrative accounts** (`USR-004`) are an inventory record. A named administrator is normal
  on most hosts; only the reviewer can decide whether each account is still required.
- **Aging weaknesses** (`USR-011`) use `INFO` severity even when reported as `WARNING`, so they
  do not lower the score. They are prompts for review, not proof of compromise.
- **Unknown admin members** and odd home paths (`USR-012`) are indicators. They can be stale
  configuration rather than hostile activity.
- **A system account in an admin group** (`USR-005`) does fail the check because the risk is real,
  but a documented service need can justify it. The operator, not the tool, makes that decision.
- **Empty fields and hashes** are reported by state only. Seeing `passwordField: "empty"` is a
  finding about configuration, not a claim that an account was compromised.

No finding is auto-remediated. The dashboard's workflow status records a review decision and never
changes the host.

---

## 7. Privacy guarantees

The user module is designed so that inspecting accounts does not expose secrets:

1. **No hash values are printed or stored.** `parseShadowDetails()` omits the hash field; the
   account scanner reports only states such as `empty`, `shadow`, `locked`, `hash-present`, or
   `set`.
2. **Check evidence is redacted.** The check factory applies redaction patterns for crypt hashes
   (`$id$salt$hash` form) and long opaque tokens before a check string is produced.
3. **Sudoers evidence is minimized.** Only whitespace-normalized `NOPASSWD` rules are kept;
   comments, unrelated directives, and hash-like strings are discarded, with caps of 20 rules and
   180 characters per rule.
4. **Structured finding evidence is scrubbed too.** The shared `scrubSecrets()` helper replaces
   Unix hash strings before persistence; the scanner itself never copies a shadow line into a
   finding.
5. **Read-only access.** There is no write, rename, delete, or password-changing call anywhere in
   the user scanner; no shell is spawned and no account is contacted.

Live verification on the development Parrot host returned 12 user checks with 7 passes, 1 warning,
and 4 errors, and the API responses contained no password hashes.

---

## 8. Limits, related documents, and source files

| Limit | Effect |
| --- | --- |
| Local only | No remote account database is inspected |
| Unprivileged runs | Root-only shadow and sudoers data produce errors/skips, not passes |
| Bounded sudoers scan | Only the first 50 drop-ins and 20 NOPASSWD rules are described |
| First 365-day rule | Aging is a heuristic: a bounded password lifetime is not proof of a strong password |
| No group policy simulation | Group membership is read as data; effective sudo rights depend on the full sudoers policy |

Source files: `backend/src/scanners/users.js`, `backend/src/modules/users/userChecks.js`,
`backend/src/utils/accounts.js`, `backend/src/constants.js`, `frontend/src/pages/UsersPage.jsx`,
`frontend/src/services/api.js`.

Related reading:

- [19 — End-to-End Execution](19_END_TO_END_EXECUTION.md) — how a run reaches the dashboard.
- [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md) — statuses and severity vocabularies.
- [08 — Security Scoring](08_SECURITY_SCORING.md) — why `INFO` results deduct zero.
- [21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md) — the companion module.
- [17 — Limitations and Roadmap](17_LIMITATIONS_AND_ROADMAP.md) — the honest scope boundary.
- [INDEX](INDEX.md) — the full documentation map.
