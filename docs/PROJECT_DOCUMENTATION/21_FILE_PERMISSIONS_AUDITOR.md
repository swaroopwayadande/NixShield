# 21 — File Permissions Auditor

| Section | Topic |
| --- | --- |
| 1 | What this module is for (beginner explanation) |
| 2 | Linux file modes, ownership, SUID/SGID, and sticky bits |
| 3 | What NixShield inspects — and what it deliberately avoids |
| 4 | Audit flowchart |
| 5 | Check-by-check reference (PERM-001–PERM-011) |
| 6 | Why many observations are not vulnerabilities (false positives) |
| 7 | Privacy and read-only guarantees |
| 8 | Limits, related documents, and source files |

This document explains the **File Permissions** audit module from first principles and then lists
every check in it. It is written for a reader who has never worked with Unix permission bits.

Everything below was verified against `backend/src/scanners/permissions.js`,
`backend/src/modules/permissions/permissionChecks.js`, `backend/src/utils/paths.js`,
`backend/src/config/index.js`, `frontend/src/pages/PermissionsPage.jsx`, and
`frontend/src/services/api.js`. The module is **Module 4 of 4** and is enabled by default through
`DEFAULT_AUDIT_MODULES = ['ssh', 'firewall', 'users', 'permissions']`.

---

## 1. What this module is for (beginner explanation)

Linux decides who may read, write, or execute a file using permission bits attached to that file.
If a sensitive configuration file is writable by everyone, any local account can change security
policy. If a privileged program is writable by other users, they can replace code that runs with
root powers. If a shared temporary directory lacks its sticky bit, users can delete each other's
files.

The file-permissions auditor answers eleven stable questions about those conditions. It reads only
**metadata** — the path, mode, owner, group, flags, package name, and mount option names — never
file contents. It never changes a mode, an owner, or a mount; all remediation text is advice for an
operator.

---

## 2. Linux file modes, ownership, SUID/SGID, and sticky bits

### 2.1 Mode bits and octal notation

Every file has three sets of permissions:

| Who | Bit example | Meaning |
| --- | --- | --- |
| Owner (`u`) | `0600` | Only the owner can read and write |
| Group (`g`) | `0640` | Owner reads/writes; owning group may read |
| Other (`o`) | `0644` | Everyone may read; only the owner may write |

Mode `0777` gives everyone read, write, and execute permission. A **world-writable** file has the
`o+w` bit set; **group-writable** means `g+w` is set. NixShield reports the mode in four-digit octal
form, for example `0640`.

### 2.2 Ownership

Each file has a numeric owner UID and group GID. System configuration should normally be owned by
root (`uid=0`). A non-root owner of `/etc/shadow` or a sudoers file is significant because that
owner can change authentication policy.

### 2.3 SUID and SGID

- **SUID** (`setuid`, bit `04000`) makes a program run with the privileges of its **owner**, usually
  root.
- **SGID** (`setgid`, bit `02000`) makes it run with the privileges of its **group**.

A small, expected set of these binaries (`sudo`, `su`, `passwd`, `ping`, `mount`, and others) is
normal on Linux. NixShield keeps that set as a **baseline** and does not report baseline binaries as
weaknesses merely because they are privileged.

### 2.4 Sticky bit

The **sticky bit** (bit `01000`) on a shared directory such as `/tmp` stops one user from deleting
or renaming another user's files. Mode `1777` is the familiar setting for a world-writable shared
directory: writable by everyone, but with the sticky bit protecting each file's owner.

### 2.5 `lstat` and symlinks

`lstat` reports information about a **symbolic link itself**, while `stat` would follow the link
and describe its target. NixShield uses `lstat` everywhere in this module, so a link is recorded as
a link and the target is never inspected. This prevents an unexpected link from redirecting an
audit into an unintended file.

### 2.6 Package ownership

On Debian-family systems, `dpkg-query -S <path>` reports which installed package owns a file.
NixShield uses this **only** for privileged binaries outside the known baseline. An owned binary is
more likely to be a legitimate distribution file; unknown ownership is reported as `WARNING`, not
as a clean `PASS`.

### 2.7 Temporary filesystem mount options

Mount options such as `nosuid` and `nodev` can limit what a local account does with files created on
a shared temporary filesystem. NixShield reads them with `findmnt -T <path> -o OPTIONS -n` for real,
non-symlink directories only. This is **advisory**: `PERM-011` never mounts, remounts, or edits
`/etc/fstab`. The distribution family is read from the `ID` field of `/etc/os-release`; `debian`,
`ubuntu`, `kali`, and `parrot` map to the Debian family, while any other ID or an unreadable file
maps to `other`. `ID_LIKE` is not used.

---

## 3. What NixShield inspects — and what it deliberately avoids

### 3.1 Facts collected by the scanner

| Area | What is examined |
| --- | --- |
| Sensitive files | `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/ssh/sshd_config`, `/etc/crontab`, `/etc/sudoers.d/*`, SSH host keys, user private keys, and `authorized_keys` |
| Privileged binaries | Files with SUID/SGID bits under `/bin`, `/sbin`, `/usr/bin`, and `/usr/sbin` |
| Temporary directories | `/tmp`, `/var/tmp`, and `/dev/shm` are inspected directly with `lstat`, never walked |
| World-writable paths | Discovered during the bounded directory walk, excluding shared temporary directories and privileged binaries |
| Symlinks | Recorded when encountered on inspected paths; never followed |
| Package ownership | `dpkg-query -S` for unexpected privileged binaries only |
| Temporary mount options | Real, non-symlink `/tmp`, `/var/tmp`, `/dev/shm` paths are queried with `findmnt -T <path> -o OPTIONS -n`; only path, availability, and option names are kept |
| Distribution family | `ID` from `/etc/os-release` maps `debian`/`ubuntu`/`kali`/`parrot` to the Debian family; everything else is `other` |

### 3.2 Bounds and exclusions

- The directory walk is limited by `MAX_SCAN_FILES` (default 5000 files) and `SCAN_TIMEOUT_MS`
  (default 20 000 ms). Reaching either limit sets `truncated = true`, which is reported as a
  warning — an incomplete scan is never called clean.
- Paths under `/proc`, `/sys`, `/dev`, and `/run` are excluded from configured roots and from the
  walk. They are virtual or volatile filesystems where metadata would be misleading or expensive
  to collect.
- Configured roots must be absolute and safe; path traversal is validated by
  `assertSafeAbsolutePath()`.
- Unreadable paths are counted (up to a sample limit) and reported as limitations.
- Only regular files and directories are assessed as filesystem objects. The scanner parses
  `/etc/passwd` and `/etc/group` only to discover home directories; it never opens the contents of
  an inspected sensitive file or key file.

---

## 4. Audit flowchart

```mermaid
flowchart TD
    A["Run full scan: POST /api/scans or a module run endpoint"] --> B["Resolve safe roots and excluded paths"]
    B --> C["lstat sensitive files and SSH key paths"]
    B --> D["Bounded walk of sensitive roots and executable roots"]
    B --> E["lstat /tmp, /var/tmp, /dev/shm directly"]
    D --> F["Collect SUID/SGID binaries, world-writable paths, symlinks"]
    F --> G{"Unexpected privileged binary?"}
    G -- "Yes" --> H["dpkg-query -S for owning package only"]
    G -- "No" --> I["Keep as baseline evidence; no package query"]
    E --> N["read /etc/os-release ID; findmnt for real temp dirs only"]
    H --> J["Build metadata-only facts plus scan limits"]
    I --> J
    C --> J
    N --> J
    J --> K["evaluatePermissionChecks: 11 stable checks"]
    K --> L["Persist findings and checks in SQLite"]
    L --> M["GET /api/audit/permissions or PermissionsPage renders the slice"]
```

As with every module run endpoint, `/api/audit/run/permissions` calls `scans.runScan()` for all
four enabled modules and returns the permissions slice plus the complete scan under `run`.

---

## 5. Check-by-check reference (PERM-001–PERM-011)

Only `FAIL` and `WARNING` affect the check score. A severity of `INFO` deducts zero. "Unknown"
means the auditor could not establish a fact; it is never converted into a pass.

| ID | Title / objective | Status conditions | Evidence shown | Remediation |
| --- | --- | --- | --- | --- |
| `PERM-001` | **Sensitive file ownership and mode** — general system files should be root-owned and tight. | `FAIL` (CRITICAL) if world-writable; `FAIL` (HIGH) if non-root-owned; `WARNING` (MEDIUM) if group-writable; `PASS` when root-owned and not group/world-writable; `ERROR` if metadata is denied; `SKIPPED` if no files found. | Path, mode, uid, gid, and flags. | Restore `root:root` and mode `0644` or stricter; remove group/other write. |
| `PERM-002` | **Shadow and gshadow restrictive permissions** — password state must be private. | `FAIL` (CRITICAL) if world-writable; `FAIL` (HIGH) if readable or writable beyond root and the optional shadow group; `PASS` for `0600 root:root` or `0640 root:shadow`; `SKIPPED` if no shadow file; `ERROR` if metadata is denied. | Path, mode, uid, gid; `shadow-group-read` where allowed. | Restore mode `0600 root:root` or `0640 root:shadow`. No hash content is reported. |
| `PERM-003` | **sudoers and sudoers.d permissions** — privilege policy must not be writable by others. | `FAIL` (CRITICAL) for a world-writable sudoers file; `FAIL` (HIGH) for a world-writable sudoers.d directory or group-writable/non-root-owned file; `PASS` for root-owned files (normally `0440`) and a safe directory; `SKIPPED` when nothing was found. | Path, mode, uid, gid, and write flags. | Restore root ownership, mode `0440` on files and `0755` or stricter on the directory. |
| `PERM-004` | **SSH host keys, private keys and authorized_keys permissions** — keys must not be readable or writable by others. | `FAIL` (CRITICAL) if a private key is world-readable; `FAIL` (HIGH) if key material is writable beyond its owner, a private key is group-accessible, or a host key is not root-owned; `PASS` when owner-only and not writable by others; `SKIPPED` if no key material was found. | Path, mode, uid, gid, and key category. | Use mode `0600` for host and user private keys; `0600` or `0644` for `authorized_keys`. Never replace key material from the audit. |
| `PERM-005` | **SUID/SGID baseline and unexpected privileged binaries** — know which privileged programs exist. | `FAIL` (CRITICAL if world-writable, otherwise HIGH) when an unexpected binary is writable or non-root-owned; `WARNING` (MEDIUM) for unexpected but safe binaries; `WARNING` (`INFO`) for known optional helpers; `PASS` when only baseline binaries are found; `SKIPPED` when none exist. | Path, mode, uid, gid, SUID/SGID flags, and owning package name where queried. | Keep baseline binaries packaged, root-owned, and unwritable; investigate unexpected ones before clearing any bit. |
| `PERM-006` | **World-writable or writable SUID/SGID binaries** — a writable privileged binary is always a defect. | `FAIL` (CRITICAL) if world-writable, `FAIL` (HIGH) if group-writable, regardless of baseline status; `PASS` when no privileged binary is writable by group or other; `SKIPPED` if none were inspected. | Path, mode, uid, gid, and write flag. | Remove group/other write immediately and reinstall the owning package if the binary may have changed. |
| `PERM-007` | **World-writable temporary directories have a sticky bit** — shared directories must protect each user's files. | `FAIL` (HIGH) if a shared temporary directory lacks the sticky bit; `WARNING` (MEDIUM) if the path is a symlink; `ERROR` if access was denied; `PASS` when every inspected directory has the sticky bit; `SKIPPED` if none were inspected. | Path, mode, uid, gid, `sticky` or `no-sticky-bit`. | Restore mode `1777` with root ownership, or remove world write when sharing is unnecessary. |
| `PERM-008` | **Unexpected world-writable directories and files** — find writable paths outside known shared locations. | `FAIL` (CRITICAL) for a world-writable sensitive file; `FAIL` (HIGH) for a sensitive directory; `WARNING` (LOW) for ordinary world-writable paths; `WARNING` (MEDIUM) if the scan was truncated; `WARNING` (LOW) if paths were unreadable; `SKIPPED` if nothing was visited; `PASS` when none were found in a complete scan. | Path, mode, uid, gid, file/directory flag, plus scan limits. | Remove world write unless a documented shared workflow requires it; keep security-relevant paths root-owned. |
| `PERM-009` | **Symlinks on sensitive paths are handled safely** — links must be seen, not followed. | `WARNING` (`INFO`, zero deduction) when links were encountered; `PASS` when none were; links are never a `FAIL` by themselves. | Link path, mode, uid, gid, and `symlink-not-followed`. | Review each link and replace unexpected links with real root-owned files after confirming the target. |
| `PERM-010` | **Package ownership verification and bounded scan completeness** — confirm coverage and provenance. | `WARNING` (MEDIUM) if the scan was truncated or unexpected privileged binaries have unknown package ownership; `WARNING` (LOW) if paths were unreadable; `PASS` only when the scan completed and every unexpected binary matched an owning package (or none needed one). | Truncation/visited/maxFiles/timeout, or binaries with `package=<name>` / `ownership=unknown:<reason>`. | Rerun with `dpkg-query` available and a larger file limit; investigate binaries with no owning package. |
| `PERM-011` | **Mount options for shared temporary filesystems** — advisory review only. | `SKIPPED` if there is no usable `findmnt` data; `ERROR` for `permission_denied`/`timeout`/`truncated`; `PASS` only when every inspected mount has both `nosuid` and `nodev`; Debian family missing those options gives `SKIPPED` (`INFO`) and is explicitly **not a failure**; other families give `WARNING` (`INFO`) and are not a pass. `noexec` is recorded but never a failure. | Path, family, availability, and option names from `findmnt`. | Review options against local policy before adding `nosuid` or `nodev`; `noexec` is not required for shared temporary directories. |

The reference stored on each check is the CIS Distribution Independent Linux benchmark page
(`https://www.cisecurity.org/benchmark/distribution_independent_linux`). It is a documentation
link only; the application never fetches it.

---

## 6. Why many observations are not vulnerabilities (false positives)

A permission scan produces **observations** as well as failures. The following rules exist
specifically to avoid crying wolf:

| Observation | Why it is not automatically a vulnerability |
| --- | --- |
| Standard SUID/SGID binaries such as `sudo`, `su`, `passwd`, `ping` | They are the expected administrative baseline (`PERM-005 PASS`). Their presence is recorded as evidence, not as ten separate weaknesses. |
| Known optional helpers (`newuidmap`, `newgidmap`, `ntfs-3g`, `pppd`) | They are classified as `knownExtra` and yield at most a `WARNING`/`INFO`, never a failure. |
| An unexpected privileged binary that is root-owned, safe-mode, and owned by a package | It is a `WARNING`/`MEDIUM` for review, not a `FAIL`: a distribution package can legitimately install a privileged helper. |
| Package ownership cannot be determined | `PERM-010` reports `WARNING` (unknown is not treated as clean), but the binary is not called malicious. |
| A symlink on an inspected path | The link is recorded with `lstat`, a `WARNING`/`INFO` is raised, and the target is not judged. A link alone does not prove harm. |
| World-writable `/tmp`, `/var/tmp`, `/dev/shm` with mode `1777` | These are shared directories by design; `PERM-007` passes when the sticky bit is present. |
| Ordinary world-writable paths elsewhere | They are `WARNING`/`LOW` review items; some applications genuinely need shared write access. |
| Debian-family temp mounts without `nosuid`/`nodev` | Default Debian-family mounts commonly omit both options. `PERM-011` reports `SKIPPED`/`INFO` with an explicit "not a failure" explanation; the sticky bit is still assessed by `PERM-007`. |
| Shared temp mounts without `noexec` | `noexec` is written into the evidence but is never a failure condition for a shared temporary directory. |
| Bounded scan truncated or paths unreadable | The auditor reports reduced coverage instead of claiming a clean result — but also does not invent a failure. |

Conversely, two conditions are treated as definite failures because they are unsafe regardless of
intent: a **world-writable sensitive file or sudoers file**, and a **writable SUID/SGID binary**.

A reviewer should confirm every `WARNING` against local policy before changing anything. NixShield
never applies a remediation itself.

---

## 7. Privacy and read-only guarantees

1. **Metadata only.** The check engine receives paths, modes, UIDs, GIDs, flags, and an optional
   package name. It never receives file contents, key material, or command output text.
2. **No inspected file contents are opened.** The scanner uses `lstat`, `readdir`, one
   allow-listed `dpkg-query -S` invocation, and the fixed `findmnt -T <path> -o OPTIONS -n`
   invocation. It reads `/etc/passwd`, `/etc/group`, and `/etc/os-release` only for account and
   distribution identifiers; it never opens a sensitive file, key file, or directory target for
   content.
3. **Links are never followed.** `lstat` records the link itself; traversal skips symbolic links
   after recording them.
4. **Bounded and excluded.** File count and time limits plus `/proc`, `/sys`, `/dev`, and `/run`
   exclusions keep the scan finite and avoid unstable pseudo-filesystems. The temporary directories
   are inspected directly and never walked, including `/dev/shm`.
5. **No host changes.** There is no `chmod`, `chown`, `unlink`, `rename`, `writeFile`, or shell
   invocation in the scanner. All remediation strings are human advice.
6. **No secrets in evidence.** Because no file contents are read, password hashes and private keys
   cannot enter the report; the generic `scrubSecrets()` helper still applies to all findings.

Live verification on the development Parrot host returned 11 permission checks with 8 passes,
2 warnings, and 1 skipped (`PERM-011`, `INFO` severity on Debian-family defaults). The sticky bit
still passed as `PERM-007`, and no key material or hashes appeared in the API responses. Captured
output: `report/evidence/live-summary.txt` and `report/evidence/scan.json`.

---

## 8. Limits, related documents, and source files

| Limit | Effect |
| --- | --- |
| Debian-family package query | `dpkg-query -S` is used only for unexpected privileged binaries; on other distributions ownership stays `unknown` (`WARNING`) |
| Advisory mount-option check | `PERM-011` reads `findmnt` options but does not enforce mount hardening; Debian-family defaults are `SKIPPED`/INFO, not a failure, and `noexec` is never required |
| Bounded walk | Large trees can be truncated; coverage is reported as a warning, not a pass |
| Metadata only | A correct mode does not prove that the file's *contents* are safe |
| No symlink target analysis | Links are recorded, not resolved; a safe-looking link may still need manual review |
| No compliance mapping | Checks follow general Linux good practice, not a formal CIS/STIG score |

Source files: `backend/src/scanners/permissions.js`,
`backend/src/modules/permissions/permissionChecks.js`, `backend/src/utils/paths.js`,
`backend/src/config/index.js`, `frontend/src/pages/PermissionsPage.jsx`,
`frontend/src/services/api.js`.

Related reading:

- [20 — User & Privilege Auditor](20_USER_AUDITOR.md) — the companion module.
- [13 — Security Engineering](13_SECURITY_ENGINEERING.md) — the read-only safety model.
- [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md) — check and finding vocabularies.
- [08 — Security Scoring](08_SECURITY_SCORING.md) — why `INFO` results deduct zero.
- [19 — End-to-End Execution](19_END_TO_END_EXECUTION.md) — how a run reaches the dashboard.
- [INDEX](INDEX.md) — the full documentation map.
