# 13 — Security Engineering

| Section | Topic |
| --- | --- |
| 1 | Beginner overview: the three security promises |
| 2 | Safe command execution |
| 3 | Path and filesystem safety |
| 4 | Secret scrubbing |
| 5 | HTTP-layer controls |
| 6 | Database and report safety |
| 7 | Privileges and the "read-only" guarantee |
| 8 | Honest gaps and limitations |
| 9 | Verification and further reading |

This document explains how NixShield protects the host it inspects and how it protects its own HTTP
interface. It was verified against `backend/src/utils/command.js`, `backend/src/utils/paths.js`,
`backend/src/utils/findings.js`, `backend/src/app.js`, `backend/src/middleware/*.js`,
`backend/src/config/index.js`, `backend/src/constants.js`, and the safety assertions in
`backend/tests/safety.test.js`.

> **Illustrative examples.** Command outputs and host values below are fictional illustrations. The
> allowlist, patterns, defaults, and control behavior are taken from source.

For the API itself, see [09 — Backend and API](09_BACKEND_AND_API.md). For host-audit concepts, see
[04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md), [05 — SSH Security Auditor](05_SSH_AUDITOR.md),
[06 — Firewall Security Auditor](06_FIREWALL_AUDITOR.md),
[20 — User & Privilege Auditor](20_USER_AUDITOR.md), and
[21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md).

---

## 1. Beginner overview: the three security promises

NixShield is a **defensive auditor**. Its design makes three promises:

| Promise | How it is enforced |
| --- | --- |
| **The host is not changed** | Scanners only read files and run fixed, read-only commands through a command runner that forbids shell interpretation; no remediation code exists |
| **The API is local-only** | The server binds to loopback and rejects non-loopback socket addresses; CORS is an additional browser-side check |
| **Evidence is handled carefully** | Paths are validated, hash-like strings are redacted, HTML is escaped, and CSV cells are protected against formula injection |

These promises have limits. Section 8 lists what is **not** guaranteed, including the absence of
authentication, TLS, and scheduled audits.

---

## 2. Safe command execution

### The command runner

All external host commands go through `createRunner()` in `backend/src/utils/command.js`, which
wraps Node's `child_process.execFile`. `execFile` starts a program directly — it does **not** start a
shell — so characters like `;`, `|`, `&&`, or `$()` cannot turn an argument into another command.

```mermaid
flowchart TD
    A[Scanner requests run name, args] --> B{name in ALLOWED map?}
    B -- no --> C[throw: Command is not allowed]
    B -- yes --> D{Every arg a string matching ARG_PATTERN?}
    D -- no --> E[reject: Invalid command arguments]
    D -- yes --> F[resolveBinary: first existing fixed path]
    F -- none --> G[availability: missing]
    F -- found --> H[execFile binary, args, shell:false, timeout, maxBuffer]
    H --> I{Result / error classification}
    I --> J[availability: ok]
    I --> K[availability: permission_denied]
    I --> L[availability: timeout]
    I --> M[availability: truncated]
```

### Binary allowlist

`resolveBinary(name)` only accepts names present in the `ALLOWED` map. It tries fixed absolute paths
in order and returns the first that exists; otherwise it returns `null`.

| Name | Fixed candidate paths |
| --- | --- |
| `sshd` | `/usr/sbin/sshd`, `/usr/bin/sshd` |
| `systemctl` | `/bin/systemctl`, `/usr/bin/systemctl` |
| `ufw` | `/usr/sbin/ufw`, `/sbin/ufw` |
| `nft` | `/usr/sbin/nft`, `/usr/bin/nft`, `/sbin/nft` |
| `iptables` | `/usr/sbin/iptables`, `/sbin/iptables` |
| `ip6tables` | `/usr/sbin/ip6tables`, `/sbin/ip6tables` |
| `ss` | `/usr/bin/ss`, `/bin/ss`, `/usr/sbin/ss`, `/sbin/ss` |
| `dpkg-query` | `/usr/bin/dpkg-query`, `/bin/dpkg-query` |
| `findmnt` | `/usr/bin/findmnt`, `/bin/findmnt`, `/usr/sbin/findmnt`, `/sbin/findmnt` |

Anything else — for example `bash`, `sh`, `curl`, or `rm` — is rejected before a process is started.
This is an allowlist, not a denylist.

### Argument validation

Every argument must be a string matching:

```js
const ARG_PATTERN = /^[\w./:=@,-]+$/;
```

That permits letters, digits, underscore, dot, slash, colon, equals, at sign, comma, and hyphen; it
excludes spaces, semicolons, pipes, quotes, backticks, newlines, shell metacharacters, and empty
strings. A single bad argument rejects the whole call. The tests confirm that `run('sshd', ['-T; id'])`
is rejected rather than executed.

### Execution options

| Option | Value | Effect |
| --- | --- | --- |
| `shell` | `false` | No shell is spawned; arguments are passed as an array |
| `timeout` | `config.commandTimeoutMs` (default `8000` ms) | A slow command is killed |
| `maxBuffer` | `512 * 1024` bytes (512 KiB) | Output above the cap produces `truncated` |
| `windowsHide` | `true` | Avoids a console window on Windows (not relevant on Linux) |

Output is also clamped after execution: `stdout` is sliced to `maxBuffer` and `stderr` to 8192
characters.

### Availability states

The runner never throws on an ordinary command failure. It resolves with an object describing the
outcome:

| `availability` | Trigger | `code` |
| --- | --- | --- |
| `missing` | No allowed binary exists on disk | `null` |
| `permission_denied` | `EACCES`/`EPERM`, or stderr/error text matches `permission denied`, `need to be root`, `superuser`, or `operation not permitted` (case-insensitive) | numeric error code or `1` |
| `timeout` | Process killed / `SIGTERM` | `null` |
| `truncated` | Error message matches `maxbuffer` | `null` |
| `ok` | Everything else, including a non-zero exit status from the program | numeric code or `1`; `0` on success |

Scanners use these states to report an incomplete check instead of claiming a pass. That is why a
non-root user typically sees "insufficient permissions" rather than a false "secure" result.

### Commands actually used

All invocations in `backend/src/scanners/` are read-only information requests:

| Module | Command and arguments | Purpose |
| --- | --- | --- |
| SSH | `sshd -T` | Print effective daemon configuration |
| SSH | `sshd -t` | Syntax-test the configuration |
| SSH | `systemctl is-active ssh` / `systemctl is-active sshd` | Determine service state (unit names are fixed literals) |
| Firewall | `ufw status verbose` | Read UFW status |
| Firewall | `nft list ruleset` | Read nftables rules |
| Firewall | `iptables -S` | Read IPv4 rules |
| Firewall | `ip6tables -S` | Read IPv6 rules |
| Firewall | `ss -tulpen` | List listening sockets |
| Permissions | `dpkg-query -S <path>` | Identify the owning package of an unexpected privileged binary only |
| Permissions | `findmnt -T <path> -o OPTIONS -n` | Read mount options for real, non-symlink temporary directories only |

The user scanner runs **no** external command; it reads account databases with `readFile` and
`lstat`. The permission scanner uses `lstat` and `readdir` for metadata and the two allow-listed
calls above (`dpkg-query` for unexpected privileged binaries, `findmnt` for shared temporary
mount options). The `findmnt` argument shape is fixed; symlinked temp paths are not queried. There
is no write path: no `ufw enable`, no `systemctl restart`, no config editing, no `chmod`/`chown`,
and no command built from user input.

---

## 3. Path and filesystem safety

`backend/src/utils/paths.js` provides the helpers used by configuration loading and the SSH/permissions
scanners.

### `assertSafeAbsolutePath(input)`

| Check | Rejected input example |
| --- | --- |
| Must be a non-empty string | `null`, `''` |
| Must not contain a NUL byte | `'/etc/ssh\0evil'` |
| Must start with `/` | `'../etc/shadow'` |
| After `path.normalize()`, must still be absolute and contain no `..` segment | a path whose normalization leaves `..` |

**Illustrative:** `assertSafeAbsolutePath('/etc/ssh/../../etc/shadow')` returns `/etc/shadow`. The
normalization collapses the traversal before the check, and the safety test explicitly accepts this
behavior. In other words, the helper rejects paths that *escape* after normalization; it does not
ban the `..` text itself if the result stays absolute.

### `isExcludedPath(candidate)`

Rejects the exact prefixes `/proc`, `/sys`, `/dev`, and `/run`, including anything below them
(`/proc/1`, `/sys/kernel`, etc.). It is applied to configured scan roots (`FILE_SCAN_SENSITIVE`,
`FILE_SCAN_SUID`, `FILE_SCAN_SSH_HOMES`) at config load time and to directories encountered by the
permissions file walk. This prevents expensive, unstable, or pseudo-filesystem reads.

### `isInsideRoot(root, candidate)`

Checks whether a resolved path stays inside a root directory. The helper exists and is exported, but
**no scanner currently calls it** — path safety in this version comes from the two functions above
plus explicit absolute paths in the SSH scanner.

### Read-only file access

The SSH scanner uses `fs.promises.readFile`, `lstat`, and `readdir`; the permissions scanner walks
directories with those same read operations. The safety test statically verifies that the scanner
directory contains no `child_process`, no `shell: true`, and no `unlink`, `rmSync`, `chmod`,
`writeFile`, `appendFile`, `rename`, or `copyFile` calls.

---

## 4. Secret scrubbing

`backend/src/utils/findings.js` implements `scrubSecrets(value)` before a finding is persisted. It
walks strings, arrays, and plain objects recursively and replaces hash-like strings with
`[redacted]` using:

```js
const HASH_RE = /\$(?:1|2a|2b|2y|5|6|y)\$\S+/g;
```

This targets common Unix password-hash prefixes (`$1$`, `$2a$`, `$2b$`, `$2y$`, `$5$`, `$6$`, `$y$`)
followed by non-whitespace characters.

**Illustrative:** evidence `{ "shadow": "$6$abcXYZ...", "user": "alice" }` becomes
`{ "shadow": "[redacted]", "user": "alice" }`.

The user module adds a second layer: `parseShadowDetails()` omits hash fields entirely, the user
check factory redacts crypt-hash and long-token patterns from check evidence, and sudoers parsing
keeps only normalized `NOPASSWD` rules (comments and hash-like strings are discarded). The
permission module collects metadata only, so it has no file contents to leak.

Limits to be honest about: this is a **narrow regex**, not a general secret scanner. API tokens,
plaintext passwords, or hashes with other prefixes are not automatically removed. Reports inherit
whatever was stored, so review evidence before sharing a report externally.

---

## 5. HTTP-layer controls

### Security headers (Helmet)

`backend/src/app.js` disables `X-Powered-By` and configures Helmet with these Content Security Policy
directives:

| Directive | Value | Meaning |
| --- | --- | --- |
| `defaultSrc` | `'self'` | Load resources only from this origin by default |
| `scriptSrc` | `'self'` | No inline or third-party scripts |
| `styleSrc` | `'self'`, `'unsafe-inline'` | Inline styles are allowed (needed by the React UI and HTML report style block) |
| `imgSrc` | `'self'`, `data:` | Local images and data URLs |
| `fontSrc` | `'self'` | Local fonts |
| `connectSrc` | `'self'` | Fetch/XHR only to this origin |
| `objectSrc` | `'none'` | No plugins/objects |
| `frameAncestors` | `'none'` | The page cannot be embedded in an iframe |
| `baseUri` | `'self'` | Base URL cannot be redirected elsewhere |

`crossOriginEmbedderPolicy` is explicitly set to `false`, so COEP headers are not emitted.

### CORS

The CORS middleware compares the request's `Origin` header with `config.corsOrigin` using exact
string equality. On mismatch it returns `403`. On match it sets `Access-Control-Allow-Origin`,
`Vary: Origin`, allowed methods (`GET,POST,PATCH,DELETE,OPTIONS`), and allowed header
(`Content-Type`). A preflight `OPTIONS` gets `204` immediately, before the rate limiter and the
loopback check. Requests with no `Origin` header simply continue.

CORS is a browser policy, not an access-control boundary: a script using `curl` can always send an
`Origin` header or omit it. The loopback check is the real network boundary.

### Loopback guard

`requireLocalhost` reads `req.socket.remoteAddress`, strips a leading `::ffff:` (IPv4-mapped IPv6),
and allows only `127.0.0.1` or `::1`. Anything else receives:

```json
{ "error": { "message": "This auditor is restricted to localhost. Use an SSH tunnel for remote viewing.", "code": "LOCALHOST_ONLY" } }
```

Note the absence of a `success` field — this response is written directly by the middleware, not by
the global error handler.

### Other controls

| Control | Implementation | Purpose |
| --- | --- | --- |
| Bind address | `loadConfig()` rejects any `HOST` other than `127.0.0.1`, `localhost`, or `::1` | The listening socket itself is loopback-only |
| Body size | `express.json({ limit: '32kb' })` | Bounds memory used for request bodies |
| Strict schemas | All 27 routes call `validate()` with strict Zod objects | Unknown body/params/query keys are rejected with `400 VALIDATION` |
| Rate limiting | `express-rate-limit` on `/api`, 180 requests/60 s by default, `standardHeaders: true`, `legacyHeaders: false` | Slows accidental or casual abuse; in-memory, per process |
| Request logging | `requestLog()` emits one JSON line with method, path, status, and duration | Operational visibility on stdout |
| Error logging | `errorHandler()` logs `500` errors with path and message | Diagnostics without exposing stack traces to clients |
| SPA fallback | Static frontend only when `frontend/dist/index.html` exists; `dotfiles: 'deny'`; fallback for non-API `GET`s only | Avoids leaking dotfiles and prevents API typos from returning `index.html` |
| No shell | `shell: false` in the command runner and no `child_process` in scanners | Blocks command injection through arguments |

Config precedence also matters: values already present in `process.env` win over `.env` file entries,
so an operator cannot accidentally override an explicit environment setting with the file.

---

## 6. Database and report safety

- **Database writes are application-owned.** The only writes are to NixShield's own SQLite file:
  scan/finding/check rows, settings metadata, and finding status updates. The scans table is the
  only place a `DELETE` is issued (the History delete endpoint); `ON DELETE CASCADE` removes child
  rows because `foreign_keys = ON`.
- **No remediation path exists.** A finding's `remediation` string is advice for a human; nothing in
  the codebase applies it.
- **Report escaping.** HTML output escapes `& < > " '` through `escapeHtml()`. CSV cells double
  quotes and prepend an apostrophe when a value starts with `=`, `+`, `-`, `@`, tab, or carriage
  return, reducing spreadsheet formula-injection risk. JSON relies on JSON serialization. PDF is
  drawn with PDFKit text calls. See [12 — Report Generation](12_REPORT_GENERATION.md).
- **Reports are not written to disk.** PDF/CSV/HTML are built in memory and streamed to the client.
  `REPORTS_DIR` is parsed in config but unused.

---

## 7. Privileges and the "read-only" guarantee

NixShield works without root, but some evidence (for example root-readable SSH files or firewall
rules) may be unavailable. The correct response to insufficient privilege is an incomplete check,
not a silent pass: the runner reports `permission_denied` and `systemService` exposes
`privileges.isRoot` plus an explanatory message so the dashboard can warn the user.

**Root is deliberately discouraged.** Running the whole dashboard as root would give the HTTP
process — including Express, the frontend, and every dependency — full administrative privilege.
The project README recommends:

- normal operation as an unprivileged user;
- `sudo -E npm run scan` for a one-off CLI audit needing elevated read access;
- if elevated evidence is needed in the dashboard, start **only the backend** with
  `sudo -E npm run start -w backend` and keep the Vite dev server under the normal account.

**Illustrative** privilege view from `GET /api/system/info` (fictional values):

```json
{
  "privileges": {
    "isRoot": false,
    "uid": 1000,
    "euid": 1000,
    "sudoUser": null,
    "message": "The auditor is running as an unprivileged user. Checks that need root will report insufficient permissions instead of passing."
  }
}
```

The read-only guarantee is therefore: **the audit path never modifies the host**. It does write its
own database, and it does let an authenticated-at-the-OS-level local user change finding workflow
statuses or delete history through the API — those are application data operations, not host changes.

---

## 8. Honest gaps and limitations

| Gap | Actual behavior in this version | Practical impact |
| --- | --- | --- |
| No authentication or authorization | Anyone able to reach the loopback port can call every endpoint | Any local process/user can read history, change statuses, or delete audits |
| No TLS | HTTP only | Fine for loopback; tunneling is required for remote viewing |
| CORS is not a trust boundary | It is an exact-origin browser check; non-browser clients can ignore it | The loopback guard, not CORS, enforces local-only access |
| Error envelope inconsistency | `LOCALHOST_ONLY` has only `error`; the `CORS` 403 in `app.js` currently **does** include `success: false`, unlike the loopback body | Clients must not assume `success` exists on every 403 |
| Non-`AppError` errors become 500 | Malformed JSON or a body over 32 KiB is formatted as `500 INTERNAL` instead of `413` | Error codes can be misleading during debugging |
| Rate limiting is in-memory | Counter resets on restart and is per process | Not a distributed or durable defense |
| Preflight before loopback | `OPTIONS` with an allowed `Origin` returns 204 before `requireLocalhost` and rate limiting | Expected for browsers; worth knowing when testing with `curl` |
| Check severity `INFO` deducts 0 | `scoreChecks()` weights are `CRITICAL:20, HIGH:10, MEDIUM:5, LOW:2, INFO:0`; unknown severities also deduct 0 | Informational check failures do not lower the check score |
| Permission scan is bounded | `MAX_SCAN_FILES` (5000) and `SCAN_TIMEOUT_MS` (20 000 ms) stop the walk; `/proc`, `/sys`, `/dev`, and `/run` are excluded | Large trees may be only partially inspected; truncation is a `WARNING`, never a clean pass |
| Symlink targets are never assessed | Both scanners use `lstat` and skip links; the user module also skips sudoers links | A link itself is recorded; the target's mode or contents are outside the audit |
| Unknown package ownership stays unknown | `dpkg-query -S` is allow-listed but only used for unexpected privileged binaries; a failed/missing query yields `unknown` | `PERM-010` reports `WARNING` rather than treating unknown as safe |
| Missing sudoers is never a pass | User checks mark absent sudoers `SKIPPED` and unreadable sudoers `ERROR` | Privileges cannot be silently cleared without readable policy |
| Mount-option data is advisory | `PERM-011` consumes only `findmnt` metadata; no data is `SKIPPED`, denied/timeout/truncated is `ERROR`, and Debian-family defaults missing `nosuid`/`nodev` are `SKIPPED`/INFO | Default Debian-family mounts are not reported as a failure; `noexec` is never a failure itself |
| Unreadable policy descriptions are explicit | `ERROR` and `NOT_APPLICABLE` text in the SSH, firewall, and user engines states that the result is unknown, is not a pass, and may require root privileges | Status logic is unchanged; readers are less likely to misread an unknown state as a clean result |
| No scheduled audits | Nothing inserts scans on a timer | Continuous monitoring must be built externally |
| Regex-only secret scrubbing | Only hash-like strings matching `HASH_RE` are redacted | Other sensitive values can remain in evidence/reports |
| Path normalization accepts collapsed `..` | `assertSafeAbsolutePath()` normalizes before rejecting `..` segments; `/etc/ssh/../../etc/shadow` becomes `/etc/shadow` | Safe against escape, but the input text is not rejected outright |
| `isInsideRoot()` is unused | Exported helper is not called by current scanners | Do not assume containment checks are applied to every file read |
| `checks.module` has no foreign key | Unlike `findings.module`, it is plain TEXT | A malformed check row could contain an unknown module id |
| No undo / deletion audit trail | DELETE is immediate; only stdout request logs record it | History loss is permanent |
| Heuristic scoring | Scores are subtractive rules, not a certification | Do not treat a 100 as proof of compliance |

---

## 9. Verification and further reading

The repository includes a dedicated safety suite, `backend/tests/safety.test.js`, which verifies:

- scanners contain no shell/command construction or mutating filesystem calls;
- the runner uses `shell: false`;
- unapproved commands and invalid arguments are rejected;
- unsafe paths and non-loopback bind addresses are rejected;
- excluded filesystems cannot be configured as scan roots;
- non-loopback API clients receive `403 LOCALHOST_ONLY`.

`backend/tests/api.test.js` additionally verifies validation errors, concurrent-scan rejection,
status rescoring, HTML escaping, CSV/JSON/PDF output, comparison pointers, and cascade deletion.
`backend/tests/userChecks.test.js` and `permissionChecks.test.js` verify the two newer engines,
including hash-free evidence, missing sudoers, symlink handling, SUID baselines, and bounded-scan
completeness. See [15 — Testing and Verification](15_TESTING_AND_VERIFICATION.md) for current
counts.

For the practical side of these controls, see
[09 — Backend and API](09_BACKEND_AND_API.md) (middleware order and error bodies),
[10 — Database and History](10_DATABASE_AND_HISTORY.md) (cascade deletes and stored evidence), and
[12 — Report Generation](12_REPORT_GENERATION.md) (escaping and in-memory generation). For what is
intentionally out of scope, see [17 — Limitations and Roadmap](17_LIMITATIONS_AND_ROADMAP.md).
Return to the [documentation index](INDEX.md) for the full list.
