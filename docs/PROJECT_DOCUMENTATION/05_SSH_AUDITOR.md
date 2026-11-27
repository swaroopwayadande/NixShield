# 05 — SSH Security Auditor

| Section | Topic |
| --- | --- |
| 1 | SSH fundamentals |
| 2 | NixShield SSH implementation |
| 3 | Configuration parsing and effective values |
| 4 | Complete SSH audit execution flowchart |
| 5 | Check-by-check reference |
| 6 | Missing, inactive, and permission-denied cases |
| 7 | Limitations |

This document explains SSH from the beginning and then documents every SSH check implemented
by NixShield. All check IDs and conditions were verified against
`backend/src/modules/ssh/sshChecks.js` and `backend/src/scanners/ssh.js`.

---

## 1. SSH fundamentals

### What is SSH?

**SSH** (Secure Shell) is a network protocol that lets you log in to another computer over an
encrypted connection. "Encrypted" means the traffic is scrambled so someone watching the
network cannot read passwords or commands.

### Why SSH exists

Older remote-login tools sent passwords in plain text. SSH replaced them with an encrypted,
authenticated channel suitable for administering servers over an untrusted network.

### Client and server

| Role | Program | What it does |
| --- | --- | --- |
| Client | `ssh` | Runs on your computer and starts the connection |
| Server | `sshd` | Runs on the remote computer and accepts connections |

NixShield audits the **server** side. It does not connect to remote hosts.

### OpenSSH

**OpenSSH** is the most common implementation of SSH on Linux. Its daemon program is `sshd`,
and its main configuration file is `/etc/ssh/sshd_config`.

### `sshd_config`

This text file contains directives such as:

```text
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
MaxAuthTries 4
```

Each directive has a keyword and a value. NixShield parses this file and its includes, then
prefers the effective values printed by `sshd -T`.

### Authentication methods

| Method | Meaning |
| --- | --- |
| Password authentication | User types a password |
| Public-key authentication | User proves possession of a private key matching an authorized public key |
| Keyboard-interactive | PAM-based prompts, often passwords through a different path |
| Host-based authentication | Trust based on the client machine, rarely recommended |

Password authentication is convenient but vulnerable to online password guessing. Key-based
authentication is usually preferred for administrative access.

### Root login

`root` is the all-powerful account. Allowing direct root SSH login means a successful guess or
stolen key gives immediate full control. NixShield treats `PermitRootLogin yes` as a serious
finding, especially when password authentication is also enabled.

### Cryptographic algorithms

SSH uses algorithms for encryption (**ciphers**), integrity checks (**MACs**), and key exchange
(**KEX**). Old algorithms such as 3DES, RC4, MD5-based MACs, and SHA-1 key exchange are
deprecated because they are weak or obsolete.

---

## 2. NixShield SSH implementation

### Source files

| File | Role |
| --- | --- |
| `backend/src/scanners/ssh.js` | Collects real host evidence and produces findings/observations |
| `backend/src/modules/ssh/sshChecks.js` | Pure check engine; creates the 14 stable check results |
| `backend/src/utils/command.js` | Safe command runner (`execFile`, fixed paths, argument validation) |
| `backend/src/utils/paths.js` | Safe absolute path and mode helpers |
| `backend/src/utils/scoring.js` | Finding deduplication and score |
| `backend/src/services/scanService.js` | Persists checks and findings |

### Check object shape

Every SSH check has:

| Field | Meaning |
| --- | --- |
| `id` | Stable ID such as `SSH-003` |
| `module` | Always `SSH` for check records |
| `title` | Short human-readable name |
| `status` | `PASS`, `FAIL`, `WARNING`, `ERROR`, `SKIPPED`, or `NOT_APPLICABLE` |
| `severity` | `INFO`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` |
| `description` | What was observed |
| `evidence` | Raw evidence as a string |
| `impact` | Why the observation matters |
| `remediation` | Safe guidance for an operator |
| `reference` | `https://man.openbsd.org/sshd_config` |

The check reference URL is a documentation link only. NixShield never opens it or downloads
anything.

---

## 3. Configuration parsing and effective values

### Read the main file and includes

`loadSshdFiles()` in `ssh.js` starts at `/etc/ssh/sshd_config`. It recursively expands
`Include` directives:

- Relative paths resolve against the directory of the file containing the `Include`.
- Absolute paths must stay inside `/etc/ssh` (the include root for the default config).
- Wildcards `*` and `?` are supported in the basename.
- A `seen` set prevents cycles.
- Safety limits: maximum depth 8 and maximum 40 files.
- Unreadable files and invalid include paths become limitations.

### First value wins

For each directive, NixShield keeps the **first** occurrence. This matches how OpenSSH handles
many duplicate directives.

### Match blocks

A `Match` block applies settings only to certain users, hosts, or addresses. NixShield records
directives inside `Match` blocks but excludes them from the main value set and adds this
limitation:

> Match blocks were observed (N directive(s)). sshd -T describes the default connection, not
> every Match branch.

This is honest: the auditor cannot claim one effective setting applies to every possible
connection.

### Effective configuration: `sshd -T`

`sshd -T` prints the values the daemon would actually use for a default connection. NixShield
prefers these values over raw file values.

If `sshd -T` fails, NixShield falls back to:

1. The first value from the configuration files.
2. A documented OpenSSH default, with a limitation that defaults were assumed.
3. If neither exists, the check becomes `NOT_APPLICABLE`.

### Validation: `sshd -t`

`sshd -t` checks whether the configuration is syntactically valid. It feeds `SSH-014`.

---

## 4. Complete SSH audit execution flowchart

```mermaid
flowchart TD
    A[User clicks Run read-only audit on SSH page] --> B[POST /api/audit/run/ssh]
    B --> C[Express validates empty JSON body]
    C --> D[Scan service creates running scan row]
    D --> E[auditSsh called with safe runner]
    E --> F[Resolve sshd path and read sshd_config]
    F --> G[Expand Include files with depth and file limits]
    G --> H[Parse directives and record Match limitations]
    H --> I[Run sshd -T and sshd -t in parallel]
    I --> J[Query systemctl is-active ssh then sshd]
    J --> K[lstat config files for mode and owner]
    K --> L[Merge effective, file, and default values]
    L --> M[evaluateSsh produces legacy findings]
    L --> N[evaluateSshChecks produces SSH-001..014]
    M --> O[Deduplicate findings by fingerprint]
    N --> P[Persist checks into SQLite]
    O --> P
    P --> Q[Compute finding score and check score]
    Q --> R[Mark scan completed]
    R --> S[Return SSH audit response]
    S --> T[React updates state and renders checks and findings]
```

**Plain English:** the user's click becomes an API request; the backend asks the host for real
evidence; pure functions decide what each result means; SQLite stores the evidence; the React
page displays it.

---

## 5. Check-by-check reference

### SSH-001 — OpenSSH server installation status

- **Security objective:** establish whether a daemon-side SSH server exists on this host.
- **Source:** `evaluateSshChecks()` in `modules/ssh/sshChecks.js`.
- **Command/API:** `resolveBinary('sshd')` from `utils/command.js`; config readability from
  `lstat('/etc/ssh/sshd_config')`.
- **Secure state:** either SSH server is intentionally installed and reviewed, or intentionally
  absent.
- **Status:** always `PASS`. The title and description change with the observation; this check
  records scope, not a vulnerability.
- **Example evidence (installed):** `sshd=/usr/sbin/sshd`
- **Example evidence (absent):** `sshd was not found on the standard executable paths.`
- **Impact:** an installed daemon may accept remote connections; an absent daemon has no SSH
  server exposure.
- **Remediation:** keep OpenSSH patched, or keep it uninstalled if remote administration is not
  needed.
- **Limitations:** this check does not verify the package manager database; it only checks
  standard executable paths and config readability.

---

### SSH-002 — SSH service running status

- **Objective:** know whether the SSH daemon is actually running.
- **Source:** `serviceCheck()`.
- **Command:** `systemctl is-active ssh`, then `systemctl is-active sshd` as fallback.
- **Secure state:** `active` when SSH is required, or `inactive` when remote administration is
  intentionally disabled and documented.
- **PASS:** `active` → "SSH service is running".
- **WARNING:** `inactive` → severity `LOW`.
- **FAIL:** `failed` → severity `MEDIUM`.
- **ERROR:** `permission_denied` → state could not be read.
- **SKIPPED:** any other state, including `activating`, `deactivating`, `reloading`, `not-found`,
  `unknown`, or missing `systemctl`.
- **NOT_APPLICABLE:** server not installed.
- **Example evidence:** `state=active unit=ssh`
- **Impact:** a failed or inactive service affects availability; an active service means the
  effective configuration is live.
- **Remediation:** start SSH only when remote access is required. NixShield never changes service
  state.
- **Limitations:** some systems use different unit names; NixShield tries only `ssh` and `sshd`.

---

### SSH-003 — PermitRootLogin

- **Objective:** prevent direct root login, especially with a password.
- **Source:** `evaluateSshChecks()`.
- **Input:** merged setting `permitrootlogin`, normally from `sshd -T`.
- **Expected secure configuration:** `PermitRootLogin no`.
- **Insecure configuration:** `PermitRootLogin yes`.
- **PASS:** `no` or `forced-commands-only`.
- **WARNING:** `prohibit-password`/`without-password` → `LOW`; unrecognized value → `MEDIUM`.
- **FAIL:** `yes` → `CRITICAL` if `PasswordAuthentication yes`, otherwise `HIGH`.
- **NOT_APPLICABLE:** effective value unavailable.
- **Example evidence:** `PermitRootLogin yes; PasswordAuthentication yes`
- **Impact:** direct root authentication increases the chance of unauthorized administrative
  access and weakens the audit trail.
- **Remediation:** set `PermitRootLogin no` and administer through a named account.
- **Limitations:** `Match` blocks may change root-login behavior for specific users; NixShield
  reports that as a limitation.

---

### SSH-004 — PasswordAuthentication

- **Objective:** reduce online password-guessing exposure.
- **Input:** merged setting `passwordauthentication`.
- **Expected secure configuration:** `PasswordAuthentication no` with working keys.
- **Insecure configuration:** `PasswordAuthentication yes`.
- **PASS:** `no`.
- **FAIL:** `yes` → `MEDIUM`.
- **WARNING:** unrecognized value → `MEDIUM`.
- **NOT_APPLICABLE:** value unavailable.
- **Example evidence:** `PasswordAuthentication yes`
- **Impact:** every allowed account can be targeted by automated login attempts.
- **Remediation:** confirm key-based access, then set `PasswordAuthentication no`.
- **Limitations:** keyboard-interactive authentication can still accept passwords; the legacy
  finding engine reports that separately, but it has no dedicated check ID.

---

### SSH-005 — PubkeyAuthentication

- **Objective:** confirm key-based authentication is available.
- **Expected secure configuration:** `PubkeyAuthentication yes`.
- **Insecure configuration:** any other effective value.
- **PASS:** `yes`.
- **WARNING:** any other value → `HIGH` if password authentication is still `yes`, otherwise
  `MEDIUM`.
- **NOT_APPLICABLE:** value unavailable.
- **Example evidence:** `PubkeyAuthentication no; PasswordAuthentication yes`
- **Impact:** operators may be forced toward reusable passwords, or remote administration may
  stop working.
- **Remediation:** enable key authentication and install administrator keys before disabling
  passwords.
- **Limitations:** the implementation does not require the value to be exactly `no`; any
  unrecognized value is treated as disabled.

---

### SSH-006 — PermitEmptyPasswords

- **Objective:** ensure accounts with empty passwords cannot authenticate through SSH.
- **Expected secure configuration:** `PermitEmptyPasswords no`.
- **Insecure configuration:** `PermitEmptyPasswords yes`.
- **PASS:** any value other than `yes`.
- **FAIL:** `yes` → `CRITICAL`.
- **NOT_APPLICABLE:** value unavailable.
- **Example evidence:** `PermitEmptyPasswords yes`
- **Impact:** an account with an empty password can authenticate without a secret.
- **Remediation:** set `PermitEmptyPasswords no` and lock accounts with empty password fields.
- **Limitations:** NixShield does not inspect `/etc/shadow` in this check; user/privilege auditing
  is disabled in this release.

---

### SSH-007 — X11Forwarding

- **Objective:** avoid unnecessary graphical forwarding on SSH sessions.
- **Expected secure configuration:** `X11Forwarding no`.
- **Insecure configuration:** `X11Forwarding yes`.
- **PASS:** any value other than `yes`.
- **WARNING:** `yes` → `LOW`.
- **NOT_APPLICABLE:** value unavailable.
- **Example evidence:** `X11Forwarding yes`
- **Impact:** untrusted X11 clients can expand the attack surface of a session.
- **Remediation:** disable X11 forwarding unless explicitly required.
- **Limitations:** this is a hardening recommendation, not proof of compromise.

---

### SSH-008 — MaxAuthTries

- **Objective:** limit the number of authentication attempts per connection.
- **Expected secure configuration:** `4` or another small positive integer; OpenSSH default `6`.
- **Rules from source:**
  - Invalid integer → `FAIL`/`MEDIUM`.
  - Less than 1 → `FAIL`/`HIGH`.
  - Greater than 10 → `FAIL`/`MEDIUM`.
  - Greater than 6 → `WARNING`/`LOW`.
  - Otherwise → `PASS`.
- **NOT_APPLICABLE:** value unavailable.
- **Example evidence:** `MaxAuthTries 20`
- **Impact:** a high limit gives automated guessing more attempts before disconnection.
- **Remediation:** set `MaxAuthTries 4`.
- **Limitations:** values such as `04` are rejected by the strict integer round-trip check; time
  suffixes are not parsed.

---

### SSH-009 — LoginGraceTime

- **Objective:** bound the time an unauthenticated connection can remain open.
- **Expected secure configuration:** a short positive value such as `60` seconds.
- **Rules from source:**
  - Invalid or negative integer → `WARNING`/`LOW`.
  - `0` → `FAIL`/`MEDIUM` (no limit).
  - Greater than 120 → `WARNING`/`LOW`.
  - Otherwise → `PASS`.
- **NOT_APPLICABLE:** value unavailable.
- **Example evidence:** `LoginGraceTime 0`
- **Impact:** long or unlimited grace periods help resource-exhaustion attempts.
- **Remediation:** set `LoginGraceTime 60`.
- **Limitations:** the parser uses `Number(value)`; a value like `60s` is reported invalid rather
  than converted to 60.

---

### SSH-010 — SSH configuration file permissions

- **Objective:** prevent unprivileged users from changing SSH policy.
- **Source data:** `lstat()` results from `describeFiles()`.
- **Expected secure state:** mode `0644` or stricter, not group/world writable.
- **FAIL:** world-writable file → `CRITICAL`.
- **WARNING:** group-writable file → `MEDIUM`.
- **PASS:** no group or world write bit.
- **NOT_APPLICABLE:** no readable config file exists.
- **Example evidence:** `/etc/ssh/sshd_config 0666 uid=0`
- **Impact:** any local user could change authentication policy.
- **Remediation:** restore root ownership and mode `0644` or stricter.
- **Limitations:** symlinks are recorded but not followed; NixShield adds a limitation for them.

---

### SSH-011 — SSH configuration file ownership

- **Objective:** ensure only root owns SSH configuration.
- **Expected secure state:** `uid 0`.
- **FAIL:** non-root owner → `HIGH`.
- **ERROR:** ownership metadata unreadable → check cannot conclude.
- **PASS:** all present files owned by root.
- **NOT_APPLICABLE:** no readable config file.
- **Example evidence:** `/etc/ssh/sshd_config 0644 uid=1000`
- **Impact:** the owning account could change the privileged daemon's policy.
- **Remediation:** change ownership to `root:root`.
- **Limitations:** `uid === null` is treated as unreadable, not as root.

---

### SSH-012 — Cryptographic algorithm inspection

- **Objective:** detect deprecated ciphers, MACs, and key-exchange algorithms.
- **Source:** `evaluateCrypto(effective, fileValues)`.
- **Commands/data:** `sshd -T` values `ciphers`, `macs`, `kexalgorithms`; falls back to config
  file values.
- **Expected secure state:** modern OpenSSH defaults.
- **Weak rules:**
  - `3des-cbc`, `arcfour`, `arcfour128`, `arcfour256`, `blowfish-cbc`, `cast128-cbc`,
    `des-cbc` → `HIGH`.
  - Other `*cbc` ciphers → `MEDIUM`.
  - `hmac-md5`, `hmac-md5-96`, `hmac-sha1`, `hmac-sha1-96`, `hmac-ripemd160`,
    `umac-64@openssh.com` → `MEDIUM`.
  - KEX containing `group1-sha1` or `gss-group1-sha1` → `HIGH`.
  - KEX containing `group14-sha1` or ending `-sha1` → `MEDIUM`.
- **SKIPPED:** no algorithm lists available.
- **PASS:** no weak algorithms found.
- **WARNING/FAIL:** weak algorithms found; `FAIL` when the worst severity is `HIGH`.
- **Example evidence:** `cipher: 3des-cbc; MAC: hmac-md5; key exchange: diffie-hellman-group1-sha1`
- **Impact:** weak algorithms can be attacked or downgraded.
- **Remediation:** remove legacy algorithm names and use current OpenSSH defaults.
- **Limitations:** only the first value for each keyword is considered; no weak rule assigns
  `CRITICAL`.

---

### SSH-013 — Insecure configuration directives

- **Objective:** catch additional weakening directives.
- **Source:** `evaluateDirectives(effective, fileValues)`.
- **Tracked unsafe values:**
  - `PermitUserEnvironment yes` → `MEDIUM`
  - `GatewayPorts yes` → `MEDIUM`
  - `StrictModes no` → `MEDIUM`
  - `HostbasedAuthentication yes` → `MEDIUM`
  - `UseDNS yes` → `LOW`
  - `PermitTunnel yes` → `LOW`
- **PASS:** none of the tracked values present.
- **WARNING:** one or more present; worst severity determines the check severity.
- **FAIL:** possible only if a tracked directive were given `HIGH`/`CRITICAL`; none currently are.
- **Example evidence:** `permituserenvironment yes; usedns yes`
- **Impact:** these settings relax trust, tunneling, or environment controls.
- **Remediation:** disable them unless a documented requirement exists.
- **Limitations:** comparison is exact lowercase equality; unrecognized values are not flagged.

---

### SSH-014 — Effective SSH configuration validation

- **Objective:** verify that `sshd` accepts the configuration.
- **Command:** `sshd -t`.
- **PASS:** availability `ok` and exit code `0`.
- **FAIL:** availability `ok` with a non-zero exit code → `HIGH`.
- **ERROR:** permission denied, timeout, truncated output, or other incomplete availability.
- **NOT_APPLICABLE:** `sshd -t` could not be executed because the binary is missing.
- **Example evidence:** `sshd -t exited with code 0.`
- **Failure evidence example:** `/etc/ssh/sshd_config: line 42: Bad configuration option`
- **Impact:** a reload or restart may fail if the configuration is invalid.
- **Remediation:** fix the reported error and rerun `sshd -t` before restarting SSH.
- **Limitations:** NixShield does not attempt a reload or restart.

---

## 6. Missing, inactive, and permission-denied cases

### SSH server absent

If `sshd` is not found and no config file was read, NixShield emits all 14 checks:

- `SSH-001` → `PASS` (scope recorded).
- `SSH-002` → `NOT_APPLICABLE`.
- `SSH-003`–`SSH-014` → `NOT_APPLICABLE` with reason:
  `OpenSSH server is not installed, so daemon settings were not assessed.`

No root-login or weak-crypto failure is invented for a host with no SSH server.

### Inactive service

If `sshd` is installed but `systemctl` reports `inactive`, `SSH-002` becomes `WARNING` while
configuration checks still run. This distinguishes availability from configuration quality.

### Permission denied

If `sshd -T` or `sshd -t` cannot run because of permissions:

- effective values fall back to file values/defaults with a limitation;
- the related validation check becomes `ERROR`;
- the dashboard shows the limitation.

---

## 7. Limitations

1. `Match` blocks are recorded but not individually evaluated.
2. Include expansion is limited to depth 8 and 40 files.
3. Symbolic links are recorded but not followed.
4. The check engine uses the first value for each keyword.
5. Some checks default to severity `INFO`; a `FAIL` at `INFO` subtracts 0 from the check score.
6. Keyboard-interactive authentication has a legacy finding but no dedicated check ID.
7. User accounts, empty password fields, and key file permissions are out of scope in this
   release.

Next: [06 — Firewall Security Auditor](06_FIREWALL_AUDITOR.md).
