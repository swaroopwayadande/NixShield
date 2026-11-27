# Verification scenarios

Run these only on a disposable test host. The auditor itself never changes the
host. After each change, run `npm run scan` or use the dashboard's
**Run read-only audit** button.

| Scenario | Change on test host | Expected auditor result |
| --- | --- | --- |
| SSH absent | `sudo apt remove openssh-server` | `SSH-001` PASS; SSH daemon checks `NOT_APPLICABLE`; no root-login FAIL is invented |
| SSH inactive | `sudo systemctl stop ssh` | `SSH-002` WARNING/LOW; effective config still assessed |
| Root login with password | `PermitRootLogin yes`, `PasswordAuthentication yes`, then `sudo systemctl restart ssh` | `SSH-003` FAIL/CRITICAL, `SSH-004` FAIL/MEDIUM |
| Empty passwords allowed | `PermitEmptyPasswords yes` | `SSH-006` FAIL/CRITICAL |
| Weak algorithms | `Ciphers 3des-cbc`, `MACs hmac-md5`, `KexAlgorithms diffie-hellman-group1-sha1` | `SSH-012` FAIL/HIGH |
| World-writable SSH config | `sudo chmod 0666 /etc/ssh/sshd_config` on a test host only | `SSH-010` FAIL/CRITICAL; restore mode afterwards |
| Unreadable SSH config | remove read permission for the auditor user | `SSH-010`/`SSH-011` ERROR; never PASS |
| Invalid config | add an invalid directive to `sshd_config` | `SSH-014` FAIL/HIGH from `sshd -t` |
| No firewall tools | remove `ufw`, `nftables`, `iptables` on a test host | `FW-001` FAIL/HIGH; no exposure PASS is invented |
| Unreadable firewall | run as an unprivileged user with policies root-only | `FW-002`/`FW-006` ERROR; not PASS |
| UFW default allow | `sudo ufw default allow incoming` | `FW-003` FAIL/HIGH |
| Unrestricted SSH allow | `sudo ufw allow 22/tcp` from anywhere | `FW-004` WARNING/MEDIUM with port evidence |
| IPv6 gap | `ip6tables -P INPUT ACCEPT` while IPv4 is DROP | `FW-005` FAIL/HIGH |
| Wildcard listener | start a service bound to `0.0.0.0:3306` | `FW-008` FAIL/HIGH from `ss -tulpen` |
| Loopback only | bind the same service to `127.0.0.1` | `FW-008` PASS |
| Duplicate UID 0 | add a second UID 0 account on a test host | `USR-002` FAIL/HIGH; legacy finding lists both names |
| Interactive system shell | give a system account `/bin/bash` | `USR-006` WARNING/MEDIUM |
| Sudo NOPASSWD | add `admin ALL=(ALL) NOPASSWD:ALL` in test sudoers | `USR-010` WARNING/HIGH; no raw sudoers file is exposed |
| Unreadable sudoers | remove read permission for the auditor user | `USR-009`/`USR-010` ERROR, never PASS |
| Empty shadow password | set an empty shadow field on a disposable account | `USR-007` FAIL/CRITICAL; the hash or field is never printed |
| Legitimate SUID | use packaged `/usr/bin/passwd` | `PERM-005` PASS; not reported as a vulnerability |
| Unexpected packaged SUID | install a packaged privileged helper | `PERM-005` WARNING with package evidence, not FAIL |
| Unexpected unowned SUID | create a root-owned SUID file outside packages in a test path | `PERM-005` WARNING; `PERM-010` WARNING when ownership is unknown |
| Writable SUID | set a SUID test file world-writable | `PERM-006` FAIL/CRITICAL |
| `/tmp` sticky bit | keep default `1777` mode on `/tmp` | `PERM-007` PASS |
| `/tmp` missing sticky bit | `sudo chmod 0777 /tmp` on a test host | `PERM-007` FAIL/HIGH; restore `1777` afterwards |
| World-writable sensitive file | `sudo chmod 0666 /etc/passwd` on a test host | `PERM-001` FAIL/CRITICAL; restore mode afterwards |
| Symlink on sensitive path | replace a test config file with a symlink | `PERM-009` WARNING/INFO; link is not followed |
| Shared temp mount options | keep Debian-family defaults on `/tmp`, `/var/tmp`, `/dev/shm` | `PERM-011` SKIPPED/INFO; missing `nosuid`/`nodev` is explicitly not a failure on Debian-family systems |
| Hardened temp mounts | mount all three temp paths with `nosuid,nodev` on a test host | `PERM-011` PASS |
| Unreadable mount data | make `findmnt` unavailable or return permission-denied output | `PERM-011` SKIPPED (unavailable) or ERROR (denied/timeout/truncated), never PASS |
| `noexec` absent | leave `noexec` off a shared temporary directory | Recorded in evidence only; never a failure by itself |

## Assertions that always hold

- Every check has a stable ID (`SSH-001`–`SSH-014`, `FW-001`–`FW-008`,
  `USR-001`–`USR-012`, `PERM-001`–`PERM-011`) — 45 checks in total.
- `ERROR`, `SKIPPED`, and `NOT_APPLICABLE` are never converted to PASS.
- No check result is fabricated when a command or file is missing or unreadable.
- Password hashes, raw shadow entries, private keys, and file contents are never exposed.
- Baseline distribution SUID/SGID binaries and `/tmp` with a sticky bit are not
  reported as vulnerabilities.
- Commands are `execFile` with fixed executable paths and argument arrays.
- The API refuses non-loopback bind addresses at startup.
- All JSON API responses use `{ success: true, data }` or
  `{ success: false, error }`.

## Automated verification

```bash
cd ~/NixShield
npm test        # 90 backend + 9 frontend checks
npm run build   # production bundle
```

Unit tests use fixtures and never require root. The live scenarios above use the
real host and are meant for disposable machines. Captured output for the current
release is in `report/evidence/npm-test.txt`, `report/evidence/npm-build.txt`,
`report/evidence/scan.json`, and `report/evidence/live-summary.txt`.
