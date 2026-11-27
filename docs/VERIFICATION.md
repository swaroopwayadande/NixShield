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

## Assertions that always hold

- Every check has a stable ID (`SSH-001`–`SSH-014`, `FW-001`–`FW-008`).
- `ERROR`, `SKIPPED`, and `NOT_APPLICABLE` are never converted to PASS.
- No check result is fabricated when a command is missing or unreadable.
- Commands are `execFile` with fixed executable paths and argument arrays.
- The API refuses non-loopback bind addresses at startup.
- All JSON API responses use `{ success: true, data }` or
  `{ success: false, error }`.

## Automated verification

```bash
cd ~/linux-security-auditor
npm test        # 44 backend + 7 frontend checks
npm run build   # production bundle
```

Unit tests use fixtures and never require root. The live scenarios above use the
real host and are meant for disposable machines.
