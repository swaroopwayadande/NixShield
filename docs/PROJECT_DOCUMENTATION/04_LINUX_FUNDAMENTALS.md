# 04 — Linux Fundamentals for NixShield

| Section | Topic |
| --- | --- |
| 1 | What Linux is |
| 2 | Linux distributions |
| 3 | Users, root, and privileges |
| 4 | Services, systemd, and systemctl |
| 5 | Processes |
| 6 | Configuration files and permissions |
| 7 | Networking basics |
| 8 | Command-line tools used by NixShield |
| 9 | Commands used by the launcher and setup |
| 10 | Summary |

This document teaches the Linux ideas needed to understand NixShield. It assumes no prior
Linux knowledge. Every technical term is explained when it first appears.

Illustrative command output in this document is marked **Illustrative output**. It is not real
evidence from a scan of your computer.

---

## 1. What Linux is

Linux is an **operating system**: software that manages a computer's hardware and provides a
place for applications to run. An operating system handles memory, files, processes, network
connections, and user accounts.

NixShield runs **on** Linux and **inspects** Linux. It does not replace the operating system.

### Kernel and user space

- The **kernel** is the core of Linux. It talks directly to hardware.
- **User space** is where normal programs run, including NixShield.

When NixShield runs `sshd -T` or `ufw status verbose`, those programs run in user space and ask
the kernel for the information they need.

---

## 2. Linux distributions

A Linux **distribution** (distro) is a complete Linux system packaged by a group of people. It
includes the kernel, system tools, package manager, and default configuration.

NixShield supports:

| Distribution | What it is |
| --- | --- |
| Parrot Security OS | A security-focused distribution based on Debian; the development host for NixShield |
| Kali Linux | A well-known penetration-testing distribution also based on Debian |
| Ubuntu | A widely used general-purpose Linux distribution |

They are similar enough that the same commands and auditor code work on all three.

Example command to see your distribution:

```bash
cat /etc/os-release
```

**Illustrative output:**

```text
PRETTY_NAME="Parrot Security 7.4 (echo)"
ID=parrot
VERSION_ID="7.4"
```

NixShield reads `/etc/os-release` in `backend/src/services/systemService.js` and displays the
distribution on the Overview and System Information panels.

---

## 3. Users, root, and privileges

### Normal user

A **normal user** has limited permissions. They cannot read every file or change system-wide
settings. This is intentional: it limits the damage a mistake or malicious program can do.

On the development host, the normal user is `swaroop`.

### Root user

`root` is the administrative account. It can read almost anything and change system settings.
Running as root is sometimes called having **superuser privileges**.

### sudo

`sudo` lets an allowed user run one command as root without staying root all the time.

```bash
sudo ufw status verbose
```

### Why NixShield cares

Some SSH, firewall, account, and file-permission information is only readable by root. If
NixShield runs as a normal user and tries to read a root-only firewall policy, account database,
shadow file, or sudoers file, the read or command returns a **permission denied** error. NixShield records this as an `ERROR` check result. It does **not** pretend the check
passed.

This is a deliberate design decision: an unreadable check is not a secure check.

### uid and euid

- **uid** (user ID) identifies the user who started the process.
- **euid** (effective user ID) identifies which user privileges the process currently uses.

If `euid` is `0`, the process is running with root privileges. NixShield's system information
API reports both values so you know which evidence was available.

---

## 4. Services, systemd, and systemctl

### Service

A **service** is a program that runs in the background, often waiting for network connections.
The SSH server (`sshd`) is a service.

### systemd and systemctl

**systemd** is the system and service manager on modern Parrot, Kali, and Ubuntu systems.
`systemctl` is the command used to ask systemd about services.

NixShield runs:

```bash
systemctl is-active ssh
```

If that does not return a recognized state, it tries:

```bash
systemctl is-active sshd
```

**Illustrative output:**

```text
active
```

NixShield interprets the output as the SSH service state:

| Output | Check result |
| --- | --- |
| `active` | `PASS` — the daemon is running |
| `inactive` | `WARNING` — installed but not running |
| `failed` | `FAIL` — the service failed |
| permission denied | `ERROR` — state could not be read |
| anything else | `SKIPPED` — no usable state returned |

NixShield only **reads** the state. It never starts, stops, enables, or disables a service.

---

## 5. Processes

A **process** is a running program. Each process has an ID (**PID**) and an owner.

NixShield sees processes indirectly through `ss -tulpen`, which can show which process owns a
listening socket. If the auditor lacks permission, the process name may be missing; NixShield
reports `Not reported` rather than guessing.

---

## 6. Configuration files and permissions

### Configuration file

A **configuration file** stores settings for a program. The SSH server reads `/etc/ssh/sshd_config`
when it starts.

### File permissions

Linux files have permissions that say who can read, write, or execute them. A common notation is
an octal mode such as `0644`:

| Digit | Meaning |
| --- | --- |
| `6` | Owner can read and write |
| `4` | Group can read |
| `4` | Everyone else can read |

A file with mode `0666` is writable by everyone. If the SSH configuration is writable by
everyone, any local user can change SSH security policy. NixShield flags this as a critical
failure.

NixShield also checks **ownership**. Configuration files should be owned by `uid 0` (root).

### Symbolic link

A **symbolic link** (symlink) is a file that points to another file. NixShield uses `lstat`,
which reads information about the link itself and does not follow it. This avoids being tricked
into reading a file outside the intended configuration directory.

---

## 7. Networking basics

### Network interface

A **network interface** is a connection point to a network, such as an Ethernet card, Wi-Fi
adapter, or the virtual loopback interface.

### Localhost

**Localhost** means this computer itself. IPv4 localhost is `127.0.0.1`; IPv6 localhost is `::1`.
A service bound to localhost can only be reached from the same machine.

### Public or wildcard address

`0.0.0.0` (IPv4) and `::` (IPv6) mean "all interfaces". A service bound to `0.0.0.0:3306` is
reachable from any network that can route to the host and is not blocked by a firewall.

### TCP and UDP

- **TCP** is a connection-oriented protocol used by SSH, web servers, databases, and most
  administrative services.
- **UDP** is a connectionless protocol used by DNS, NTP, and some streaming protocols.

Both use **port numbers** (for example, `22` for SSH, `443` for HTTPS, `3306` for MySQL).

### Listening port

A service that is ready to accept connections has a **listening socket** on a port. NixShield
uses `ss -tulpen` to list them. A listening port is not automatically a vulnerability, but an
administrative or database service listening on all interfaces deserves review.

### IPv4 and IPv6

- **IPv4** addresses look like `192.168.1.10`.
- **IPv6** addresses look like `fe80::1` or `::1`.

A common mistake is restricting IPv4 firewall rules while leaving IPv6 open. NixShield has a
dedicated IPv6 check (`FW-005`).

---

## 8. Command-line tools used by NixShield

All commands below are executed by the backend command runner in
`backend/src/utils/command.js`. They are run with fixed executable paths and argument arrays —
no shell, pipes, or redirection.

### 8.1 `sshd -T`

**What it does:** prints the *effective* SSH daemon configuration after applying includes and
defaults.

**Why NixShield uses it:** a file may say one thing while the daemon actually uses another value.
`sshd -T` is the authoritative view of the default connection.

**Arguments:** `-T` means "test mode, print effective configuration and exit".

**Illustrative output:**

```text
permitrootlogin prohibit-password
passwordauthentication no
permitemptypasswords no
pubkeyauthentication yes
maxauthtries 6
```

**How NixShield interprets it:** `parseSshdTestOutput()` lowercases keys and values and keeps
the first occurrence of each keyword. These effective values feed SSH checks `SSH-003` through
`SSH-009`, `SSH-012`, and `SSH-013`.

**Possible errors/limitations:**

| Condition | NixShield behavior |
| --- | --- |
| `sshd` not installed | Availability `missing`; effective values unavailable |
| Permission denied | Limitation recorded; no effective-value conclusion |
| Timeout | Limitation recorded |
| `Match` blocks present | Limitation: `sshd -T` describes the default connection only |

---

### 8.2 `sshd -t`

**What it does:** checks the SSH configuration for syntax errors.

**Why NixShield uses it:** a broken configuration can prevent the daemon from starting correctly.

**Arguments:** `-t` means "test configuration and exit".

**Illustrative output on success:** no output, exit code `0`.

**Illustrative output on failure:**

```text
/etc/ssh/sshd_config: line 42: Bad configuration option: PermitRootLoginYes
```

**How NixShield interprets it:** exit code `0` → check `SSH-014` `PASS`. Non-zero → `FAIL` with
severity `HIGH`. Permission denied → `ERROR`.

---

### 8.3 `systemctl is-active ssh` / `systemctl is-active sshd`

**What it does:** reports whether a service is active.

**Why NixShield uses it:** to verify whether the SSH daemon is actually running.

**Arguments:** `is-active` is the query; `ssh` and `sshd` are possible service unit names.

**Illustrative output:** `active`, `inactive`, `failed`, or `unknown`.

**How NixShield interprets it:** see the table in section 4.

**Limitations:** some systems name the unit differently; NixShield tries both. If neither
returns a recognized state, `SSH-002` becomes `SKIPPED`.

---

### 8.4 `ufw status verbose`

**What it does:** shows UFW status, default policies, and rules.

**Why NixShield uses it:** UFW is a common firewall on Ubuntu and Debian-derived systems.

**Arguments:** `status` asks for status; `verbose` adds defaults and rule details.

**Illustrative output:**

```text
Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
```

**How NixShield interprets it:**

- `Status: active` → UFW is selected as the enforcing implementation.
- `Default: deny (incoming)` → `FW-003` `PASS`.
- `22/tcp ALLOW Anywhere` → unrestricted SSH accept → `FW-004` warning.
- `Status: inactive` → UFW is not selected; NixShield looks for nftables or iptables instead.

**Limitations:** readable only with sufficient privileges on many systems.

---

### 8.5 `nft list ruleset`

**What it does:** prints the nftables rule set.

**Why NixShield uses it:** modern Linux distributions increasingly use nftables instead of
iptables.

**Arguments:** `list ruleset` prints all tables, chains, and rules.

**Illustrative output:**

```text
table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;
        tcp dport 22 accept
    }
}
```

**How NixShield interprets it:** it finds input chains, their policies (`accept`, `drop`,
`reject`), and accept rules with destination ports and source addresses. `policy drop` supports
`FW-003`; an unrestricted `tcp dport 22 accept` can trigger `FW-004`.

**Limitations:** NixShield's parser handles common rule syntax, not every possible nftables
expression.

---

### 8.6 `iptables -S` and `ip6tables -S`

**What they do:** print IPv4 and IPv6 iptables rules in a readable list format.

**Why NixShield uses them:** many hosts still use iptables, and IPv6 policy is often missed.

**Arguments:** `-S` means "list rules in a format that can be used to recreate them".

**Illustrative output:**

```text
-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT
```

**How NixShield interprets it:**

- `-P INPUT DROP` → default inbound policy is restrictive (`FW-003` PASS).
- `-P INPUT ACCEPT` → open inbound default (`FW-003` FAIL).
- `-A INPUT ... --dport 22 -j ACCEPT` with no source restriction → unrestricted accept.
- Rules containing `DOCKER` or `docker` are tagged and not treated as host firewall policy.
- `ip6tables -P INPUT ACCEPT` while IPv4 is restricted → `FW-005` FAIL.

---

### 8.7 `ss -tulpen`

**What it does:** lists listening TCP and UDP sockets.

**Why NixShield uses it:** firewall rules alone do not show which services are actually waiting
for connections.

**Arguments:**

| Flag | Meaning |
| --- | --- |
| `-t` | TCP sockets |
| `-u` | UDP sockets |
| `-l` | Listening sockets only |
| `-p` | Show the process using the socket |
| `-e` | Extended information |
| `-n` | Show numbers instead of resolving service names |

**Illustrative output:**

```text
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      4096   0.0.0.0:22        0.0.0.0:*       users:(("sshd",pid=100,fd=3))
tcp   LISTEN 0      4096   127.0.0.1:631     0.0.0.0:*       users:(("cupsd",pid=102,fd=7))
```

**How NixShield interprets it:**

- `0.0.0.0:22` → wildcard exposure.
- `127.0.0.1:631` → loopback only, safe from the network.
- Port risk mapping decides severity; a wildcard database port such as `3306` becomes a
  high-severity `FW-008` failure.

**Limitations:** process names may require root; without them NixShield records `Not reported`.

---

## 9. Commands used by the launcher and setup

These are not auditor checks, but you will see them when installing and running NixShield.

| Command | Purpose |
| --- | --- |
| `node --version` | Checks the Node.js version; NixShield requires 20 or newer |
| `npm install` | Installs JavaScript dependencies listed in `package.json` |
| `npm test` | Runs backend and frontend test suites |
| `npm run build` | Creates the production frontend bundle in `frontend/dist` |
| `npm run dev` | Starts backend and frontend in development mode |
| `npm start` | Starts the production-style server |
| `npm run scan` | Runs a one-off CLI audit |
| `curl -s http://127.0.0.1:4780/api/health` | Verifies the API is alive |
| `sudo apt install -y <packages>` | Installs required Linux utilities on Debian-based systems |

---

## 10. Summary

NixShield is built on a few simple Linux ideas:

- It reads configuration files and asks the kernel and system tools what is really happening.
- It distinguishes normal users from root and reports when privileges limit visibility.
- It treats services, permissions, and network bindings as evidence.
- It never changes any of them.

Next: [05 — SSH Security Auditor](05_SSH_AUDITOR.md).
