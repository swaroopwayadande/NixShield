# NixShield Glossary — Technical Terms in Plain English

| Section | Topic |
| --- | --- |
| 1 | Linux and the host |
| 2 | SSH and authentication |
| 3 | Firewall and networking |
| 4 | Web and API |
| 5 | Frontend and development tools |
| 6 | Backend, data, and safety |
| 7 | Results, findings, and scoring |
| 8 | Where to go next |

This glossary defines more than 90 terms used in NixShield and its documentation. Each definition
is written for a beginner. A term can have a narrower meaning elsewhere; here it is explained in
the way this project uses it. Related reading is linked from the final section.

---

## 1. Linux and the host

| Term | Beginner definition |
| --- | --- |
| **Linux** | An operating system: the software that manages hardware, files, memory, and programs. NixShield runs on Linux and inspects Linux. |
| **Kernel** | The core of Linux that talks directly to hardware. Normal programs ask the kernel for information through system calls. |
| **User space** | Where ordinary programs, including NixShield, run — as opposed to the kernel. |
| **Distribution (distro)** | A packaged Linux system such as Parrot Security OS, Kali Linux, or Ubuntu. NixShield is tested on these. |
| **Host** | The computer being inspected. NixShield audits the local host, not a remote machine. |
| **Root** | The all-powerful administrator account on Linux, with user ID 0. Root is optional for NixShield, but some checks need it to read policy. |
| **sudo** | A command that runs another command with root privileges, after authorization. `sudo -E npm run scan` keeps your environment variables. |
| **UID / GID** | User ID and group ID: numbers Linux uses to identify the owner of a process or file. Root is UID 0. |
| **Privilege** | The level of access an account has. "Unprivileged" means an ordinary user without root powers. |
| **Daemon** | A background service that runs without a window, such as `sshd`, the SSH server. |
| **systemd** | The Linux service manager that starts, stops, and tracks background services. |
| **systemctl** | The command used to ask systemd about services. NixShield runs `systemctl is-active ssh` or `sshd`. |
| **Unit** | A systemd service definition, such as `ssh.service` or `sshd.service`. |
| **Service state** | Whether a unit is `active` (running), `inactive` (stopped), `failed`, or unreadable. |
| **Process** | A running program instance, identified by a process ID. |
| **Shell** | A command-line interpreter, such as bash, that reads and runs typed commands. |
| **/etc** | The standard directory for system configuration files. |
| **File mode / permissions** | The read/write/execute settings on a file. Mode `0644` means owner can write, everyone else can only read. |
| **World-writable** | A file any local account can modify. NixShield treats a world-writable SSH config as `CRITICAL`. |
| **Group-writable** | A file writable by members of its owning group. NixShield treats this as a `MEDIUM` finding. |
| **Symbolic link (symlink)** | A file that points to another file. The SSH auditor records symlinks rather than following them. |
| **Include (SSH)** | A directive in `sshd_config` that pulls in another configuration file. NixShield follows safe includes inside a bounded root. |
| **Match block** | A conditional section of `sshd_config`. `sshd -T` describes the default connection, not every Match branch, so NixShield reports this as a limitation. |
| **/proc** | A virtual directory exposing kernel and process information. NixShield reads `/proc/meminfo` for memory facts. |
| **os-release** | The `/etc/os-release` file describing the Linux distribution name and version. |
| **System account** | An account below UID 1000, usually created for a service rather than a person. |
| **Interactive account** | An account with UID 1000–65533 and a shell that can be used for a login session. |
| **UID 0** | The superuser UID. Only one account, normally `root`, should hold it. |
| **Account database** | A system file listing accounts and groups, such as `/etc/passwd` or `/etc/group`. |
| **shadow file** | `/etc/shadow`, which stores password state and aging data and is usually root-readable only. NixShield never prints its hashes. |
| **gshadow** | `/etc/gshadow`, the shadow companion for group passwords. |
| **sudoers** | The configuration under `/etc/sudoers` and `/etc/sudoers.d` that defines who may run privileged commands. |
| **NOPASSWD** | A sudoers rule that allows a command without re-entering a password. NixShield records normalized rules only. |
| **Password aging** | Limits on how long a password may be used, such as `maxDays` and `lastChange`. NixShield treats 365 days or less as bounded. |
| **SUID / SGID** | Permission bits that run a program with the privileges of its owner (SUID) or group (SGID). A known baseline is not reported as a weakness. |
| **Sticky bit** | A directory bit, as on `/tmp`, that prevents users from deleting each other's files. Mode `1777` includes it. |
| **`lstat`** | A filesystem call that describes a file *without* following a symbolic link. NixShield's permission checks use it exclusively. |
| **Symbolic-link safety** | Recording a link instead of following it, so the target's contents and mode cannot be pulled into an audit. |
| **`dpkg-query -S`** | A Debian-family command that reports which package owns a file. NixShield uses it only for unexpected privileged binaries. |
| **Package ownership** | The installed package that supplied a file. Unknown ownership is a `WARNING`, never a clean pass. |
| **Mount options** | Flags on a mounted filesystem, such as `nosuid`, `nodev`, and `noexec`. `PERM-011` reviews these for shared temporary directories as advisory evidence. |
| **`findmnt`** | A read-only utility that reports mount information. NixShield runs only `findmnt -T <path> -o OPTIONS -n` for real, non-symlink temp directories. |
| **Distribution family** | The group a host belongs to according to the `ID` in `/etc/os-release`. Debian, Ubuntu, Kali, and Parrot map to the Debian family; everything else is `other`. Family affects how `PERM-011` interprets missing `nosuid`/`nodev`. |
| **Bounded scan** | A filesystem walk limited by file count and time (`MAX_SCAN_FILES`, `SCAN_TIMEOUT_MS`); truncation is reported honestly. |

---

## 2. SSH and authentication

| Term | Beginner definition |
| --- | --- |
| **SSH (Secure Shell)** | A protocol for encrypted remote login and command execution. |
| **OpenSSH** | The common SSH implementation on Linux; its server program is `sshd`. |
| **sshd** | The SSH daemon that listens for incoming SSH connections. |
| **sshd -T** | Command that prints the **effective** SSH configuration: defaults plus file values plus includes. NixShield treats this as authoritative. |
| **sshd -t** | Command that checks the configuration for syntax errors without starting the service. |
| **Effective configuration** | The settings actually in force, which can differ from the file on disk because of defaults and includes. |
| **sshd_config** | The main SSH server configuration file, at `/etc/ssh/sshd_config`. |
| **Directive / keyword** | One setting line in a config file, such as `PermitRootLogin no`. |
| **PermitRootLogin** | Directive controlling whether the root account can log in directly via SSH. |
| **PasswordAuthentication** | Directive controlling whether SSH accepts passwords. |
| **PubkeyAuthentication** | Directive controlling whether SSH accepts cryptographic keys. |
| **KbdInteractiveAuthentication** | Keyboard-interactive login, often through PAM, which can still prompt for a password even when plain password auth is off. |
| **PermitEmptyPasswords** | Directive that, if `yes`, allows accounts with no password to authenticate. |
| **X11Forwarding** | Feature that forwards graphical applications over SSH; a `WARNING` in NixShield when enabled. |
| **MaxAuthTries** | Limit on authentication attempts per connection. NixShield flags values below 1, above 10, and above 6. |
| **LoginGraceTime** | Seconds an unauthenticated connection may remain open. `0` means no limit and is a `FAIL`. |
| **PermitUserEnvironment** | Directive that lets user environment files affect login; tracked as insecure by `SSH-013`. |
| **GatewayPorts** | Directive that can let remote hosts reach forwarded services; tracked by `SSH-013`. |
| **StrictModes** | Setting that checks file ownership and permissions before login. `no` weakens those checks. |
| **HostBasedAuthentication** | Trust based on host identity rather than a per-user credential; tracked by `SSH-013`. |
| **UseDNS** | Reverse DNS lookup setting that can delay or alter access decisions; tracked by `SSH-013`. |
| **Cipher** | Encryption algorithm that scrambles data. Deprecated ciphers such as 3DES, RC4, and CBC modes are flagged. |
| **MAC (Message Authentication Code)** | Algorithm that detects tampering. MD5 and SHA-1 MACs are flagged by `SSH-012`. |
| **KEX (key exchange)** | Method used to agree on encryption keys. Weak SHA-1 group exchanges are flagged. |
| **Downgrade attack** | An attack that pushes a connection onto older, weaker algorithms. |
| **Public key / private key** | A matching pair of keys; the private key stays with the user, the public key goes in `authorized_keys`. |
| **authorized_keys** | File listing public keys allowed to log in to an account. |
| **PAM** | Pluggable Authentication Modules: the Linux framework behind password and keyboard-interactive login. |
| **Break-glass account** | An emergency administrative account used only in exceptional circumstances; sometimes why root-key login is intentionally allowed. |

---

## 3. Firewall and networking

| Term | Beginner definition |
| --- | --- |
| **Firewall** | Software that decides which network packets may enter or leave a host. |
| **Packet** | A small unit of network data. |
| **Control point** | A tool capable of enforcing firewall policy, such as UFW, nftables, or iptables. |
| **Inbound / incoming** | Traffic arriving at the host from the network. |
| **Outbound / outgoing** | Traffic leaving the host. |
| **Default policy** | What happens to traffic that matches no explicit rule. |
| **Default-deny** | Default policy that drops or rejects traffic unless explicitly allowed — the recommended baseline. |
| **Default-allow** | Default policy that accepts traffic unless explicitly denied — risky for exposed services. |
| **ufw** | Uncomplicated Firewall: a user-friendly front end for firewall rules. `ufw status verbose` shows status and defaults. |
| **nftables** | The modern Linux packet-filtering framework. `nft list ruleset` prints its chains and policies. |
| **iptables** | The older IPv4 packet-filtering tool. `iptables -S` lists policies and rules. |
| **ip6tables** | The IPv6 counterpart of iptables. `ip6tables -S` lists IPv6 policies and rules. |
| **netfilter** | The kernel framework underneath iptables and nftables. |
| **Chain** | An ordered list of firewall rules, such as the `INPUT` chain for inbound traffic. |
| **Hook** | The point in packet processing where a chain runs, such as `input`, `output`, or `forward`. |
| **Policy** | The default decision for a chain when no rule matches: `ACCEPT`, `DROP`, or `REJECT`. |
| **Rule** | A specific instruction such as "allow TCP port 22 from this source". |
| **ACCEPT** | Firewall decision that allows a packet through. |
| **DROP** | Firewall decision that silently discards a packet. |
| **REJECT** | Firewall decision that discards a packet and tells the sender it was refused. |
| **Unrestricted accept** | An allow rule from any source (`anywhere`, `0.0.0.0/0`, `::/0`); flagged by `FW-004`. |
| **Docker-only rules** | iptables rules created by Docker container networking; NixShield does not treat these as a host firewall policy. |
| **ss** | "Socket statistics" command. `ss -tulpen` lists listening TCP/UDP sockets and, when permitted, owning processes. |
| **Socket** | An endpoint for network communication, identified by address, protocol, and port. |
| **Listener / listening socket** | A socket waiting for incoming connections. |
| **Port** | A number from 1–65535 identifying a service: 22 SSH, 53 DNS, 80 HTTP, 443 HTTPS, 3306 MySQL. |
| **TCP** | Transmission Control Protocol: reliable, connection-oriented network transport. |
| **UDP** | User Datagram Protocol: connectionless transport used by DNS and other services. |
| **Bind address** | The address a listener is attached to. Binding to loopback limits access to the local machine. |
| **Loopback** | A virtual network interface that only reaches the local machine. NixShield binds only here. |
| **localhost** | The hostname that normally resolves to `127.0.0.1` (IPv4) or `::1` (IPv6). |
| **127.0.0.1** | The standard IPv4 loopback address. The dashboard and API use it by default. |
| **::1** | The IPv6 loopback address, equivalent to `127.0.0.1`. |
| **0.0.0.0** | The IPv4 wildcard address meaning "all interfaces"; a listener on it can be reached from any network. |
| **::** | The IPv6 wildcard address, equivalent to `0.0.0.0`. |
| **0.0.0.0/0** | CIDR notation for "every IPv4 address" — an unrestricted source. |
| **::/0** | CIDR notation for "every IPv6 address" — an unrestricted source. |
| **CIDR** | A compact way to write address ranges, such as `192.168.1.0/24`. |
| **IPv4** | Internet Protocol version 4, using addresses such as `192.168.1.10`. |
| **IPv6** | Internet Protocol version 6, using longer addresses such as `2001:db8::1`. A firewall gap here can bypass IPv4 policy. |
| **Wildcard listener** | A listener bound to `0.0.0.0` or `::` rather than a specific address. |
| **Interface** | A network connection, such as `eth0`, `wlan0`, or loopback. |
| **Exposed port** | A port reachable from beyond loopback, especially on a wildcard address. |

---

## 4. Web and API

| Term | Beginner definition |
| --- | --- |
| **API (Application Programming Interface)** | A defined way for programs to talk. NixShield's API is a set of HTTP URLs the dashboard calls. |
| **REST** | A common API style using URLs and HTTP methods to represent resources. |
| **HTTP** | The protocol browsers use to request web pages and data. |
| **GET** | HTTP method that reads data without changing it. |
| **POST** | HTTP method that submits data or asks the server to start work. |
| **PATCH** | HTTP method that changes part of a resource; used to update a finding's workflow status. |
| **DELETE** | HTTP method that removes a resource; used to delete a local audit record. |
| **Endpoint / route** | A specific URL + method pair, such as `GET /api/audit/ssh` or `POST /api/audit/run/ssh`. |
| **Request** | The message a browser sends to the server. |
| **Response** | The message the server sends back. |
| **Status code** | A number describing the response: `200` OK, `201` created, `400` bad request, `403` forbidden, `404` not found, `409` conflict, `500` server error. |
| **JSON** | JavaScript Object Notation: a text format for structured data, using braces and key/value pairs. |
| **Envelope** | NixShield's consistent JSON wrapper: `{ success: true, data }` for success, `{ success: false, error }` for errors. |
| **Report download** | Exception to the envelope: JSON reports are raw documents; CSV, HTML, and PDF are served as their native content types. |
| **Query parameter** | Extra data appended to a URL after `?`, such as `?left=...&right=...` for history comparison. |
| **Path parameter** | Part of the URL path that identifies a resource, such as the `:id` in `/api/findings/:id`. |
| **UUID** | Universally Unique Identifier: a long random-looking ID used for scans and findings. |
| **Origin** | The scheme + host + port a web page came from, such as `http://127.0.0.1:5173`. |
| **CORS** | Cross-Origin Resource Sharing: a browser rule that blocks calls to a different origin unless the server allows it. NixShield allows only the configured origin and returns `403` otherwise. |
| **Proxy** | A middle service that forwards requests. Vite forwards `/api` from port `5173` to the backend on `4780` during development. |
| **baseURL** | A prefix Axios adds to every request path; NixShield uses `/api`. |
| **Rate limiting** | Limiting how many requests a client may make per minute; configured at 180 by default. |
| **Body limit** | A cap on request size; NixShield allows 32 KiB of JSON. |
| **CSV** | Comma-Separated Values: a plain-text spreadsheet format used for findings export. |
| **HTML** | HyperText Markup Language: the structure of a web page or printable report. |
| **PDF** | Portable Document Format: a printable file generated by the `pdfkit` library. |

---

## 5. Frontend and development tools

| Term | Beginner definition |
| --- | --- |
| **Frontend** | The part of the app that runs in the browser: pages, buttons, charts, and badges. |
| **React** | A JavaScript library for building user interfaces from components that re-render when state changes. |
| **Component** | A reusable piece of UI, such as `ScoreGauge` or `CheckStatusBadge`. |
| **JSX** | JavaScript syntax extension that lets React components be written with HTML-like tags. |
| **State** | Data a component remembers. Calling `setState` triggers a fresh render. |
| **Hook** | A React helper such as `useState`, `useEffect`, or `useCallback`. |
| **Route** | A URL pattern mapped to a page. `App.jsx` defines routes such as `/ssh` and `/firewall`. |
| **React Router** | The library that switches pages based on the URL without a full page reload. |
| **Lazy loading** | Loading a page's code only when it is first visited, used here through React `lazy()`. |
| **Vite** | A development server and build tool. It serves the dashboard on port `5173` during development. |
| **Build** | Compiling source files into optimized static files placed in `frontend/dist`. |
| **Tailwind CSS** | A CSS framework where styling is written as small class names directly in markup. |
| **Axios** | A JavaScript HTTP client used to call NixShield's API. |
| **Recharts** | A charting library used for the severity distribution graph. |
| **Lucide** | An icon library providing the small symbols in the sidebar and buttons. |
| **Refactoring** | Changing code structure without changing its behaviour. |
| **Fixture** | Fake, controlled test data used by automated tests. Production scans always inspect the real host. |

---

## 6. Backend, data, and safety

| Term | Beginner definition |
| --- | --- |
| **Backend** | The server-side program that runs commands, evaluates checks, stores evidence, and answers API requests. |
| **Node.js** | The runtime that executes JavaScript outside the browser. Version 20 or newer is required. |
| **npm** | Node's package manager and script runner; `npm test` and `npm run dev` are npm scripts. |
| **Workspace** | An npm feature letting one repository hold several packages; NixShield has `backend` and `frontend` workspaces. |
| **ESM (ES modules)** | JavaScript's `import` / `export` module system. Both packages set `"type": "module"`. |
| **Express** | A minimal Node web framework used to define routes and middleware. |
| **Middleware** | A function in the request pipeline, such as validation, logging, or the localhost guard. |
| **Controller** | Code that translates an HTTP request into application work and formats the reply. |
| **Service layer** | Code that coordinates modules, scanning, findings, and persistence. |
| **Scanner** | Code that collects evidence from the host using read-only commands and file reads. |
| **Pure check engine** | Code that evaluates evidence it is given and has no side effects; separate from command execution. |
| **SQLite** | A lightweight database stored in one file: `data/nixshield.sqlite`. |
| **Schema** | The definition of tables and columns in a database. |
| **Table / row** | A database table is like a spreadsheet; a row is one record in it. |
| **Foreign key** | A field that refers to a row in another table, enforcing relationships. |
| **Cascade** | Automatic deletion of child rows when a parent row is deleted, used for findings and checks. |
| **WAL (write-ahead logging)** | A SQLite journal mode that improves concurrent reads and writes. |
| **execFile** | A Node function that runs one named program with an explicit argument array, without a shell. |
| **Allow-list** | An explicit list of permitted programs; NixShield allows `sshd`, `systemctl`, `ufw`, `nft`, `iptables`, `ip6tables`, and `ss`. |
| **Argument array** | The list of arguments passed to `execFile`, such as `['-T']` for `sshd`. |
| **Shell interpolation** | Injecting text into a command line for a shell to interpret. NixShield never does this (`shell: false`). |
| **Timeout** | A time limit on a command or request, so a stuck tool cannot hang the audit forever. |
| **Output cap** | A maximum amount of captured output (`maxBuffer`), preventing huge command output from exhausting memory. |
| **Availability** | The outcome of running a command: `ok`, `missing`, `permission_denied`, `timeout`, or `truncated`. |
| **Redaction** | Removing or masking sensitive values, such as password hashes, before storing evidence. |
| **Helmet** | An Express middleware that sets security-related HTTP headers. |
| **CSP (Content Security Policy)** | A header restricting which scripts, styles, and other resources a page may load. NixShield limits scripts to `'self'`. |
| **Loopback guard** | Middleware that rejects requests whose source address is not `127.0.0.1`, `::1`, or `localhost`. |
| **Zod** | A validation library that checks request bodies, params, and queries against strict schemas. |
| **Validation schema** | A description of what input is allowed; unknown keys are rejected with HTTP `400`. |
| **Vitest** | The JavaScript test runner used by both backend and frontend. |
| **Supertest** | A library that sends HTTP requests to the Express app inside tests. |
| **Testing Library** | A library for testing React components by interacting with rendered pages. |
| **jsdom** | A simulated browser environment used by frontend tests. |
| **Read-only by construction** | The design rule that no code path can modify the host; enforced by the fixed allow-list and absence of remediation commands. |

---

## 7. Results, findings, and scoring

| Term | Beginner definition |
| --- | --- |
| **Check** | One individual test with a stable ID. NixShield has 14 SSH checks and 8 firewall checks. |
| **Check ID** | A stable label such as `SSH-003` or `FW-008` that keeps its meaning across scans. |
| **Finding** | A recorded issue (or informational note) with title, severity, evidence, risk, and remediation. |
| **Evidence** | The raw observation behind a result: command output, parsed config value, file mode, or socket entry. |
| **Impact / risk** | The explanation of why a result matters. |
| **Remediation** | A suggested change for an operator to consider. NixShield never applies it. |
| **Reference** | A link to upstream documentation, such as the OpenSSH manual or nftables quick reference. |
| **Severity** | How serious a result is. Findings use `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`; checks use the same levels with `INFO` as the lowest. |
| **PASS** | Check status meaning the control met the expected baseline. |
| **FAIL** | Check status meaning a concrete weakness was confirmed; deducts from the check score. |
| **WARNING** | Check status meaning something is weaker than recommended; deducts from the check score. |
| **ERROR** | Check status meaning the auditor could not read or run something. It is not a pass and does not deduct. |
| **SKIPPED** | Check status meaning the check was not performed because a required input was absent. |
| **NOT_APPLICABLE (N/A)** | Check status meaning the check does not apply on this host, for example when SSH is not installed. |
| **Observation** | A collected data point such as a keyword value or service state, separate from a check verdict. |
| **Limitation** | An explicit note that something could not be fully assessed, such as a Match block or unreadable policy. |
| **Fingerprint** | A short SHA-256 **hash** derived from module + title + affected resource, used to recognise the same finding in different scans. |
| **Hash** | A fixed-length string computed from data; small changes produce very different hashes. SHA-256 is used here. |
| **Deduplication (dedupe)** | Keeping only one copy of each finding so a repeated issue is not penalised twice. |
| **Finding score** | A 0–100 score starting at 100, subtracting 20/10/5/2/0 per unique CRITICAL/HIGH/MEDIUM/LOW/INFORMATIONAL finding. |
| **Check score** | A separate 0–100 score starting at 100, subtracting only for `FAIL` and `WARNING` checks using the same weights. |
| **Score weight** | The number of points subtracted for one item of a given severity. |
| **Heuristic** | A rule-of-thumb calculation. NixShield's scores are heuristic, not a certification. |
| **Workflow status** | A review decision stored on a finding. |
| **open** | Default workflow status: the finding has not been reviewed. |
| **acknowledged** | Workflow status meaning the finding has been seen and understood. |
| **accepted** | Workflow status meaning the risk is consciously accepted. |
| **resolved** | Workflow status meaning the issue is considered fixed; it stops deducting from the finding score. |
| **false_positive** | Workflow status meaning the finding is not a real problem; it stops deducting from the finding score. |
| **Audit / scan** | One run of the read-only modules, stored with a timestamp, status, scores, findings, and checks. |
| **Scan status** | `running`, `completed`, `partial`, or `failed`. |
| **Comparison** | Grouping findings across two audits into new, persistent, and resolved by fingerprint. |
| **History** | The stored list of past audits. |
| **Report** | An export built from a stored scan: JSON, CSV, HTML, or PDF. |
| **Dashboard** | The local web interface in the browser, with nine pages. |
| **Check ID** | A stable identifier such as `USR-007`, `PERM-006`, or `PERM-011` used to compare results across scans. |
| **Metadata-only evidence** | Facts about a file (mode, owner, group, flags) rather than its contents. Used by the permission module. |
| **False positive** | A flagged condition that turns out to be intentional. NixShield marks review items as `WARNING` instead of inventing certainty. |

---

## 8. Where to go next

| Topic | Document |
| --- | --- |
| Linux concepts behind the commands | [04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md) |
| SSH checks and terminology in depth | [05 — SSH Auditor](05_SSH_AUDITOR.md) |
| Firewall checks and terminology in depth | [06 — Firewall Auditor](06_FIREWALL_AUDITOR.md) |
| Account, privilege, and sudoers terminology | [20 — User & Privilege Auditor](20_USER_AUDITOR.md) |
| File modes, SUID/SGID, and symlink safety | [21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md) |
| Findings, statuses, and severities | [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md) |
| Worked scoring examples | [08 — Security Scoring](08_SECURITY_SCORING.md) |
| Safe command execution | [13 — Security Engineering](13_SECURITY_ENGINEERING.md) |
| Complete beginner walkthrough | [18 — Beginner Guide](18_BEGINNER_GUIDE.md) |
| Commands, endpoints, and statuses at a glance | [QUICK_REFERENCE](QUICK_REFERENCE.md) |
| Full documentation index | [INDEX](INDEX.md) |
