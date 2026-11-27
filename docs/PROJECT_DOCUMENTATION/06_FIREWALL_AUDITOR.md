# 06 — Firewall Security Auditor

| Section | Topic |
| --- | --- |
| 1 | Firewall fundamentals (start here) |
| 2 | UFW, iptables, nftables, and `ss -tulpen` |
| 3 | What NixShield actually collects |
| 4 | Implementation selection and audit flowchart |
| 5 | Check-by-check reference (FW-001 … FW-008) |
| 6 | Port risk table used by the check engine |
| 7 | Missing, unreadable, Docker, and special cases |
| 8 | Limitations and related documents |

This document explains firewall concepts from the beginning and then documents every firewall
check implemented by NixShield. All check IDs, statuses, severities, commands, and port weights
below were verified against `backend/src/modules/firewall/firewallChecks.js`,
`backend/src/scanners/firewall.js`, `backend/src/utils/command.js`, and
`backend/src/constants.js`.

All example command output and evidence strings in this document are **illustrative**.
They show the shape of the data, not a claim about your host.

---

## 1. Firewall fundamentals

### 1.1 What is a firewall?

A **firewall** is a rule set that decides which network connections may enter or leave a computer.
Think of it as a guarded door: the guard checks each connection against a list of rules and either
lets it through or stops it.

A **host firewall** runs on the machine being protected. NixShield reviews the host firewall; it
does not audit separate network appliances or cloud security groups.

NixShield is **read-only**. It reads firewall state and never adds, removes, or enables a rule.

### 1.2 Inbound and outbound traffic

| Direction | Also called | Meaning | Example |
| --- | --- | --- | --- |
| Inbound | Ingress | A remote machine starts a connection to this host | Someone connects to SSH on port 22 |
| Outbound | Egress | This host starts a connection to something else | The host downloads package updates over HTTPS |

NixShield treats **inbound** exposure as the main security question and records **outbound**
policy only for visibility (`FW-007`).

### 1.3 Rules and default policies

A rule has two parts:

1. A **match** — for example "TCP traffic to port 22 from source 203.0.113.10".
2. A **decision** — usually `accept`/`allow` (permit) or `drop`/`reject`/`deny` (block).

Rules are examined in order. The **default policy** (or default action) is what happens when no
rule matches. This is the single most important idea in firewall hardening:

| Default policy | Behavior | Typical description |
| --- | --- | --- |
| Default deny / drop / reject | Everything is blocked unless explicitly allowed | Allowlist; safer starting point |
| Default allow / accept | Everything is permitted unless explicitly blocked | Denylist; new services become reachable by accident |

NixShield prefers a **default-deny inbound** policy. With default deny, a service that starts
later stays unreachable until an operator deliberately adds an allow rule. With default allow,
a newly started service can be exposed immediately.

`drop` and `reject` both block traffic. The practical difference is that `reject` sends a
"no" response back to the sender, while `drop` silently discards the packet.

### 1.4 Exposure, open ports, and listening services

Three separate conditions must line up before a remote client can reach a service:

1. A process must be **listening** on a port (a socket is waiting for connections).
2. The socket must be bound to an address that remote clients can reach.
3. The firewall must permit the connection.

A "port" by itself is just a number (for example 443). It becomes an **open port** when a
listening service is attached to it and network policy allows traffic to it. NixShield checks
the firewall side (`FW-003`, `FW-004`, `FW-005`) and the listener side (`FW-008`) separately,
then reports both.

### 1.5 Wildcard binding versus localhost binding

A listening socket is bound to an address:

| Bound address | Meaning | Reachable from another machine? |
| --- | --- | --- |
| `127.0.0.1` | IPv4 loopback ("this machine only") | No |
| `::1` | IPv6 loopback ("this machine only") | No |
| `localhost` | Name that normally resolves to loopback | No |
| `0.0.0.0` | Wildcard: every IPv4 address on the host | Yes, if the firewall allows it |
| `::` | Wildcard: every IPv6 address on the host | Yes, if the firewall allows it |
| A specific host address, e.g. `192.0.2.10` | One interface only | Yes, on that interface/network |

The check engine recognizes wildcard (`*`, `0.0.0.0`, `::`, `0.0.0.0/0`, `::/0`) and loopback
(`::1`, `localhost`, anything starting with `127.`) addresses. A service bound to loopback is
safe from direct network clients even if the firewall is permissive; a wildcard-bound admin
service is a much bigger exposure.

### 1.6 TCP and UDP

| Protocol | Behavior | Common examples |
| --- | --- | --- |
| TCP | Connection-oriented; reliable, ordered stream | SSH (22), HTTP (80), HTTPS (443), PostgreSQL (5432) |
| UDP | Connectionless datagrams; no built-in reliability | DNS (53), some monitoring and cache protocols |

Both matter: `ss -tulpen` reports TCP (`tcp`, `tcp6`) and UDP (`udp`, `udp6`) listeners, and both
can be exposed. Firewall rules usually identify a protocol as well as a port.

---

## 2. UFW, iptables, nftables, and `ss -tulpen`

### 2.1 UFW

**UFW** (Uncomplicated Firewall) is a friendlier front end for Linux packet filtering. Its status
output is easy to read:

```text
Status: active

Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
```

*Illustrative output.*

NixShield runs `ufw status verbose` and parses:

| Parsed value | Example | Used by |
| --- | --- | --- |
| `status` | `active`, `inactive` | Implementation selection, `FW-002` |
| `defaults.incoming` | `deny`, `reject`, `allow` | `FW-003` |
| `defaults.outgoing` | `allow`, `deny`, `reject` | `FW-007` |
| `rules[]` with `action`, `from`, `port`, `unrestricted` | `22/tcp ALLOW IN Anywhere` | `FW-004` |

A rule whose source is `Anywhere`, `anywhere`, `*`, `0.0.0.0/0`, or `::/0` is treated as
**unrestricted** by the check engine.

### 2.2 iptables

**iptables** configures the kernel's netfilter rules using tables and chains. The table NixShield
reads is the `filter` table. Its built-in chains are:

| Chain | Traffic it sees |
| --- | --- |
| `INPUT` | Packets destined for this host |
| `OUTPUT` | Packets generated by this host |
| `FORWARD` | Packets passing through this host to another machine |

NixShield runs `iptables -S`, which prints lines such as:

```text
-P INPUT DROP
-P OUTPUT ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp --dport 22 -s 203.0.113.10 -j ACCEPT
-A INPUT -j DROP
```

*Illustrative output.*

`-P` lines define chain policies; `-A` lines append rules. The parser records the chain, jump
target (`-j`), source (`-s`), destination port (`--dport` or `--destination-port`), multiple ports
(`--dports`), and the raw line. Any line matching `DOCKER` or `docker` is flagged as a Docker rule
and excluded from host-policy decisions (see section 7).

### 2.3 nftables and its relationship to iptables

**nftables** is the modern replacement for iptables. It organizes rules into **tables**, which
contain **chains**, which contain **rules**. Each chain has a **hook** that says where it sits in
packet flow (`input`, `output`, `forward`) and a **policy** for unmatched packets.

NixShield runs `nft list ruleset` and parses output like:

```text
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    tcp dport 22 accept
  }
}
```

*Illustrative output.*

| nftables idea | iptables equivalent |
| --- | --- |
| Table (`table inet filter`) | Similar grouping role to an iptables table |
| Chain with `hook input` | `INPUT` chain |
| Chain with `hook output` | `OUTPUT` chain |
| Chain with `hook forward` | `FORWARD` chain |
| `policy drop` / `policy accept` | `-P INPUT DROP` / `-P INPUT ACCEPT` |
| Rule `tcp dport 22 accept` | `-A INPUT -p tcp --dport 22 -j ACCEPT` |

On real systems UFW, nftables, and iptables can all be installed at once. An inactive UFW package
is not proof that the host is unprotected, and Docker can create rules that look like a firewall
policy but are not one. That is why NixShield explicitly selects the implementation that appears
to be enforcing inbound policy.

### 2.4 `ss -tulpen`

`ss` reports sockets. The flags used by NixShield are:

| Flag | Meaning |
| --- | --- |
| `-t` | Show TCP sockets |
| `-u` | Show UDP sockets |
| `-l` | Show only listening sockets |
| `-p` | Show the process using each socket |
| `-e` | Show extended information |
| `-n` | Show numeric addresses and ports (no name lookup) |

Illustrative output:

```text
Netid  State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port  Process
tcp    LISTEN  0       128     0.0.0.0:22           0.0.0.0:*          users:(("sshd",pid=812,fd=3))
tcp    LISTEN  0       128     127.0.0.1:5432       0.0.0.0:*          users:(("postgres",pid=431,fd=6))
tcp6   LISTEN  0       128     :::443               :::*               users:(("nginx",pid=705,fd=8))
```

*Illustrative output.*

The parser extracts protocol, address, port, and process name from each line, then marks the socket
as `wildcard` and/or `loopback`. `FW-008` uses that inventory; it does not infer whether the
firewall allows those ports.

---

## 3. What NixShield actually collects

`auditFirewall()` in `backend/src/scanners/firewall.js` runs five commands in parallel through the
safe runner in `backend/src/utils/command.js`:

| Command | Purpose |
| --- | --- |
| `ufw status verbose` | UFW status, defaults, and allow rules |
| `nft list ruleset` | nftables chains, hooks, policies, and exposures |
| `iptables -S` | IPv4 policies and rules |
| `ip6tables -S` | IPv6 policies and rules |
| `ss -tulpen` | Listening TCP/UDP socket inventory |

Commands are allow-listed, executed without a shell, and capped by a timeout and output limit.
Each command produces a snapshot with an `availability` value:

| Availability | Meaning |
| --- | --- |
| `ok` | Output was returned and parsed |
| `missing` | Executable was not found on a standard path |
| `permission_denied` | Tool exists but policy could not be read |
| `timeout` | Command exceeded the time limit |
| `truncated` | Output exceeded the buffer limit |

Only `ok` snapshots are parsed into UFW/nftables/iptables data. Listener data is parsed only when
`ss` returned `ok`. This distinction drives the `SKIPPED` and `ERROR` outcomes documented below.

---

## 4. Implementation selection and audit flowchart

### 4.1 How the check engine chooses one implementation

`activeImplementation()` in `firewallChecks.js` applies these rules in order:

1. If UFW status is `active`, select **`ufw`**.
2. Otherwise, if nftables has an `input` chain whose policy is not `accept`, **or** any parsed
   exposure has a decision other than `accept`, select **`nftables`**.
3. Otherwise, if IPv4 iptables has an `INPUT` policy other than `ACCEPT`, **or** a non-Docker
   `INPUT` rule whose target is `DROP` or `REJECT`, select **`iptables`**.
4. Otherwise, select **nothing** (`implementation = null`).

Docker rules cannot satisfy rule 3 by themselves.

```mermaid
flowchart TD
    S["Start with parsed UFW, nftables, and IPv4 iptables snapshots"] --> A{"Is UFW status active?"}
    A -->|yes| U["Select ufw"]
    A -->|no| B{"Does nft have an input policy other than accept, or any non-accept decision?"}
    B -->|yes| N["Select nftables"]
    B -->|no| C{"Is iptables INPUT policy not ACCEPT, or is there a non-Docker DROP/REJECT INPUT rule?"}
    C -->|yes| I["Select iptables"]
    C -->|no| X["implementation = null"]
```

**Plain English:** NixShield does not simply pick the first installed tool. It looks for evidence
that a tool is actually enforcing an inbound policy, and it ignores Docker-generated rules when
making that decision.

### 4.2 Full firewall audit flowchart

```mermaid
flowchart TD
    A["User starts a read-only firewall audit"] --> B["POST /api/audit/run/firewall"]
    B --> C["Safe runner executes five allow-listed commands in parallel"]
    C --> C1["ufw status verbose"]
    C --> C2["nft list ruleset"]
    C --> C3["iptables -S"]
    C --> C4["ip6tables -S"]
    C --> C5["ss -tulpen"]
    C1 --> D["Collect snapshots and availability values"]
    C2 --> D
    C3 --> D
    C4 --> D
    C5 --> D
    D --> E["Parse UFW defaults/rules, nft chains/exposures, IPv4 and IPv6 policies, listeners"]
    E --> F["evaluateFirewall builds findings and observations"]
    E --> G["activeImplementation selects ufw, nftables, iptables, or null"]
    G --> H["evaluateFirewallChecks builds FW-001 through FW-008"]
    F --> I["finalizeFindings: scrub secrets, fingerprint, deduplicate"]
    H --> J["Persist checks in SQLite"]
    I --> K["Persist findings in SQLite"]
    J --> L["scoreChecks and scoreFindings"]
    K --> L
    L --> M["Return scan with score, checkScore, checks, and findings"]
```

**Plain English:** the click becomes an API request; the backend asks the host for real evidence;
two pure functions interpret that evidence into findings and checks; SQLite stores the results;
the scoring utilities compute two numbers; the response returns everything to the dashboard.

---

## 5. Check-by-check reference

Every firewall check is produced by `evaluateFirewallChecks()` in `firewallChecks.js`. Each check
object contains `id`, `module` (`FIREWALL` in the engine), `title`, `status`, `severity`,
`description`, `evidence` (a string), `impact`, `remediation`, and a `reference` URL to the
nftables quick-reference documentation. The default severity is `INFO` unless a check overrides
it. When checks are stored, the scan service stamps them with the lowercase module id
`firewall`.

### FW-001 — Host firewall tools are installed

- **Objective:** establish whether any supported firewall control point exists.
- **Data:** all four tool snapshots (`ufw`, `nft`, `iptables`, `ip6tables`).
- **PASS:** at least one tool is not `missing`. Evidence lists installed tools and any unreadable
  ones.
- **FAIL / HIGH:** all four tools are `missing`.
- **Note:** a tool present with `permission_denied` still counts as present here; readability is
  judged by `FW-006`.
- **Illustrative evidence (PASS):** `installed: ufw, iptables; unreadable: iptables`
- **Impact:** with no tool, there is no detected local control point for inbound traffic.
- **Remediation:** install and configure one supported firewall with a default-deny inbound policy.

### FW-002 — A firewall policy is enforcing

- **Objective:** confirm that an implementation was actually selected, not merely installed.
- **Decision order:**
  1. An implementation selected → **PASS**; title names it (`ufw`, `nftables`, or `iptables`).
  2. No implementation, but at least one tool returned `permission_denied` → **ERROR**.
  3. No tools installed → **NOT_APPLICABLE**.
  4. Tools readable but no enforcing policy found → **FAIL / HIGH**.
- **Illustrative evidence (ERROR):** `permission denied: iptables`
- **Impact:** `ERROR` means the audit cannot prove enforcement; it is explicitly not treated as a
  pass.
- **Remediation:** grant read permission to the auditor account and rerun. Never disable a
  firewall to make a check pass.

### FW-003 — Default inbound policy

- **Objective:** verify that unmatched inbound traffic is denied by default.
- **Input by implementation:** UFW `defaults.incoming`; nftables `input` chain policy; iptables
  `INPUT` policy (lowercased).
- **PASS:** value is `deny`, `reject`, or `drop`.
- **FAIL / HIGH:** value is `allow` or `accept`.
- **WARNING / MEDIUM:** the value is missing or not recognized.
- **NOT_APPLICABLE:** no implementation was selected.
- **Illustrative evidence (PASS):** `implementation: ufw; inbound policy: deny`
- **Illustrative evidence (FAIL):** `implementation: iptables; inbound policy: accept`
- **Impact:** a permissive default means services started later become reachable without a new
  rule.
- **Remediation:** set the default inbound policy to deny and add narrow explicit allows.

### FW-004 — Unrestricted inbound accept rules

- **Objective:** find allow rules that accept traffic from any source.
- **Input by implementation:**
  - UFW: `ALLOW` rules with `unrestricted` source and a parsed port.
  - nftables: exposures with decision `accept` and unrestricted `saddr`.
  - iptables: non-Docker `INPUT` `ACCEPT` rules from an unrestricted source, excluding
    `-i lo` and `RELATED,ESTABLISHED` rules; one entry per parsed `--dport`/`--dports` port.
- **PASS:** no unrestricted accepts were parsed.
- **Otherwise:** each accept is rated by its port (section 6). An accept with no destination port
  is forced to `HIGH` (a blanket accept). The **worst** severity decides the check:
  - `HIGH` or `CRITICAL` → **FAIL** with that severity.
  - `MEDIUM` or `LOW` → **WARNING** with that severity.
- **NOT_APPLICABLE:** no implementation was selected.
- **Illustrative evidence (WARNING):** `ssh port 22 from Anywhere`
- **Illustrative evidence (FAIL):** `docker-api port 2375 from 0.0.0.0/0`
- **Impact:** anything able to route to the host can reach listeners on those ports.
- **Remediation:** restrict each rule to known administrative sources, or remove it if the service
  is local only.
- **Limitation:** evidence lists at most the first 20 accepts.

### FW-005 — IPv6 inbound policy

- **Objective:** stop IPv6 from bypassing an IPv4 default-deny policy.
- **Source:** `ip6tables -S`, parsed `INPUT` policy.
- **SKIPPED:** `ip6tables` is missing/unavailable, or no `INPUT` policy was parsed (this also
  covers `timeout` and `truncated` snapshots that produced no parseable policy).
- **ERROR:** snapshot availability is `permission_denied`.
- **PASS:** policy is `drop` or `reject`.
- **FAIL / HIGH:** policy is `accept`.
- **WARNING / MEDIUM:** policy is present but unrecognized.
- **Illustrative evidence (PASS):** `ip6tables INPUT policy: drop`
- **Illustrative evidence (FAIL):** `ip6tables INPUT policy: accept; ipv4 INPUT: DROP`
- **Impact:** with an `ACCEPT` IPv6 policy, services blocked over IPv4 can remain reachable over
  IPv6.
- **Remediation:** apply the same default-deny inbound posture to both address families.

### FW-006 — Firewall policy readability

- **Objective:** distinguish "no policy found" from "policy could not be read".
- **NOT_APPLICABLE:** no supported firewall tool is installed.
- **PASS:** no installed tool has `permission_denied`.
- **WARNING / LOW:** some tool is unreadable but an enforcing implementation was still identified.
- **ERROR:** one or more tools are installed, none is readable, and no implementation could be
  selected.
- **Illustrative evidence (WARNING):** `readable: ufw, nft; unreadable: iptables`
- **Impact:** the selected implementation may be assessed while a secondary policy remains
  unknown.
- **Remediation:** grant read access to the auditor account and review secondary implementations
  separately.
- **Nuance:** only `permission_denied` counts as unreadable here; `timeout` and `truncated`
  snapshots are counted as present/readable (see section 7).

### FW-007 — Default outbound policy (visibility only)

- **Objective:** record the egress default for operators.
- **Input:** UFW `defaults.outgoing` when UFW is active; otherwise the lowercased iptables
  `OUTPUT` policy. nftables output policy is not used by this check.
- **PASS:** a value was recorded — **even `allow`**. The severity stays `INFO`.
- **SKIPPED:** no outbound value was present in readable output.
- **Illustrative evidence (PASS):** `outbound policy: allow`
- **Impact:** this is informational, not a weakness by itself. It helps compare egress policy
  with the services the host needs.
- **Remediation:** keep outbound allows only as broad as DNS, updates, and administration require.

### FW-008 — Listening sockets reachable beyond loopback

- **Objective:** inventory listeners that remote clients could reach.
- **Source:** parsed `ss -tulpen` output (protocol, address, port, process).
- **SKIPPED:** no listeners were parsed (including when `ss` was missing or its output unusable).
- **PASS:** every parsed listener is bound to a loopback address.
- **Otherwise:** every non-loopback listener is rated by port (section 6). The worst severity
  decides the check:
  - `HIGH` or `CRITICAL` → **FAIL**.
  - `MEDIUM` or `LOW` → **WARNING**.
- **Illustrative evidence (WARNING):** `tcp/443 https on :::443 (nginx)`
- **Illustrative evidence (FAIL):** `tcp/2375 docker-api on 0.0.0.0 (dockerd)`
- **Impact:** these services can be reached from any network the firewall permits.
- **Remediation:** bind administrative services to loopback or add source-limited firewall rules.
- **Limitation:** evidence lists at most the first 20 exposed listeners. This check depends only
  on `ss`, not on a selected firewall implementation.

---

## 6. Port risk table used by the check engine

The following table is the exact `PORT_RISKS` map in `firewallChecks.js`. It drives both `FW-004`
and `FW-008`. Unknown ports default to `['tcp', 'LOW']`.

| Port | Service label | Severity |
| --- | --- | --- |
| 21 | ftp | HIGH |
| 22 | ssh | MEDIUM |
| 23 | telnet | HIGH |
| 25 | smtp | LOW |
| 53 | dns | LOW |
| 80 | http | LOW |
| 443 | https | LOW |
| 2375 | docker-api | CRITICAL |
| 3306 | mysql | HIGH |
| 3389 | rdp | HIGH |
| 5432 | postgresql | HIGH |
| 5900 | vnc | HIGH |
| 6379 | redis | HIGH |
| 9200 | elasticsearch | HIGH |
| 11211 | memcached | HIGH |
| 27017 | mongodb | HIGH |
| any other port | tcp | LOW |

These severities affect the check score described in
[08 — Security Scoring](08_SECURITY_SCORING.md). The separate findings engine in
`scanners/firewall.js` uses a similar but not identical table (see section 7).

---

## 7. Missing, unreadable, Docker, and special cases

### 7.1 No firewall tool installed

When all four tools are `missing`:

| Check | Result |
| --- | --- |
| FW-001 | `FAIL` / `HIGH` |
| FW-002 | `NOT_APPLICABLE` |
| FW-003 | `NOT_APPLICABLE` |
| FW-004 | `NOT_APPLICABLE` |
| FW-005 | `SKIPPED` if `ip6tables` is missing/unparsed |
| FW-006 | `NOT_APPLICABLE` |
| FW-007 | `SKIPPED` unless a policy value was readable |
| FW-008 | Independent of firewall tools: `SKIPPED`, `PASS`, `WARNING`, or `FAIL` based on `ss` |

The last row matters: a host with no firewall can still pass `FW-008` if every listener is on
loopback. A good listener inventory does not imply a good firewall policy.

### 7.2 Permission denied

When tools exist but policy cannot be read:

- `FW-001` still `PASS` (tools present), with unreadable tools listed in evidence.
- `FW-002` becomes `ERROR` if no implementation can be selected.
- `FW-003` and `FW-004` become `NOT_APPLICABLE` when no implementation is selected.
- `FW-005` becomes `ERROR` specifically for `ip6tables` permission denial.
- `FW-006` becomes `WARNING` / `LOW` if another implementation was identified, otherwise `ERROR`.
- `FW-007` is `SKIPPED` because no outbound value was parsed.
- `FW-008` continues from `ss` output.

An `ERROR` is not a pass and not a detected weakness; it means "not enough permission to know".
See [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md) for the conceptual difference.

### 7.3 Docker rules

`parseIptablesSave()` tags any line containing `DOCKER` or `docker` as a Docker rule. Tagged rules:

- cannot make `iptables` the selected implementation through a `DROP`/`REJECT` rule;
- are skipped when collecting unrestricted `INPUT` `ACCEPT` rules for `FW-004`.

This prevents container plumbing from being mistaken for the host's inbound policy. A readable
`INPUT ACCEPT` policy with only Docker rules still yields `FW-002 FAIL / HIGH` and `FW-003
FAIL / HIGH`.

### 7.4 Two engines, two views of the same host

`evaluateFirewall()` produces **findings**; `evaluateFirewallChecks()` produces **checks**. They
share parsers but not every constant or decision rule:

| Topic | Findings engine (`scanners/firewall.js`) | Check engine (`firewallChecks.js`) |
| --- | --- | --- |
| Port 443 severity | `INFORMATIONAL` in `SENSITIVE_PORTS` | `LOW` in `PORT_RISKS` |
| Unrestricted sources | `0.0.0.0/0`, `::/0`, `anywhere`, `*` (case-insensitive UFW matching also accepts `Anywhere`) | Adds explicit `Anywhere` in `unrestrictedSource()` |
| No enforcing implementation | May still emit findings when iptables is readable or only Docker rules exist | Strictly uses `activeImplementation()` and emits `NOT_APPLICABLE`/`FAIL` accordingly |

Consequence: the same observation can produce a finding with one severity and a check with a
different severity. The two stored scores can therefore differ; this is expected, and both are
explained in [08 — Security Scoring](08_SECURITY_SCORING.md).

### 7.5 Other limitations

1. IPv6 is checked only through `ip6tables -S`; nftables IPv6 policy is not separately evaluated by
   `FW-005`.
2. `FW-006` counts `timeout` and `truncated` as readable because only `permission_denied` is
   classified as unreadable.
3. Evidence for `FW-004` and `FW-008` is capped at 20 entries.
4. Parsers are text-based: unusual firewall syntax may be reported as unrecognized rather than
   interpreted.
5. NixShield reads state at one moment; it does not monitor later rule or socket changes.
6. Check scores can be 0 for results that default to `INFO`; see
   [08 — Security Scoring](08_SECURITY_SCORING.md).

---

## 8. Limitations and related documents

- Previous document: [05 — SSH Security Auditor](05_SSH_AUDITOR.md)
- Next document: [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md)
- Scores and weights: [08 — Security Scoring](08_SECURITY_SCORING.md)
- Linux and networking background: [04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md)
- Documentation index: [INDEX](INDEX.md)
