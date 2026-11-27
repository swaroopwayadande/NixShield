# 07 — Findings and Severity

| Section | Topic |
| --- | --- |
| 1 | Findings versus checks: two ways to record a result |
| 2 | The finding data model, field by field |
| 3 | Severity levels for findings |
| 4 | Status vocabularies: checks versus findings |
| 5 | Security failure versus technical error versus "not assessed" |
| 6 | Finding lifecycle, fingerprints, and rescoring |
| 7 | Realistic examples tied to actual checks |
| 8 | Limitations and related documents |

This document explains how NixShield represents audit results. It was verified against
`backend/src/database/db.js`, `backend/src/utils/findings.js`, `backend/src/utils/scoring.js`,
`backend/src/utils/checks.js`, `backend/src/constants.js`, and
`backend/src/services/scanService.js`.

Every JSON example and evidence value below is **illustrative**: it shows the shape of stored
data and is not a claim about a particular host.

---

## 1. Findings versus checks: two ways to record a result

NixShield stores two different kinds of result for the same scan:

| Kind | Produced by | What it answers | Example |
| --- | --- | --- | --- |
| **Finding** | Module scanners (`evaluateFirewall()`, `evaluateSsh()`, `evaluateAccounts()` in the users scanner, and the findings built inside `auditPermissions()`) | "What potentially risky condition did we observe?" | "IPv4 INPUT policy is ACCEPT" |
| **Check** | Pure check engines (`evaluateFirewallChecks()`, `evaluateSshChecks()`, `evaluateUserChecks()`, `evaluatePermissionChecks()`) | "Did this specific control pass, fail, or could it not be assessed?" | `FW-003` → `FAIL` / `HIGH` |

Both are stored in SQLite and shown in the dashboard, but they are scored by separate functions.
A finding can be acknowledged or resolved by an operator; a check is a fixed result for that scan.

Do not expect a one-to-one mapping. For example, one unrestricted port rule can produce one
finding, while `FW-004` is a single check that summarizes all such rules by taking the worst
severity. Conversely, a check marked `SKIPPED` may have no corresponding finding at all.

See [06 — Firewall Security Auditor](06_FIREWALL_AUDITOR.md) for the eight firewall checks,
[05 — SSH Security Auditor](05_SSH_AUDITOR.md) for the fourteen SSH checks,
[20 — User & Privilege Auditor](20_USER_AUDITOR.md) for the twelve account checks, and
[21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md) for the eleven permission checks.
All 45 stable IDs are produced by these four engines.

---

## 2. The finding data model, field by field

The `findings` table schema is defined in `backend/src/database/db.js`.
`finalizeFindings()` in `backend/src/utils/findings.js` prepares each finding before insertion, and
`mapFinding()` converts a stored row back into the API object.

| Field | Type / example | Meaning |
| --- | --- | --- |
| `id` | UUID string | Unique row id; generated with `randomUUID()` when the scanner does not supply one |
| `fingerprint` | 32 hex characters | Stable identity across scans: first 32 characters of the SHA-256 hash of `module\|title\|affectedResource` |
| `scanId` | UUID string | The scan that produced the finding (stored as `scan_id`) |
| `module` | `firewall`, `ssh`, `users`, `permissions` | Which engine produced it; the scanner service stamps the lowercase module id |
| `title` | `"IPv4 INPUT policy is ACCEPT"` | Short human-readable summary |
| `description` | Text | What the scanner observed |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL` | How serious the observed condition is |
| `evidence` | JSON object | Structured raw evidence, stored as JSON text in `evidence_json` |
| `affectedResource` | `iptables:INPUT`, `nftables:input`, `ufw:incoming` | The object the finding applies to (stored as `affected_resource`) |
| `risk` | Text | Why the condition matters |
| `remediation` | Text | Safe guidance for an operator |
| `reference` | URL string or `null` | Documentation link, never fetched by the application |
| `detectedAt` | ISO timestamp | When the observation was made (stored as `detected_at`) |
| `status` | `open`, `acknowledged`, `accepted`, `resolved`, `false_positive` | Operator workflow state; defaults to `open` |

Illustrative stored finding:

```json
{
  "id": "0f6a9f0c-1c4e-4f3b-9a12-71d2b6c4e5a0",
  "fingerprint": "3d9c1f77c2b648a09b3a7f5e21d0c684",
  "scanId": "b2e7c4a1-9d33-4b0e-8f76-2c1a5d9e4b03",
  "module": "firewall",
  "title": "IPv4 INPUT policy is ACCEPT",
  "description": "iptables is readable and the INPUT chain accepts packets by default.",
  "severity": "HIGH",
  "evidence": { "policies": { "INPUT": "ACCEPT", "OUTPUT": "ACCEPT" }, "dockerOnly": false },
  "affectedResource": "iptables:INPUT",
  "risk": "New inbound connections are allowed unless another mechanism blocks them.",
  "remediation": "Enable a host policy that denies inbound traffic by default.",
  "reference": "https://wiki.nftables.org/wiki-nftables/index.php/Quick_reference-nftables_in_10_minutes",
  "detectedAt": "2026-11-27T10:15:42.000Z",
  "status": "open"
}
```

*Illustrative output.*

### Fingerprints and deduplication

`fingerprintFor()` computes:

```text
sha256(module + "|" + title + "|" + affectedResource).slice(0, 32)
```

`finalizeFindings()` assigns that fingerprint, then `dedupeFindings()` keeps only the first
finding for each key. `findingKey()` in `utils/scoring.js` uses the fingerprint when present and
falls back to `module|title|affectedResource` otherwise. The database also enforces
`UNIQUE (scan_id, fingerprint)`.

Practical meaning: the same title against the same resource is counted once per scan, and history
comparison can recognize the same issue across scans. Evidence details do not affect identity.

### Evidence scrubbing

`scrubSecrets()` replaces Unix hash strings such as `$6$...` with `[redacted]` before storage.
It walks nested objects and arrays. Structured evidence from scanners is therefore stored as a
JSON object; check evidence, by contrast, is converted to a plain string by the check factories.

---

## 3. Severity levels for findings

`SEVERITIES` in `backend/src/utils/scoring.js` defines the finding severity vocabulary:

| Severity | Meaning in NixShield | Typical firewall example |
| --- | --- | --- |
| `CRITICAL` | Directly exposes a highly privileged or unauthenticated control path | Unrestricted Docker API on port 2375 |
| `HIGH` | A serious exposure or missing core control | Default inbound `ACCEPT`; IPv6 `ACCEPT` while IPv4 is restricted; no firewall tool installed |
| `MEDIUM` | A meaningful weakness that usually needs context | Unparseable default inbound policy ("could not be read") |
| `LOW` | Limited impact or restricted exposure | Unknown low-risk listener bound beyond loopback |
| `INFORMATIONAL` | Visibility record, not a weakness | "Active firewall implementation: ufw", recorded outbound policy |

Two naming details matter:

1. Findings use **`INFORMATIONAL`**; check results use **`INFO`**. They are different vocabularies.
2. Both map to a weight of 0 in their respective scoring functions, but an unknown severity string
   also contributes 0 because the lookups use a `?? 0` fallback.

Severity is assigned by the scanner, not by the operator. Changing a finding's workflow status
never changes its severity.

---

## 4. Status vocabularies: checks versus findings

### 4.1 Check statuses

`CHECK_STATUSES` in `backend/src/utils/checks.js` defines six values:

| Check status | Meaning | Example from firewall checks |
| --- | --- | --- |
| `PASS` | Control observed in an acceptable state | `FW-003` with inbound `deny` |
| `FAIL` | Security weakness confirmed | `FW-005` with IPv6 `ACCEPT` |
| `WARNING` | Potential weakness or uncertain but notable state | `FW-004` with only SSH port 22 open to anywhere |
| `ERROR` | Tool exists but result could not be read or completed | `FW-002` with permission-denied policy |
| `SKIPPED` | Check could not be performed on this host | `FW-005` with `ip6tables` missing |
| `NOT_APPLICABLE` | The control itself is not present/applicable | `FW-003` when no implementation was selected |

`ERROR` and `NOT_APPLICABLE` descriptions in the SSH, firewall, and user engines state explicitly
that the result is unknown, is not a pass, and may require root privileges to read; the status
logic is unchanged. `PERM-011` is a further example of a deliberately advisory result: with no
usable `findmnt` data it is `SKIPPED`, with unreadable or truncated data it is `ERROR`, and with
Debian-family defaults lacking `nosuid`/`nodev` it is `SKIPPED` at `INFO` severity rather than a
failure. `noexec` is recorded in evidence but never makes a check fail.

Check severities are `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` (`CHECK_SEVERITIES`).

### 4.2 Finding workflow statuses

`FINDING_STATUSES` in `backend/src/constants.js` defines five values:

| Finding status | Meaning | Effect on the finding score |
| --- | --- | --- |
| `open` | New or still unaddressed (default for new findings) | Deducts its severity weight |
| `acknowledged` | Operator has seen and triaged it | **Still deducts** |
| `accepted` | Operator accepts the risk | **Still deducts** |
| `resolved` | Operator marks it fixed | No deduction |
| `false_positive` | Operator marks it invalid | No deduction |

Statuses can be changed through `PATCH /api/findings/:id/status`. `rescore()` in the scan service
then recomputes both the finding score and the check score and updates the stored summary.

The distinction is deliberate: acknowledging or accepting a risk documents a decision, but it does
not remove the observation from the score. Only `resolved` and `false_positive` are excluded by
`countsTowardScore()`.

---

## 5. Security failure versus technical error versus "not assessed"

This is the most important reading skill for audit output.

| Category | Statuses | Question answered | Score effect |
| --- | --- | --- | --- |
| Security failure / concern | `FAIL`, `WARNING` | "We saw a condition that weakens security." | Deducts by severity (see [08 — Security Scoring](08_SECURITY_SCORING.md)) |
| Technical error | `ERROR` | "We could not finish the check; we must not guess." | No deduction |
| Not assessed | `SKIPPED`, `NOT_APPLICABLE` | "This check does not apply or had no input." | No deduction |
| Good state | `PASS` | "We checked and the observed state is acceptable." | No deduction |

### Why this separation exists

A permission-denied firewall read is not evidence of a permissive firewall. Reporting it as a
failure would be dishonest; reporting it as a pass would be worse. NixShield uses `ERROR` and
shows a limitation instead. Likewise, a host with no `ip6tables` gets `FW-005 SKIPPED`, not a
made-up IPv6 finding.

`WARNING` is still a security-relevant result: it deducts points. For example `FW-003` uses
`WARNING / MEDIUM` when an implementation is enforcing but its inbound policy is unrecognized.
`FW-004` uses `WARNING` when the worst exposed port is only `MEDIUM` or `LOW`.

### Illustrative side-by-side

| Observation | Check result | Correct interpretation |
| --- | --- | --- |
| `ufw status verbose` reports `Default: allow (incoming)` | `FW-003 FAIL / HIGH` | Confirmed permissive default; remediate |
| `nft list ruleset` denied for current user | `FW-002 ERROR` | Unknown, not secure and not proven insecure; rerun with read permission |
| `ip6tables` executable not installed | `FW-005 SKIPPED` | IPv6 policy not assessed by this check |
| No firewall implementation selected | `FW-004 NOT_APPLICABLE` | There is no selected policy whose accept rules can be reviewed |
| Every listener bound to `127.0.0.1` or `::1` | `FW-008 PASS` | Good listener hygiene; does not prove the firewall policy is restrictive |
| Only port 22/tcp wildcard-bound and allowed from anywhere | `FW-004 WARNING / MEDIUM` | Real but narrower exposure; still deducts points |

---

## 6. Finding lifecycle, fingerprints, and rescoring

1. A scan runs the enabled modules. Each module returns findings, checks, observations, and
   limitations.
2. Findings are finalized: evidence is scrubbed, `detectedAt` and default `status: 'open'` are
   added, a fingerprint is computed, and duplicates are removed.
3. `carriedStatus()` looks up the most recent earlier finding with the same fingerprint. It
   carries forward `acknowledged`, `accepted`, and `false_positive`. A previous `resolved` status
   becomes `open` again in the new scan because the issue was observed again.
4. Checks are inserted once per scan with a `UNIQUE (scan_id, check_key)` constraint.
5. `compareFindings()` groups findings by fingerprint into new, persistent, and resolved lists
   relative to the previous completed scan.
6. An operator can PATCH a finding status. `rescore()` recomputes:
   - `score` (the finding score) via `scoreFindings()`;
   - `summary.checkScore` via `scoreChecks()`;
   - `summary.counts` and `summary.scoredCounts` via `countSeverities()`.

If an acknowledged finding reappears in a later scan, it is carried forward as acknowledged and
still deducts points. If it is marked `resolved`, it stops deducting **for that scan's stored
record** until a new scan observes it again.

---

## 7. Realistic examples tied to actual checks

The examples below use titles and severities that appear in the firewall scanner and check engine.
Evidence snippets are illustrative.

### Example A — Confirmed high-severity exposure

- **Finding title:** `IPv4 INPUT policy is ACCEPT`
- **Check:** `FW-003` → `FAIL` / `HIGH`
- **Finding severity:** `HIGH`
- **Evidence (illustrative):** `{"policies":{"INPUT":"ACCEPT","OUTPUT":"ACCEPT"},"dockerOnly":false}`
- **Reading:** both records describe the same underlying condition. Both deduct 10 points in their
  own score (`HIGH` weight).

### Example B — Unrestricted Docker API

- **Finding title:** `Inbound access to docker-api (TCP/2375) is unrestricted`
- **Check:** `FW-004` → `FAIL` / `CRITICAL`
- **Finding severity:** `CRITICAL`
- **Evidence (illustrative):** `{"port":2375,"source":"0.0.0.0/0","chain":"input"}`
- **Reading:** a critical finding, worth immediate attention; deducts 20 in the finding score, and
  `FW-004` deducts 20 in the check score.

### Example C — Narrow exposure

- **Finding title:** `Inbound access to ssh (TCP/22) is unrestricted`
- **Check:** `FW-004` → `WARNING` / `MEDIUM` (port 22 is `MEDIUM` in the check engine's port table)
- **Finding severity:** `MEDIUM`
- **Evidence (illustrative):** `{"port":22,"source":"Anywhere"}`
- **Reading:** `WARNING` does not mean "less important to record"; it means the worst matched port
  was not `HIGH`/`CRITICAL`, so the check is not a `FAIL`. Deducts 5.

### Example D — Same listener, two different severities

- **Finding title:** `Inbound access to https (TCP/443) is unrestricted`
- **Finding severity:** `INFORMATIONAL` (the findings engine maps 443 to `INFORMATIONAL`)
- **Check:** `FW-008` → `WARNING` / `LOW` (the check engine maps 443 to `LOW`)
- **Evidence (illustrative):** `tcp/443 https on :::443 (nginx)`
- **Reading:** the finding deducts 0; the check deducts 2. This is why the finding score and check
  score need not agree. The tables are documented in
  [06 — Firewall Security Auditor](06_FIREWALL_AUDITOR.md), section 6 and section 7.4.

### Example E — Cannot conclude

- **Finding title:** `Firewall policy could not be read`
- **Finding severity:** `MEDIUM`
- **Check:** `FW-002` → `ERROR`; `FW-006` → `ERROR` if no implementation is readable
- **Evidence (illustrative):** `{"permissionDenied":["iptables"],"installed":["iptables"],"conclusion":"insufficient-permissions"}`
- **Reading:** the finding is scored `MEDIUM` (5 points); the `ERROR` checks themselves deduct 0.
  The correct action is to grant read permission, not to disable the firewall.

### Example F — Not assessed

- **Check:** `FW-005` → `SKIPPED`
- **Evidence (illustrative):** `availability: missing`
- **Reading:** no IPv6 policy was available. There is no finding and no score deduction. Review IPv6
  separately if it is enabled.

### Example G — Account evidence without a secret

- **Check:** `USR-007` → `FAIL` / `CRITICAL` when an empty password field is found
- **Finding severity:** `CRITICAL`
- **Evidence (illustrative):** `alice (passwd); no hash value is included`
- **Reading:** the check reports the state, not the password data. If shadow is unreadable the
  check becomes `ERROR` instead of silently passing. See
  [20 — User & Privilege Auditor](20_USER_AUDITOR.md).

### Example H — Metadata-only permission evidence

- **Check:** `PERM-001` → `FAIL` / `CRITICAL` for a world-writable sensitive file
- **Finding severity:** `CRITICAL` (from the permission scanner's world-writable sensitive-file finding)
- **Evidence (illustrative):** `/etc/crontab mode=0666 uid=0 gid=0 world-writable`
- **Reading:** only mode and ownership are reported; file contents are never collected. A bounded
  scan that cannot finish becomes a `WARNING`, not a clean pass. See
  [21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md).

---

## 8. Limitations and related documents

1. Severity is assigned by scanner/check code; the UI does not recalculate it.
2. A finding's status is workflow metadata, not a verified fix. NixShield does not re-test the host
   when a status changes.
3. Fingerprints depend on exact title strings. Rewording a title in source code changes identity
   across versions.
4. Deduplication keeps the first record; later duplicates with the same key are dropped even if
   their evidence is richer.
5. Structured finding evidence is scrubbed for Unix hashes, but it is still host data and should be
   handled carefully when exporting reports.
6. `INFORMATIONAL` findings and `INFO` checks carry weight 0 yet still appear in reports.

- Previous document: [06 — Firewall Security Auditor](06_FIREWALL_AUDITOR.md)
- Next document: [08 — Security Scoring](08_SECURITY_SCORING.md)
- Documentation index: [INDEX](INDEX.md)
