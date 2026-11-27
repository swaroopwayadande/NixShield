# 08 — Security Scoring

| Section | Topic |
| --- | --- |
| 1 | What a NixShield score means (and does not mean) |
| 2 | The two scores at a glance |
| 3 | Finding score: exact formula |
| 4 | Finding score: worked example |
| 5 | Check score: exact formula |
| 6 | Check score: worked example with firewall checks |
| 7 | Edge cases and common surprises |
| 8 | Related documents |

This document states the scoring rules exactly as implemented in
`backend/src/utils/scoring.js` and `backend/src/utils/checks.js`, and explains how
`backend/src/services/scanService.js` stores and updates them. No formula or weight below is
invented; all values were verified in those files.

All scan data in the worked examples is **illustrative**.

---

## 1. What a NixShield score means (and does not mean)

NixShield computes a simple number from observed findings or check results so that an operator can
see whether a host looks better or worse than before. It is a **heuristic indicator**, not proof of
security and not an industry certification.

The scan service stores this methodology text in every scan summary:

> Heuristic score starts at 100. Duplicate findings are removed. CRITICAL subtracts 20, HIGH 10,
> MEDIUM 5, LOW 2, and INFORMATIONAL 0. Resolved and false-positive findings do not reduce the
> score. This is not an industry-certified rating.

A high score does **not** mean:

- the host cannot be compromised;
- every possible misconfiguration was checked;
- the checks were run with full privileges;
- IPv6, Docker networking, or future rule changes were continuously monitored.

A low score does **not** prove active exploitation. It means the audit recorded weighted
conditions that need review. Always read the underlying findings, checks, evidence, and
limitations. See [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md) for how to interpret
individual results.

---

## 2. The two scores at a glance

| | Finding score | Check score |
| --- | --- | --- |
| Stored as | `scan.score` | `scan.summary.checkScore` |
| Computed by | `scoreFindings()` in `utils/scoring.js` | `scoreChecks()` in `utils/checks.js` |
| Inputs | Persisted finding records | Persisted check records |
| Starting value | 100 | 100 |
| What deducts | Any counted finding | Only `FAIL` and `WARNING` checks |
| Severity names | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` |
| Weights | 20 / 10 / 5 / 2 / 0 | 20 / 10 / 5 / 2 / 0 |
| Deduplication | Yes, by fingerprint or key fallback | None in the function; DB enforces one check per key per scan |
| Status exclusions | `resolved`, `false_positive` | `PASS`, `ERROR`, `SKIPPED`, `NOT_APPLICABLE` |
| Range | Clamped to 0–100 | Clamped to 0–100 |
| Recomputed after status change | Yes, via `rescore()` | Yes, via `rescore()` |

Neither score is divided by the number of findings or checks. There is no averaging, no bonus for
passes, and no normalization for which modules are enabled.

---

## 3. Finding score: exact formula

### 3.1 Weight table

`SEVERITY_WEIGHTS` in `utils/scoring.js`:

| Severity | Deduction |
| --- | ---: |
| `CRITICAL` | 20 |
| `HIGH` | 10 |
| `MEDIUM` | 5 |
| `LOW` | 2 |
| `INFORMATIONAL` | 0 |
| Any unrecognized value | 0 (`?? 0` fallback) |

### 3.2 Algorithm

```text
score = 100
for each finding in dedupeFindings(findings):
    if finding.status == "resolved" or finding.status == "false_positive":
        continue
    score = score - (SEVERITY_WEIGHTS[finding.severity] ?? 0)
score = max(0, min(100, score))
```

Equivalent source-level steps:

1. `dedupeFindings()` walks findings in order and keeps the first record for each `findingKey()`.
2. `findingKey()` returns `finding.fingerprint` when present; otherwise it builds
   `module + "|" + title + "|" + affectedResource`.
3. `countsTowardScore()` returns `false` only for `resolved` and `false_positive`.
4. `scoreFindings()` subtracts the weight and clamps the result to 0–100.

Important consequences:

- `acknowledged` and `accepted` findings **still deduct**.
- `INFORMATIONAL` findings are counted but subtract 0.
- Duplicate fingerprints are removed before any deduction, so a duplicated finding cannot penalize
  the score twice.
- `finalizeFindings()` already deduplicates before storage; `scoreFindings()` deduplicates again
  when called, which is harmless because keys are unchanged.

### 3.3 What the scan summary adds

`scanService.js` also stores:

| Summary field | Meaning |
| --- | --- |
| `counts` | Severity counts for all deduplicated findings, including resolved/false-positive ones |
| `scoredCounts` | Severity counts only for findings that still deduct |
| `methodology` | The explanatory text quoted in section 1 |

`PATCH /api/findings/:id/status` changes a finding's workflow status and calls `rescore()`, so
marking a finding `resolved` or `false_positive` immediately updates `scan.score`.

---

## 4. Finding score: worked example

Assume an illustrative scan has these findings after deduplication:

| # | Finding (illustrative) | Severity | Status | Deduction |
| --- | --- | --- | --- | ---: |
| 1 | Inbound access to docker-api (TCP/2375) is unrestricted | `CRITICAL` | `open` | 20 |
| 2 | IPv4 INPUT policy is ACCEPT | `HIGH` | `open` | 10 |
| 3 | IPv6 INPUT policy is ACCEPT while IPv4 is restricted | `HIGH` | `acknowledged` | 10 |
| 4 | Default inbound policy could not be read | `MEDIUM` | `open` | 5 |
| 5 | Inbound access to https (TCP/443) is unrestricted | `INFORMATIONAL` | `open` | 0 |
| 6 | Unknown low-risk listener bound beyond loopback | `LOW` | `open` | 2 |
| 7 | Duplicate of #2 with the same fingerprint | `HIGH` | `open` | 0 (removed by dedupe) |
| 8 | Old root-login finding | `HIGH` | `resolved` | 0 (excluded) |
| 9 | Old weak-cipher finding | `HIGH` | `false_positive` | 0 (excluded) |

Calculation:

```text
score = 100
      - 20   (CRITICAL, open)
      - 10   (HIGH, open)
      - 10   (HIGH, acknowledged — still counted)
      -  5   (MEDIUM, open)
      -  0   (INFORMATIONAL)
      -  2   (LOW)
      = 53
```

**Result: 53.** The acknowledged finding was not ignored; the resolved and false-positive
findings were. Had finding #3 been `accepted` instead of `acknowledged`, the result would still be
53.

For this scan, `scoredCounts` would be
`{ CRITICAL: 1, HIGH: 2, MEDIUM: 1, LOW: 1, INFORMATIONAL: 1 }`; `counts` would additionally
include the resolved and false-positive records but not the deduplicated copy.

---

## 5. Check score: exact formula

### 5.1 Weight table

`scoreChecks()` defines its own weights object (note `INFO`, not `INFORMATIONAL`):

| Severity | Deduction |
| --- | ---: |
| `CRITICAL` | 20 |
| `HIGH` | 10 |
| `MEDIUM` | 5 |
| `LOW` | 2 |
| `INFO` | 0 |
| Any unrecognized value | 0 (`?? 0` fallback) |

### 5.2 Algorithm

```text
score = 100
for each check in checks:
    if check.status != "FAIL" and check.status != "WARNING":
        continue
    score = score - (weights[check.severity] ?? 0)
score = max(0, min(100, score))
```

`scoreChecks()` returns `{ score, counts, weights }`. The `counts` object increments only for
`FAIL` and `WARNING` checks, grouped by severity (with an `INFO` bucket initialized to 0).
`summarizeChecks()` similarly counts severities only for `FAIL` and `WARNING`.

Excluded statuses:

| Status | Why excluded |
| --- | --- |
| `PASS` | Acceptable observed state; no deduction |
| `ERROR` | Result incomplete or unreadable; not a proven weakness |
| `SKIPPED` | Check could not be performed on this host |
| `NOT_APPLICABLE` | Control not present or not applicable |

### 5.3 Severity defaults and zero-deduction results

The check factories default `severity` to `INFO`:

- `check()` in `modules/firewall/firewallChecks.js`;
- `result()` in `modules/ssh/sshChecks.js`;
- `check()` in `modules/users/userChecks.js`;
- `check()` in `modules/permissions/permissionChecks.js`.

All four engines use the same weights below; adding the user and permission modules did not change
either scoring formula. For example, `USR-011` reports weak password aging as `WARNING` with
`INFO` severity, so it deducts zero, while `PERM-006` reports a writable setuid binary as `FAIL`
with `CRITICAL` severity and deducts 20. `PERM-011` demonstrates the advisory case directly: its
Debian-family `SKIPPED` result and its non-Debian `WARNING` both carry `INFO` severity, so neither
lowers the score.

A check that reports `FAIL` or `WARNING` while keeping that default subtracts **0**, because the
`INFO` weight is 0. The same happens if a severity string is not in the weight table. In the
shipped check sets, every `FAIL`/`WARNING` result explicitly assigns a severity, while many `PASS`
and informational results (for example `FW-007`, which is always `PASS` with its recorded outbound
policy) carry `INFO` — those are excluded from scoring anyway. Developers adding checks should set
severity explicitly or the check will not affect the score.

These rules are pinned by `backend/tests/checkScoring.test.js` (8 tests, part of the 90 passing
backend tests). It covers `PASS`, `WARNING`, `FAIL`, `ERROR`, `SKIPPED`, and `NOT_APPLICABLE`
handling, confirms that an `INFO`-severity `WARNING` deducts zero while still appearing in the
summary, and confirms that the total is clamped to 0 after several CRITICAL failures. The
captured result is in `report/evidence/npm-test.txt`.

---

## 6. Check score: worked example with firewall checks

Assume an illustrative firewall audit produced these eight stored checks:

| Check | Result | Severity | Deduction | Reason |
| --- | --- | --- | ---: | --- |
| `FW-001` | `PASS` | `INFO` | 0 | Tools installed |
| `FW-002` | `PASS` | `INFO` | 0 | iptables selected as enforcing |
| `FW-003` | `FAIL` | `HIGH` | 10 | Default inbound policy `ACCEPT` |
| `FW-004` | `WARNING` | `MEDIUM` | 5 | Only TCP/22 accepted from anywhere |
| `FW-005` | `SKIPPED` | `INFO` | 0 | `ip6tables` unavailable |
| `FW-006` | `PASS` | `INFO` | 0 | Policies readable |
| `FW-007` | `PASS` | `INFO` | 0 | Outbound policy recorded (even `allow` would pass) |
| `FW-008` | `WARNING` | `LOW` | 2 | HTTPS listener bound to `::` |

Calculation:

```text
score = 100 - 10 (FW-003) - 5 (FW-004) - 2 (FW-008) = 83
```

**Result: `checkScore = 83`.** `counts` is
`{ CRITICAL: 0, HIGH: 1, MEDIUM: 1, LOW: 1, INFO: 0 }`. The five non-deducting checks do not
raise the score above 100; they simply do not lower it.

Note that `FW-008` uses port severity `LOW` for 443 (`PORT_RISKS` in the check engine), while the
findings engine maps 443 to `INFORMATIONAL`. In the same scan, that wildcard HTTPS listener could
therefore deduct 2 from the check score and 0 from the finding score. This is expected; the two
engines have separate tables, documented in
[06 — Firewall Security Auditor](06_FIREWALL_AUDITOR.md), section 7.4.

---

## 7. Edge cases and common surprises

| Situation | Result |
| --- | --- |
| Many `PASS` checks | No bonus; score stays at 100 unless something deducts |
| Many low-severity findings | Score can fall quickly; there is no cap on the number of deductions before clamping |
| More than 100 points of deductions | Clamped to 0 |
| `acknowledged` or `accepted` finding | Still deducts; these statuses document triage, not removal |
| `resolved` or `false_positive` finding | Stops deducting; a later scan that observes it again starts as `open` |
| `ERROR` check | Excluded; an unreadable policy is not scored as a failure |
| `SKIPPED` / `NOT_APPLICABLE` check | Excluded |
| `FAIL` with `INFO` severity (custom or future check) | Deducts 0 |
| Unknown severity string | Deducts 0 via the `?? 0` fallback |
| Duplicate findings | First occurrence kept; only one deduction |
| Status changed through the API | `rescore()` recomputes `score` and `summary.checkScore` |
| Two scores disagree | Normal: they use different inputs and, for port 443, different severity tables |

The most useful way to read a score is alongside its counts. A score of 83 with one `HIGH`, one
`MEDIUM`, and one `LOW` check tells a very different story from a score of 83 produced by many
small issues. The dashboard and scan summary expose those counts for exactly this reason.

---

## 8. Related documents

- Findings, severities, and statuses: [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md)
- Firewall checks and the port risk table: [06 — Firewall Security Auditor](06_FIREWALL_AUDITOR.md)
- SSH checks that feed the same scoring functions: [05 — SSH Security Auditor](05_SSH_AUDITOR.md)
- User checks (12) and their severities: [20 — User & Privilege Auditor](20_USER_AUDITOR.md)
- Permission checks (11) and their severities: [21 — File Permissions Auditor](21_FILE_PERMISSIONS_AUDITOR.md)
- Documentation index: [INDEX](INDEX.md)
