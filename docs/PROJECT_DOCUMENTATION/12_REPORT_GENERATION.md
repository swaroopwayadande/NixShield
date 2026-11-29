# 12 — Report Generation

| Section | Topic |
| --- | --- |
| 1 | Beginner overview: what a report is |
| 2 | Generation pipeline |
| 3 | The shared report document (`buildReport`) |
| 4 | JSON export (raw document) |
| 5 | CSV export (spreadsheet) |
| 6 | HTML export (self-contained page) |
| 7 | PDF export (in-memory document) |
| 8 | Format comparison and limitations |
| 9 | Working examples and troubleshooting |

Every detail in this document was verified against
`backend/src/services/reportService.js`, `backend/src/utils/html.js`,
`backend/src/controllers/apiController.js`, and the report assertions in `backend/tests/api.test.js`.
The four HTTP endpoints are part of the 27-route reference in
[09 — Backend and API](09_BACKEND_AND_API.md); the stored data they read is described in
[10 — Database and History](10_DATABASE_AND_HISTORY.md).

> **Illustrative examples.** The scan IDs, host names, timestamps, scores, and finding text in this
> document are fictional. They show the exact structure of generated output, not data from a real host.

---

## 1. Beginner overview: what a report is

A NixShield report is a **read-only snapshot of a stored audit**. Reports never run a new scan and
never change the host. When you click a format on the Reports page, the backend:

1. looks up the requested scan by UUID;
2. reads its findings, checks, summary, host facts, and stored comparison from SQLite;
3. assembles one common report object;
4. renders that object in the requested format and streams it back.

There are four formats: **JSON** (machine-readable), **CSV** (spreadsheet), **HTML** (human-readable
page), and **PDF** (printable document). The frontend Reports page chooses a completed scan and links
directly to `/api/reports/<id>/<format>`; see `frontend/src/pages/ReportsPage.jsx`.

---

## 2. Generation pipeline

```mermaid
flowchart LR
    A[Reports page / curl] --> B[GET /api/reports/:id/format]
    B --> C[scanService.getScan id]
    C --> D[(SQLite: scans, findings, checks)]
    D --> E[buildReport scan]
    E --> F1[format=json: res.json report]
    E --> F2[format=html: renderReportHtml]
    E --> F3[format=csv: renderReportCsv]
    E --> F4[format=pdf: renderReportPdf]
    F1 --> G1[Raw JSON document]
    F2 --> G2[text/html, escaped, inline CSS]
    F3 --> G3[text/csv, attachment, CRLF]
    F4 --> G4[application/pdf, A4, in-memory Buffer]
```

All four routes share the same controller function `report(format)`. A missing scan produces
`404 NOT_FOUND` before any rendering; a non-UUID id produces `400 VALIDATION`. See
[section 6.20–6.23 of document 09](09_BACKEND_AND_API.md) for request/response details.

---

## 3. The shared report document (`buildReport`)

`buildReport(scan)` returns the object that every renderer receives.

| Field | Source | Meaning |
| --- | --- | --- |
| `generatedAt` | `new Date().toISOString()` | Time the report was generated (not the scan time) |
| `product` | literal `'NixShield'` | Product name |
| `methodology` | `scan.summary?.methodology \|\| ''` | Scoring explanation stored with the scan |
| `scan.id` | `scan.id` | Scan UUID |
| `scan.startedAt` | `scan.startedAt` | ISO start time |
| `scan.completedAt` | `scan.completedAt` | ISO completion time |
| `scan.status` | `scan.status` | `completed` for reportable scans |
| `scan.score` | `scan.score` | Finding-based score, 0–100, or `null` |
| `scan.host` | `scan.host` | Parsed host facts collected by `getSystemInfo()` |
| `counts` | `scan.summary?.counts \|\| {}` | Severity counts of findings: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL` |
| `comparison` | `scan.comparison` | Stored comparison with the previous scan, or `null` |
| `modules` | `scan.summary?.modules \|\| {}` | Per-module status, limitations, observations, finding counts, check summaries |
| `findings` | `scan.findings \|\| []` | Full finding objects from `mapFinding()` |
| `checks` | `scan.checks \|\| []` | Full check objects from `mapCheck()` |

`buildReport()` does not recalculate anything. In particular, changing a finding's workflow status
after a scan does not regenerate an already-downloaded report, but the next download will show the
new status and rescored value because reports are built from current database rows.

**All four modules are included automatically.** When a scan runs the default module set, the
`modules` object contains `ssh`, `firewall`, `users`, and `permissions`; the `findings` and
`checks` arrays span all four. Reports do not filter by module, and a module that ran is never
silently dropped. Modules that were disabled for a particular scan simply do not appear in
`modules` and contribute no rows.

---

## 4. JSON export (raw document)

`GET /api/reports/:id/json` calls `res.json(report)` directly. There is **no**
`{ success: true, data }` envelope — unlike normal API endpoints.

**Illustrative JSON report (abridged; fictional values):**

```json
{
  "generatedAt": "2026-11-27T10:15:00.000Z",
  "product": "NixShield",
  "methodology": "Heuristic score starts at 100. Duplicate findings are removed. CRITICAL subtracts 20, HIGH 10, MEDIUM 5, LOW 2, and INFORMATIONAL 0. Resolved and false-positive findings do not reduce the score. This is not an industry-certified rating.",
  "scan": {
    "id": "11111111-1111-4111-8111-111111111111",
    "startedAt": "2026-11-27T09:00:00.000Z",
    "completedAt": "2026-11-27T09:00:04.000Z",
    "status": "completed",
    "score": 84,
    "host": {
      "distribution": "Example Linux 6",
      "hostname": "audittest",
      "kernel": "6.1.0-example",
      "architecture": "x64"
    }
  },
  "counts": {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 0,
    "INFORMATIONAL": 1
  },
  "comparison": {
    "previousScanId": "22222222-2222-4222-8222-222222222222",
    "newCount": 1,
    "persistentCount": 3,
    "resolvedCount": 0,
    "newFindings": [
      { "fingerprint": "3f9a1c77e0b24d6f8a1b0c2d3e4f5a6b", "module": "ssh", "title": "Password authentication is enabled", "severity": "HIGH", "affectedResource": "PasswordAuthentication", "status": "open" }
    ],
    "persistentFindings": [],
    "resolvedFindings": []
  },
  "modules": {
    "ssh": {
      "status": "completed",
      "findingCount": 3,
      "checks": { "total": 14, "passed": 10, "failed": 3 },
      "limitations": []
    },
    "firewall": {
      "status": "completed",
      "findingCount": 1,
      "checks": { "total": 8, "passed": 7, "failed": 0 },
      "limitations": []
    },
    "users": {
      "status": "completed",
      "findingCount": 2,
      "checks": { "total": 12, "passed": 9, "failed": 0 },
      "limitations": []
    },
    "permissions": {
      "status": "completed",
      "findingCount": 4,
      "checks": { "total": 11, "passed": 8, "failed": 1 },
      "limitations": []
    }
  },
  "findings": [
    {
      "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      "scanId": "11111111-1111-4111-8111-111111111111",
      "fingerprint": "3f9a1c77e0b24d6f8a1b0c2d3e4f5a6b",
      "module": "ssh",
      "title": "Password authentication is enabled",
      "description": "PasswordAuthentication is yes.",
      "severity": "HIGH",
      "evidence": { "keyword": "passwordauthentication", "value": "yes" },
      "affectedResource": "PasswordAuthentication",
      "risk": "Online password guessing is possible.",
      "remediation": "Prefer public-key authentication.",
      "reference": "https://man.openbsd.org/sshd_config",
      "detectedAt": "2026-11-27T09:00:03.000Z",
      "status": "open"
    }
  ],
  "checks": [
    {
      "id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      "checkId": "SSH-003",
      "scanId": "11111111-1111-4111-8111-111111111111",
      "module": "ssh",
      "title": "Password authentication",
      "severity": "HIGH",
      "status": "FAIL",
      "description": "PasswordAuthentication is yes.",
      "evidence": "passwordauthentication=yes",
      "impact": "Password guessing is possible.",
      "remediation": "Prefer public-key authentication.",
      "reference": "https://man.openbsd.org/sshd_config"
    }
  ]
}
```

Only the JSON format carries `comparison` and `checks` in a machine-readable way. See
[document 10, section 8](10_DATABASE_AND_HISTORY.md) for how `comparison` is built.

---

## 5. CSV export (spreadsheet)

`renderReportCsv(report)` writes findings only — one row per finding — with exactly these 12 columns
in this order:

| # | Column | Source field |
| --- | --- | --- |
| 1 | `id` | `finding.id` |
| 2 | `scanId` | `finding.scanId` |
| 3 | `module` | `finding.module` |
| 4 | `severity` | `finding.severity` |
| 5 | `status` | `finding.status` |
| 6 | `title` | `finding.title` |
| 7 | `affectedResource` | `finding.affectedResource` |
| 8 | `risk` | `finding.risk` |
| 9 | `remediation` | `finding.remediation` |
| 10 | `reference` | `finding.reference` |
| 11 | `detectedAt` | `finding.detectedAt` |
| 12 | `evidence` | `JSON.stringify(finding.evidence || {})` |

### `csvCell()` escaping rules

| Situation | Transformation |
| --- | --- |
| `null` or `undefined` | becomes an empty string, then `""` |
| Any value | converted with `String(value)` |
| Double quote `"` inside the value | doubled (`""`) as required by CSV |
| Value starts with `=`, `+`, `-`, `@`, tab, or carriage return | a leading apostrophe `'` is prepended |

The apostrophe rule prevents **spreadsheet formula injection**: a hostile finding title beginning
with `=` cannot be executed when the CSV is opened in a spreadsheet program. It is a defense, not a
guarantee that arbitrary text is safe in every spreadsheet application.

The response is sent with `Content-Type: text/csv`, an `attachment` header named
`nixshield-<scan-id>.csv`, and CRLF (`\r\n`) line endings, including a trailing newline.

**Illustrative CSV (fictional values; line breaks shown as real lines):**

```csv
"id","scanId","module","severity","status","title","affectedResource","risk","remediation","reference","detectedAt","evidence"
"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","11111111-1111-4111-8111-111111111111","ssh","HIGH","open","Password authentication is enabled","PasswordAuthentication","Online password guessing is possible.","Prefer public-key authentication.","https://man.openbsd.org/sshd_config","2026-11-27T09:00:03.000Z","{""keyword"":""passwordauthentication"",""value"":""yes""}"
"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","11111111-1111-4111-8111-111111111111","ssh","LOW","open","'=SUM(1+1) demonstration","MaxAuthTries","Example of formula-injection protection","Illustrative only","","2026-11-27T09:00:03.000Z","{""value"":""6""}"
```

> The second row is a deliberately fictional demonstration: the leading apostrophe is added by
> `csvCell()` because the original value would otherwise start with `=`. No real SSH check produces
> that title.

---

## 6. HTML export (self-contained page)

`renderReportHtml(report)` produces one complete HTML document with an inline `<style>` block — no
external CSS, JavaScript, fonts, or images. This makes it safe to open offline and keeps it readable
when downloaded.

Every dynamic value passes through `escapeHtml()` in `backend/src/utils/html.js`, which replaces:

| Character | Replacement |
| --- | --- |
| `&` | `&amp;` |
| `<` | `&lt;` |
| `>` | `&gt;` |
| `"` | `&quot;` |
| `'` | `&#39;` |

The page contains, in order:

1. A muted header `NixShield · read-only report`, `<h1>Security audit report</h1>`.
2. A line with distribution (default `Linux`), hostname, and completion time (fallback: start time).
3. A large score display (`n/a` when score is null).
4. The methodology paragraph.
5. Five severity count cards from `report.counts`: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`. Missing counts render as `0`.
6. A **Module checks** section with one card per entry in `report.modules`, showing module id, status, finding count, and any limitations as list items.
7. A **Findings** section with one `<article class="finding">` per finding: severity badge with a hard-coded color (`#9f1239` CRITICAL, `#c2410c` HIGH, `#a16207` MEDIUM, `#1d4ed8` LOW, `#475569` INFORMATIONAL), title, description, definition list (Module, Resource, Status, Risk, Remediation, Reference), and pretty-printed evidence in a `<pre>` block.

**Illustrative HTML fragment (fictional values, formatting simplified):**

```html
<p class="muted">NixShield · read-only report</p>
<h1>Security audit report</h1>
<p class="muted">Example Linux 6 · audittest · 2026-11-27T09:00:04.000Z</p>
<div class="score">84</div>
<p>Heuristic score starts at 100…</p>
<section class="grid">
  <div class="card"><strong>0</strong><div class="muted">CRITICAL</div></div>
  <div class="card"><strong>1</strong><div class="muted">HIGH</div></div>
  ...
</section>
<h2 style="margin-top:28px">Module checks</h2>
<section class="card">
  <h2>ssh</h2>
  <p class="muted">Status: completed · 3 findings</p>
</section>
<h2 style="margin-top:28px">Findings</h2>
<article class="finding">
  <header>
    <span class="severity" style="background:#c2410c">HIGH</span>
    <h2>Password authentication is enabled</h2>
  </header>
  <pre>{
  "keyword": "passwordauthentication",
  "value": "yes"
}</pre>
</article>
```

A title such as `Root <script> login` appears as `Root &lt;script&gt; login` in the output; the test
suite asserts exactly this escaping.

**What HTML does not render:** individual `checks` rows and the `comparison` object. They are
present in `buildReport()` and in JSON, but the HTML template only shows module-level check summaries
and findings.

---

## 7. PDF export (in-memory document)

`renderReportPdf(report)` uses the `pdfkit` package. It creates a `PDFDocument` with `size: 'A4'` and
`margin: 48`, collects chunks in memory, concatenates them into a `Buffer`, and returns that buffer.
`doc.end()` finalizes the stream; the promise resolves on the stream's `end` event.

Layout, in order:

| Element | Detail |
| --- | --- |
| Title | `NixShield` (font size 20) |
| Subtitle | `Read-only defensive audit report` (gray, size 11) |
| Scan information | `Scan: <id>`, `Completed: <time or "incomplete">`, `Host: <hostname> · <distribution> · <kernel>` |
| Score | `Score <value or "n/a">` at size 28 |
| Methodology | Wrapped to width 500 |
| Counts | Single line: `Critical X   High X   Medium X   Low X   Informational X` |
| Findings | One block each: `SEVERITY · title`, description, Resource, Risk, Remediation, Reference, Evidence |
| Empty case | `No findings were recorded for this scan.` |

**Evidence truncation (important):** evidence is serialized with `JSON.stringify()` and, if longer
than **900 characters**, truncated with `...` appended. The full, untruncated evidence is available
in JSON and HTML. This keeps PDF pages reasonable but means a PDF is not a complete evidence archive.

The response has `Content-Type: application/pdf` and `Content-Disposition: attachment;
filename="nixshield-<scan-id>.pdf"`. The test suite verifies the buffer starts with `%PDF`.

**No file is written.** `REPORTS_DIR` exists in config (default `reports/`) but is not referenced by
the report service or anywhere else in the source. The `reports/` directory may exist on disk, but
NixShield does not populate it.

---

## 8. Format comparison and limitations

| Aspect | JSON | CSV | HTML | PDF |
| --- | --- | --- | --- | --- |
| Response wrapper | none (raw report) | none (file) | none (file-like HTML) | none (file) |
| Content type | `application/json` | `text/csv` | `text/html` | `application/pdf` |
| Download filename | none | `nixshield-<id>.csv` | none | `nixshield-<id>.pdf` |
| Findings | yes | yes (columns only) | yes | yes |
| Evidence | full JSON object | JSON string in one cell | pretty-printed JSON | JSON string truncated at 900 chars |
| Checks | full array | no | no | no |
| Comparison | yes | no | no | no |
| Module summaries | `modules` object | no | module cards | no |
| Score / counts | yes | no | yes | yes |
| Host facts | full `host` object | no | distribution/hostname/time | hostname/distribution/kernel |
| Escaping / injection defense | JSON serialization | quote doubling + formula prefix | HTML entity escaping | PDF text rendering |
| Generated on disk? | no | no | no | no |

### Honest limitations

- Reports are **snapshots of stored evidence**, not live audits and not certifications. The
  methodology text explicitly says the score is heuristic and "not an industry-certified rating".
- `generatedAt` changes on every download, so two downloads of the same scan are not byte-identical
  in JSON.
- HTML renders no per-check rows and no comparison; PDF renders neither checks nor comparison.
- CSV contains findings only; it is not a complete export of a scan.
- There is no API to update or delete a report: reports are derived, not stored. Deleting the scan
  removes the ability to generate its report ([document 10, section 9](10_DATABASE_AND_HISTORY.md)).

---

## 9. Working examples and troubleshooting

Assume a backend is running on `127.0.0.1:4780` and you have a completed scan id. See the setup
snippet in [document 09, section 5](09_BACKEND_AND_API.md) for a `SCAN_ID` helper.

```bash
BASE=http://127.0.0.1:4780/api

curl -sS "$BASE/reports/$SCAN_ID/json"                    # raw JSON
curl -sS "$BASE/reports/$SCAN_ID/html" -o report.html     # open in a browser
curl -sS "$BASE/reports/$SCAN_ID/csv"  -o findings.csv    # open in a spreadsheet
curl -sS "$BASE/reports/$SCAN_ID/pdf"  -o report.pdf      # open in a PDF viewer
```

| Problem | Cause | Fix |
| --- | --- | --- |
| `404 NOT_FOUND` | Scan id does not exist, was deleted, or the id came from a different database file | Pick an id from `GET /api/history` |
| `400 VALIDATION` | Id is not a UUID | Use the full UUID, not the short id shown in the UI |
| CSV opens with `'` in front of a value | Formula-injection protection did its job | Expected for values starting with `=`, `+`, `-`, `@`, tab, or CR |
| PDF evidence ends in `...` | Evidence longer than 900 characters | Use JSON or HTML for full evidence |
| HTML report has no check rows | Not implemented in the HTML template | Use the JSON format |
| No files appear in `reports/` | `REPORTS_DIR` is unused | Responses are streamed directly; save them with `curl -o` or browser download |
| Report score differs from the dashboard | Finding statuses may have changed and `rescore()` ran | Regenerate the report; both read the current database row |

For the scoring math behind the score and counts in these reports, see
[08 — Security Scoring](08_SECURITY_SCORING.md). For the API endpoints that serve them, see
[09 — Backend and API](09_BACKEND_AND_API.md). For the security controls that keep report generation
read-only, see [13 — Security Engineering](13_SECURITY_ENGINEERING.md). Return to the
[documentation index](INDEX.md).
