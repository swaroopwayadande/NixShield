# Linux Security Auditor

A local, read-only defensive security auditor for Linux hosts. It inspects SSH,
firewall, account, and file-permission configuration, stores findings in SQLite,
and presents evidence with risk and remediation guidance.

The auditor never changes host configuration, services, or permissions. Checks
are observation-only, and the HTTP server refuses to bind outside loopback.

## Audit modules

| Module | What it reviews |
| --- | --- |
| SSH Security | Effective OpenSSH daemon settings, service state, and configuration file modes |
| Firewall | The firewall actually enforcing policy (nftables, iptables, ufw, firewalld) and inbound exposure |
| User & Privilege | UID 0 accounts, administrative groups, login shells, and empty password fields |
| File Permissions | Sensitive file modes/ownership, SUID and SGID binaries, and SSH private key permissions |

## Features

- Read-only scan pipeline with per-module timeouts and bounded file walking
- Persistent scan history and finding fingerprints in SQLite
- Scan-to-scan comparison (new, persistent, resolved findings)
- Heuristic host score with documented methodology
- Finding workflow statuses: open, acknowledged, accepted, resolved, false positive
- JSON, HTML, and PDF report generation
- Loopback-only API with rate limiting, request logging, and strict input validation

## Stack

- **Backend:** Node.js 20+, Express, better-sqlite3, Zod, PDFKit
- **Frontend:** React 19, Vite, TypeScript, Tailwind CSS
- **Tests:** Vitest + Supertest (backend), Testing Library (frontend)

## Project layout

```
backend/
  src/scanners/     SSH, firewall, users, permissions checks
  src/services/     scan orchestration, system info, reports
  src/routes/       REST API and request schemas
  src/database/     SQLite schema and row mapping
frontend/
  src/pages/        Module dashboards
  src/services/     API client
scripts/dev.js      Runs backend and frontend together
data/               SQLite database (ignored by git)
reports/            Generated reports (ignored by git)
```

## Getting started

```bash
npm install
npm run dev          # backend on 127.0.0.1:4780, frontend on 127.0.0.1:5173
```

Run a scan without the UI:

```bash
npm run scan
```

Run tests and build:

```bash
npm test
npm run build
npm start            # serves the built frontend and API on 127.0.0.1:4780
```

Copy `.env.example` to `.env` to override the database path, file-audit roots,
scan limits, timeouts, or rate limit. Bind addresses other than loopback are
rejected at startup.

## API

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Liveness |
| GET | `/api/system` | Host distribution, kernel, hostname, architecture |
| GET | `/api/modules` | Registered modules with last result |
| POST | `/api/scans` | Run a read-only scan |
| GET | `/api/scans` | Scan history |
| GET | `/api/scans/:id` | Scan detail with findings |
| GET | `/api/findings` | Filter findings by scan, module, severity, status, or text |
| GET | `/api/findings/:id` | Finding detail |
| PATCH | `/api/findings/:id/status` | Update workflow status and rescore |
| GET | `/api/reports/:id/json` | JSON report |
| GET | `/api/reports/:id/html` | HTML report |
| GET | `/api/reports/:id/pdf` | PDF report |

## Status

The backend is complete for all four modules and reports. The frontend currently
ships the SSH module dashboard only. Remaining UI work: dashboards for firewall,
users, and permissions, an overview with scan history and score trend, navigation
between modules, and report download links. Documentation under `docs/` is still
empty.
