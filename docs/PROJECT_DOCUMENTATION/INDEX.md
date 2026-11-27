# NixShield — Complete Project Documentation

Welcome to the complete documentation package for **NixShield**, a local, read-only Linux
security auditing application. This index is the recommended starting point for every reader,
whether you are a complete beginner, a system administrator, or a developer extending the
project.

NixShield audits SSH and firewall configuration on a Linux host using real read-only commands,
stores the evidence in SQLite, displays it in a React dashboard, and exports reports. It never
changes the host it inspects.

---

## Recommended learning path for beginners

Read these documents in order:

1. [01 — Project Overview](01_PROJECT_OVERVIEW.md) — what NixShield is and why it exists.
2. [04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md) — the Linux ideas used by the project.
3. [14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md) — install and start the app.
4. [18 — Complete Beginner Walkthrough](18_BEGINNER_GUIDE.md) — use the dashboard step by step.
5. [05 — SSH Security Auditor](05_SSH_AUDITOR.md) — understand the SSH checks.
6. [06 — Firewall Security Auditor](06_FIREWALL_AUDITOR.md) — understand the firewall checks.
7. [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md) — read audit results.
8. [08 — Security Scoring](08_SECURITY_SCORING.md) — understand the scores.
9. [15 — Testing and Verification](15_TESTING_AND_VERIFICATION.md) — verify the project works.

---

## Project and concepts

| Document | Purpose |
| --- | --- |
| [01 — Project Overview](01_PROJECT_OVERVIEW.md) | Purpose, problem statement, scope, features, use cases |
| [02 — System Architecture](02_SYSTEM_ARCHITECTURE.md) | Frontend, backend, database, engines, and interaction diagrams |
| [03 — Project Structure](03_PROJECT_STRUCTURE.md) | Every important file and directory explained |
| [04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md) | Linux, services, permissions, networking, and commands used |
| [17 — Limitations and Roadmap](17_LIMITATIONS_AND_ROADMAP.md) | What is not implemented and what may come later |

## Audit modules

| Document | Purpose |
| --- | --- |
| [05 — SSH Security Auditor](05_SSH_AUDITOR.md) | SSH fundamentals and all 14 SSH checks |
| [06 — Firewall Security Auditor](06_FIREWALL_AUDITOR.md) | Firewall fundamentals and all 8 firewall checks |
| [07 — Findings and Severity](07_FINDINGS_AND_SEVERITY.md) | Finding fields, severity levels, and result statuses |
| [08 — Security Scoring](08_SECURITY_SCORING.md) | Exact scoring formulas and worked examples |
| [19 — End-to-End Execution](19_END_TO_END_EXECUTION.md) | What happens internally when you click Run Audit |

## Backend, data, and reports

| Document | Purpose |
| --- | --- |
| [09 — Backend and API](09_BACKEND_AND_API.md) | Express, routes, controllers, middleware, and every API endpoint |
| [10 — Database and History](10_DATABASE_AND_HISTORY.md) | SQLite schema, audit records, comparison, and deletion |
| [11 — Frontend and UI](11_FRONTEND_AND_UI.md) | React pages, components, state, charts, and navigation |
| [12 — Report Generation](12_REPORT_GENERATION.md) | JSON, CSV, HTML, and PDF export implementation |
| [13 — Security Engineering](13_SECURITY_ENGINEERING.md) | Safe command execution and NixShield's own security controls |

## Operating the project

| Document | Purpose |
| --- | --- |
| [14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md) | Parrot, Kali, and Ubuntu installation commands |
| [15 — Testing and Verification](15_TESTING_AND_VERIFICATION.md) | Test suites, scenarios, and live verification |
| [16 — Troubleshooting](16_TROUBLESHOOTING.md) | Common problems and safe fixes |
| [18 — Complete Beginner Walkthrough](18_BEGINNER_GUIDE.md) | Full guided tour of the application |
| [19 — End-to-End Execution](19_END_TO_END_EXECUTION.md) | Internal execution flow with sequence diagrams |

## Developer reference

| Document | Purpose |
| --- | --- |
| [GLOSSARY](GLOSSARY.md) | More than 80 beginner-friendly technical terms |
| [QUICK_REFERENCE](QUICK_REFERENCE.md) | Commands, endpoints, files, checks, and statuses at a glance |
| [CONTRIBUTING](CONTRIBUTING.md) | How to set up development, add checks, and submit changes |
| [DOCUMENTATION_VERIFICATION](DOCUMENTATION_VERIFICATION.md) | Final audit of documents, source files, endpoints, and links |

---

## Other project documentation

- [Main README](../../README.md)
- [Architecture notes](../ARCHITECTURE.md)
- [Setup notes](../SETUP.md)
- [Verification scenario matrix](../VERIFICATION.md)
- [Project reports](../../report/README.md)

---

## Documentation status

All 19 numbered documents and the four additional reference documents are listed above. Each
document is written against the actual source code in this repository; implementation details,
endpoints, check IDs, and formulas are verified rather than assumed.
