# 14 — Installation and Setup

| Section | Topic |
| --- | --- |
| 1 | What you are installing |
| 2 | Requirements |
| 3 | Step 1 — Install Linux audit utilities |
| 4 | Step 2 — Install Node.js 20+ |
| 5 | Step 3 — Get the code and install dependencies |
| 6 | Step 4 — Configure the application |
| 7 | Step 5 — Start the application |
| 8 | Step 6 — Verify the installation |
| 9 | Step 7 — Run your first audit |
| 10 | Ports, processes, and files |
| 11 | Privileges and safe scanning |
| 12 | Stop, restart, and clean up |
| 13 | Related documents |

This is a beginner-friendly, command-by-command setup guide. Every command below was checked
against `README.md`, `docs/SETUP.md`, `run.sh`, `scripts/dev.js`, `.env.example`,
`backend/src/config/index.js`, and the workspace `package.json` files.

**Beginner note:** a *package* is software installed by the operating system; a *dependency* is a
library installed into the project by `npm`. NixShield needs both.

Command output shown in this document is labelled **Illustrative output** when it is an example
rather than a guarantee for your machine. Actual host facts differ on every computer.

---

## 1. What you are installing

NixShield has three parts running on one Linux machine:

| Part | Technology | Default address | Job |
| --- | --- | --- | --- |
| Dashboard | React 19 + Vite 6 | `http://127.0.0.1:5173` | Shows evidence, charts, filters, and reports |
| API | Express 4 (Node.js) | `http://127.0.0.1:4780` | Serves JSON and runs read-only scanners |
| Database | SQLite via `better-sqlite3` | `data/nixshield.sqlite` | Stores audits, checks, findings, and review status |

Both network services are **loopback only**: they are reachable from the same machine, not from
other computers. The API actively refuses to bind to a non-loopback address.

```mermaid
flowchart TD
    A["1. apt: git, curl, build tools,<br/>SSH, firewall, iproute2"] --> B["2. NodeSource: Node.js 20+"]
    B --> C["3. npm install<br/>(root workspace)"]
    C --> D["4. Optional .env from .env.example"]
    D --> E["5. ./run.sh or npm run dev"]
    E --> F["6. curl health + open dashboard"]
    F --> G["7. Run a read-only audit"]
```

---

## 2. Requirements

| Requirement | Detail | Why it is needed |
| --- | --- | --- |
| Supported OS | Parrot Security OS (development host), Kali Linux, or Ubuntu | Same Debian-family package names |
| Node.js | **20 or newer** (`engines.node: ">=20"`) | The backend uses modern ES modules; `run.sh` refuses older versions |
| npm | Bundled with Node.js | Installs workspace dependencies |
| Build tools | `build-essential` (and `python3` if required) | Compiles the native `better-sqlite3` module |
| Audit utilities | `openssh-server`, `ufw`, `iptables`, `nftables`, `iproute2` | Sources of real SSH/firewall/listener evidence |
| Privileges | Normal user is enough to start; root is optional | Some policy files are root-readable only, and those checks report limited evidence |
| Browser | Any modern browser | Opens the dashboard on `127.0.0.1:5173` |

The auditor does **not** need every utility to be installed. A missing tool is reported as an error
or not-applicable check, never as a passed check.

---

## 3. Step 1 — Install Linux audit utilities

Open a terminal on the host you want to audit and run:

```bash
sudo apt update
sudo apt install -y git curl build-essential openssh-server ufw iptables nftables iproute2
```

| Package | Provides |
| --- | --- |
| `git`, `curl` | Downloading the project and the NodeSource script |
| `build-essential` | Compiler toolchain for native npm modules |
| `openssh-server` | `sshd` and `sshd -T` / `sshd -t` evidence |
| `ufw`, `iptables`, `nftables` | Firewall policy commands |
| `iproute2` | `ss -tulpen`, used for the listening socket inventory |

You can verify what is present:

```bash
command -v sshd
ss -tulpen
sudo ufw status verbose
```

**Illustrative output** (your addresses and processes will differ):

```text
/usr/sbin/sshd
Netid  State   Recv-Q  Send-Q  Local Address:Port  Peer Address:Port  Process
tcp    LISTEN  0       128     0.0.0.0:22          0.0.0.0:*          users:(("sshd",pid=812,fd=3))
Status: active
```

`iproute2` is required for the Firewall page's listener table; if `ss` is absent, that table stays
empty and the page asks you to install it and rerun the audit.

---

## 4. Step 2 — Install Node.js 20+

Distribution repositories sometimes ship an older Node.js. The project uses the NodeSource
Node 20 script so the required version is explicit:

```bash
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs
node --version
npm --version
```

**Illustrative output:**

```text
v20.19.0
10.8.2
```

`node --version` must print `v20` or newer. If it prints `v18` or lower, `run.sh` will stop with
`Error: Node.js 20+ is required (found ...)` and the API cannot start.

---

## 5. Step 3 — Get the code and install dependencies

Use the directory name that matches your checkout. The repository's quick start uses
`~/NixShield`:

```bash
cd ~/NixShield
npm install
```

`package.json` declares npm **workspaces** (`backend` and `frontend`), so this single command
installs dependencies for both parts and creates one root `node_modules` directory. It also
compiles `better-sqlite3`; this is why `build-essential` is required.

If you already have the source in a differently named folder, `cd` into that folder instead —
the commands are relative to the project root.

Optional quick check before continuing:

```bash
npm test
npm run build
```

These should report **90 backend tests**, **9 frontend tests**, and a successful Vite build. See
[15 — Testing and Verification](15_TESTING_AND_VERIFICATION.md) for details.

---

## 6. Step 4 — Configure the application

A `.env` file is optional; defaults are safe and loopback-only. To review or change settings:

```bash
cp .env.example .env
```

Then edit `.env` with a text editor. The backend reads it at startup through
`backend/src/config/index.js`.

| Variable | Default | Allowed range / rule | Meaning |
| --- | --- | --- | --- |
| `HOST` | `127.0.0.1` | Only `127.0.0.1`, `localhost`, or `::1` | Bind address; any other value is refused at startup |
| `PORT` | `4780` | Integer 1–65535 | API port |
| `CORS_ORIGIN` | `http://127.0.0.1:5173` | Exact origin string | Only this browser origin may call the API |
| `DB_PATH` | `data/nixshield.sqlite` | Safe absolute path after resolution | SQLite file; created automatically |
| `REPORTS_DIR` | `reports` | Directory path | Where generated report files are written |
| `AUDIT_MODULES` | `ssh,firewall` | Known module IDs only | Enabled engines; user/privilege and file-permission engines remain disabled |
| `RATE_LIMIT_MAX` | `180` | Integer 1–10000 | API requests allowed per minute |
| `MAX_SCAN_FILES` | `5000` | Integer 1–100000 | Maximum files inspected per module |
| `SCAN_TIMEOUT_MS` | `20000` | Integer 1000–120000 | Overall scan time budget |
| `COMMAND_TIMEOUT_MS` | `8000` | Integer 500–60000 | Per-command timeout |
| `FILE_SCAN_SENSITIVE` | `/etc/ssh,/etc/sudoers.d` | Absolute paths, excluding `/proc`, `/sys`, `/dev`, `/run` | Bounded sensitive-file roots |
| `FILE_SCAN_SUID` | `/bin,/sbin,/usr/bin,/usr/sbin,/usr/local/bin,/usr/local/sbin` | Same path rules | Bounded SUID scan roots |
| `FILE_SCAN_SSH_HOMES` | `/root,/home` | Same path rules | Bounded SSH home scan roots |

Do not change `HOST` to `0.0.0.0` or your LAN address: the configuration loader throws
`Refusing to bind outside the loopback interface. Use 127.0.0.1.` For remote viewing, use an SSH
tunnel instead.

---

## 7. Step 5 — Start the application

Choose **one** of the three methods below.

### 7.1 One-command launcher (recommended)

```bash
cd ~/NixShield
./run.sh
```

`run.sh` performs these checks in order:

| Step | Behaviour |
| --- | --- |
| 1 | Confirm `node` exists; otherwise print `Node.js is not installed` and exit. |
| 2 | Parse `node -p 'process.versions.node.split(".")[0]'`; require major version ≥ 20. |
| 3 | If the root `node_modules` directory is missing, run `npm install`. |
| 4 | If `frontend/dist/index.html` is missing, run `npm run build`. |
| 5 | Start the API: `cd backend && node src/server.js` in the background. |
| 6 | Start Vite: `cd frontend && ./node_modules/.bin/vite` in the background. |
| 7 | Poll `http://127.0.0.1:4780/api/health` and `http://127.0.0.1:5173/` once per second for up to 30 seconds. |
| 8 | On success print both URLs and the overview endpoint; on timeout print a port-conflict/startup-error hint and exit. |
| 9 | `wait` on both processes; a trap on `EXIT`, `INT`, and `TERM` kills and waits for both children. |

**Illustrative output:**

```text
NixShield launcher
Project directory: /home/user/NixShield

Starting API on 127.0.0.1:4780…
Starting dashboard on 127.0.0.1:5173…
Waiting for both services…

NixShield is running.
  Dashboard : http://127.0.0.1:5173
  API health: http://127.0.0.1:4780/api/health
  Overview  : http://127.0.0.1:4780/api/audit/overview

Press Ctrl+C to stop both services.
```

### 7.2 Development mode (hot reload)

```bash
cd ~/NixShield
npm run dev
```

This runs `scripts/dev.js`, which spawns `npm run dev -w backend` (Node `--watch`) and
`npm run dev -w frontend` (Vite) and forwards `SIGINT`/`SIGTERM` to both. Vite proxies `/api` to
`http://127.0.0.1:4780`.

### 7.3 Production-style single process

```bash
cd ~/NixShield
npm run build
npm start
```

`npm run build` produces `frontend/dist`; `npm start` runs the Express server, which serves both
the built frontend and the API on **http://127.0.0.1:4780**. The Express app checks for
`frontend/dist/index.html` at startup — if the build is missing, only the API is available.

### 7.4 Terminal-only scan

```bash
cd ~/NixShield
npm run scan
```

This runs `backend/src/cli.js` once and prints an audit without starting any server.

---

## 8. Step 6 — Verify the installation

Run these commands from another terminal while the app is running:

```bash
curl -s http://127.0.0.1:4780/api/health
curl -s http://127.0.0.1:4780/api/system/info
curl -s http://127.0.0.1:4780/api/audit/overview
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5173/
```

| Check | Expected result |
| --- | --- |
| `/api/health` | `{ "success": true, "data": { "status": "ok", "service": "nixshield", "time": "..." } }` |
| `/api/system/info` | `{ "success": true, "data": { "system": { ... } } }` with real distribution, kernel, hostname, CPU, memory, disk, user, and privilege facts |
| `/api/audit/overview` | `{ "success": true, "data": { ... } }`; `lastAudit` may be `null` before the first audit |
| Frontend | HTTP `200` (only in dev/launcher mode with Vite on port 5173) |

**Illustrative output** for the health check (the timestamp is generated at request time):

```json
{"success":true,"data":{"status":"ok","service":"nixshield","time":"2026-11-27T10:00:00.000Z"}}
```

A fresh installation legitimately shows an empty overview. The browser UI explains this and tells
you to run an audit. Continue with step 7 to create one.

All JSON endpoints use `{ "success": true, "data": ... }` on success and
`{ "success": false, "error": { "message": "...", "code": "..." } }` on failure. Report downloads
(`/api/reports/:id/{json,csv,html,pdf}`) are the exception and return native content.

---

## 9. Step 7 — Run your first audit

1. Open <http://127.0.0.1:5173> (dev/launcher) or <http://127.0.0.1:4780> (production build).
2. The sidebar offers nine pages: Overview, SSH Security, Firewall Security, Users & Privilege,
   File Permissions, Findings, Audit History, Reports, and Settings. Details are in
   [11 — Frontend and UI](11_FRONTEND_AND_UI.md).
3. Open **SSH Security** and click **Run read-only audit**. This calls
   `POST /api/audit/run/ssh` and then reloads the page.
4. Open **Firewall Security** and click **Run read-only audit** (`POST /api/audit/run/firewall`).
5. Open **Users & Privilege** and **File Permissions** and run each audit the same way
   (`POST /api/audit/run/users`, `POST /api/audit/run/permissions`).
6. Return to **Overview** and click **Refresh**. The gauge, ten stat cards, module cards, severity
   chart, and recent audit table should now contain real results.
7. Optional: open **Reports**, choose the completed audit, and download JSON, CSV, HTML, or PDF.

Nothing in this sequence modifies SSH configuration, firewall rules, services, or files. The only
write is to the local SQLite database (and to the `reports` directory when you export a report).

---

## 10. Ports, processes, and files

| Item | Default | Notes |
| --- | --- | --- |
| Vite dev server | `127.0.0.1:5173` | `strictPort: true`; a conflict causes `EADDRINUSE` |
| Express API | `127.0.0.1:4780` | Serves API always; serves the built UI if `frontend/dist/index.html` exists |
| Vite `/api` proxy | → `http://127.0.0.1:4780` | Configured for both `server` and `preview` |
| SQLite database | `data/nixshield.sqlite` | Created automatically; stores audit history |
| Built frontend | `frontend/dist/` | Created by `npm run build` |
| Generated exports | `reports/` | Written on demand by report endpoints |
| Example configuration | `.env.example` | Copy to `.env` to override defaults |
| Launcher | `run.sh` | Checks Node, installs, builds, starts, polls, and traps Ctrl+C |

---

## 11. Privileges and safe scanning

Run the app as your normal user. Some SSH, firewall, account, and file-permission evidence is
readable only by root; when that happens, NixShield reports an error, skip, or not-applicable
result with an explicit limitation — it never turns unreadable evidence into a pass.

For a one-off complete scan with elevated read access:

```bash
sudo -E npm run scan
```

`-E` preserves your environment (including any `.env`-related values) for the sudo command.

If you specifically need elevated reads inside the dashboard, start only the backend with sudo and
keep Vite unprivileged:

```bash
sudo -E npm run start -w backend
npm run dev -w frontend
```

**Do not run the Vite dev server as root.** The preferred approach is the one-off elevated scan,
not an elevated browser-facing server.

---

## 12. Stop, restart, and clean up

| Goal | Command / action |
| --- | --- |
| Stop `./run.sh` | Press `Ctrl+C`; the trap stops both child processes. |
| Stop `npm run dev` | Press `Ctrl+C`; `scripts/dev.js` forwards `SIGTERM` to both children. |
| Stop production server | Press `Ctrl+C`; `server.js` closes the HTTP server and database. |
| Restart after editing `.env` | Stop the backend and start it again; configuration is read once at startup. |
| Rebuild after frontend changes | `npm run build` (or delete `frontend/dist/index.html` and rerun `./run.sh`). |
| Reinstall dependencies | Remove `node_modules` and run `npm install` again. |
| Reset local history | Back up, then remove `data/nixshield.sqlite`; it is recreated on next start. |

Only reset the database on a machine where you no longer need old audit records. Deleting history
through the UI is the safer, per-audit option (see the History page in
[11 — Frontend and UI](11_FRONTEND_AND_UI.md)).

If a step fails, [16 — Troubleshooting](16_TROUBLESHOOTING.md) maps each symptom to a verified fix.

---

## 13. Related documents

- [Documentation index](INDEX.md) — reading order for the whole documentation set.
- [04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md) — explanations of `systemctl`, permissions, `ss`, and other commands.
- [11 — Frontend and UI](11_FRONTEND_AND_UI.md) — every page, component, and API function in the dashboard.
- [15 — Testing and Verification](15_TESTING_AND_VERIFICATION.md) — test counts, live scenarios, and smoke checks.
- [16 — Troubleshooting](16_TROUBLESHOOTING.md) — common startup and browser problems.
- [Setup notes](../SETUP.md) — shorter Parrot/Kali/Ubuntu command list.
- [Main README](../../README.md) — project overview and quick start.
