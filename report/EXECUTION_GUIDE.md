# Execution Guide

## 1. One-command local run

From the project root:

```bash
cd ~/NixShield
chmod +x run.sh      # only needed once
./run.sh
```

`run.sh` performs the entire startup:

1. Checks that Node.js 20 or newer is installed.
2. Runs `npm install` if `node_modules` is missing.
3. Builds the frontend if `frontend/dist/index.html` is missing.
4. Starts the API on `127.0.0.1:4780`.
5. Starts the Vite dashboard on `127.0.0.1:5173`.
6. Waits for both services and prints their URLs.
7. Stops both processes cleanly when you press **Ctrl+C**.

Expected output:

```text
NixShield is running.
  Dashboard : http://127.0.0.1:5173
  API health: http://127.0.0.1:4780/api/health
  Overview  : http://127.0.0.1:4780/api/audit/overview
```

Open <http://127.0.0.1:5173> to use the dashboard.

---

## 2. Manual startup

If you prefer separate terminals:

```bash
cd ~/NixShield
npm install
npm run dev
```

The root `dev` script starts both the backend and frontend. Alternatively:

```bash
npm run start -w backend     # terminal 1: API only
npm run dev -w frontend      # terminal 2: dashboard only
```

Production-style single process:

```bash
npm run build
npm start
```

Then open <http://127.0.0.1:4780>; Express serves the built frontend and the API.

---

## 3. One-off CLI audit

```bash
cd ~/NixShield
npm run scan
```

For evidence that is readable only by root:

```bash
sudo -E npm run scan
```

Do not run the Vite development server as root. If you need elevated evidence in the
dashboard, start only the backend with `sudo -E npm run start -w backend` and keep the
frontend under your normal account.

---

## 4. Verify the API

```bash
curl -s http://127.0.0.1:4780/api/health
curl -s http://127.0.0.1:4780/api/system/info
curl -s http://127.0.0.1:4780/api/audit/overview
curl -s http://127.0.0.1:5173/api/health
```

Expected:

- `/api/health` → `{"success":true,"data":{"status":"ok","service":"nixshield",...}}`
- `/api/system/info` → real OS, kernel, CPU, memory, disk, user, privilege data
- `/api/audit/overview` → latest stored audit and system context
- Vite proxy call → same health response as the direct API call

Blocked-origin check:

```bash
curl -s -o /dev/null -w '%{http_code}\n' \
  -H 'Origin: https://evil.example' \
  http://127.0.0.1:4780/api/health
# 403
```

---

## 5. Testing

```bash
cd ~/NixShield
npm test          # 44 backend + 7 frontend tests
npm run build     # production bundle
```

Tests use fixtures and do not require root. To test against real host state, use the scenario
matrix in `docs/VERIFICATION.md` and in
[VULNERABILITY_DETECTION.md](VULNERABILITY_DETECTION.md). Only perform those changes on a
disposable test host — NixShield itself never makes them.

Typical in-app verification:

1. Open Overview and confirm real system information.
2. Open SSH Security and click **Run read-only audit**.
3. Open Firewall Security and click **Run read-only audit**.
4. Open Findings and filter by severity/status/module.
5. Open Audit History and compare two audits.
6. Open Reports and download JSON, CSV, HTML, and PDF.
7. Open Settings to see the read-only running configuration.

---

## 6. Ports and configuration

| Setting | Default | Notes |
| --- | --- | --- |
| API host | `127.0.0.1` | Non-loopback values are refused at startup |
| API port | `4780` | Backend and built frontend |
| Dashboard port | `5173` | Vite dev server |
| CORS origin | `http://127.0.0.1:5173` | Other browser origins get HTTP 403 |
| Database | `data/nixshield.sqlite` | Audit history |
| Active modules | `ssh,firewall` | Configured by `AUDIT_MODULES` |

Copy `.env.example` to `.env` to change any supported setting, then restart.

---

## 7. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `EADDRINUSE` on 4780 or 5173 | Another process owns the port | Stop it, or change `PORT` / the Vite port |
| `Node.js 20+ is required` | Older Node version | Install Node 20+ with NodeSource or your package manager |
| `better-sqlite3` build error | Missing native build tools | `sudo apt install -y build-essential` |
| Empty overview | No completed audit is stored | Run an audit from SSH Security or Firewall Security |
| Firewall `ERROR` | Policy is root-readable only | Use `sudo -E npm run scan`, or run only the backend with `sudo -E` |
| SSH `NOT_APPLICABLE` | `sshd` is not installed | Install `openssh-server` only on a test host if you want to exercise the checks |
| Vite proxy error | Backend is not running | Start the API first, or use `./run.sh` |
| `curl` returns 403 | Unexpected Origin header | Use the allowed origin or omit the header |

To stop the one-command launcher, press **Ctrl+C**. It kills both child processes and waits for
a clean shutdown.
