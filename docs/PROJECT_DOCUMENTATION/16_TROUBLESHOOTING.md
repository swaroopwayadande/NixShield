# 16 — Troubleshooting

| Section | Topic |
| --- | --- |
| 1 | How to use this guide |
| 2 | Quick diagnostic checklist |
| 3 | Symptom-to-fix index |
| 4 | Startup and installation problems |
| 5 | Empty or partial audit results |
| 6 | Browser, proxy, and API errors |
| 7 | Understanding API errors and logs |
| 8 | Safety controls that look like failures |
| 9 | Still stuck — what to collect |
| 10 | Related documents |

This guide maps common symptoms to verified causes and fixes. It was written against `run.sh`,
`frontend/vite.config.js`, `frontend/src/services/api.js`, `backend/src/app.js`,
`backend/src/config/index.js`, `backend/src/middleware/*`, and `docs/SETUP.md`.

**Golden rule:** NixShield is read-only. If a problem looks like "the app would not change my
firewall", that is correct behaviour, not a bug.

All command output below is **Illustrative output** — hostnames, ports in use, and timestamps on
your machine will differ.

---

## 1. How to use this guide

Three quick terms:

| Term | Plain-English meaning |
| --- | --- |
| Loopback | The special address `127.0.0.1` (or `localhost`) that means "this same computer". NixShield only listens there. |
| Port | A numbered door for network traffic. The API uses 4780; the Vite dashboard uses 5173. |
| Proxy | A middleman: Vite forwards any `/api` request from port 5173 to the API on port 4780. |

Most problems fall into one of three buckets:

```mermaid
flowchart TD
    A["Something is wrong"] --> B{"Can you start the app?"}
    B -->|"No"| C["Section 4:<br/>Node, dependencies, ports"]
    B -->|"Yes, but browser fails"| D["Section 6:<br/>proxy, CORS, HTTP errors"]
    B -->|"Yes, but results look wrong"| E["Section 5:<br/>empty, partial, N/A"]
    C --> F["Section 9:<br/>collect diagnostics"]
    D --> F
    E --> F
```

---

## 2. Quick diagnostic checklist

Run these from the project root. They answer "is each layer alive?" in a few seconds.

```bash
cd ~/NixShield
node --version
npm --version
npm test
npm run build
curl -s http://127.0.0.1:4780/api/health
curl -s http://127.0.0.1:4780/api/audit/overview
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5173/
ss -ltnp | grep -E '4780|5173'
```

| Check | Healthy result |
| --- | --- |
| `node --version` | `v20` or newer |
| `npm test` | 90 backend + 9 frontend = 99 tests pass |
| `npm run build` | Vite build succeeds and writes `frontend/dist` |
| `/api/health` | `{ "success": true, "data": { "status": "ok", ... } }` |
| `/api/audit/overview` | A `success: true` envelope; `lastAudit` may be `null` before the first audit |
| Port 5173 | HTTP `200` when using `./run.sh` or `npm run dev` |
| Ports | Expected processes listening on 4780 (API) and 5173 (Vite in dev mode) |

---

## 3. Symptom-to-fix index

| Symptom | Likely cause | Section |
| --- | --- | --- |
| `Error: listen EADDRINUSE :::4780` or port 5173 in use | Another process owns the port | Section 4.1 |
| `Node.js is not installed` or `Node.js 20+ is required` | Missing/old Node.js | Section 4.2 |
| `better-sqlite3` native build error | Missing compiler toolchain | Section 4.3 |
| Overview shows no score or "No completed audit is stored yet" | No audit stored yet | Section 5.1 |
| Checks read `ERROR`, `partial`, or an insufficient-permission limitation | Files are root-readable only | Section 5.2 |
| SSH daemon checks show `N/A` | OpenSSH server not installed or not active | Section 5.3 |
| Vite shows a proxy/`ECONNREFUSED` error for `/api` | Backend is not running | Section 6.1 |
| `curl` with an `Origin` header returns HTTP 403 `CORS` | Origin does not match `CORS_ORIGIN` | Section 6.2 |
| HTTP 500 `Internal server error.` on a large request | JSON body over the 32 KiB limit | Section 6.3 |
| Server exits with `Refusing to bind outside the loopback interface` | `HOST` set to a non-loopback address | Section 8.1 |
| API returns HTTP 429 `Too many requests.` | Rate limit exceeded | Section 8.2 |
| Report link returns 404 | Scan ID deleted, unknown, or not completed | Section 6.4 |
| Firewall listener table is empty | `ss` missing or no sockets parsed | Section 5.4 |
| Dashboard looks stale after code changes | `frontend/dist` was built earlier | Section 4.4 |

---

## 4. Startup and installation problems

### 4.1 `EADDRINUSE` (port already in use)

**Symptom**

```text
Error: listen EADDRINUSE: address already in use 127.0.0.1:4780
```

or Vite reports port 5173 in use.

**Cause:** another NixShield instance, a leftover process, or an unrelated service owns the port.
Vite is configured with `strictPort: true`, so it fails rather than silently choosing another
port.

**Fix**

```bash
ss -ltnp | grep -E '4780|5173'
```

1. Stop the other NixShield process (`Ctrl+C` in its terminal), or kill the specific PID shown by
   `ss`.
2. Restart with `./run.sh` or `npm run dev`.
3. If you must change the API port, set `PORT` in `.env` **and** update the `/api` proxy target in
   `frontend/vite.config.js` from `http://127.0.0.1:4780` to the new port. The proxy target is a
   fixed string, not derived from the backend configuration.
4. In production mode (`npm start`), port 5173 is not used at all — open
   <http://127.0.0.1:4780> instead.

### 4.2 Node.js missing or too old

**Symptom**

```text
Error: Node.js is not installed. Install Node 20 or newer.
Error: Node.js 20+ is required (found v18.20.4).
```

**Cause:** `run.sh` checks `command -v node` and the major version reported by
`node -p 'process.versions.node.split(".")[0]'`; the root `package.json` declares
`"node": ">=20"`.

**Fix**

```bash
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs
node --version
```

Distribution packages can be older than Node 20; NodeSource is used to make the version explicit.
Re-run `npm install` if the Node major version changed, because native modules are compiled per
Node version.

### 4.3 `better-sqlite3` build fails

**Symptom:** `npm install` fails while compiling `better-sqlite3`, often with messages about a
missing compiler, `g++`, `make`, or Python.

**Cause:** `better-sqlite3` is a native Node module. It needs a compiler toolchain at install time.
The application itself contains no Python code, but Node's native build tooling may use Python.

**Fix**

```bash
sudo apt install -y build-essential python3
cd ~/NixShield
npm install
```

Then confirm `npm test` passes and retry starting the app.

### 4.4 Dashboard looks stale

**Symptom:** frontend changes are not visible, or `/` serves a JSON API response instead of the
dashboard.

**Cause:** `./run.sh` only runs `npm run build` when `frontend/dist/index.html` is **missing**. An
older build directory is reused. In production mode, Express only serves the UI when that file
exists.

**Fix**

```bash
cd ~/NixShield
npm run build
```

For live editing, use `npm run dev` (Vite hot reload) instead of the built-bundle path.

---

## 5. Empty or partial audit results

### 5.1 Empty overview or "No audit yet"

**Symptom:** the gauge shows `—`, stat cards show 0, or the page says "No completed audit is stored
yet. Open the SSH module and run the read-only audit to collect the first real results."

**Cause:** the API's overview reads the most recent **completed** audit from SQLite. A fresh
installation has none; `lastAudit` is `null` and `formatTime(null)` prints `No audit yet`.

**Fix**

1. Open **SSH Security** and click **Run read-only audit**.
2. Open **Firewall Security** and click **Run read-only audit**.
3. Return to **Overview** and click **Refresh**.

Equivalent terminal path:

```bash
npm run scan
```

If the audit runs but results stay empty, verify the database file being used (`DB_PATH`, default
`data/nixshield.sqlite`) and check whether the API is running with the same project root.

### 5.2 Permission denied on SSH or firewall policy

**Symptom:** a module shows `partial`; a check reads `ERROR` instead of PASS/FAIL; a limitation
mentions insufficient permissions. Process names in the listener table may read `Not reported`.

**Cause:** several policy files and commands are readable only by root. NixShield deliberately
does **not** treat unreadable evidence as a pass. This is a verified design rule, enforced by tests
in `backend/tests/sshChecks.test.js`, `firewallChecks.test.js`, and `firewall.test.js`.

**Fix (choose one)**

```bash
# Preferred: one-off elevated scan, no elevated web server
sudo -E npm run scan

# Or, only if elevated evidence is needed inside the dashboard:
sudo -E npm run start -w backend
npm run dev -w frontend
```

Do not run the Vite dev server as root. Also check the check-detail pane: its `Evidence`,
`Impact`, and `Remediation` fields explain exactly what was unreadable. See
[05 — SSH Security Auditor](05_SSH_AUDITOR.md) for SSH check semantics and the
[verification matrix](../VERIFICATION.md) for the firewall cases.

### 5.3 `sshd` absent — checks show `N/A`

**Symptom:** daemon checks read `N/A` (`NOT_APPLICABLE`) instead of PASS or FAIL.

**Cause:** OpenSSH server is not installed or not active. The check engine marks daemon checks
not applicable when there is no server to evaluate — it does not invent a failure or a pass.

**Fix:** this is expected, not a malfunction. If you want to audit a running SSH server:

```bash
sudo apt install -y openssh-server
sudo systemctl enable --now ssh
npm run scan
```

Only do this on a host where an SSH server is intended to exist. The full expected-result matrix is
in [the verification document](../VERIFICATION.md).

### 5.4 Listener inventory is empty

**Symptom:** the Firewall page says "No listening sockets were parsed. Confirm that `ss` is
installed and rerun the audit."

**Cause:** `iproute2` (which provides `ss -tulpen`) is missing, or no sockets were parsed from its
output.

**Fix**

```bash
sudo apt install -y iproute2
ss -tulpen
```

Then run the firewall audit again. Remember that root is needed for some process names.

---

## 6. Browser, proxy, and API errors

### 6.1 Vite proxy error (`/api` request failed)

**Symptom:** the dashboard shows a red error banner with a connection/proxy message, or the
browser console reports `ECONNREFUSED 127.0.0.1:4780`.

**Cause:** Vite is running but the Express API is not. The proxy forwards `/api` to
`http://127.0.0.1:4780` for both `server` and `preview`.

**Fix**

```bash
curl -s http://127.0.0.1:4780/api/health
```

- If that fails, restart the backend: `npm run dev -w backend` or `./run.sh`.
- Check the terminal that started the API for startup errors (sections 4.1–4.3).
- If you changed `PORT`, update the proxy target in `frontend/vite.config.js`.
- If you are using the production build, there is no Vite proxy: open
  <http://127.0.0.1:4780> and confirm `frontend/dist/index.html` exists.

### 6.2 HTTP 403 `Origin is not allowed`

**Symptom**

```json
{"success":false,"error":{"message":"Origin is not allowed.","code":"CORS"}}
```

**Cause:** the browser sent an `Origin` header different from `CORS_ORIGIN` (default
`http://127.0.0.1:5173`). This is a **cross-origin resource sharing (CORS)** guard. Requests with
no `Origin` header are allowed, which is why `curl` often works while the browser fails.

**Fix**

1. Open the dashboard at exactly `http://127.0.0.1:5173` (or the production UI on port 4780).
2. If you use a different address, set `CORS_ORIGIN` to that exact origin in `.env`.
3. Restart the API — configuration is read once at startup.
4. Do not try to "disable CORS"; the guard is part of the security model.

### 6.3 HTTP 500 on oversized JSON

**Symptom:** a request with a large JSON body returns:

```json
{"success":false,"error":{"message":"Internal server error.","code":"INTERNAL"}}
```

**Cause:** Express is configured with `express.json({ limit: '32kb' })`. Larger bodies are
rejected. The error handler deliberately hides internal details for 5xx responses, so the message
is generic. Normal UI requests are tiny (`POST` bodies are `{}`; status updates send one short
string), so this usually only affects hand-written API calls.

**Fix:** reduce the payload or send the data in smaller requests. Do not raise the limit unless you
have reviewed the security implications.

### 6.4 Report or scan returns 404

**Symptom:** a report link downloads nothing, or the API answers:

```json
{"success":false,"error":{"message":"Scan not found.","code":"NOT_FOUND"}}
```

**Cause:** the scan ID in the URL is unknown or was deleted from the local history. Reports are
generated from **stored** scans; no live audit is run by the report page.

**Fix**

1. Open **Reports** and select an audit from the dropdown — it lists only completed audits.
2. Open **Audit History** and confirm the record still exists; deletion is permanent for local
   history.
3. Run a fresh audit if no completed scan is available.

---

## 7. Understanding API errors and logs

Every JSON endpoint uses one envelope:

```json
{ "success": true, "data": { } }
{ "success": false, "error": { "message": "...", "code": "..." } }
```

| Code | Status | Typical message | Meaning |
| --- | --- | --- | --- |
| `CORS` | 403 | `Origin is not allowed.` | Browser origin not in the allow-list |
| `LOCALHOST_ONLY` | 403 | `This auditor is restricted to localhost...` | Request came from a non-loopback address |
| `RATE_LIMIT` | 429 | `Too many requests.` | More than `RATE_LIMIT_MAX` requests in one minute |
| `NOT_FOUND` | 404 | `Resource not found.` / `Scan not found.` | Bad path or deleted record |
| Validation error | 400 | Message from the Zod schema | Missing/invalid query parameter or body field |
| `INTERNAL` | 500 | `Internal server error.` | Unexpected error; details are logged server-side |

The frontend's Axios interceptor converts these into a plain `Error` by reading
`error.response.data.error.message`, then `error.message`, then
`The request could not be completed.`. That message is what appears in the red `role="alert"`
banner on each page.

The API logs one JSON line per request, which helps distinguish frontend and backend failures:

```json
{"time":"2026-11-27T10:57:28.376Z","level":"info","message":"request","method":"GET","path":"/history/compare","status":200,"durationMs":1}
```

**Illustrative output** — real logs contain your timestamps and paths. A `status` of 400/403/404
means the request reached the API and was rejected deliberately; no log line at all means the
request never arrived (check the proxy and port).

---

## 8. Safety controls that look like failures

### 8.1 Non-loopback bind is refused

**Symptom:** the backend exits at startup with:

```text
Refusing to bind outside the loopback interface. Use 127.0.0.1.
```

**Cause:** `HOST` was set to something other than `127.0.0.1`, `localhost`, or `::1`.

**Fix:** set `HOST=127.0.0.1` in `.env` and restart. To view the dashboard from another machine,
use an SSH tunnel rather than widening the bind address. Requests arriving from a non-loopback
address are also rejected at runtime with code `LOCALHOST_ONLY`.

### 8.2 Rate limit (429)

**Symptom:** repeated requests return HTTP 429 with `Too many requests.`

**Cause:** the API allows `RATE_LIMIT_MAX` requests per minute (default 180). Refresh buttons and
pollers can exhaust it if clicked rapidly.

**Fix:** wait for the minute window to reset, or raise `RATE_LIMIT_MAX` in `.env` and restart the
API. The rate limit applies to `/api` paths only.

### 8.3 Unreadable evidence is never a PASS

If a check reports `ERROR`, `SKIPPED`, or `NOT_APPLICABLE`, do not change code to make it pass.
Those statuses are the point of the design: the auditor reports what it could actually observe.
See [the verification matrix](../VERIFICATION.md) for expected results on modified test hosts.

### 8.4 No remediation commands exist

NixShield cannot "repair" `PermitRootLogin`, UFW defaults, or file modes. If you want to fix a
finding, make the change yourself on a host you control, then rerun the audit to see the new
evidence. The remediation text in each check-detail pane is guidance, not an action taken by the
application.

---

## 9. Still stuck — what to collect

Before asking for help, capture the following. This is **illustrative output** — redact hostnames,
usernames, and IPs you do not want to share.

| Item | Command / location |
| --- | --- |
| Versions | `node --version`, `npm --version`, `cat /etc/os-release | head -5` |
| Test results | `npm test` (last 20 lines) |
| Build result | `npm run build` |
| Service health | `curl -s http://127.0.0.1:4780/api/health` |
| Port owners | `ss -ltnp | grep -E '4780|5173'` |
| Browser error | Exact text of the red banner plus the browser console entry |
| Configuration | Relevant non-secret lines from `.env` (never share private keys or tokens) |
| Check evidence | The `checkId` and `Evidence` text from the failing check-detail pane |

Include which startup method you used (`./run.sh`, `npm run dev`, or `npm run build && npm start`)
and whether the problem appeared before or after the first audit. For expected-versus-actual
behaviour of specific checks, consult [05 — SSH Security Auditor](05_SSH_AUDITOR.md) and the
[verification matrix](../VERIFICATION.md).

---

## 10. Related documents

- [Documentation index](INDEX.md) — complete document map and reading order.
- [11 — Frontend and UI](11_FRONTEND_AND_UI.md) — page behaviour, API client, and known UI details.
- [14 — Installation and Setup](14_INSTALLATION_AND_SETUP.md) — correct install and start commands.
- [15 — Testing and Verification](15_TESTING_AND_VERIFICATION.md) — test suites and live scenarios.
- [04 — Linux Fundamentals](04_LINUX_FUNDAMENTALS.md) — plain-English explanations of ports, permissions, and commands.
- [Setup notes](../SETUP.md) — short troubleshooting list.
- [Verification scenario matrix](../VERIFICATION.md) — expected results for modified test hosts.
