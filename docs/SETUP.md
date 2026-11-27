# Setup on Parrot Security OS

These commands also work on Kali Linux and Ubuntu with the same package names.
Run them from a terminal on the host being audited.

## 1. Install Node.js 20+

```bash
sudo apt update
sudo apt install -y git curl build-essential
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs
node --version    # must be v20 or newer
npm --version
```

Parrot's own repositories may provide an older Node.js. NodeSource is used here
so the required version is explicit. The application itself is JavaScript only.

## 2. Install the audit utilities

```bash
sudo apt install -y openssh-server ufw iptables nftables iproute2 dpkg
```

Verify what is present on this host:

```bash
command -v sshd
command -v ssh
sudo systemctl status ssh --no-pager
sudo sshd -t
sudo sshd -T | head -20
sudo ufw status verbose
sudo iptables -S
sudo nft list ruleset
ss -tulpen
findmnt -T /tmp -o OPTIONS -n
```

The auditor does not need every utility to be installed. Missing tools are
reported as unavailable, not as a passed check. `findmnt` comes from `util-linux`
and is only used to read mount options for shared temporary directories; if it is
missing or reports no usable data, `PERM-011` is `SKIPPED`, not passed. The command
is read-only and uses fixed arguments (`findmnt -T <path> -o OPTIONS -n`).

## 3. Install the application

```bash
cd ~/NixShield
npm install
npm test
```

The captured output for the current release is kept in `report/evidence/npm-test.txt`
and `report/evidence/npm-build.txt` (90 backend tests in 12 files, 9 frontend tests
in 9 files, and a successful production build).

## 4. Run it

Development, two loopback-only processes:

```bash
npm run dev
```

- Dashboard: <http://127.0.0.1:5173>
- API: <http://127.0.0.1:4780>

Production-style build:

```bash
npm run build
npm start
```

Open <http://127.0.0.1:4780>. The backend serves the built frontend.

## 5. Verify communication

```bash
curl -s http://127.0.0.1:4780/api/health
curl -s http://127.0.0.1:4780/api/system/info
curl -s http://127.0.0.1:4780/api/audit/overview
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5173/
```

Expected:

- `/api/health` returns `{"success":true,"data":{"status":"ok",...}}`
- `/api/system/info` returns actual host facts
- `/api/audit/overview` returns the latest stored audit and system data
- The frontend returns HTTP 200

## 6. Privileges

Run normally as your user:

```bash
npm run dev
```

Some firewall and SSH evidence is root-readable only. In that case the UI shows
`partial` status and an explicit insufficient-permission limitation. This is
intentional: an unreadable check is never reported as a pass.

For a one-off complete scan:

```bash
sudo -E npm run scan
```

To run the API with elevated read access, keep the frontend under your normal
account and start only the backend with sudo:

```bash
sudo -E npm run start -w backend
npm run dev -w frontend
```

Prefer the one-off scan unless you specifically need elevated reads in the
dashboard. Do not run the Vite dev server as root.

## 7. Test scenarios safely

Only change host state on a disposable VM or test host. The application never
makes these changes itself.

SSH absent:

```bash
sudo systemctl disable --now ssh
sudo apt remove openssh-server
```

SSH inactive:

```bash
sudo systemctl stop ssh
```

UFW enabled / disabled:

```bash
sudo ufw enable
sudo ufw disable
```

After each change, run `npm run scan` and review the real result. Restore the
test host afterwards.

## 8. Troubleshooting

- `EADDRINUSE` — another process owns port 4780 or 5173.
- `better-sqlite3` build error — install `build-essential`; Node's native build
  tooling may also require the system `python3` package. The application does
  not contain Python code.
- Empty overview — no completed audit is stored yet. Open SSH Security and run
  the read-only audit.
- Firewall `partial` — the current user cannot read UFW/nftables/iptables
  policy. Use the elevated one-off scan or review the reported limitation.
- Non-loopback bind refused — this is intentional. Change `HOST` back to
  `127.0.0.1`.
