import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { afterAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { openDatabase } from '../src/database/db.js';
import { createScanService } from '../src/services/scanService.js';
import { createLogger } from '../src/utils/logger.js';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nixshield-api-'));
const db = openDatabase(path.join(dir, 'nixshield.sqlite'));
const logger = createLogger();

function moduleResult(findings, checkId = 'CHK-001') {
  return async () => ({
    status: 'completed',
    observations: [{ check: 'fixture', result: 'ok', evidence: { source: 'test' } }],
    limitations: [],
    checks: [
      {
        id: checkId,
        title: 'Fixture check',
        severity: 'LOW',
        status: 'FAIL',
        description: 'Fixture check failed.',
        evidence: 'fixture=unsafe',
        impact: 'Fixture impact.',
        remediation: 'Fixture remediation.',
        reference: 'https://example.test',
      },
    ],
    findings,
  });
}

const finding = (overrides) => ({
  title: 'SSH password authentication is enabled',
  description: 'PasswordAuthentication is yes.',
  severity: 'MEDIUM',
  affectedResource: 'PasswordAuthentication',
  risk: 'Online guessing is possible.',
  remediation: 'Prefer keys.',
  reference: 'https://man.openbsd.org/sshd_config',
  evidence: { keyword: 'passwordauthentication', value: 'yes' },
  ...overrides,
});

let releaseScan;
let scanEntered;

const scanners = {
  ssh: () =>
    new Promise((resolve) => {
      scanEntered?.();
      const finish = () =>
        resolve({
          status: 'completed',
          observations: [],
          limitations: [],
          findings: [finding({ title: 'Root <script> login', severity: 'CRITICAL', affectedResource: 'PermitRootLogin' })],
        });
      if (releaseScan === null) finish();
      else releaseScan = finish;
    }),
  firewall: moduleResult(
    [
      finding({
        module: 'firewall',
        title: 'Active firewall implementation: nftables',
        severity: 'INFORMATIONAL',
        affectedResource: 'nftables',
      }),
    ],
    'FW-001',
  ),
  users: moduleResult([], 'USR-001'),
  permissions: moduleResult([], 'PERM-001'),
};

releaseScan = null;

const scans = createScanService({ db, scanners, logger });
const app = createApp({
  config: {
    projectRoot: dir,
    rateLimitMax: 500,
    corsOrigin: 'http://127.0.0.1:5173',
  },
  db,
  scans,
  logger,
});

afterAll(() => {
  db.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('HTTP API', () => {
  it('exposes health, system, and exactly four modules', async () => {
    const health = await request(app).get('/api/health');
    expect(health.status).toBe(200);
    expect(health.body.success).toBe(true);
    expect(health.body.data.status).toBe('ok');
    const system = await request(app).get('/api/system');
    expect(system.status).toBe(200);
    expect(system.body.data.system.architecture).toBeTruthy();
    expect(system.body.data.system.hostname).toBeTruthy();
    expect(system.body.data.system.privileges.isRoot).toBeTypeOf('boolean');
    const info = await request(app).get('/api/system/info');
    expect(info.status).toBe(200);
    expect(info.body.data.system.user.username).toBeTruthy();
    expect(info.body.data.system.memory.totalBytes).toBeGreaterThan(0);
    const modules = await request(app).get('/api/modules');
    expect(modules.body.data.modules.map((item) => item.id)).toEqual(['ssh', 'firewall', 'users', 'permissions']);
    const blocked = await request(app).get('/api/health').set('Origin', 'https://evil.example');
    expect(blocked.status).toBe(403);
    expect(blocked.body.error.code).toBe('CORS');
  });

  it('validates requests and blocks a second concurrent scan', async () => {
    const invalid = await request(app).post('/api/scans').send({ command: 'rm -rf /' });
    expect(invalid.status).toBe(400);
    expect(invalid.body.error.code).toBe('VALIDATION');

    scanEntered = null;
    const entered = new Promise((resolve) => {
      scanEntered = resolve;
    });
    releaseScan = () => {};
    const completedPromise = new Promise((resolve, reject) => {
      request(app)
        .post('/api/scans')
        .end((error, response) => (error ? reject(error) : resolve(response)));
    });
    await entered;
    const second = await request(app).post('/api/scans');
    expect(second.status).toBe(409);
    expect(second.body.error.code).toBe('SCAN_IN_PROGRESS');
    releaseScan();
    const completed = await completedPromise;
    expect(completed.status).toBe(201);
    expect(completed.body.data.scan.score).toBe(80);
    expect(completed.body.data.scan.findings).toHaveLength(2);
    expect(completed.body.data.scan.comparison.newCount).toBe(2);
  });

  it('persists history, updates status, and renders json, html, and pdf reports', async () => {
    releaseScan = null;
    scanners.ssh = moduleResult(
      [
        finding({ title: 'Root <script> login', severity: 'CRITICAL', affectedResource: 'PermitRootLogin' }),
        finding({ title: 'SSH password authentication is enabled', severity: 'LOW', affectedResource: 'MaxAuthTries' }),
      ],
      'SSH-001',
    );
    const created = await request(app).post('/api/scans');
    expect(created.status).toBe(201);
    const scanId = created.body.data.scan.id;
    expect(created.body.data.scan.comparison.persistentCount).toBe(2);
    expect(created.body.data.scan.comparison.newCount).toBe(1);
    expect(created.body.data.scan.comparison.resolvedCount).toBe(0);

    const again = openDatabase(path.join(dir, 'nixshield.sqlite'));
    const count = again.prepare('SELECT COUNT(*) AS count FROM findings WHERE scan_id = ?').get(scanId);
    expect(count.count).toBe(3);
    again.close();

    const listed = await request(app).get('/api/scans?limit=10&offset=0');
    expect(listed.body.data.total).toBe(2);
    const filtered = await request(app).get(`/api/findings?scanId=${scanId}&severity=CRITICAL`);
    expect(filtered.body.data.total).toBe(1);
    const findingId = filtered.body.data.findings[0].id;
    expect(JSON.stringify(filtered.body)).not.toContain('HASHMARKER');

    const patched = await request(app).patch(`/api/findings/${findingId}/status`).send({ status: 'false_positive' });
    expect(patched.status).toBe(200);
    expect(patched.body.data.finding.status).toBe('false_positive');
    expect(patched.body.data.scan.score).toBe(98);

    const badStatus = await request(app).patch(`/api/findings/${findingId}/status`).send({ status: 'exploit' });
    expect(badStatus.status).toBe(400);
    const badId = await request(app).get('/api/scans/not-a-uuid');
    expect(badId.status).toBe(400);

    const json = await request(app).get(`/api/reports/${scanId}/json`);
    expect(json.status).toBe(200);
    expect(json.body.scan.id).toBe(scanId);
    expect(json.body.findings.length).toBe(3);
    expect(json.body.methodology).toMatch(/not an industry-certified rating/i);

    const html = await request(app).get(`/api/reports/${scanId}/html`);
    expect(html.status).toBe(200);
    expect(html.headers['content-type']).toMatch(/html/);
    expect(html.text).toContain('&lt;script&gt;');
    expect(html.text).not.toContain('<script>');

    const csv = await request(app).get(`/api/reports/${scanId}/csv`);
    expect(csv.status).toBe(200);
    expect(csv.headers['content-type']).toMatch(/csv/);
    expect(csv.text).toContain('"severity"');
    expect(csv.text).toContain('Root <script> login');

    const pdf = await request(app).get(`/api/reports/${scanId}/pdf`).buffer(true);
    expect(pdf.status).toBe(200);
    expect(pdf.headers['content-type']).toMatch(/pdf/);
    expect(pdf.body.subarray(0, 4).toString()).toBe('%PDF');

    const allJson = await request(app).get('/api/reports/all/json');
    expect(allJson.status).toBe(200);
    expect(allJson.headers['content-disposition']).toMatch(/attachment/);
    expect(allJson.body.report).toBe('all-completed-audits');
    expect(allJson.body.scanCount).toBeGreaterThanOrEqual(2);
    expect(allJson.body.reports.some((item) => item.findings.length > 0)).toBe(true);

    const allHtml = await request(app).get('/api/reports/all/html');
    expect(allHtml.status).toBe(200);
    expect(allHtml.headers['content-disposition']).toMatch(/attachment/);
    expect(allHtml.text).toContain('All completed audits');
    expect(allHtml.text).toContain('&lt;script&gt;');
    expect(allHtml.text).not.toContain('<script>');

    const overview = await request(app).get('/api/audit/overview');
    expect(overview.status).toBe(200);
    expect(overview.body.data.module).toBe('OVERVIEW');
    expect(overview.body.data.modules.map((item) => item.id)).toEqual(['ssh', 'firewall', 'users', 'permissions']);
    expect(overview.body.data.recentAudits).toHaveLength(2);
    expect(overview.body.data.score).toBe(98);
    expect(overview.body.data.totals.findings).toBe(3);
    expect(overview.body.data.system.privileges.isRoot).toBeTypeOf('boolean');

    const sshAudit = await request(app).get('/api/audit/ssh');
    expect(sshAudit.status).toBe(200);
    expect(sshAudit.body.data.module.id).toBe('ssh');
    expect(sshAudit.body.data.scan.id).toBe(scanId);
    expect(sshAudit.body.data.checks).toHaveLength(1);
    expect(sshAudit.body.data.checks[0].checkId).toBe('SSH-001');
    expect(sshAudit.body.data.summary.failed).toBe(1);
    expect(sshAudit.body.data.system.hostname).toBeTruthy();

    const checkRow = db.prepare('SELECT COUNT(*) AS count FROM checks WHERE scan_id = ?').get(scanId);
    expect(checkRow.count).toBe(4);

    const rerun = await request(app).post('/api/audit/run/ssh');
    expect(rerun.status).toBe(201);
    expect(rerun.body.data.checks).toHaveLength(1);
    expect(rerun.body.data.scan.id).not.toBe(scanId);
    expect(rerun.body.data.scan.summary.checkScore).toBeGreaterThanOrEqual(0);
  });

  it('exposes users and permissions audit endpoints', async () => {
    const users = await request(app).get('/api/audit/users');
    expect(users.status).toBe(200);
    expect(users.body.data.module.id).toBe('users');
    expect(users.body.data.checks[0].checkId).toBe('USR-001');
    expect(users.body.data.system.hostname).toBeTruthy();

    const runUsers = await request(app).post('/api/audit/run/users');
    expect(runUsers.status).toBe(201);
    expect(runUsers.body.data.checks[0].checkId).toBe('USR-001');

    const permissions = await request(app).get('/api/audit/permissions');
    expect(permissions.status).toBe(200);
    expect(permissions.body.data.module.id).toBe('permissions');
    expect(permissions.body.data.checks[0].checkId).toBe('PERM-001');

    const runPermissions = await request(app).post('/api/audit/run/permissions');
    expect(runPermissions.status).toBe(201);
    expect(runPermissions.body.data.checks[0].checkId).toBe('PERM-001');
  });

  it('exposes history comparison, settings, and safe audit deletion', async () => {
    const history = await request(app).get('/api/history?limit=10&offset=0');
    expect(history.status).toBe(200);
    expect(history.body.data.total).toBeGreaterThan(1);

    const settings = await request(app).get('/api/settings');
    expect(settings.status).toBe(200);
    expect(settings.body.data.settings.auditModules).toEqual(['ssh', 'firewall', 'users', 'permissions']);
    expect(settings.body.data.settings.readOnly).toBe(true);

    const ids = db.prepare('SELECT id FROM scans ORDER BY started_at DESC LIMIT 2').all().map((row) => row.id);
    const compared = await request(app).get(`/api/history/compare?left=${ids[0]}&right=${ids[1]}`);
    expect(compared.status).toBe(200);
    expect(compared.body.data.comparison.previousScanId).toBe(ids[1]);
    expect(compared.body.data.left.id).toBe(ids[0]);

    const badCompare = await request(app).get('/api/history/compare?left=not-a-uuid&right=' + ids[1]);
    expect(badCompare.status).toBe(400);

    const deleted = await request(app).delete(`/api/history/${ids[0]}`);
    expect(deleted.status).toBe(200);
    expect(deleted.body.data.deleted).toBe(ids[0]);
    const missing = await request(app).get(`/api/scans/${ids[0]}`);
    expect(missing.status).toBe(404);
    const remaining = db.prepare('SELECT COUNT(*) AS count FROM findings WHERE scan_id = ?').get(ids[0]);
    expect(remaining.count).toBe(0);
  });
});
