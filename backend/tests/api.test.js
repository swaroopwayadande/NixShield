import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { afterAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { openDatabase } from '../src/database/db.js';
import { createScanService } from '../src/services/scanService.js';
import { createLogger } from '../src/utils/logger.js';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lsa-api-'));
const db = openDatabase(path.join(dir, 'lsa.sqlite'));
const logger = createLogger();

function moduleResult(findings) {
  return async () => ({
    status: 'completed',
    observations: [{ check: 'fixture', result: 'ok', evidence: { source: 'test' } }],
    limitations: [],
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
  firewall: moduleResult([
    finding({
      module: 'firewall',
      title: 'Active firewall implementation: nftables',
      severity: 'INFORMATIONAL',
      affectedResource: 'nftables',
    }),
  ]),
  users: moduleResult([]),
  permissions: moduleResult([]),
};

releaseScan = null;

const scans = createScanService({ db, scanners, logger });
const app = createApp({
  config: {
    projectRoot: dir,
    rateLimitMax: 500,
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
    expect(health.body.status).toBe('ok');
    const system = await request(app).get('/api/system');
    expect(system.status).toBe(200);
    expect(system.body.system.architecture).toBeTruthy();
    expect(system.body.system.hostname).toBeTruthy();
    const modules = await request(app).get('/api/modules');
    expect(modules.body.modules.map((item) => item.id)).toEqual(['ssh', 'firewall', 'users', 'permissions']);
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
    expect(completed.body.scan.score).toBe(80);
    expect(completed.body.scan.findings).toHaveLength(2);
    expect(completed.body.scan.comparison.newCount).toBe(2);
  });

  it('persists history, updates status, and renders json, html, and pdf reports', async () => {
    releaseScan = null;
    scanners.ssh = moduleResult([
      finding({ title: 'Root <script> login', severity: 'CRITICAL', affectedResource: 'PermitRootLogin' }),
      finding({ title: 'SSH password authentication is enabled', severity: 'LOW', affectedResource: 'MaxAuthTries' }),
    ]);
    const created = await request(app).post('/api/scans');
    expect(created.status).toBe(201);
    const scanId = created.body.scan.id;
    expect(created.body.scan.comparison.persistentCount).toBe(2);
    expect(created.body.scan.comparison.newCount).toBe(1);
    expect(created.body.scan.comparison.resolvedCount).toBe(0);

    const again = openDatabase(path.join(dir, 'lsa.sqlite'));
    const count = again.prepare('SELECT COUNT(*) AS count FROM findings WHERE scan_id = ?').get(scanId);
    expect(count.count).toBe(3);
    again.close();

    const listed = await request(app).get('/api/scans?limit=10&offset=0');
    expect(listed.body.total).toBe(2);
    const filtered = await request(app).get(`/api/findings?scanId=${scanId}&severity=CRITICAL`);
    expect(filtered.body.total).toBe(1);
    const findingId = filtered.body.findings[0].id;
    expect(JSON.stringify(filtered.body)).not.toContain('HASHMARKER');

    const patched = await request(app).patch(`/api/findings/${findingId}/status`).send({ status: 'false_positive' });
    expect(patched.status).toBe(200);
    expect(patched.body.finding.status).toBe('false_positive');
    expect(patched.body.scan.score).toBe(98);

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

    const pdf = await request(app).get(`/api/reports/${scanId}/pdf`).buffer(true);
    expect(pdf.status).toBe(200);
    expect(pdf.headers['content-type']).toMatch(/pdf/);
    expect(pdf.body.subarray(0, 4).toString()).toBe('%PDF');
  });
});
