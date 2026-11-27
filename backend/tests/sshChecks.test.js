import { describe, expect, it } from 'vitest';
import { evaluateSshChecks } from '../src/modules/ssh/sshChecks.js';

function settings(overrides = {}) {
  const values = {
    permitrootlogin: 'no',
    passwordauthentication: 'no',
    permitemptypasswords: 'no',
    pubkeyauthentication: 'yes',
    maxauthtries: '4',
    logingracetime: '60',
    x11forwarding: 'no',
    ...overrides,
  };
  return Object.fromEntries(Object.entries(values).map(([key, value]) => [key, { value, source: 'sshd -T' }]));
}

const file = {
  path: '/etc/ssh/sshd_config',
  exists: true,
  mode: '0644',
  uid: 0,
  gid: 0,
  worldWritable: false,
  groupWritable: false,
};

function audit(overrides = {}) {
  return evaluateSshChecks({
    settings: settings(),
    effective: {
      ciphers: 'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com',
      macs: 'hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com',
      kexalgorithms: 'sntrup761x25519-sha512@openssh.com,curve25519-sha256',
    },
    fileValues: {},
    service: { serverInstalled: true, state: 'active', unit: 'ssh' },
    files: [file],
    validation: { availability: 'ok', code: 0 },
    sshdPath: '/usr/sbin/sshd',
    configPath: '/etc/ssh/sshd_config',
    ...overrides,
  });
}

function byId(checks, id) {
  return checks.find((check) => check.id === id);
}

describe('SSH check-result engine', () => {
  it('returns stable IDs for every required check', () => {
    const checks = audit();
    expect(checks.map((check) => check.id)).toEqual([
      'SSH-001',
      'SSH-002',
      'SSH-003',
      'SSH-004',
      'SSH-005',
      'SSH-006',
      'SSH-007',
      'SSH-008',
      'SSH-009',
      'SSH-010',
      'SSH-011',
      'SSH-012',
      'SSH-013',
      'SSH-014',
    ]);
    for (const check of checks) {
      expect(check.title).toBeTruthy();
      expect(check.description).toBeTruthy();
      expect(check.evidence).toBeTruthy();
      expect(check.impact).toBeTruthy();
      expect(check.remediation).toBeTruthy();
      expect(['PASS', 'FAIL', 'WARNING', 'ERROR', 'SKIPPED', 'NOT_APPLICABLE']).toContain(check.status);
    }
  });

  it('passes a hardened effective configuration', () => {
    const checks = audit();
    expect(checks.filter((check) => check.status === 'PASS')).toHaveLength(14);
  });

  it('fails password authentication and root login with evidence', () => {
    const checks = audit({
      settings: settings({ permitrootlogin: 'yes', passwordauthentication: 'yes' }),
    });
    expect(byId(checks, 'SSH-003')).toMatchObject({ status: 'FAIL', severity: 'CRITICAL' });
    expect(byId(checks, 'SSH-003').evidence).toContain('PermitRootLogin yes');
    expect(byId(checks, 'SSH-004')).toMatchObject({ status: 'FAIL', severity: 'MEDIUM' });
  });

  it('fails world-writable configuration files and non-root ownership', () => {
    const checks = audit({
      files: [{ ...file, mode: '0666', worldWritable: true, groupWritable: true, uid: 1000 }],
    });
    expect(byId(checks, 'SSH-010')).toMatchObject({ status: 'FAIL', severity: 'CRITICAL' });
    expect(byId(checks, 'SSH-011')).toMatchObject({ status: 'FAIL', severity: 'HIGH' });
    expect(byId(checks, 'SSH-010').evidence).toContain('/etc/ssh/sshd_config');
  });

  it('reports weak cryptography as a failure', () => {
    const checks = audit({
      effective: {
        ciphers: 'aes128-cbc,3des-cbc',
        macs: 'hmac-md5',
        kexalgorithms: 'diffie-hellman-group1-sha1',
      },
    });
    expect(byId(checks, 'SSH-012')).toMatchObject({ status: 'FAIL', severity: 'HIGH' });
    expect(byId(checks, 'SSH-012').evidence).toContain('hmac-md5');
  });

  it('warns on weakening directives instead of inventing a failure', () => {
    const checks = audit({
      effective: {
        ciphers: 'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com',
        macs: 'hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com',
        kexalgorithms: 'sntrup761x25519-sha512@openssh.com,curve25519-sha256',
        permituserenvironment: 'yes',
        usedns: 'yes',
      },
    });
    expect(byId(checks, 'SSH-013')).toMatchObject({ status: 'WARNING', severity: 'MEDIUM' });
    expect(byId(checks, 'SSH-013').evidence).toContain('permituserenvironment yes');
  });

  it('marks an unreadable service state as an error, never a pass', () => {
    const checks = audit({
      service: { serverInstalled: true, state: 'permission_denied', unit: 'ssh', detail: 'Access denied' },
    });
    expect(byId(checks, 'SSH-002')).toMatchObject({ status: 'ERROR' });
  });

  it('marks daemon checks not applicable when the server is absent', () => {
    const checks = audit({
      settings: {},
      effective: {},
      fileValues: {},
      service: { serverInstalled: false, state: 'not-found', unit: null },
      files: [],
      validation: { availability: 'missing', code: null },
      sshdPath: null,
    });
    expect(byId(checks, 'SSH-001')).toMatchObject({ status: 'PASS' });
    expect(byId(checks, 'SSH-002')).toMatchObject({ status: 'NOT_APPLICABLE' });
    expect(byId(checks, 'SSH-004')).toMatchObject({ status: 'NOT_APPLICABLE' });
    expect(checks.filter((check) => check.status === 'FAIL')).toHaveLength(0);
  });
});
