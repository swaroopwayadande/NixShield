import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { evaluatePermissionChecks } from '../src/modules/permissions/permissionChecks.js';
import { auditPermissions } from '../src/scanners/permissions.js';

const tempDirs = [];

function makeDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nixshield-permchecks-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function fakeStat(mode, { uid = 0, gid = 0, type = 'file' } = {}) {
  return {
    mode,
    uid,
    gid,
    isSymbolicLink: () => type === 'symlink',
    isDirectory: () => type === 'dir',
    isFile: () => type === 'file',
  };
}

function fixtureFs(overrides = {}) {
  return {
    lstat: (target) =>
      Object.prototype.hasOwnProperty.call(overrides, target)
        ? Promise.resolve(overrides[target])
        : fs.promises.lstat(target),
    readdir: (target) => fs.promises.readdir(target),
    readFile: (target, encoding) => fs.promises.readFile(target, encoding),
  };
};

function baseOptions(overrides = {}) {
  return {
    sensitivePaths: [],
    sensitiveFiles: [],
    suidPaths: [],
    sshHomes: [],
    passwdPath: path.join(os.tmpdir(), 'nixshield-permchecks-missing-passwd'),
    groupPath: path.join(os.tmpdir(), 'nixshield-permchecks-missing-group'),
    maxFiles: 200,
    timeoutMs: 5000,
    fsImpl: fixtureFs(),
    ...overrides,
  };
}

function byId(checks, id) {
  return checks.find((check) => check.id === id);
}

const ALL_IDS = [
  'PERM-001',
  'PERM-002',
  'PERM-003',
  'PERM-004',
  'PERM-005',
  'PERM-006',
  'PERM-007',
  'PERM-008',
  'PERM-009',
  'PERM-010',
];

describe('permission check-result engine', () => {
  it('returns stable PERM-001..PERM-010 checks with real evidence fields', () => {
    const checks = evaluatePermissionChecks({});
    expect(checks.map((check) => check.id)).toEqual(ALL_IDS);
    for (const check of checks) {
      expect(check.module).toBe('PERMISSIONS');
      expect(check.reference).toMatch(/^https:\/\//);
      expect(check.title).toBeTruthy();
      expect(check.description).toBeTruthy();
      expect(typeof check.evidence).toBe('string');
      expect(check.impact).toBeTruthy();
      expect(check.remediation).toBeTruthy();
      expect(['PASS', 'FAIL', 'WARNING', 'ERROR', 'SKIPPED', 'NOT_APPLICABLE']).toContain(check.status);
    }
  });

  it('accepts shadow mode 0640 root:shadow but fails a world-writable shadow file', () => {
    const safe = evaluatePermissionChecks({
      sensitiveFiles: [{ path: '/etc/shadow', category: 'shadow', mode: 0o640, uid: 0, gid: 42, exists: true }],
      shadowGid: 42,
    });
    expect(byId(safe, 'PERM-002')).toMatchObject({ status: 'PASS' });

    const unsafe = evaluatePermissionChecks({
      sensitiveFiles: [{ path: '/etc/shadow', category: 'shadow', mode: 0o666, uid: 0, gid: 0, exists: true }],
      shadowGid: 42,
    });
    expect(byId(unsafe, 'PERM-002')).toMatchObject({ status: 'FAIL', severity: 'CRITICAL' });
  });

  it('does not flag a readable authorized_keys file as a weakness', () => {
    const checks = evaluatePermissionChecks({
      sensitiveFiles: [
        {
          path: '/home/alice/.ssh/authorized_keys',
          category: 'authorizedKeys',
          mode: 0o644,
          uid: 1000,
          gid: 1000,
          exists: true,
        },
        {
          path: '/home/alice/.ssh/id_ed25519',
          category: 'sshPrivateKey',
          mode: 0o600,
          uid: 1000,
          gid: 1000,
          exists: true,
        },
      ],
    });
    expect(byId(checks, 'PERM-004')).toMatchObject({ status: 'PASS' });

    const loose = evaluatePermissionChecks({
      sensitiveFiles: [
        {
          path: '/home/alice/.ssh/id_ed25519',
          category: 'sshPrivateKey',
          mode: 0o644,
          uid: 1000,
          gid: 1000,
          exists: true,
        },
      ],
    });
    expect(byId(loose, 'PERM-004')).toMatchObject({ status: 'FAIL', severity: 'CRITICAL' });
  });

  it('warns for ordinary world-writable paths and fails sensitive ones', () => {
    const ordinary = evaluatePermissionChecks({
      worldWritablePaths: [{ path: '/srv/shared', isDir: true, sensitive: false, mode: 0o777, uid: 0, gid: 0 }],
      scan: { visited: 10 },
    });
    expect(byId(ordinary, 'PERM-008')).toMatchObject({ status: 'WARNING', severity: 'LOW' });

    const sensitive = evaluatePermissionChecks({
      worldWritablePaths: [{ path: '/etc/cron.d', isDir: true, sensitive: true, mode: 0o777, uid: 0, gid: 0 }],
      scan: { visited: 10 },
    });
    expect(byId(sensitive, 'PERM-008')).toMatchObject({ status: 'FAIL', severity: 'HIGH' });
  });

  it('never passes a truncated scan or unknown package ownership', () => {
    const checks = evaluatePermissionChecks({
      scan: { truncated: true, visited: 5, maxFiles: 5 },
      suidBinaries: [
        {
          path: '/opt/bin/helper',
          base: 'helper',
          suid: true,
          sgid: false,
          mode: 0o4755,
          uid: 0,
          gid: 0,
          expected: false,
          knownExtra: false,
          package: { status: 'unknown', name: null, reason: 'no-runner' },
        },
      ],
    });
    expect(byId(checks, 'PERM-008').status).not.toBe('PASS');
    expect(byId(checks, 'PERM-010').status).not.toBe('PASS');
    expect(byId(checks, 'PERM-010')).toMatchObject({ status: 'WARNING', severity: 'MEDIUM' });
  });
});

describe('permission scanner integration', () => {
  it('does not fail an expected setuid baseline binary such as passwd', async () => {
    const dir = makeDir();
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(bin);
    const baseline = path.join(bin, 'passwd');
    fs.writeFileSync(baseline, '');
    fs.chmodSync(baseline, 0o4755);

    const result = await auditPermissions(
      baseOptions({
        suidPaths: [bin],
        fsImpl: fixtureFs({ [baseline]: fakeStat(0o104755, { uid: 0, gid: 0 }) }),
      }),
    );
    expect(byId(result.checks, 'PERM-005')).toMatchObject({ status: 'PASS' });
    expect(byId(result.checks, 'PERM-006')).toMatchObject({ status: 'PASS' });
    expect(result.checks.filter((check) => check.status === 'FAIL')).toHaveLength(0);
    expect(result.findings.some((item) => item.title === 'Baseline setuid binaries are present')).toBe(true);
  });

  it('passes a shared temporary directory that keeps its sticky bit', async () => {
    const sticky = fakeStat(0o41777, { type: 'dir' });
    const result = await auditPermissions(
      baseOptions({
        fsImpl: fixtureFs({ '/tmp': sticky, '/var/tmp': sticky, '/dev/shm': sticky }),
      }),
    );
    expect(byId(result.checks, 'PERM-007')).toMatchObject({ status: 'PASS' });
    expect(byId(result.checks, 'PERM-007').evidence).toContain('/tmp');
  });

  it('warns instead of failing for an unexpected setuid binary with unknown ownership', async () => {
    const dir = makeDir();
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(bin);
    const helper = path.join(bin, 'evil-helper');
    fs.writeFileSync(helper, '');
    fs.chmodSync(helper, 0o4755);

    const result = await auditPermissions(
      baseOptions({
        suidPaths: [bin],
        fsImpl: fixtureFs({ [helper]: fakeStat(0o104755, { uid: 0, gid: 0 }) }),
      }),
    );
    expect(byId(result.checks, 'PERM-005')).toMatchObject({ status: 'WARNING', severity: 'MEDIUM' });
    expect(byId(result.checks, 'PERM-010')).toMatchObject({ status: 'WARNING' });
    expect(result.checks.filter((check) => check.status === 'FAIL')).toHaveLength(0);
  });

  it('warns instead of failing when dpkg-query confirms package ownership', async () => {
    const dir = makeDir();
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(bin);
    const helper = path.join(bin, 'packaged-helper');
    fs.writeFileSync(helper, '');
    fs.chmodSync(helper, 0o4755);
    const run = vi.fn(async (name, args) => {
      expect(name).toBe('dpkg-query');
      expect(args).toEqual(['-S', helper]);
      return { availability: 'ok', code: 0, stdout: `helper-pkg: ${helper}\n`, stderr: '' };
    });

    const result = await auditPermissions(
      baseOptions({
        suidPaths: [bin],
        run,
        fsImpl: fixtureFs({ [helper]: fakeStat(0o104755, { uid: 0, gid: 0 }) }),
      }),
    );
    expect(run).toHaveBeenCalledWith('dpkg-query', ['-S', helper]);
    expect(byId(result.checks, 'PERM-005')).toMatchObject({ status: 'WARNING' });
    expect(byId(result.checks, 'PERM-010')).toMatchObject({ status: 'PASS' });
    expect(byId(result.checks, 'PERM-005').evidence).toContain('package=helper-pkg');
    expect(result.checks.filter((check) => check.status === 'FAIL')).toHaveLength(0);
  });

  it('fails a world-writable sensitive system file as CRITICAL', async () => {
    const dir = makeDir();
    const world = path.join(dir, 'passwd');
    fs.writeFileSync(world, 'placeholder\n');
    fs.chmodSync(world, 0o666);

    const result = await auditPermissions(
      baseOptions({
        sensitiveFiles: [world],
        fsImpl: fixtureFs({ [world]: fakeStat(0o100666, { uid: 0, gid: 0 }) }),
      }),
    );
    expect(byId(result.checks, 'PERM-001')).toMatchObject({ status: 'FAIL', severity: 'CRITICAL' });
    expect(byId(result.checks, 'PERM-001').evidence).toContain(world);
  });

  it('fails a world-writable setuid executable as CRITICAL', async () => {
    const dir = makeDir();
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(bin);
    const helper = path.join(bin, 'writable-helper');
    fs.writeFileSync(helper, '');
    fs.chmodSync(helper, 0o4777);

    const result = await auditPermissions(
      baseOptions({
        suidPaths: [bin],
        fsImpl: fixtureFs({ [helper]: fakeStat(0o104777, { uid: 0, gid: 0 }) }),
      }),
    );
    expect(byId(result.checks, 'PERM-006')).toMatchObject({ status: 'FAIL', severity: 'CRITICAL' });
    expect(byId(result.checks, 'PERM-006').evidence).toContain('world-writable');
  });

  it('records a symlink on a sensitive path without following it or leaking its target', async () => {
    const dir = makeDir();
    const root = path.join(dir, 'etc');
    const outside = path.join(dir, 'outside');
    fs.mkdirSync(root);
    fs.mkdirSync(outside);
    const secret = path.join(outside, 'secret');
    fs.writeFileSync(secret, 'TOPSECRET-DO-NOT-LEAK');
    fs.chmodSync(secret, 0o666);
    const link = path.join(root, 'passwd');
    fs.symlinkSync(secret, link);

    const result = await auditPermissions(baseOptions({ sensitivePaths: [root] }));
    expect(byId(result.checks, 'PERM-009')).toMatchObject({ status: 'WARNING', severity: 'INFO' });
    expect(byId(result.checks, 'PERM-009').evidence).toContain(link);
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain('TOPSECRET-DO-NOT-LEAK');
    expect(serialized).not.toContain(secret);
  });

  it('reports missing package information as WARNING and never as PASS', async () => {
    const dir = makeDir();
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(bin);
    const helper = path.join(bin, 'unverified-helper');
    fs.writeFileSync(helper, '');
    fs.chmodSync(helper, 0o4755);
    const run = vi.fn(async () => ({ availability: 'missing', stdout: '', stderr: '', code: null }));

    const result = await auditPermissions(
      baseOptions({
        suidPaths: [bin],
        run,
        fsImpl: fixtureFs({ [helper]: fakeStat(0o104755, { uid: 0, gid: 0 }) }),
      }),
    );
    expect(byId(result.checks, 'PERM-010')).toMatchObject({ status: 'WARNING', severity: 'MEDIUM' });
    expect(byId(result.checks, 'PERM-010').status).not.toBe('PASS');
    expect(byId(result.checks, 'PERM-010').evidence).toContain('ownership=unknown');
  });

  it('fails a shared temporary directory that is missing the sticky bit', async () => {
    const sticky = fakeStat(0o41777, { type: 'dir' });
    const result = await auditPermissions(
      baseOptions({
        fsImpl: fixtureFs({
          '/tmp': fakeStat(0o40777, { type: 'dir' }),
          '/var/tmp': sticky,
          '/dev/shm': sticky,
        }),
      }),
    );
    expect(byId(result.checks, 'PERM-007')).toMatchObject({ status: 'FAIL', severity: 'HIGH' });
    expect(byId(result.checks, 'PERM-007').evidence).toContain('/tmp');
    expect(byId(result.checks, 'PERM-007').evidence).toContain('no-sticky-bit');
  });

  it('never reports a bounded scan that hit its file limit as clear', async () => {
    const dir = makeDir();
    const root = path.join(dir, 'many');
    fs.mkdirSync(root);
    for (let index = 0; index < 5; index += 1) fs.writeFileSync(path.join(root, `file-${index}`), 'x');

    const result = await auditPermissions(baseOptions({ sensitivePaths: [root], maxFiles: 1 }));
    expect(result.limitations.some((item) => item.includes('file or time limit'))).toBe(true);
    expect(byId(result.checks, 'PERM-008').status).not.toBe('PASS');
    expect(byId(result.checks, 'PERM-010')).toMatchObject({ status: 'WARNING' });
  });

  it('keeps the legacy findings contract alongside the new checks', async () => {
    const dir = makeDir();
    const world = path.join(dir, 'sudoers');
    fs.writeFileSync(world, 'placeholder\n');
    fs.chmodSync(world, 0o666);

    const result = await auditPermissions(
      baseOptions({
        sensitiveFiles: [world],
        fsImpl: fixtureFs({ [world]: fakeStat(0o100666, { uid: 0, gid: 0 }) }),
      }),
    );
    expect(result.moduleId).toBe('permissions');
    expect(result.findings.some((item) => item.title === 'sudoers permissions are too broad')).toBe(true);
    expect(result.checks.map((check) => check.id)).toEqual(ALL_IDS);
    expect(result.meta.maxFiles).toBe(200);
  });
});
