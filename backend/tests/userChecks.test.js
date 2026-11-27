import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { auditUsers } from '../src/scanners/users.js';
import { parseShadowDetails } from '../src/utils/accounts.js';

const tempDirs = [];

function makeDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nixshield-user-checks-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

const CLEAN_PASSWD = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
alice:x:1000:1000:Alice:/home/alice:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
`;

const CLEAN_GROUP = `root:x:0:
sudo:x:27:alice
wheel:x:10:
admin:x:119:
`;

function byId(checks, id) {
  return checks.find((check) => check.id === id);
}

function fixture(overrides = {}) {
  const dir = makeDir();
  const files = {
    passwdPath: path.join(dir, 'passwd'),
    groupPath: path.join(dir, 'group'),
    shadowPath: path.join(dir, 'shadow'),
    sudoersPath: path.join(dir, 'sudoers'),
    sudoersDir: path.join(dir, 'sudoers.d'),
    ...overrides.paths,
  };
  fs.writeFileSync(files.passwdPath, overrides.passwd ?? CLEAN_PASSWD);
  fs.writeFileSync(files.groupPath, overrides.group ?? CLEAN_GROUP);
  fs.writeFileSync(
    files.shadowPath,
    overrides.shadow ?? 'root:!:19000:0:90:7:::\ndaemon:!:19000:0:90:7:::\nalice:!:19000:0:90:7:::\n',
  );
  fs.writeFileSync(files.sudoersPath, overrides.sudoers ?? 'Defaults !visiblepw\n');
  return { dir, files };
}

async function audit(overrides = {}) {
  const { files } = fixture(overrides);
  return auditUsers({ ...files, ...(overrides.options || {}) });
}

describe('user check-result engine', () => {
  it('emits all 12 stable IDs with complete, sensible results for a clean configuration', async () => {
    const result = await audit();
    expect(result.checks.map((check) => check.id)).toEqual([
      'USR-001',
      'USR-002',
      'USR-003',
      'USR-004',
      'USR-005',
      'USR-006',
      'USR-007',
      'USR-008',
      'USR-009',
      'USR-010',
      'USR-011',
      'USR-012',
    ]);
    for (const check of result.checks) {
      expect(check.module).toBe('USERS');
      expect(check.reference).toMatch(/^https:\/\/man7\.org/);
      expect(check.title).toBeTruthy();
      expect(check.description).toBeTruthy();
      expect(check.evidence).toBeTypeOf('string');
      expect(check.evidence.length).toBeGreaterThan(0);
      expect(check.impact).toBeTruthy();
      expect(check.remediation).toBeTruthy();
      expect(['PASS', 'FAIL', 'WARNING', 'ERROR', 'SKIPPED', 'NOT_APPLICABLE']).toContain(check.status);
    }
    expect(result.checks.filter((check) => check.status === 'FAIL')).toHaveLength(0);
    expect(byId(result.checks, 'USR-001')).toMatchObject({ status: 'PASS', severity: 'INFO' });
    expect(byId(result.checks, 'USR-004').evidence).toContain('alice');
    expect(byId(result.checks, 'USR-009')).toMatchObject({ status: 'PASS' });
    expect(byId(result.checks, 'USR-011')).toMatchObject({ status: 'PASS' });
    expect(result.moduleId).toBe('users');
    expect(result.meta).toBeTruthy();
  });

  it('fails UID 0 duplication and duplicate UIDs', async () => {
    const result = await audit({
      passwd: `root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0:alternate:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n`,
      shadow: 'root:!:19000:0:90:7:::\ntoor:!:19000:0:90:7:::\nalice:!:19000:0:90:7:::\n',
    });
    expect(byId(result.checks, 'USR-002')).toMatchObject({ status: 'FAIL', severity: 'HIGH' });
    expect(byId(result.checks, 'USR-002').evidence).toContain('toor');
    expect(byId(result.checks, 'USR-003')).toMatchObject({ status: 'FAIL', severity: 'HIGH' });
  });

  it('reports the sudo inventory and warns on NOPASSWD ALL rules', async () => {
    const result = await audit({
      sudoers: `%sudo ALL=(ALL) NOPASSWD: ALL\nalice ALL=(root) NOPASSWD: /usr/bin/systemctl restart nixshield\n`,
    });
    expect(byId(result.checks, 'USR-004')).toMatchObject({ status: 'PASS', severity: 'INFO' });
    expect(byId(result.checks, 'USR-004').evidence).toContain('sudo: alice');
    const nopasswd = byId(result.checks, 'USR-010');
    expect(nopasswd).toMatchObject({ status: 'WARNING', severity: 'HIGH' });
    expect(nopasswd.evidence).toContain('NOPASSWD');
    expect(nopasswd.evidence).toMatch(/broad|specific/);
    expect(nopasswd.status).not.toBe('FAIL');
  });

  it('fails when a system account belongs to an administrative group', async () => {
    const result = await audit({
      passwd: CLEAN_PASSWD.replace('daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin', 'backup:x:34:34:backup:/var/backups:/usr/sbin/nologin'),
      group: 'sudo:x:27:backup\nalice-group:x:1000:alice\n',
    });
    expect(byId(result.checks, 'USR-005')).toMatchObject({ status: 'FAIL', severity: 'HIGH' });
    expect(byId(result.checks, 'USR-005').evidence).toContain('backup');
  });

  it('warns about interactive shells on system accounts', async () => {
    const result = await audit({
      passwd: CLEAN_PASSWD.replace('daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin', 'backup:x:34:34:backup:/var/backups:/bin/bash'),
    });
    expect(byId(result.checks, 'USR-006')).toMatchObject({ status: 'WARNING', severity: 'MEDIUM' });
    expect(byId(result.checks, 'USR-006').evidence).toContain('/bin/bash');
  });

  it('fails empty shadow passwords and hashes in passwd without leaking secret material', async () => {
    const marker = '$6$HASHMARKER$abcdefghijklmnopqrstuvwxyz0123456789';
    const result = await audit({
      passwd: `root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nghost:${marker}:1001:1001::/home/ghost:/bin/bash\n`,
      shadow: 'root:!:19000:0:90:7:::\nalice::19000:0:90:7:::\nghost:!:19000:0:90:7:::\n',
    });
    expect(byId(result.checks, 'USR-007')).toMatchObject({ status: 'FAIL', severity: 'CRITICAL' });
    expect(byId(result.checks, 'USR-007').evidence).toContain('alice');
    expect(byId(result.checks, 'USR-008')).toMatchObject({ status: 'FAIL', severity: 'CRITICAL' });
    expect(byId(result.checks, 'USR-008').evidence).toContain('ghost');
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain(marker);
    expect(serialized).not.toContain('HASHMARKER');
    expect(serialized).not.toContain('abcdefghijklmnopqrstuvwxyz0123456789');
  });

  it('reports unreadable sudoers as ERROR, never PASS', async () => {
    const result = await audit({
      options: {
        readFile: (file, encoding) => {
          if (String(file).endsWith('sudoers')) {
            const error = new Error('permission denied');
            error.code = 'EACCES';
            throw error;
          }
          return fs.promises.readFile(file, encoding);
        },
      },
    });
    expect(byId(result.checks, 'USR-009')).toMatchObject({ status: 'ERROR' });
    expect(byId(result.checks, 'USR-010')).toMatchObject({ status: 'ERROR' });
    expect(byId(result.checks, 'USR-010').status).not.toBe('PASS');
    expect(result.meta.sudoers.availability).toBe('unreadable');
  });

  it('checks shadow aging policy for interactive accounts', async () => {
    const bounded = await audit();
    expect(byId(bounded.checks, 'USR-011')).toMatchObject({ status: 'PASS', severity: 'INFO' });

    const unbounded = await audit({
      shadow: 'root:!:19000:0:90:7:::\nalice:!:19000:0:99999:7:::\n',
    });
    expect(byId(unbounded.checks, 'USR-011')).toMatchObject({ status: 'WARNING', severity: 'INFO' });
    expect(byId(unbounded.checks, 'USR-011').evidence).toContain('maxDays=99999');

    const missingLastChange = await audit({
      shadow: 'root:!:19000:0:90:7:::\nalice:!::0:90:7:::\n',
    });
    expect(byId(missingLastChange.checks, 'USR-011')).toMatchObject({ status: 'WARNING' });
  });

  it('reports ERROR checks when account databases cannot be read', async () => {
    const dir = makeDir();
    const result = await auditUsers({
      passwdPath: path.join(dir, 'missing-passwd'),
      groupPath: path.join(dir, 'missing-group'),
    });
    expect(result.checks).toHaveLength(12);
    for (const id of ['USR-001', 'USR-002', 'USR-003', 'USR-004', 'USR-007']) {
      expect(byId(result.checks, id)).toMatchObject({ status: 'ERROR' });
    }
    expect(result.checks.some((check) => check.id === 'USR-001' && check.status === 'PASS')).toBe(false);
    expect(result.meta.passwdAccess).toBe('missing');
  });

  it('skips symlinked sudoers drop-ins and caps NOPASSWD evidence at 20 entries', async () => {
    const { files, dir } = fixture({
      sudoers: Array.from({ length: 25 }, (_, index) => `alice ALL=(ALL) NOPASSWD: /usr/bin/tool-${index}`).join('\n'),
    });
    fs.mkdirSync(files.sudoersDir);
    const secretFile = path.join(dir, 'symlink-target');
    fs.writeFileSync(secretFile, 'alice ALL=(ALL) NOPASSWD: /usr/bin/symlink-only\n');
    fs.symlinkSync(secretFile, path.join(files.sudoersDir, '00-link'));
    fs.writeFileSync(path.join(files.sudoersDir, '10-dropin'), 'alice ALL=(ALL) NOPASSWD: /usr/bin/dropin\n');

    const result = await auditUsers(files);
    const evidence = byId(result.checks, 'USR-010').evidence;
    expect(evidence.split('; ').length).toBeLessThanOrEqual(20);
    expect(evidence).not.toContain('symlink-only');
    expect(result.limitations.some((item) => /symbolic link/.test(item))).toBe(true);
    expect(result.meta.sudoers.files).not.toContain(path.join(files.sudoersDir, '00-link'));
  });

  it('parses shadow aging details without returning the password hash', () => {
    const marker = '$6$HASHMARKER$abcdefghijklmnopqrstuvwxyz0123456789';
    const details = parseShadowDetails(`alice:${marker}:19000:0:90:7:14:20000:\nbreak:!:19000:0:99999:7:::\n`);
    expect(Array.isArray(details)).toBe(true);
    expect(details).toHaveLength(2);
    expect(details[0]).toEqual({
      name: 'alice',
      passwordState: 'set',
      lastChange: 19000,
      minDays: 0,
      maxDays: 90,
      warnDays: 7,
      inactiveDays: 14,
      expireDays: 20000,
    });
    expect(details.entries).toBe(details);
    expect(details.invalid).toEqual([]);
    expect(JSON.stringify(details)).not.toContain(marker);
    expect(JSON.stringify(details)).not.toContain('HASHMARKER');
  });
});
