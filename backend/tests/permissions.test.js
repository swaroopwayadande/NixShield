import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { auditPermissions } from '../src/scanners/permissions.js';

const tempDirs = [];

function makeDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nixshield-perm-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function baseOptions(overrides) {
  return {
    sensitivePaths: [],
    sensitiveFiles: [],
    suidPaths: [],
    sshHomes: [],
    passwdPath: path.join(os.tmpdir(), 'nixshield-missing-passwd'),
    groupPath: path.join(os.tmpdir(), 'nixshield-missing-group'),
    maxFiles: 100,
    timeoutMs: 5000,
    ...overrides,
  };
}

describe('file permission auditor', () => {
  it('flags world-writable sensitive files and does not follow symlinks', async () => {
    const dir = makeDir();
    const scanRoot = path.join(dir, 'etc');
    const outside = path.join(dir, 'outside');
    fs.mkdirSync(scanRoot);
    fs.mkdirSync(outside);
    const leaked = path.join(outside, 'secret');
    fs.writeFileSync(leaked, 'do-not-read');
    fs.chmodSync(leaked, 0o666);
    fs.symlinkSync(leaked, path.join(scanRoot, 'linked-secret'));
    const world = path.join(scanRoot, 'sudoers');
    fs.writeFileSync(world, 'placeholder\n');
    fs.chmodSync(world, 0o666);
    const result = await auditPermissions(baseOptions({ sensitivePaths: [scanRoot], sensitiveFiles: [world] }));
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain(leaked);
    expect(serialized).not.toContain('do-not-read');
    expect(result.findings.some((item) => item.affectedResource === world && item.severity === 'CRITICAL')).toBe(true);
    expect(result.findings.some((item) => item.title === 'sudoers permissions are too broad')).toBe(true);
  });

  it('reports broad shadow permissions and unexpected setuid binaries', async () => {
    const dir = makeDir();
    const shadow = path.join(dir, 'shadow');
    fs.writeFileSync(shadow, 'not-a-hash\n');
    fs.chmodSync(shadow, 0o644);
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, 'sudo'), '');
    fs.chmodSync(path.join(bin, 'sudo'), 0o4755);
    fs.writeFileSync(path.join(bin, 'evil-helper'), '');
    fs.chmodSync(path.join(bin, 'evil-helper'), 0o4755);
    const result = await auditPermissions(
      baseOptions({ sensitiveFiles: [shadow], suidPaths: [bin], sensitivePaths: [] }),
    );
    expect(result.findings.some((item) => item.title === 'Shadow file permissions are too broad' && item.severity === 'CRITICAL')).toBe(
      true,
    );
    expect(result.findings.some((item) => item.affectedResource.endsWith('/evil-helper') && item.title === 'Unexpected setuid binary')).toBe(
      true,
    );
    expect(result.findings.some((item) => item.title === 'Baseline setuid binaries are present')).toBe(true);
    expect(result.findings.some((item) => item.affectedResource.endsWith('/sudo') && item.severity === 'MEDIUM')).toBe(false);
  });

  it('flags a loose SSH private key and stops at the file limit', async () => {
    const dir = makeDir();
    const home = path.join(dir, 'alice');
    const sshDir = path.join(home, '.ssh');
    fs.mkdirSync(sshDir, { recursive: true });
    fs.chmodSync(sshDir, 0o755);
    const key = path.join(sshDir, 'id_ed25519');
    fs.writeFileSync(key, 'not-a-real-key\n');
    fs.chmodSync(key, 0o644);
    const passwdPath = path.join(dir, 'passwd');
    const groupPath = path.join(dir, 'group');
    fs.writeFileSync(passwdPath, `alice:x:1000:1000:Alice:${home}:/bin/bash\n`);
    fs.writeFileSync(groupPath, 'alice:x:1000:\n');
    const loose = await auditPermissions(
      baseOptions({ sshHomes: [dir], passwdPath, groupPath, sensitivePaths: [], sensitiveFiles: [] }),
    );
    expect(loose.findings.some((item) => item.affectedResource === key && item.severity === 'CRITICAL')).toBe(true);
    expect(loose.findings.some((item) => item.affectedResource === sshDir)).toBe(true);

    const many = path.join(dir, 'many');
    fs.mkdirSync(many);
    for (let index = 0; index < 4; index += 1) fs.writeFileSync(path.join(many, `file-${index}`), 'x');
    const limited = await auditPermissions(baseOptions({ sensitivePaths: [many], maxFiles: 2 }));
    expect(limited.limitations.some((item) => item.includes('file or time limit'))).toBe(true);
  });

  it('refuses excluded filesystem roots', async () => {
    const result = await auditPermissions(baseOptions({ sensitivePaths: ['/proc', '/sys'], suidPaths: ['/dev', '/run'] }));
    expect(result.limitations.some((item) => item.includes('/proc'))).toBe(true);
    expect(result.limitations.some((item) => item.includes('/dev'))).toBe(true);
    expect(result.findings).toHaveLength(0);
  });
});
