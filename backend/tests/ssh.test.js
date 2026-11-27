import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { auditSsh, loadSshdFiles, parseSshdTestOutput } from '../src/scanners/ssh.js';

const tempDirs = [];

function makeDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nixshield-ssh-'));
  tempDirs.push(dir);
  return dir;
}

const io = {
  readFile: fs.promises.readFile,
  readdir: fs.promises.readdir,
  lstat: fs.promises.lstat,
};

afterEach(() => {
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function runner(sshdStdout, service = 'active') {
  return async (name) => {
    if (name === 'sshd') return { availability: 'ok', stdout: sshdStdout, stderr: '', code: 0 };
    if (name === 'systemctl') return { availability: 'ok', stdout: `${service}\n`, stderr: '', code: 0 };
    return { availability: 'missing', stdout: '', stderr: '', code: null };
  };
}

describe('SSH auditor', () => {
  it('gives Include files precedence over later duplicate keywords', async () => {
    const dir = makeDir();
    fs.mkdirSync(path.join(dir, 'sshd_config.d'));
    fs.writeFileSync(path.join(dir, 'sshd_config.d', '00-local.conf'), 'PermitRootLogin no\nMaxAuthTries 4\n');
    fs.writeFileSync(
      path.join(dir, 'sshd_config'),
      'Include sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication yes\n',
    );
    const loaded = await loadSshdFiles(path.join(dir, 'sshd_config'), io);
    expect(loaded.values.permitrootlogin.value).toBe('no');
    expect(loaded.values.permitrootlogin.source).toContain('00-local.conf');
    expect(loaded.files).toHaveLength(2);
  });

  it('uses sshd -T as the effective configuration', async () => {
    const dir = makeDir();
    const configPath = path.join(dir, 'sshd_config');
    fs.writeFileSync(configPath, 'PermitRootLogin no\nPasswordAuthentication no\nPubkeyAuthentication yes\n');
    const result = await auditSsh({
      configPath,
      resolveBinary: () => '/usr/sbin/sshd',
      run: runner(
        [
          'permitrootlogin yes',
          'passwordauthentication yes',
          'permitemptypasswords yes',
          'pubkeyauthentication no',
          'maxauthtries 20',
          'kbdinteractiveauthentication no',
        ].join('\n'),
      ),
    });
    const titles = result.findings.map((item) => item.title);
    expect(titles).toContain('Root login with password authentication is enabled');
    expect(titles).toContain('SSH permits empty passwords');
    expect(titles).toContain('SSH public-key authentication is disabled');
    expect(titles).toContain('MaxAuthTries allows a long password-guessing sequence');
    expect(parseSshdTestOutput('permitrootlogin no\n')).toEqual({ permitrootlogin: 'no' });
    expect(result.findings.every((item) => item.evidence)).toBe(true);
  });

  it('reports a missing OpenSSH installation without inventing settings', async () => {
    const result = await auditSsh({
      configPath: path.join(makeDir(), 'missing.conf'),
      resolveBinary: () => null,
      run: async () => ({ availability: 'missing', stdout: '', stderr: '', code: null }),
    });
    expect(result.status).toBe('unavailable');
    expect(result.findings[0].title).toBe('OpenSSH server is not installed');
    expect(result.findings[0].severity).toBe('INFORMATIONAL');
  });

  it('rejects includes outside the configuration directory and flags a world-writable file', async () => {
    const dir = makeDir();
    const configPath = path.join(dir, 'sshd_config');
    fs.writeFileSync(configPath, 'Include /etc/hostname\nPermitEmptyPasswords yes\n');
    fs.chmodSync(configPath, 0o666);
    const result = await auditSsh({
      configPath,
      resolveBinary: (name) => (name === 'systemctl' ? null : null),
      run: async (name) =>
        name === 'sshd'
          ? { availability: 'missing', stdout: '', stderr: 'sshd is not installed', code: null }
          : { availability: 'missing', stdout: '', stderr: '', code: null },
    });
    expect(result.limitations.some((item) => item.includes('outside'))).toBe(true);
    expect(result.findings.some((item) => item.title === 'SSH configuration file is world-writable')).toBe(true);
    expect(result.findings.some((item) => item.title === 'SSH permits empty passwords')).toBe(true);
  });

  it('records Match blocks as a limitation instead of treating them as the global policy', async () => {
    const dir = makeDir();
    const configPath = path.join(dir, 'sshd_config');
    fs.writeFileSync(configPath, 'PasswordAuthentication no\nMatch User root\nPasswordAuthentication yes\n');
    const result = await auditSsh({
      configPath,
      resolveBinary: () => null,
      run: async () => ({ availability: 'missing', stdout: '', stderr: '', code: null }),
    });
    expect(result.limitations.some((item) => item.includes('Match blocks'))).toBe(true);
    expect(result.findings.some((item) => item.title === 'SSH password authentication is enabled')).toBe(false);
  });
});
