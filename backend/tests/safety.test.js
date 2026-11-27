import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { createRunner } from '../src/utils/command.js';
import { loadConfig } from '../src/config/index.js';
import { assertSafeAbsolutePath } from '../src/utils/paths.js';
import { requireLocalhost } from '../src/middleware/localhost.js';

const sourceRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src');

function readTree(dir) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) files.push(...readTree(full));
    else if (entry.name.endsWith('.js')) files.push(full);
  }
  return files;
}

describe('read-only safety boundaries', () => {
  it('does not build shell commands or mutating filesystem calls into the scanners', () => {
    const scannerDir = path.join(sourceRoot, 'scanners');
    const text = readTree(scannerDir).map((file) => fs.readFileSync(file, 'utf8')).join('\n');
    expect(text).not.toMatch(/child_process/);
    expect(text).not.toMatch(/shell:\s*true/);
    expect(text).not.toMatch(/\b(unlink|rmSync|chmod|writeFile|appendFile|rename|copyFile)\b/);
    const runner = fs.readFileSync(path.join(sourceRoot, 'utils', 'command.js'), 'utf8');
    expect(runner).toMatch(/shell:\s*false/);
  });

  it('rejects unapproved commands and unsafe paths', async () => {
    const run = createRunner({
      resolve: (name) => {
        if (name === 'sshd') return '/usr/sbin/sshd';
        throw new Error(`Command is not allowed: ${name}`);
      },
      execFileImpl: () => {
        throw new Error('execFile should not be called');
      },
    });
    await expect(run('sshd', ['-T; id'])).rejects.toThrow(/Invalid command arguments/);
    expect(() => run('rm', ['-rf'])).toThrow(/not allowed/);
    expect(() => assertSafeAbsolutePath('../etc/shadow')).toThrow(/absolute/);
    expect(() => assertSafeAbsolutePath('/etc/ssh/../../etc/shadow')).not.toThrow();
    expect(assertSafeAbsolutePath('/etc/ssh/../../etc/shadow')).toBe('/etc/shadow');
    expect(() =>
      loadConfig({
        HOST: '0.0.0.0',
        PORT: '4780',
      }),
    ).toThrow(/loopback/);
    expect(() => loadConfig({ PORT: '4780', FILE_SCAN_SENSITIVE: '/proc' })).toThrow(/excluded/);
    expect(() => loadConfig({ PORT: '4780', FILE_SCAN_SUID: '/etc/../sys' })).toThrow(/excluded/);
  });

  it('refuses non-loopback API clients', () => {
    const res = {
      statusCode: 0,
      body: null,
      status(code) {
        this.statusCode = code;
        return this;
      },
      json(body) {
        this.body = body;
        return this;
      },
    };
    requireLocalhost({ socket: { remoteAddress: '203.0.113.8' } }, res, () => {
      throw new Error('next should not be called');
    });
    expect(res.statusCode).toBe(403);
    expect(res.body.error.code).toBe('LOCALHOST_ONLY');
  });
});
