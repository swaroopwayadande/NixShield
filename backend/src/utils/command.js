import fs from 'node:fs';
import { execFile } from 'node:child_process';

const ALLOWED = new Map([
  ['sshd', ['/usr/sbin/sshd', '/usr/bin/sshd']],
  ['systemctl', ['/bin/systemctl', '/usr/bin/systemctl']],
  ['ufw', ['/usr/sbin/ufw', '/sbin/ufw']],
  ['nft', ['/usr/sbin/nft', '/usr/bin/nft', '/sbin/nft']],
  ['iptables', ['/usr/sbin/iptables', '/sbin/iptables']],
  ['ip6tables', ['/usr/sbin/ip6tables', '/sbin/ip6tables']],
  ['ss', ['/usr/bin/ss', '/bin/ss', '/usr/sbin/ss', '/sbin/ss']],
  ['dpkg-query', ['/usr/bin/dpkg-query', '/bin/dpkg-query']],
  ['findmnt', ['/usr/bin/findmnt', '/bin/findmnt', '/usr/sbin/findmnt', '/sbin/findmnt']],
]);

const ARG_PATTERN = /^[\w./:=@,-]+$/;

export function resolveBinary(name) {
  const candidates = ALLOWED.get(name);
  if (!candidates) throw new Error(`Command is not allowed: ${name}`);
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

export function createRunner({
  execFileImpl = execFile,
  timeoutMs = 8000,
  maxBuffer = 512 * 1024,
  resolve = resolveBinary,
} = {}) {
  return function run(name, args) {
    if (!Array.isArray(args) || args.some((arg) => typeof arg !== 'string' || !ARG_PATTERN.test(arg))) {
      return Promise.reject(new Error('Invalid command arguments.'));
    }
    const binary = resolve(name);
    if (!binary) {
      return Promise.resolve({
        availability: 'missing',
        stdout: '',
        stderr: `${name} is not installed`,
        code: null,
      });
    }

    return new Promise((resolveRun) => {
      execFileImpl(
        binary,
        args,
        { timeout: timeoutMs, maxBuffer, shell: false, windowsHide: true },
        (error, stdout, stderr) => {
          const textOut = String(stdout || '').slice(0, maxBuffer);
          const textErr = String(stderr || '').slice(0, 8192);
          const permission = /permission denied|need to be root|superuser|operation not permitted/i.test(
            `${textErr} ${error?.message || ''}`,
          );
          if (error && (error.code === 'EACCES' || error.code === 'EPERM' || permission)) {
            resolveRun({
              availability: 'permission_denied',
              stdout: textOut,
              stderr: textErr,
              code: typeof error.code === 'number' ? error.code : 1,
            });
            return;
          }
          if (error && (error.killed || error.signal === 'SIGTERM')) {
            resolveRun({ availability: 'timeout', stdout: textOut, stderr: textErr, code: null });
            return;
          }
          if (error && /maxbuffer/i.test(String(error.message || ''))) {
            resolveRun({ availability: 'truncated', stdout: textOut, stderr: textErr, code: null });
            return;
          }
          resolveRun({
            availability: 'ok',
            stdout: textOut,
            stderr: textErr,
            code: error ? (typeof error.code === 'number' ? error.code : 1) : 0,
          });
        },
      );
    });
  };
}
