import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function start(args) {
  const child = spawn('npm', args, {
    cwd: root,
    stdio: 'inherit',
    shell: false,
    env: process.env,
  });
  child.on('exit', (code) => {
    if (code && code !== 0) {
      shutdown(code);
    }
  });
  return child;
}

const children = [
  start(['run', 'dev', '-w', 'backend']),
  start(['run', 'dev', '-w', 'frontend']),
];

function shutdown(code = 0) {
  for (const child of children) {
    if (!child.killed) child.kill('SIGTERM');
  }
  process.exit(code);
}

process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));
