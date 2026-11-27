import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_AUDIT_MODULES, MODULE_IDS } from '../constants.js';
import { assertSafeAbsolutePath, isExcludedPath } from '../utils/paths.js';

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

function loadEnvFile(file) {
  if (!fs.existsSync(file)) return;
  const text = fs.readFileSync(file, 'utf8');
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const index = line.indexOf('=');
    if (index === -1) continue;
    const key = line.slice(0, index).trim();
    let value = line.slice(index + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (process.env[key] === undefined) process.env[key] = value;
  }
}

function splitPaths(value, fallback) {
  const source = value && value.trim() ? value : fallback;
  return source
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

function integerEnv(value, fallback, min, max, label) {
  const number = Number(value === undefined || value === '' ? fallback : value);
  if (!Number.isInteger(number) || number < min || number > max) {
    throw new Error(`${label} must be an integer between ${min} and ${max}.`);
  }
  return number;
}

function absolutePaths(value, fallback, label) {
  return splitPaths(value, fallback).map((item) => {
    const normalized = assertSafeAbsolutePath(item);
    if (isExcludedPath(normalized)) {
      throw new Error(`${label} cannot include excluded path ${normalized}.`);
    }
    return normalized;
  });
}

function auditModules(value) {
  const ids = splitPaths(value, DEFAULT_AUDIT_MODULES.join(','));
  const unknown = ids.filter((id) => !MODULE_IDS.includes(id));
  if (unknown.length > 0) {
    throw new Error(`AUDIT_MODULES contains unknown module ids: ${unknown.join(', ')}`);
  }
  return [...new Set(ids)];
}

export function loadConfig(env = process.env) {
  if (env === process.env) loadEnvFile(path.join(projectRoot, '.env'));

  const host = env.HOST || '127.0.0.1';
  if (!['127.0.0.1', 'localhost', '::1'].includes(host)) {
    throw new Error('Refusing to bind outside the loopback interface. Use 127.0.0.1.');
  }

  const port = integerEnv(env.PORT, 4780, 1, 65535, 'PORT');

  return {
    projectRoot,
    host,
    port,
    env: env.NODE_ENV || 'development',
    dbPath: env.DB_PATH || path.join(projectRoot, 'data', 'nixshield.sqlite'),
    reportsDir: env.REPORTS_DIR || path.join(projectRoot, 'reports'),
    corsOrigin: env.CORS_ORIGIN || 'http://127.0.0.1:5173',
    auditModules: auditModules(env.AUDIT_MODULES),
    rateLimitMax: integerEnv(env.RATE_LIMIT_MAX, 180, 1, 10000, 'RATE_LIMIT_MAX'),
    maxScanFiles: integerEnv(env.MAX_SCAN_FILES, 5000, 1, 100000, 'MAX_SCAN_FILES'),
    scanTimeoutMs: integerEnv(env.SCAN_TIMEOUT_MS, 20000, 1000, 120000, 'SCAN_TIMEOUT_MS'),
    commandTimeoutMs: integerEnv(env.COMMAND_TIMEOUT_MS, 8000, 500, 60000, 'COMMAND_TIMEOUT_MS'),
    sensitivePaths: absolutePaths(
      env.FILE_SCAN_SENSITIVE,
      '/etc/ssh,/etc/sudoers.d',
      'FILE_SCAN_SENSITIVE',
    ),
    suidPaths: absolutePaths(
      env.FILE_SCAN_SUID,
      '/bin,/sbin,/usr/bin,/usr/sbin,/usr/local/bin,/usr/local/sbin',
      'FILE_SCAN_SUID',
    ),
    sshHomes: absolutePaths(env.FILE_SCAN_SSH_HOMES, '/root,/home', 'FILE_SCAN_SSH_HOMES'),
  };
}

export { projectRoot };
