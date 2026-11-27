import path from 'node:path';

const EXCLUDED_PREFIXES = ['/proc', '/sys', '/dev', '/run'];

export function assertSafeAbsolutePath(input) {
  if (typeof input !== 'string' || input.length === 0 || input.includes('\0')) {
    throw new Error('Invalid path.');
  }
  if (!input.startsWith('/')) {
    throw new Error('Path must be absolute.');
  }
  const normalized = path.normalize(input);
  if (!normalized.startsWith('/') || normalized.split('/').includes('..')) {
    throw new Error('Path traversal is not allowed.');
  }
  return normalized;
}

export function isExcludedPath(candidate) {
  const normalized = path.normalize(candidate);
  return EXCLUDED_PREFIXES.some(
    (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`),
  );
}

export function isInsideRoot(root, candidate) {
  const parent = path.resolve(root);
  const child = path.resolve(candidate);
  const relative = path.relative(parent, child);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

export function formatMode(mode) {
  return (mode & 0o7777).toString(8).padStart(4, '0');
}

export { EXCLUDED_PREFIXES };
