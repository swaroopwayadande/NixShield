export function isLoopbackAddress(address) {
  if (typeof address !== 'string' || address.length === 0) return false;
  const normalized = address.replace(/^::ffff:/i, '');
  return normalized === '127.0.0.1' || normalized === '::1';
}
