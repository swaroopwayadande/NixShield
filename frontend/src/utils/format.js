export function formatTime(value) {
  if (!value) return 'No audit yet';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

export function formatNumber(value) {
  return typeof value === 'number' ? value.toLocaleString() : '—';
}

export function shortId(value) {
  return value ? String(value).slice(0, 8) : '—';
}
