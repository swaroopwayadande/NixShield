import { createHash, randomUUID } from 'node:crypto';
import { dedupeFindings } from './scoring.js';

const HASH_RE = /\$(?:1|2a|2b|2y|5|6|y)\$\S+/g;

export function scrubSecrets(value) {
  if (typeof value === 'string') return value.replace(HASH_RE, '[redacted]');
  if (Array.isArray(value)) return value.map(scrubSecrets);
  if (value && typeof value === 'object') {
    const output = {};
    for (const [key, item] of Object.entries(value)) output[key] = scrubSecrets(item);
    return output;
  }
  return value;
}

export function fingerprintFor(finding) {
  return createHash('sha256')
    .update(`${finding.module}|${finding.title}|${finding.affectedResource || ''}`)
    .digest('hex')
    .slice(0, 32);
}

export function finalizeFindings(rawFindings, detectedAt = new Date().toISOString()) {
  const prepared = rawFindings.map((raw) => {
    const evidence = scrubSecrets(raw.evidence ?? {});
    const finding = {
      ...raw,
      evidence,
      detectedAt: raw.detectedAt || detectedAt,
      status: raw.status || 'open',
    };
    finding.fingerprint = fingerprintFor(finding);
    finding.id = raw.id || randomUUID();
    return finding;
  });
  return dedupeFindings(prepared);
}

export function summarizeFinding(finding) {
  return {
    fingerprint: finding.fingerprint,
    module: finding.module,
    title: finding.title,
    severity: finding.severity,
    affectedResource: finding.affectedResource,
    status: finding.status,
  };
}
