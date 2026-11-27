export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'];

export const SEVERITY_WEIGHTS = {
  CRITICAL: 20,
  HIGH: 10,
  MEDIUM: 5,
  LOW: 2,
  INFORMATIONAL: 0,
};

export function findingKey(finding) {
  return finding.fingerprint || `${finding.module}|${finding.title}|${finding.affectedResource || ''}`;
}

export function dedupeFindings(findings) {
  const seen = new Set();
  const unique = [];
  for (const finding of findings) {
    const key = findingKey(finding);
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(finding);
  }
  return unique;
}

export function countsTowardScore(finding) {
  return finding.status !== 'resolved' && finding.status !== 'false_positive';
}

export function scoreFindings(findings) {
  let score = 100;
  for (const finding of dedupeFindings(findings)) {
    if (!countsTowardScore(finding)) continue;
    score -= SEVERITY_WEIGHTS[finding.severity] ?? 0;
  }
  if (score < 0) return 0;
  if (score > 100) return 100;
  return score;
}

export function countSeverities(findings) {
  const counts = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFORMATIONAL: 0,
  };
  for (const finding of dedupeFindings(findings)) {
    if (counts[finding.severity] !== undefined) counts[finding.severity] += 1;
  }
  return counts;
}
