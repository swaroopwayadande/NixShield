export const CHECK_STATUSES = [
  'PASS',
  'FAIL',
  'WARNING',
  'ERROR',
  'SKIPPED',
  'NOT_APPLICABLE',
];

export const CHECK_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

function emptySeverity() {
  return { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
}

export function summarizeChecks(checks = []) {
  const summary = {
    total: checks.length,
    passed: 0,
    failed: 0,
    warnings: 0,
    errors: 0,
    skipped: 0,
    notApplicable: 0,
    severity: emptySeverity(),
  };
  for (const check of checks) {
    if (check.status === 'PASS') summary.passed += 1;
    else if (check.status === 'FAIL') summary.failed += 1;
    else if (check.status === 'WARNING') summary.warnings += 1;
    else if (check.status === 'ERROR') summary.errors += 1;
    else if (check.status === 'SKIPPED') summary.skipped += 1;
    else if (check.status === 'NOT_APPLICABLE') summary.notApplicable += 1;
    if (check.status === 'FAIL' || check.status === 'WARNING') {
      summary.severity[check.severity] = (summary.severity[check.severity] || 0) + 1;
    }
  }
  return summary;
}

export function scoreChecks(checks = []) {
  const weights = { CRITICAL: 20, HIGH: 10, MEDIUM: 5, LOW: 2, INFO: 0 };
  let score = 100;
  const counts = emptySeverity();
  for (const check of checks) {
    if (check.status !== 'FAIL' && check.status !== 'WARNING') continue;
    score -= weights[check.severity] ?? 0;
    counts[check.severity] = (counts[check.severity] || 0) + 1;
  }
  return { score: Math.max(0, Math.min(100, score)), counts, weights };
}
