import { describe, expect, it } from 'vitest';
import { scoreChecks, summarizeChecks } from '../src/utils/checks.js';

function check(status, severity, id = `${status}-${severity}`) {
  return { id, module: 'TEST', status, severity, evidence: '' };
}

describe('check-result scoring and summaries', () => {
  it('never deducts for PASS and does not count it as a warning or failure', () => {
    const checks = [check('PASS', 'CRITICAL')];
    expect(scoreChecks(checks).score).toBe(100);
    expect(summarizeChecks(checks)).toMatchObject({
      total: 1,
      passed: 1,
      failed: 0,
      warnings: 0,
      errors: 0,
      skipped: 0,
      notApplicable: 0,
      severity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
    });
  });

  it('deducts a WARNING by its severity weight and counts it in summary.severity', () => {
    const checks = [check('WARNING', 'MEDIUM')];
    expect(scoreChecks(checks).score).toBe(95);
    expect(scoreChecks(checks).counts.MEDIUM).toBe(1);
    expect(summarizeChecks(checks)).toMatchObject({ warnings: 1 });
    expect(summarizeChecks(checks).severity.MEDIUM).toBe(1);
  });

  it('deducts a FAIL by its severity weight', () => {
    const checks = [check('FAIL', 'HIGH')];
    expect(scoreChecks(checks).score).toBe(90);
    expect(scoreChecks(checks).counts.HIGH).toBe(1);
    expect(summarizeChecks(checks)).toMatchObject({ failed: 1 });
    expect(summarizeChecks(checks).severity.HIGH).toBe(1);
  });

  it('does not deduct for ERROR and counts it in summary.errors', () => {
    const checks = [check('ERROR', 'CRITICAL'), check('ERROR', 'HIGH')];
    expect(scoreChecks(checks).score).toBe(100);
    expect(summarizeChecks(checks)).toMatchObject({ errors: 2, failed: 0, warnings: 0 });
    expect(summarizeChecks(checks).severity.CRITICAL).toBe(0);
  });

  it('does not deduct for SKIPPED and counts it in summary.skipped', () => {
    const checks = [check('SKIPPED', 'CRITICAL'), check('SKIPPED', 'LOW')];
    expect(scoreChecks(checks).score).toBe(100);
    expect(summarizeChecks(checks)).toMatchObject({ skipped: 2, failed: 0, warnings: 0 });
  });

  it('does not deduct for NOT_APPLICABLE and counts it in summary.notApplicable', () => {
    const checks = [check('NOT_APPLICABLE', 'HIGH')];
    expect(scoreChecks(checks).score).toBe(100);
    expect(summarizeChecks(checks)).toMatchObject({ notApplicable: 1, failed: 0, warnings: 0 });
  });

  it('INFO severity WARNING deducts zero points (documented edge case)', () => {
    // INFO has a weight of zero in scoreChecks, so even a WARNING at INFO
    // severity is visible in the summary but costs no points.
    const checks = [check('WARNING', 'INFO'), check('FAIL', 'INFO')];
    expect(scoreChecks(checks).score).toBe(100);
    expect(scoreChecks(checks).counts.INFO).toBe(2);
    expect(summarizeChecks(checks)).toMatchObject({ warnings: 1, failed: 1 });
    expect(summarizeChecks(checks).severity.INFO).toBe(2);
  });

  it('clamps the score at zero for several CRITICAL failures', () => {
    const checks = Array.from({ length: 7 }, (_, index) => check('FAIL', 'CRITICAL', `critical-${index}`));
    expect(scoreChecks(checks).score).toBe(0);
    expect(scoreChecks(checks).counts.CRITICAL).toBe(7);
    expect(summarizeChecks(checks)).toMatchObject({ failed: 7 });
  });
});
