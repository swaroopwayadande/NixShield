import { describe, expect, it } from 'vitest';
import { dedupeFindings, scoreFindings } from '../src/utils/scoring.js';
import { finalizeFindings, scrubSecrets } from '../src/utils/findings.js';
import { compareFindings } from '../src/services/scanService.js';

const finding = (overrides) => ({
  module: 'ssh',
  title: 'SSH password authentication is enabled',
  affectedResource: 'PasswordAuthentication',
  severity: 'MEDIUM',
  status: 'open',
  ...overrides,
});

describe('scoring', () => {
  it('starts at 100 and applies the documented weights once per duplicate', () => {
    expect(scoreFindings([])).toBe(100);
    expect(scoreFindings([finding({ severity: 'INFORMATIONAL' })])).toBe(100);
    expect(
      scoreFindings([
        finding({ severity: 'CRITICAL', title: 'a', affectedResource: '1' }),
        finding({ severity: 'HIGH', title: 'b', affectedResource: '2' }),
        finding({ severity: 'MEDIUM', title: 'c', affectedResource: '3' }),
        finding({ severity: 'LOW', title: 'd', affectedResource: '4' }),
      ]),
    ).toBe(63);
    const repeated = finding({ severity: 'HIGH' });
    expect(scoreFindings([repeated, { ...repeated }])).toBe(90);
    expect(dedupeFindings([repeated, { ...repeated }])).toHaveLength(1);
  });

  it('ignores resolved and false-positive findings and clamps at zero', () => {
    expect(scoreFindings([finding({ severity: 'CRITICAL', status: 'false_positive' })])).toBe(100);
    expect(scoreFindings([finding({ severity: 'HIGH', status: 'resolved' })])).toBe(100);
    expect(scoreFindings([finding({ severity: 'LOW', status: 'acknowledged' })])).toBe(98);
    const many = Array.from({ length: 8 }, (_, index) =>
      finding({ severity: 'CRITICAL', title: `c${index}`, affectedResource: String(index) }),
    );
    expect(scoreFindings(many)).toBe(0);
  });

  it('redacts password hashes from evidence', () => {
    const secret = '$6$HASHMARKER$abcdefghijklmnopqrstuvwxyz';
    const cleaned = finalizeFindings([
      finding({
        evidence: { note: `leaked ${secret}`, nested: { field: secret } },
        severity: 'CRITICAL',
      }),
    ]);
    expect(JSON.stringify(cleaned)).not.toContain('HASHMARKER');
    expect(JSON.stringify(scrubSecrets({ value: secret }))).toContain('[redacted]');
  });
});

describe('scan comparison', () => {
  it('separates new, persistent, and no-longer-detected findings', () => {
    const previous = [
      { ...finding({ fingerprint: 'a', title: 'kept' }), severity: 'HIGH' },
      { ...finding({ fingerprint: 'b', title: 'gone', affectedResource: 'old' }), severity: 'LOW' },
    ];
    const current = [
      { ...finding({ fingerprint: 'a', title: 'kept' }), severity: 'HIGH' },
      { ...finding({ fingerprint: 'c', title: 'fresh', affectedResource: 'new' }), severity: 'CRITICAL' },
    ];
    const comparison = compareFindings(current, previous, 'scan-1');
    expect(comparison.previousScanId).toBe('scan-1');
    expect(comparison.newCount).toBe(1);
    expect(comparison.persistentCount).toBe(1);
    expect(comparison.resolvedCount).toBe(1);
    expect(comparison.newFindings[0].title).toBe('fresh');
    expect(comparison.resolvedFindings[0].title).toBe('gone');
  });
});
