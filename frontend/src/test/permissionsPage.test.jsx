import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { PermissionsPage } from '../pages/PermissionsPage';
import { getPermissionsAudit } from '../services/api';

vi.mock('../services/api', () => ({
  getPermissionsAudit: vi.fn(),
  runPermissionsAudit: vi.fn(),
  updateFindingStatus: vi.fn(),
}));

describe('File permissions page', () => {
  it('renders check evidence without claiming every SUID is a vulnerability', async () => {
    getPermissionsAudit.mockResolvedValue({
      module: { id: 'permissions', name: 'File Permissions', description: 'Reviews file modes.' },
      system: { hostname: 'parrot', distribution: 'Parrot Security' },
      scan: { id: 'scan-perms', completedAt: '2026-11-27T11:00:00.000Z', findings: [] },
      checks: [
        {
          id: 'check-perms-1',
          checkId: 'PERM-005',
          title: 'SUID and SGID baseline',
          status: 'PASS',
          severity: 'INFO',
          description: 'Baseline binaries match the distribution set.',
          evidence: 'baseline: passwd, sudo, su',
          impact: 'Known administrative tools remain privileged.',
          remediation: 'Keep them root-owned and packaged.',
        },
      ],
      summary: { total: 1, passed: 1, failed: 0, warnings: 0, errors: 0, skipped: 0, notApplicable: 0 },
    });

    render(<PermissionsPage />);

    expect(await screen.findByRole('heading', { name: 'File Permissions' })).toBeTruthy();
    expect((await screen.findAllByText('SUID and SGID baseline')).length).toBeGreaterThan(0);
    expect(screen.getByText('baseline: passwd, sudo, su')).toBeTruthy();
  });
});
