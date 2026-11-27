import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { UsersPage } from '../pages/UsersPage';
import { getUsersAudit } from '../services/api';

vi.mock('../services/api', () => ({
  getUsersAudit: vi.fn(),
  runUsersAudit: vi.fn(),
  updateFindingStatus: vi.fn(),
}));

describe('Users and privilege page', () => {
  it('renders real check results and stored findings', async () => {
    getUsersAudit.mockResolvedValue({
      module: { id: 'users', name: 'User & Privilege', description: 'Reviews local accounts.' },
      system: { hostname: 'parrot', distribution: 'Parrot Security' },
      scan: {
        id: 'scan-users',
        completedAt: '2026-11-27T11:00:00.000Z',
        findings: [
          {
            id: 'f-users-1',
            title: 'Unexpected account has UID 0',
            description: 'toor has UID 0.',
            severity: 'HIGH',
            risk: 'The account has root privileges.',
            remediation: 'Confirm or remove the account.',
            affectedResource: 'toor',
            status: 'open',
          },
        ],
      },
      checks: [
        {
          id: 'check-users-1',
          checkId: 'USR-002',
          title: 'UID 0 accounts',
          status: 'FAIL',
          severity: 'HIGH',
          description: 'Two accounts share UID 0.',
          evidence: 'uid: 0 accounts: root, toor',
          impact: 'Both accounts run as root.',
          remediation: 'Keep a single root account.',
        },
      ],
      summary: { total: 1, passed: 0, failed: 1, warnings: 0, errors: 0, skipped: 0, notApplicable: 0 },
    });

    render(<UsersPage />);

    expect(await screen.findByRole('heading', { name: 'Users & Privilege' })).toBeTruthy();
    expect((await screen.findAllByText('UID 0 accounts')).length).toBeGreaterThan(0);
    expect(screen.getByText('uid: 0 accounts: root, toor')).toBeTruthy();
    expect(screen.getAllByText('Unexpected account has UID 0').length).toBeGreaterThan(0);
  });
});
