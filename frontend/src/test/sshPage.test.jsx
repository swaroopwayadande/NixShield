import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { SshPage } from '../pages/SshPage';
import { getSshAudit } from '../services/api';

vi.mock('../services/api', () => ({
  getSshAudit: vi.fn(),
  runSshAudit: vi.fn(),
  updateFindingStatus: vi.fn(),
}));

const check = {
  id: 'check-1',
  checkId: 'SSH-004',
  scanId: '22222222-2222-4222-8222-222222222222',
  module: 'ssh',
  title: 'PasswordAuthentication is enabled',
  severity: 'MEDIUM',
  status: 'FAIL',
  description: 'PasswordAuthentication is yes in the effective configuration.',
  evidence: 'PasswordAuthentication yes',
  impact: 'Every allowed account can be targeted by online password guessing.',
  remediation: 'Set PasswordAuthentication to no after confirming key-based access.',
  reference: 'https://man.openbsd.org/sshd_config',
};

const finding = {
  id: '11111111-1111-4111-8111-111111111111',
  scanId: '22222222-2222-4222-8222-222222222222',
  module: 'ssh',
  title: 'SSH password authentication is enabled',
  description: 'PasswordAuthentication is yes.',
  severity: 'MEDIUM',
  evidence: { keyword: 'passwordauthentication', value: 'yes' },
  affectedResource: 'PasswordAuthentication',
  risk: 'Online guessing is possible.',
  remediation: 'Prefer keys.',
  reference: 'https://man.openbsd.org/sshd_config',
  detectedAt: '2026-11-26T12:00:00.000Z',
  status: 'open',
};

describe('SSH dashboard', () => {
  it('renders real check results, evidence, and stored findings', async () => {
    getSshAudit.mockResolvedValue({
      module: {
        id: 'ssh',
        name: 'SSH Security',
        description: 'Reviews the effective OpenSSH configuration.',
      },
      system: { hostname: 'parrot', distribution: 'Parrot Security' },
      scan: {
        id: finding.scanId,
        startedAt: '2026-11-26T12:00:00.000Z',
        completedAt: '2026-11-26T12:00:02.000Z',
        status: 'completed',
        score: 90,
        findings: [finding],
        comparison: null,
      },
      checks: [check],
      summary: {
        total: 1,
        passed: 0,
        failed: 1,
        warnings: 0,
        errors: 0,
        skipped: 0,
        notApplicable: 0,
      },
    });

    render(<SshPage />);

    expect(await screen.findByRole('heading', { name: 'SSH Security' })).toBeTruthy();
    expect((await screen.findAllByText('PasswordAuthentication is enabled')).length).toBeGreaterThan(0);
    expect(screen.getAllByText('Fail').length).toBeGreaterThan(0);
    expect(screen.getByText('PasswordAuthentication yes')).toBeTruthy();
    expect(screen.getByText(/Every allowed account can be targeted/)).toBeTruthy();
    expect(screen.getByText(/Set PasswordAuthentication to no/)).toBeTruthy();
    expect(screen.getAllByText('SSH password authentication is enabled').length).toBeGreaterThan(0);
  });
});
