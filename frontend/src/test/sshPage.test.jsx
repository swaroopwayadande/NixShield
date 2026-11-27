import { render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { SshPage } from '../pages/SshPage';
import { loadSshDashboard } from '../services/api';

vi.mock('../services/api', () => ({
  loadSshDashboard: vi.fn(),
  runScan: vi.fn(),
  updateFindingStatus: vi.fn(),
}));

const finding = {
  id: '11111111-1111-4111-8111-111111111111',
  scanId: '22222222-2222-4222-8222-222222222222',
  module: 'ssh',
  title: 'PermitRootLogin allows password authentication',
  description: 'Root may authenticate with a password.',
  severity: 'HIGH',
  evidence: { keyword: 'permitrootlogin', value: 'yes', source: 'sshd -T' },
  affectedResource: 'PermitRootLogin',
  risk: 'A guessed root password grants a privileged shell.',
  remediation: 'Set PermitRootLogin to no or prohibit-password.',
  reference: 'https://man.openbsd.org/sshd_config',
  detectedAt: '2026-11-26T12:00:00.000Z',
  status: 'open',
};

describe('SSH dashboard', () => {
  it('renders live SSH evidence and the inspected controls', async () => {
    loadSshDashboard.mockResolvedValue({
      system: {
        distribution: 'Parrot Security',
        kernel: '7.2.11',
        hostname: 'parrot',
        architecture: 'x64',
      },
      module: {
        id: 'ssh',
        name: 'SSH Security',
        description: 'Reviews OpenSSH.',
        lastResult: {
          status: 'completed',
          limitations: [],
          observations: [{ check: 'permitrootlogin', result: 'yes' }],
          findingCount: 1,
        },
      },
      scan: {
        id: finding.scanId,
        startedAt: '2026-11-26T12:00:00.000Z',
        completedAt: '2026-11-26T12:00:02.000Z',
        status: 'completed',
        score: 90,
      },
      findings: [finding],
    });

    render(<SshPage />);

    expect(await screen.findByRole('heading', { name: 'SSH Security' })).toBeTruthy();
    expect(await screen.findAllByText('PermitRootLogin allows password authentication')).toHaveLength(2);
    await waitFor(() => {
      expect(screen.getByText('A guessed root password grants a privileged shell.')).toBeTruthy();
    });
    expect(screen.getByText('yes')).toBeTruthy();
    expect(screen.getByText(/Set PermitRootLogin to no/)).toBeTruthy();
    expect(screen.getByText(/"source": "sshd -T"/)).toBeTruthy();
  });
});
