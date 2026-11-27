import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { FirewallPage } from '../pages/FirewallPage';
import { getFirewallAudit } from '../services/api';

vi.mock('../services/api', () => ({
  getFirewallAudit: vi.fn(),
  runFirewallAudit: vi.fn(),
}));

describe('Firewall dashboard', () => {
  it('renders real check results and listening socket evidence', async () => {
    getFirewallAudit.mockResolvedValue({
      module: { id: 'firewall', name: 'Firewall', description: 'Reviews inbound policy.' },
      system: { hostname: 'parrot', distribution: 'Parrot Security' },
      scan: {
        id: 'scan-1',
        completedAt: '2026-11-27T10:00:00.000Z',
        findings: [],
        summary: {
          modules: {
            firewall: {
              listeners: [
                {
                  protocol: 'tcp',
                  address: '0.0.0.0',
                  port: 22,
                  process: 'sshd',
                  wildcard: true,
                  loopback: false,
                },
              ],
            },
          },
        },
      },
      checks: [
        {
          id: 'fw-check-1',
          checkId: 'FW-008',
          title: 'Listening services are reachable beyond loopback',
          status: 'WARNING',
          severity: 'MEDIUM',
          description: 'A listener is bound to all interfaces.',
          evidence: 'tcp/22 ssh on 0.0.0.0 (sshd)',
          impact: 'The service can be reached from the network.',
          remediation: 'Bind it to loopback or restrict the source.',
        },
      ],
      summary: { total: 1, passed: 0, failed: 0, warnings: 1, errors: 0, skipped: 0, notApplicable: 0 },
    });

    render(<FirewallPage />);

    expect(await screen.findByRole('heading', { name: 'Firewall Security' })).toBeTruthy();
    expect((await screen.findAllByText('Listening services are reachable beyond loopback')).length).toBeGreaterThan(0);
    expect(screen.getByText('tcp/22 ssh on 0.0.0.0 (sshd)')).toBeTruthy();
    expect(screen.getByText('All interfaces')).toBeTruthy();
    expect(screen.getByText('sshd')).toBeTruthy();
  });
});
