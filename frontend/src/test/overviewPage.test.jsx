import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { OverviewPage } from '../pages/OverviewPage';
import { getOverview } from '../services/api';

vi.mock('recharts', () => ({
  RadialBarChart: ({ children }) => <div>{children}</div>,
  RadialBar: () => null,
  PolarAngleAxis: () => null,
  BarChart: ({ children }) => <div>{children}</div>,
  Bar: () => null,
  CartesianGrid: () => null,
  Cell: () => null,
  Tooltip: () => null,
  XAxis: () => null,
  YAxis: () => null,
}));

vi.mock('../services/api', () => ({
  getOverview: vi.fn(),
}));

describe('Security overview', () => {
  it('renders score, module status, system information, and real audit activity', async () => {
    getOverview.mockResolvedValue({
      module: 'OVERVIEW',
      score: 77,
      lastAudit: {
        id: '33333333-3333-4333-8333-333333333333',
        startedAt: '2026-11-27T08:00:00.000Z',
        completedAt: '2026-11-27T08:00:02.000Z',
        status: 'completed',
        score: 77,
        findingCount: 3,
      },
      totals: {
        findings: 3,
        checksObserved: 12,
        CRITICAL: 0,
        HIGH: 2,
        MEDIUM: 1,
        LOW: 0,
        INFORMATIONAL: 0,
      },
      severity: { CRITICAL: 0, HIGH: 2, MEDIUM: 1, LOW: 0, INFORMATIONAL: 0 },
      modules: [
        {
          id: 'ssh',
          name: 'SSH Security',
          description: 'Reviews effective OpenSSH settings.',
          status: 'completed',
          findingCount: 2,
          checksObserved: 8,
          limitations: [],
        },
        {
          id: 'firewall',
          name: 'Firewall Security',
          description: 'Reviews the enforcing firewall policy.',
          status: 'completed',
          findingCount: 1,
          checksObserved: 4,
          limitations: [],
        },
      ],
      system: {
        distribution: 'Parrot Security',
        osVersion: '7.0',
        kernel: '7.2.11',
        hostname: 'parrot',
        architecture: 'x64',
        cpu: { model: 'Test CPU', cores: 4 },
        memory: { usedHuman: '2.0 GiB', totalHuman: '8.0 GiB', usedPercent: 25 },
        disk: { usedHuman: '10.0 GiB', totalHuman: '40.0 GiB', usedPercent: 25 },
        user: { username: 'swaroop', uid: 1000 },
        privileges: { isRoot: false, euid: 1000, message: 'Running unprivileged.' },
      },
      recentAudits: [
        {
          id: '33333333-3333-4333-8333-333333333333',
          status: 'completed',
          score: 77,
          findingCount: 3,
          startedAt: '2026-11-27T08:00:00.000Z',
          completedAt: '2026-11-27T08:00:02.000Z',
        },
      ],
      scoring: {
        base: 100,
        weights: { CRITICAL: 20, HIGH: 10, MEDIUM: 5, LOW: 2, INFORMATIONAL: 0 },
        formula: 'Start at 100 and subtract by severity.',
        note: 'Heuristic score.',
      },
    });

    render(
      <MemoryRouter>
        <OverviewPage />
      </MemoryRouter>,
    );

    expect(await screen.findByRole('heading', { name: 'Security Overview' })).toBeTruthy();
    expect((await screen.findAllByText('77')).length).toBeGreaterThan(0);
    expect(screen.getByText('Parrot Security')).toBeTruthy();
    expect(screen.getByText('SSH Security')).toBeTruthy();
    expect(screen.getByText('Firewall Security')).toBeTruthy();
    expect(screen.getByText('swaroop')).toBeTruthy();
    expect(screen.getByText('2.0 GiB / 8.0 GiB')).toBeTruthy();
  });
});
