import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { FindingsPage } from '../pages/FindingsPage';
import { getModules, listFindings, updateFindingStatus } from '../services/api';

vi.mock('../services/api', () => ({
  getModules: vi.fn(),
  listFindings: vi.fn(),
  updateFindingStatus: vi.fn(),
}));

const finding = {
  id: 'f-1',
  scanId: 's-1',
  module: 'ssh',
  title: 'Root login is enabled',
  description: 'Direct root login is allowed.',
  severity: 'HIGH',
  evidence: { value: 'yes' },
  affectedResource: 'PermitRootLogin',
  risk: 'Privileged access is exposed.',
  remediation: 'Set PermitRootLogin to no.',
  detectedAt: '2026-11-27T10:00:00.000Z',
  status: 'open',
};

describe('Findings page', () => {
  it('loads, filters, and shows real finding evidence', async () => {
    getModules.mockResolvedValue([{ id: 'ssh', name: 'SSH Security', description: 'SSH' }]);
    listFindings.mockResolvedValue({ findings: [finding], total: 1 });

    render(<FindingsPage />);

    expect(await screen.findByRole('heading', { name: 'Findings' })).toBeTruthy();
    expect((await screen.findAllByText('Root login is enabled')).length).toBeGreaterThan(0);
    expect(screen.getByText('Privileged access is exposed.')).toBeTruthy();
    expect(screen.getByText('1 stored finding match these filters.')).toBeTruthy();
    expect(screen.getByText('Workflow status')).toBeTruthy();
  });
});
