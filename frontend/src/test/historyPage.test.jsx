import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { HistoryPage } from '../pages/HistoryPage';
import { compareHistory, deleteHistory, getHistory } from '../services/api';

vi.mock('../services/api', () => ({
  getHistory: vi.fn(),
  compareHistory: vi.fn(),
  deleteHistory: vi.fn(),
}));

const scan = (id) => ({
  id,
  status: 'completed',
  score: 90,
  startedAt: '2026-11-27T10:00:00.000Z',
  completedAt: '2026-11-27T10:00:02.000Z',
  summary: { checkScore: 95, checks: { total: 14, passed: 14 } },
});

describe('Audit history page', () => {
  it('lists stored audits and shows comparison results', async () => {
    getHistory.mockResolvedValue({ scans: [scan('11111111-1111-4111-8111-111111111111'), scan('22222222-2222-4222-8222-222222222222')], total: 2 });
    compareHistory.mockResolvedValue({
      left: scan('11111111-1111-4111-8111-111111111111'),
      right: scan('22222222-2222-4222-8222-222222222222'),
      comparison: {
        previousScanId: '22222222-2222-4222-8222-222222222222',
        newCount: 1,
        persistentCount: 2,
        resolvedCount: 0,
        newFindings: [{ title: 'New finding', severity: 'HIGH' }],
        persistentFindings: [],
        resolvedFindings: [],
      },
    });

    render(<HistoryPage />);

    expect(await screen.findByRole('heading', { name: 'Audit History' })).toBeTruthy();
    expect(await screen.findByText('2 stored audits. Select up to two to compare.')).toBeTruthy();
    expect(screen.getAllByLabelText(/Select audit/)).toHaveLength(2);
    expect(screen.getAllByText('95')).toHaveLength(2);
  });
});
