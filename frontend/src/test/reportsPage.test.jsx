import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ReportsPage } from '../pages/ReportsPage';
import { getHistory } from '../services/api';

vi.mock('../services/api', () => ({ getHistory: vi.fn() }));

describe('Reports page', () => {
  it('offers real report downloads for a completed audit', async () => {
    getHistory.mockResolvedValue({
      scans: [
        {
          id: '33333333-3333-4333-8333-333333333333',
          status: 'completed',
          score: 90,
          completedAt: '2026-11-27T10:00:00.000Z',
          summary: { checkScore: 95, counts: { HIGH: 1, LOW: 1 } },
        },
      ],
      total: 1,
    });

    render(<ReportsPage />);

    expect(await screen.findByRole('heading', { name: 'Reports' })).toBeTruthy();
    expect(screen.getByRole('link', { name: /JSON report/ }).getAttribute('href')).toBe(
      '/api/reports/33333333-3333-4333-8333-333333333333/json',
    );
    expect(screen.getByRole('link', { name: /CSV report/ }).getAttribute('href')).toBe(
      '/api/reports/33333333-3333-4333-8333-333333333333/csv',
    );
    expect(screen.getByRole('link', { name: /HTML report/ })).toBeTruthy();
    expect(screen.getByRole('link', { name: /PDF report/ })).toBeTruthy();
    expect(screen.getByRole('link', { name: /Download all \(JSON\)/ }).getAttribute('href')).toBe(
      '/api/reports/all/json',
    );
    expect(screen.getByRole('link', { name: /Download all \(HTML\)/ }).getAttribute('href')).toBe(
      '/api/reports/all/html',
    );
  });
});
