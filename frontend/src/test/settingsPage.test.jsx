import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { SettingsPage } from '../pages/SettingsPage';
import { getModules, getSettings, getSystemInfo } from '../services/api';

vi.mock('../services/api', () => ({
  getSettings: vi.fn(),
  getSystemInfo: vi.fn(),
  getModules: vi.fn(),
}));

describe('Settings page', () => {
  it('shows running configuration and host context', async () => {
    getSettings.mockResolvedValue({
      bindHost: '127.0.0.1',
      port: 4780,
      corsOrigin: 'http://127.0.0.1:5173',
      auditModules: ['ssh', 'firewall'],
      rateLimitMax: 180,
      maxScanFiles: 5000,
      scanTimeoutMs: 20000,
      commandTimeoutMs: 8000,
      readOnly: true,
      database: '/tmp/nixshield.sqlite',
    });
    getSystemInfo.mockResolvedValue({
      hostname: 'parrot',
      distribution: 'Parrot Security',
      kernel: '7.2.11',
      architecture: 'x64',
      user: { username: 'swaroop', uid: 1000 },
      privileges: { isRoot: false, message: 'Running unprivileged.' },
    });
    getModules.mockResolvedValue([
      { id: 'ssh', name: 'SSH Security', description: 'SSH checks', lastResult: { status: 'completed' } },
    ]);

    render(<SettingsPage />);

    expect(await screen.findByRole('heading', { name: 'Settings' })).toBeTruthy();
    expect(screen.getByText('127.0.0.1')).toBeTruthy();
    expect(screen.getByText('ssh, firewall')).toBeTruthy();
    expect(screen.getByText('Disabled (read-only)')).toBeTruthy();
    expect(screen.getByText('SSH Security')).toBeTruthy();
  });
});
