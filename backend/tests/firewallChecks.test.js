import { describe, expect, it } from 'vitest';
import { evaluateFirewallChecks, parseSsListeners } from '../src/modules/firewall/firewallChecks.js';

const snap = (stdout = '', availability = 'ok') => ({ availability, stdout, stderr: '' });

const denied = () => ({ availability: 'permission_denied', stdout: '', stderr: 'permission denied' });
const missing = () => ({ availability: 'missing', stdout: '', stderr: '' });

function base(parsed = {}) {
  return evaluateFirewallChecks({
    ufw: snap('Status: inactive'),
    nft: snap(''),
    iptables: snap(''),
    ip6tables: snap(''),
    parsed: {
      ufw: null,
      nft: null,
      ip4: null,
      ip6: null,
      ...parsed,
    },
    listeners: [],
  });
}

function byId(checks, id) {
  return checks.find((check) => check.id === id);
}

describe('firewall check-result engine', () => {
  it('returns eight stable checks with real evidence fields', () => {
    const checks = base();
    expect(checks.map((check) => check.id)).toEqual([
      'FW-001',
      'FW-002',
      'FW-003',
      'FW-004',
      'FW-005',
      'FW-006',
      'FW-007',
      'FW-008',
    ]);
    for (const check of checks) {
      expect(check.description).toBeTruthy();
      expect(check.evidence).toBeTruthy();
      expect(check.impact).toBeTruthy();
      expect(check.remediation).toBeTruthy();
      expect(['PASS', 'FAIL', 'WARNING', 'ERROR', 'SKIPPED', 'NOT_APPLICABLE']).toContain(check.status);
    }
  });

  it('fails when no supported firewall tool is installed', () => {
    const checks = evaluateFirewallChecks({
      ufw: missing(),
      nft: missing(),
      iptables: missing(),
      ip6tables: missing(),
      parsed: { ufw: null, nft: null, ip4: null, ip6: null },
      listeners: [],
    });
    expect(byId(checks, 'FW-001')).toMatchObject({ status: 'FAIL', severity: 'HIGH' });
    expect(byId(checks, 'FW-002')).toMatchObject({ status: 'NOT_APPLICABLE' });
  });

  it('reports unreadable firewall policy as an error, not a pass', () => {
    const checks = evaluateFirewallChecks({
      ufw: denied(),
      nft: denied(),
      iptables: denied(),
      ip6tables: denied(),
      parsed: { ufw: null, nft: null, ip4: null, ip6: null },
      listeners: [],
    });
    expect(byId(checks, 'FW-002')).toMatchObject({ status: 'ERROR' });
    expect(byId(checks, 'FW-006')).toMatchObject({ status: 'ERROR' });
  });

  it('passes an active default-deny UFW policy with no unrestricted accepts', () => {
    const checks = base({
      ufw: {
        status: 'active',
        defaults: { incoming: 'deny', outgoing: 'allow', routed: 'disabled' },
        rules: [{ to: '22/tcp', action: 'ALLOW', from: '10.0.0.0/8', port: 22, unrestricted: false }],
      },
    });
    expect(byId(checks, 'FW-001')).toMatchObject({ status: 'PASS' });
    expect(byId(checks, 'FW-002')).toMatchObject({ status: 'PASS' });
    expect(byId(checks, 'FW-003')).toMatchObject({ status: 'PASS' });
    expect(byId(checks, 'FW-004')).toMatchObject({ status: 'PASS' });
    expect(byId(checks, 'FW-007')).toMatchObject({ status: 'PASS' });
  });

  it('fails an allow-by-default policy and unrestricted SSH accept', () => {
    const checks = base({
      ufw: {
        status: 'active',
        defaults: { incoming: 'allow', outgoing: 'allow', routed: 'disabled' },
        rules: [{ to: '22/tcp', action: 'ALLOW', from: 'Anywhere', port: 22, unrestricted: true }],
      },
    });
    expect(byId(checks, 'FW-003')).toMatchObject({ status: 'FAIL', severity: 'HIGH' });
    expect(byId(checks, 'FW-004')).toMatchObject({ status: 'WARNING', severity: 'MEDIUM' });
    expect(byId(checks, 'FW-004').evidence).toContain('ssh port 22');
  });

  it('fails IPv6 ACCEPT policy while IPv4 is restricted', () => {
    const checks = base({
      ufw: {
        status: 'active',
        defaults: { incoming: 'deny', outgoing: 'allow', routed: 'disabled' },
        rules: [],
      },
      ip4: { policies: { INPUT: 'DROP', OUTPUT: 'ACCEPT' }, rules: [], readable: true },
      ip6: { policies: { INPUT: 'ACCEPT', OUTPUT: 'ACCEPT' }, rules: [], readable: true },
    });
    expect(byId(checks, 'FW-005')).toMatchObject({ status: 'FAIL', severity: 'HIGH' });
  });

  it('flags wildcard listeners and leaves loopback listeners alone', () => {
    const checks = base({
      ufw: {
        status: 'active',
        defaults: { incoming: 'deny', outgoing: 'allow', routed: 'disabled' },
        rules: [],
      },
    });
    const withSockets = evaluateFirewallChecks({
      ufw: snap('Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)'),
      nft: snap(''),
      iptables: snap(''),
      ip6tables: snap(''),
      parsed: {
        ufw: {
          status: 'active',
          defaults: { incoming: 'deny', outgoing: 'allow', routed: 'disabled' },
          rules: [],
        },
        nft: null,
        ip4: null,
        ip6: null,
      },
      listeners: [
        { protocol: 'tcp', address: '127.0.0.1', port: 631, process: 'cupsd', wildcard: false, loopback: true },
        { protocol: 'tcp', address: '0.0.0.0', port: 3306, process: 'mysqld', wildcard: true, loopback: false },
      ],
    });
    expect(byId(withSockets, 'FW-008')).toMatchObject({ status: 'FAIL', severity: 'HIGH' });
    expect(byId(withSockets, 'FW-008').evidence).toContain('mysql');
    expect(byId(checks, 'FW-008')).toMatchObject({ status: 'SKIPPED' });
  });
});

describe('ss listener parsing', () => {
  it('parses IPv4, IPv6, wildcard, and loopback listeners', () => {
    const listeners = parseSsListeners(`
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      4096   0.0.0.0:22         0.0.0.0:*     users:(("sshd",pid=100,fd=3))
tcp   LISTEN 0      4096   [::]:443           [::]:*        users:(("nginx",pid=101,fd=6))
tcp   LISTEN 0      4096   127.0.0.1:631      0.0.0.0:*     users:(("cupsd",pid=102,fd=7))
udp   UNCONN 0      0      127.0.0.53%lo:53    0.0.0.0:*
`);
    expect(listeners).toHaveLength(4);
    expect(listeners[0]).toMatchObject({ protocol: 'tcp', address: '0.0.0.0', port: 22, process: 'sshd', wildcard: true });
    expect(listeners[1]).toMatchObject({ protocol: 'tcp', address: '::', port: 443, wildcard: true });
    expect(listeners[2]).toMatchObject({ address: '127.0.0.1', port: 631, loopback: true });
    expect(listeners[3]).toMatchObject({ protocol: 'udp', address: '127.0.0.53', port: 53, loopback: true });
  });
});
