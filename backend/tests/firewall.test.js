import { describe, expect, it } from 'vitest';
import { auditFirewall, evaluateFirewall } from '../src/scanners/firewall.js';

const missing = { availability: 'missing', stdout: '', stderr: '' };
const denied = { availability: 'permission_denied', stdout: '', stderr: 'Operation not permitted' };

const nftDrop = `
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    tcp dport 22 accept
    tcp dport 443 accept
  }
  chain output {
    type filter hook output priority 0; policy accept;
  }
}
`;

function snapshot(text, availability = 'ok') {
  return { availability, stdout: text, stderr: '' };
}

describe('firewall auditor', () => {
  it('treats nftables as the enforcing firewall when UFW is inactive', () => {
    const result = evaluateFirewall({
      ufw: snapshot('Status: inactive\n'),
      nft: snapshot(nftDrop),
      iptables: missing,
      ip6tables: missing,
    });
    const titles = result.findings.map((item) => item.title);
    expect(titles).not.toContain('No enforcing host firewall was detected');
    expect(titles).not.toContain('No supported firewall tool is installed');
    expect(titles).toContain('Active firewall implementation: nftables');
    expect(titles).toContain('nftables default inbound policy is restrictive');
    expect(titles).toContain('Inbound access to ssh (TCP/22) is unrestricted');
    expect(result.observations.some((item) => item.evidence?.note?.includes('Another implementation'))).toBe(true);
    expect(JSON.stringify(result)).not.toMatch(/UFW is the inactive firewall/i);
  });

  it('does not assume UFW exists and reports a missing tool separately from an open policy', () => {
    const absent = evaluateFirewall({ ufw: missing, nft: missing, iptables: missing, ip6tables: missing });
    expect(absent.findings.map((item) => item.title)).toContain('No supported firewall tool is installed');

    const open = evaluateFirewall({
      ufw: missing,
      nft: snapshot(''),
      iptables: snapshot('-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n'),
      ip6tables: missing,
    });
    expect(open.findings.map((item) => item.title)).toContain('IPv4 INPUT policy is ACCEPT');
    expect(open.observations.some((item) => item.result === 'not-installed')).toBe(true);
  });

  it('reads UFW defaults, outbound policy, and unrestricted allows', () => {
    const result = evaluateFirewall({
      ufw: snapshot(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
2375/tcp                   ALLOW IN    Anywhere
`),
      nft: missing,
      iptables: missing,
      ip6tables: missing,
    });
    const byTitle = Object.fromEntries(result.findings.map((item) => [item.title, item]));
    expect(byTitle['Default inbound policy denies traffic'].severity).toBe('INFORMATIONAL');
    expect(byTitle['Default outbound policy was recorded'].evidence.defaults.outgoing).toBe('allow');
    expect(byTitle['Inbound access to ssh (TCP/22) is unrestricted'].severity).toBe('MEDIUM');
    expect(byTitle['Inbound access to docker-api (TCP/2375) is unrestricted'].severity).toBe('CRITICAL');
    expect(byTitle['Active firewall implementation: ufw']).toBeTruthy();
  });

  it('reports insufficient permissions instead of an inactive firewall', () => {
    const result = evaluateFirewall({
      ufw: denied,
      nft: denied,
      iptables: denied,
      ip6tables: missing,
    });
    expect(result.findings[0].title).toBe('Firewall policy could not be read');
    expect(result.findings[0].evidence.conclusion).toBe('insufficient-permissions');
    expect(result.status).toBe('partial');
  });

  it('wires read-only commands through the runner', async () => {
    const calls = [];
    const result = await auditFirewall({
      run: async (name, args) => {
        calls.push([name, args]);
        if (name === 'iptables') {
          return {
            availability: 'ok',
            stdout: '-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-A INPUT -p tcp --dport 3306 -j ACCEPT\n',
            stderr: '',
            code: 0,
          };
        }
        return { availability: 'missing', stdout: '', stderr: `${name} is not installed`, code: null };
      },
    });
    expect(calls).toEqual([
      ['ufw', ['status', 'verbose']],
      ['nft', ['list', 'ruleset']],
      ['iptables', ['-S']],
      ['ip6tables', ['-S']],
      ['ss', ['-tulpen']],
    ]);
    expect(result.findings.some((item) => item.title.includes('mysql'))).toBe(true);
    expect(result.observations.some((item) => item.result === 'iptables')).toBe(true);
  });
});
