import { evaluateFirewallChecks, parseSsListeners } from '../modules/firewall/firewallChecks.js';

const REFERENCE = 'https://wiki.nftables.org/wiki-nftables/index.php/Quick_reference-nftables_in_10_minutes';

const SENSITIVE_PORTS = {
  21: ['ftp', 'HIGH'],
  22: ['ssh', 'MEDIUM'],
  23: ['telnet', 'HIGH'],
  25: ['smtp', 'LOW'],
  53: ['dns', 'LOW'],
  80: ['http', 'LOW'],
  443: ['https', 'INFORMATIONAL'],
  2375: ['docker-api', 'CRITICAL'],
  3306: ['mysql', 'HIGH'],
  3389: ['rdp', 'HIGH'],
  5432: ['postgresql', 'HIGH'],
  5900: ['vnc', 'HIGH'],
  6379: ['redis', 'HIGH'],
  9200: ['elasticsearch', 'HIGH'],
  11211: ['memcached', 'HIGH'],
  27017: ['mongodb', 'HIGH'],
};

function commandText(result) {
  return {
    availability: result?.availability || 'missing',
    text: `${result?.stdout || ''}\n${result?.stderr || ''}`.trim(),
    stdout: result?.stdout || '',
  };
}

export function parseUfwStatus(text) {
  const statusMatch = /Status:\s*([A-Za-z]+)/.exec(text);
  const status = statusMatch ? statusMatch[1].toLowerCase() : null;
  const defaults = { incoming: null, outgoing: null, routed: null };
  const defaultsMatch = /Default:\s*(.+)/i.exec(text);
  if (defaultsMatch) {
    const incoming = /(allow|deny|reject)\s*\(incoming\)/i.exec(defaultsMatch[1]);
    const outgoing = /(allow|deny|reject)\s*\(outgoing\)/i.exec(defaultsMatch[1]);
    const routed = /(allow|deny|reject|disabled)\s*\(routed\)/i.exec(defaultsMatch[1]);
    if (incoming) defaults.incoming = incoming[1].toLowerCase();
    if (outgoing) defaults.outgoing = outgoing[1].toLowerCase();
    if (routed) defaults.routed = routed[1].toLowerCase();
  }
  const rules = [];
  let started = false;
  for (const line of text.split('\n')) {
    if (/^--\s+--/.test(line.trim()) || /To\s+Action\s+From/i.test(line)) {
      started = true;
      continue;
    }
    if (!started || !line.trim()) continue;
    const columns = line.trim().split(/\s{2,}/);
    if (columns.length < 3) continue;
    const [to, action, from] = columns;
    const portMatch = to.match(/^(\d+)/);
    rules.push({
      to,
      action: action.toUpperCase(),
      from,
      port: portMatch ? Number(portMatch[1]) : null,
      unrestricted: /anywhere/i.test(from) || from === '*' || from === '0.0.0.0/0' || from === '::/0',
    });
  }
  return { status, defaults, rules, readable: Boolean(status) };
}

function readFlag(parts, flag) {
  const index = parts.indexOf(flag);
  if (index === -1 || index + 1 >= parts.length) return null;
  return parts[index + 1];
}

export function parseIptablesSave(text) {
  const policies = {};
  const rules = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line.startsWith('-P ')) {
      const [, chain, policy] = line.split(/\s+/);
      policies[chain] = policy;
      continue;
    }
    if (!line.startsWith('-A ')) continue;
    const parts = line.split(/\s+/);
    const jump = parts.indexOf('-j');
    const dport = readFlag(parts, '--dport') || readFlag(parts, '--destination-port');
    const multiport = readFlag(parts, '--dports');
    rules.push({
      chain: parts[1],
      target: jump >= 0 ? parts[jump + 1] : null,
      protocol: readFlag(parts, '-p'),
      source: readFlag(parts, '-s') || readFlag(parts, '--source'),
      dport: dport ? Number(dport) : null,
      dports: multiport,
      raw: line,
      docker: /DOCKER|docker/i.test(line),
    });
  }
  return { policies, rules, readable: Object.keys(policies).length > 0 };
}

export function parseNftRuleset(text) {
  const chains = [];
  const exposures = [];
  let current = null;
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    const chain = /^chain\s+(\S+)\s*\{/.exec(line);
    if (chain) {
      current = { name: chain[1], hook: null, policy: null };
      chains.push(current);
      continue;
    }
    if (!current) continue;
    if (line === '}') {
      current = null;
      continue;
    }
    const hook = /hook\s+(input|output|forward)\b/i.exec(line);
    const policy = /policy\s+(accept|drop|reject)\b/i.exec(line);
    if (hook) current.hook = hook[1].toLowerCase();
    if (policy) current.policy = policy[1].toLowerCase();
    const dport = /\bdport\s+(\d+)\b/i.exec(line);
    const decision = /\b(accept|drop|reject)\b/i.exec(line);
    if (dport && decision && current.hook === 'input') {
      const source = /\bsaddr\s+(\S+)/i.exec(line);
      exposures.push({
        port: Number(dport[1]),
        decision: decision[1].toLowerCase(),
        source: source ? source[1].replace(/"$/, '') : null,
        chain: current.name,
      });
    }
  }
  return { chains, exposures, readable: chains.length > 0 || /table\s+/.test(text) };
}

function unrestrictedSource(source) {
  if (!source) return true;
  return source === '0.0.0.0/0' || source === '::/0' || source === 'anywhere' || source === '*';
}

function exposureFinding(port, sourceLabel, implementation) {
  const mapped = SENSITIVE_PORTS[port];
  if (!mapped) {
    return {
      title: `Inbound ${implementation} rule exposes TCP/${port}`,
      severity: port === 22 ? 'MEDIUM' : 'LOW',
      service: port === 22 ? 'ssh' : 'tcp',
    };
  }
  return {
    title: `Inbound access to ${mapped[0]} (TCP/${port}) is unrestricted`,
    severity: mapped[1],
    service: mapped[0],
  };
}

function finding(partial) {
  return { module: 'firewall', reference: REFERENCE, ...partial };
}

function snapshotUsable(snapshot) {
  return snapshot.availability === 'ok';
}

export function evaluateFirewall({ ufw, nft, iptables, ip6tables }) {
  const observations = [];
  const findings = [];
  const limitations = [];
  const checks = { ufw, nft, iptables, ip6tables };

  for (const [name, snapshot] of Object.entries(checks)) {
    observations.push({
      check: `${name}-availability`,
      result: snapshot.availability,
      evidence: { tool: name, availability: snapshot.availability },
    });
    if (snapshot.availability === 'permission_denied') {
      limitations.push(`${name} is installed but the current user cannot read its policy.`);
    } else if (snapshot.availability === 'timeout') {
      limitations.push(`${name} timed out before returning a policy.`);
    } else if (snapshot.availability === 'truncated') {
      limitations.push(`${name} output exceeded the read limit.`);
    }
  }

  const ufwParsed = snapshotUsable(ufw) ? parseUfwStatus(ufw.stdout) : null;
  const nftParsed = snapshotUsable(nft) ? parseNftRuleset(nft.stdout) : null;
  const ip4 = snapshotUsable(iptables) ? parseIptablesSave(iptables.stdout) : null;
  const ip6 = snapshotUsable(ip6tables) ? parseIptablesSave(ip6tables.stdout) : null;

  const denied = ['ufw', 'nft', 'iptables', 'ip6tables'].filter((name) => checks[name].availability === 'permission_denied');
  const present = ['ufw', 'nft', 'iptables', 'ip6tables'].filter((name) => checks[name].availability !== 'missing');
  const readable = [ufwParsed, nftParsed, ip4, ip6].filter(Boolean);

  if (ufwParsed?.status) {
    observations.push({
      check: 'ufw-status',
      result: ufwParsed.status,
      evidence: { defaults: ufwParsed.defaults, ruleCount: ufwParsed.rules.length },
    });
  }
  if (nftParsed) {
    observations.push({
      check: 'nftables-hooks',
      result: nftParsed.chains.map((chain) => `${chain.name}:${chain.hook || '-'}:${chain.policy || '-'}`).join(', ') || 'no chains',
      evidence: { chains: nftParsed.chains.slice(0, 30) },
    });
  }
  if (ip4) {
    observations.push({
      check: 'iptables-policy',
      result: `INPUT ${ip4.policies.INPUT || 'unset'}`,
      evidence: { policies: ip4.policies, ruleCount: ip4.rules.length },
    });
  }

  if (ufwParsed?.status === 'active') {
    observations.push({ check: 'active-implementation', result: 'ufw', evidence: { backendNoted: true } });
    assessManagedRules(findings, 'ufw', ufwParsed.defaults.incoming, ufwParsed.defaults.outgoing, ufwParsed.rules);
  } else {
    const nftInput = nftParsed?.chains.find((chain) => chain.hook === 'input' && chain.policy);
    const nftEnforcing = Boolean(nftInput && nftInput.policy !== 'accept') || (nftParsed?.exposures || []).some((item) => item.decision !== 'accept');
    const iptablesEnforcing = Boolean(
      ip4 &&
        ((ip4.policies.INPUT && ip4.policies.INPUT !== 'ACCEPT') ||
          ip4.rules.some((rule) => rule.chain === 'INPUT' && !rule.docker && ['DROP', 'REJECT'].includes(rule.target))),
    );

    if (nftEnforcing) {
      observations.push({ check: 'active-implementation', result: 'nftables', evidence: { input: nftInput || null } });
      const inputPolicy = nftInput?.policy || 'unknown';
      if (inputPolicy === 'drop' || inputPolicy === 'reject') {
        findings.push(
          finding({
            title: 'nftables default inbound policy is restrictive',
            description: `The input hook policy is ${inputPolicy}.`,
            severity: 'INFORMATIONAL',
            affectedResource: 'nftables:input',
            risk: 'Required services stay unreachable until an explicit accept rule matches them.',
            remediation: 'Keep the restrictive policy and review the accept rules listed with this finding.',
            evidence: { policy: inputPolicy, chain: nftInput, accepts: nftParsed.exposures.filter((item) => item.decision === 'accept').slice(0, 30) },
          }),
        );
      }
      if (inputPolicy === 'accept') {
        findings.push(
          finding({
            title: 'nftables input hook accepts traffic by default',
            description: 'An nftables filter input hook is present and its policy is accept.',
            severity: 'HIGH',
            affectedResource: 'nftables:input',
            risk: 'Packets that do not match an earlier drop rule are delivered to local services.',
            remediation: 'Set the input policy to drop and allow only required inbound flows. Do not disable the firewall.',
            evidence: { policy: inputPolicy, chain: nftInput },
          }),
        );
      }
      for (const exposure of nftParsed.exposures) {
        if (exposure.decision !== 'accept' || !unrestrictedSource(exposure.source)) continue;
        const mapped = exposureFinding(exposure.port, exposure.source, 'nftables');
        findings.push(
          finding({
            title: mapped.title,
            description: `nftables accepts TCP/${exposure.port} without a source restriction.`,
            severity: mapped.severity,
            affectedResource: `nftables:${exposure.chain}`,
            risk: `The ${mapped.service} service is reachable from any source that can route to this host.`,
            remediation: 'Restrict the rule to known administrative sources or remove it if the service should not be exposed.',
            evidence: exposure,
          }),
        );
      }
    } else if (iptablesEnforcing || (ip4 && ip4.readable)) {
      if (iptablesEnforcing || (ip4.policies.INPUT && ip4.policies.INPUT !== 'ACCEPT')) {
        observations.push({
          check: 'active-implementation',
          result: 'iptables',
          evidence: { policies: ip4.policies },
        });
      }
      if (ip4?.policies.INPUT === 'ACCEPT' && !iptablesEnforcing) {
        const onlyDocker = ip4.rules.length > 0 && ip4.rules.every((rule) => rule.docker);
        findings.push(
          finding({
            title: 'IPv4 INPUT policy is ACCEPT',
            description: onlyDocker
              ? 'iptables is present, but the host INPUT policy is ACCEPT. Observed rules belong to Docker and are not a host firewall policy.'
              : 'iptables is readable and the INPUT chain accepts packets by default without a terminal drop rule.',
            severity: 'HIGH',
            affectedResource: 'iptables:INPUT',
            risk: 'New inbound connections are allowed unless another mechanism blocks them.',
            remediation: 'Install or enable a host policy that denies inbound traffic by default, then allow only required services.',
            evidence: { policies: ip4.policies, dockerOnly: onlyDocker, sample: ip4.rules.slice(0, 12).map((rule) => rule.raw) },
          }),
        );
      } else if (ip4?.policies.INPUT && !['ACCEPT', 'DROP', 'REJECT'].includes(ip4.policies.INPUT)) {
        limitations.push(`Unrecognized iptables INPUT policy: ${ip4.policies.INPUT}`);
      }
      for (const rule of ip4?.rules || []) {
        if (rule.chain !== 'INPUT' || rule.target !== 'ACCEPT' || rule.docker) continue;
        if (/-i\s+lo\b/.test(rule.raw) || /RELATED|ESTABLISHED/.test(rule.raw)) continue;
        const ports = [];
        if (rule.dport) ports.push(rule.dport);
        if (rule.dports) {
          for (const part of rule.dports.split(',')) {
            const port = Number(part);
            if (Number.isInteger(port)) ports.push(port);
          }
        }
        if (!unrestrictedSource(rule.source)) continue;
        if (ports.length === 0) {
          findings.push(
            finding({
              title: 'Inbound iptables rule accepts traffic without a destination port',
              description: 'An INPUT accept rule matches an unrestricted source and does not limit the destination port.',
              severity: 'HIGH',
              affectedResource: 'iptables:INPUT',
              risk: 'The rule can expose every local service that the packet otherwise reaches.',
              remediation: 'Replace the blanket accept with port- and source-limited rules, or keep a default-deny input policy.',
              evidence: { source: rule.source || 'unspecified', rule: rule.raw },
            }),
          );
          continue;
        }
        for (const port of ports) {
          const mapped = exposureFinding(port, rule.source, 'iptables');
          findings.push(
            finding({
              title: mapped.title,
              description: `An INPUT accept rule exposes TCP/${port} from an unrestricted source.`,
              severity: mapped.severity,
              affectedResource: 'iptables:INPUT',
              risk: `The ${mapped.service} service is reachable beyond a named administrative source.`,
              remediation: 'Limit the source address or remove the accept rule if the service should stay local.',
              evidence: { port, source: rule.source || 'unspecified', rule: rule.raw },
            }),
          );
        }
      }
    }

    if (ufw.availability === 'missing') {
      observations.push({
        check: 'ufw-status',
        result: 'not-installed',
        evidence: { note: 'UFW is not installed. This does not by itself mean the host has no firewall.' },
      });
    } else if (ufwParsed?.status === 'inactive') {
      observations.push({
        check: 'ufw-status',
        result: 'inactive',
        evidence: {
          note: nftEnforcing || iptablesEnforcing
            ? 'UFW is inactive. Another implementation is enforcing rules and is the basis for this audit.'
            : 'UFW is inactive.',
        },
      });
    }
  }

  if (ip4?.policies.OUTPUT === 'DROP' || ip4?.policies.OUTPUT === 'REJECT') {
    observations.push({
      check: 'outbound-policy',
      result: ip4.policies.OUTPUT,
      evidence: { family: 'ipv4' },
    });
  }
  if (ufwParsed?.status === 'active' && ufwParsed.defaults.outgoing) {
    observations.push({
      check: 'outbound-policy',
      result: ufwParsed.defaults.outgoing,
      evidence: { implementation: 'ufw' },
    });
    const restrictive = ufwParsed.defaults.outgoing === 'deny' || ufwParsed.defaults.outgoing === 'reject';
    findings.push(
      finding({
        title: 'Default outbound policy was recorded',
        description: `UFW default outgoing policy is ${ufwParsed.defaults.outgoing}.`,
        severity: 'INFORMATIONAL',
        affectedResource: 'ufw:outgoing',
        risk: restrictive
          ? 'Required updates and DNS can fail until explicit outbound allows exist. This is a visibility note, not a weakness by itself.'
          : 'Outbound connections are allowed unless a later deny rule matches.',
        remediation: restrictive
          ? 'Confirm the outbound allow list includes DNS, updates, and the administration paths this host needs.'
          : 'Keep outbound allows only as broad as this host requires.',
        evidence: { defaults: ufwParsed.defaults },
      }),
    );
  }

  const active = observations.find((item) => item.check === 'active-implementation');
  if (active) {
    findings.push(
      finding({
        title: `Active firewall implementation: ${active.result}`,
        description:
          'The auditor selected the implementation that is enforcing policy. An inactive UFW installation is not treated as the host firewall when another backend is enforcing rules.',
        severity: 'INFORMATIONAL',
        affectedResource: String(active.result),
        risk: 'This record documents scope. Exposure findings, if any, are listed separately.',
        remediation: 'Keep a single firewall implementation as the source of policy so reviews stay unambiguous.',
        evidence: active.evidence,
      }),
    );
  }

  if (ip6?.policies.INPUT === 'ACCEPT' && ip4?.policies.INPUT && ip4.policies.INPUT !== 'ACCEPT') {
    findings.push(
      finding({
        title: 'IPv6 INPUT policy is ACCEPT while IPv4 is restricted',
        description: 'ip6tables shows an ACCEPT policy for INPUT even though the IPv4 policy is not ACCEPT.',
        severity: 'HIGH',
        affectedResource: 'ip6tables:INPUT',
        risk: 'Services blocked on IPv4 can remain reachable over IPv6.',
        remediation: 'Apply the same default-deny inbound posture to IPv6.',
        evidence: { ipv4: ip4.policies, ipv6: ip6.policies },
      }),
    );
  }

  const explained =
    observations.some((item) => item.check === 'active-implementation') ||
    findings.some((item) => item.module === 'firewall' && item.affectedResource !== 'netfilter');
  if (!explained && readable.length === 0 && denied.length > 0) {
    findings.push(
      finding({
        title: 'Firewall policy could not be read',
        description:
          'One or more firewall tools are installed, but this process cannot read the active policy. The audit does not treat that as an inactive firewall.',
        severity: 'MEDIUM',
        affectedResource: 'netfilter',
        risk: 'Inbound exposure cannot be confirmed or cleared until the policy is readable.',
        remediation:
          'Rerun the auditor with permission to read UFW, nftables, or iptables. Do not disable a firewall to make the check pass.',
        evidence: {
          permissionDenied: denied,
          installed: present,
          conclusion: 'insufficient-permissions',
        },
      }),
    );
  } else if (!explained && present.length === 0) {
    findings.push(
      finding({
        title: 'No supported firewall tool is installed',
        description: 'ufw, nft, iptables, and ip6tables were not found on their standard paths.',
        severity: 'HIGH',
        affectedResource: 'host-firewall',
        risk: 'This host has no detected UFW, nftables, or iptables control point for inbound policy.',
        remediation: 'Choose one host firewall, default-deny inbound traffic, and allow only required services.',
        evidence: { checked: ['ufw', 'nft', 'iptables', 'ip6tables'] },
      }),
    );
  } else if (!explained && ufwParsed?.status !== 'active' && readable.length > 0) {
    const nftIdle = !nftParsed || nftParsed.chains.length === 0;
    const iptablesOpen = !ip4 || ip4.policies.INPUT === 'ACCEPT' || !ip4.policies.INPUT;
    if (nftIdle && iptablesOpen && ufwParsed?.status !== 'active') {
      findings.push(
        finding({
          title: 'No enforcing host firewall was detected',
          description:
            'The readable UFW, nftables, and iptables state does not show a default-deny inbound policy. Missing UFW was not treated as proof by itself.',
          severity: 'HIGH',
          affectedResource: 'host-firewall',
          risk: 'Local services may accept connections from the network.',
          remediation: 'Enable one firewall implementation with a default-deny inbound policy.',
          evidence: {
            ufw: ufwParsed?.status || ufw.availability,
            nftablesChains: nftParsed?.chains?.length || 0,
            iptablesInput: ip4?.policies?.INPUT || null,
          },
        }),
      );
    }
  }

  const status = limitations.length > 0 && findings.length === 0 ? 'partial' : limitations.length > 0 ? 'partial' : 'completed';
  return {
    moduleId: 'firewall',
    status: findings.some((item) => item.evidence?.conclusion === 'insufficient-permissions') ? 'partial' : status,
    observations,
    findings,
    limitations,
  };
}

function assessManagedRules(findings, implementation, incoming, outgoing, rules) {
  if (incoming === 'deny' || incoming === 'reject') {
    findings.push(
      finding({
        title: 'Default inbound policy denies traffic',
        description: `${implementation} is active and the default incoming policy is ${incoming}.`,
        severity: 'INFORMATIONAL',
        affectedResource: `${implementation}:incoming`,
        risk: 'New services stay unreachable until an explicit allow is added.',
        remediation: 'Keep the default-deny inbound policy and limit each allow to the required source and port.',
        evidence: { incoming, outgoing, rules: rules.slice(0, 30) },
      }),
    );
  }
  if (incoming === 'allow') {
    findings.push(
      finding({
        title: 'Default inbound policy allows traffic',
        description: `${implementation} is active and the default incoming policy is allow.`,
        severity: 'HIGH',
        affectedResource: `${implementation}:incoming`,
        risk: 'Services that start later become reachable unless a later deny rule matches.',
        remediation: 'Change the default incoming policy to deny and keep explicit allows for required services.',
        evidence: { incoming, outgoing },
      }),
    );
  }
  if (!incoming) {
    findings.push(
      finding({
        title: 'Default inbound policy was not reported',
        description: `${implementation} is active, but the default incoming policy could not be parsed.`,
        severity: 'MEDIUM',
        affectedResource: `${implementation}:incoming`,
        risk: 'The audit cannot show whether new inbound flows are denied by default.',
        remediation: 'Check the firewall status manually and keep a default-deny inbound policy.',
        evidence: { incoming, outgoing },
      }),
    );
  }
  for (const rule of rules) {
    if (!/^ALLOW/.test(rule.action) || !rule.unrestricted || !rule.port) continue;
    const mapped = exposureFinding(rule.port, rule.from, implementation);
    findings.push(
      finding({
        title: mapped.title,
        description: `${implementation} allows ${rule.to} from ${rule.from}.`,
        severity: mapped.severity,
        affectedResource: `${implementation}:${rule.to}`,
        risk: `The ${mapped.service} listener is exposed beyond a named source network.`,
        remediation: 'Replace the unrestricted allow with a source-limited rule, or remove it when the service is local only.',
        evidence: rule,
      }),
    );
  }
}

export async function auditFirewall({ run } = {}) {
  if (!run) throw new Error('Firewall auditor requires a command runner.');
  const [ufw, nft, iptables, ip6tables, sockets] = await Promise.all([
    run('ufw', ['status', 'verbose']),
    run('nft', ['list', 'ruleset']),
    run('iptables', ['-S']),
    run('ip6tables', ['-S']),
    run('ss', ['-tulpen']),
  ]);
  const snapshots = {
    ufw: commandText(ufw),
    nft: commandText(nft),
    iptables: commandText(iptables),
    ip6tables: commandText(ip6tables),
  };
  const evaluated = evaluateFirewall(snapshots);
  const parsed = {
    ufw: ufw.availability === 'ok' ? parseUfwStatus(ufw.stdout) : null,
    nft: nft.availability === 'ok' ? parseNftRuleset(nft.stdout) : null,
    ip4: iptables.availability === 'ok' ? parseIptablesSave(iptables.stdout) : null,
    ip6: ip6tables.availability === 'ok' ? parseIptablesSave(ip6tables.stdout) : null,
  };
  const listeners = sockets.availability === 'ok' ? parseSsListeners(sockets.stdout) : [];
  const checks = evaluateFirewallChecks({
    ...snapshots,
    parsed,
    listeners,
  });
  return {
    ...evaluated,
    checks,
    listeners,
    meta: {
      socketInventory: {
        availability: sockets.availability,
        count: listeners.length,
      },
    },
  };
}
