const REFERENCE = 'https://wiki.nftables.org/wiki-nftables/index.php/Quick_reference-nftables_in_10_minutes';

const PORT_RISKS = {
  21: ['ftp', 'HIGH'],
  22: ['ssh', 'MEDIUM'],
  23: ['telnet', 'HIGH'],
  25: ['smtp', 'LOW'],
  53: ['dns', 'LOW'],
  80: ['http', 'LOW'],
  443: ['https', 'LOW'],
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

const SEVERITY_RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const STATUS_RANK = { PASS: 0, WARNING: 1, FAIL: 2 };

function check(fields) {
  return {
    module: 'FIREWALL',
    reference: REFERENCE,
    severity: 'INFO',
    ...fields,
    evidence: String(fields.evidence ?? ''),
  };
}

function notApplicable(id, title, reason) {
  return check({
    id,
    title,
    status: 'NOT_APPLICABLE',
    description: `${reason} This is not a pass: the control was not assessed, so no security conclusion is drawn from it.`,
    evidence: reason,
    impact: 'This control was not assessed on the current host.',
    remediation: 'Install a supported firewall or rerun with permission to read its policy.',
  });
}

function worst(items, key, rank) {
  return items.reduce(
    (current, item) => ((rank[item[key]] ?? 0) > (rank[current] ?? 0) ? item[key] : current),
    'INFO',
  );
}

function unavailable(snapshot) {
  return !snapshot || snapshot.availability === 'missing';
}

function denied(snapshot) {
  return snapshot?.availability === 'permission_denied';
}

function unrestrictedSource(source) {
  if (!source) return true;
  return (
    source === '0.0.0.0/0' ||
    source === '::/0' ||
    source === 'anywhere' ||
    source === '*' ||
    source === 'Anywhere'
  );
}

function portRisk(port) {
  return PORT_RISKS[port] || ['tcp', 'LOW'];
}

function isWildcardAddress(address) {
  return (
    address === '*' ||
    address === '0.0.0.0' ||
    address === '::' ||
    address === '0.0.0.0/0' ||
    address === '::/0'
  );
}

function isLoopbackAddress(address) {
  return address === '::1' || address === 'localhost' || /^127\./.test(address);
}

export function parseSsListeners(text) {
  const listeners = [];
  for (const raw of String(text || '').split('\n')) {
    const line = raw.trim();
    if (!line || /^Netid\s+/i.test(line)) continue;
    const match = /^(tcp6?|udp6?)\s+\S+\s+\d+\s+\d+\s+(\S+)\s+(\S+)(?:\s+(.*))?$/i.exec(line);
    if (!match) continue;
    const protocol = match[1].toLowerCase();
    const local = match[2];
    const hostMatch = /^\[(.*)\]:(\d+)$/.exec(local) || /^(.*):(\d+)$/.exec(local);
    if (!hostMatch) continue;
    const address = hostMatch[1].replace(/%[^%]+$/, '');
    const port = Number(hostMatch[2]);
    if (!Number.isInteger(port)) continue;
    const processMatch = /users:\(\("([^"]+)"/.exec(match[4] || '');
    listeners.push({
      protocol,
      address,
      port,
      process: processMatch ? processMatch[1] : null,
      wildcard: isWildcardAddress(address),
      loopback: isLoopbackAddress(address),
    });
  }
  return listeners;
}

function activeImplementation(parsed, ufw) {
  if (parsed.ufw?.status === 'active') return 'ufw';
  const nftInput = parsed.nft?.chains.find((chain) => chain.hook === 'input' && chain.policy);
  const nftEnforcing =
    Boolean(nftInput && nftInput.policy !== 'accept') ||
    (parsed.nft?.exposures || []).some((item) => item.decision !== 'accept');
  if (nftEnforcing) return 'nftables';
  const ip4 = parsed.ip4;
  const iptablesEnforcing = Boolean(
    ip4 &&
      ((ip4.policies.INPUT && ip4.policies.INPUT !== 'ACCEPT') ||
        ip4.rules.some(
          (rule) =>
            rule.chain === 'INPUT' && !rule.docker && ['DROP', 'REJECT'].includes(rule.target),
        )),
  );
  if (iptablesEnforcing) return 'iptables';
  return null;
}

function inboundPolicy(implementation, parsed) {
  if (implementation === 'ufw') return parsed.ufw?.defaults.incoming || null;
  if (implementation === 'nftables') {
    return parsed.nft?.chains.find((chain) => chain.hook === 'input' && chain.policy)?.policy || null;
  }
  if (implementation === 'iptables') return parsed.ip4?.policies.INPUT?.toLowerCase() || null;
  return null;
}

function unrestrictedAccepts(implementation, parsed) {
  const accepts = [];
  if (implementation === 'ufw') {
    for (const rule of parsed.ufw?.rules || []) {
      if (!/^ALLOW/.test(rule.action) || !rule.unrestricted || !rule.port) continue;
      accepts.push({ port: rule.port, source: rule.from, raw: rule.to });
    }
  } else if (implementation === 'nftables') {
    for (const exposure of parsed.nft?.exposures || []) {
      if (exposure.decision !== 'accept' || !unrestrictedSource(exposure.source)) continue;
      accepts.push({ port: exposure.port, source: exposure.source || 'any', raw: exposure.chain });
    }
  } else if (implementation === 'iptables') {
    for (const rule of parsed.ip4?.rules || []) {
      if (rule.chain !== 'INPUT' || rule.target !== 'ACCEPT' || rule.docker) continue;
      if (/-i\s+lo\b/.test(rule.raw) || /RELATED|ESTABLISHED/.test(rule.raw)) continue;
      if (!unrestrictedSource(rule.source)) continue;
      const ports = [];
      if (rule.dport) ports.push(rule.dport);
      if (rule.dports) {
        for (const part of rule.dports.split(',')) {
          const port = Number(part);
          if (Number.isInteger(port)) ports.push(port);
        }
      }
      if (ports.length === 0) accepts.push({ port: null, source: rule.source || 'any', raw: rule.raw });
      else for (const port of ports) accepts.push({ port, source: rule.source || 'any', raw: rule.raw });
    }
  }
  return accepts;
}

export function evaluateFirewallChecks({
  ufw,
  nft,
  iptables,
  ip6tables,
  parsed,
  listeners = [],
}) {
  const checks = [];
  const snapshots = { ufw, nft, iptables, ip6tables };
  const present = Object.entries(snapshots)
    .filter(([, snapshot]) => !unavailable(snapshot))
    .map(([name]) => name);
  const unreadable = Object.entries(snapshots)
    .filter(([, snapshot]) => denied(snapshot))
    .map(([name]) => name);
  const implementation = activeImplementation(parsed, ufw);

  if (present.length === 0) {
    checks.push(
      check({
        id: 'FW-001',
        title: 'No supported firewall control point was found',
        status: 'FAIL',
        severity: 'HIGH',
        description: 'ufw, nft, iptables, and ip6tables were not found on their standard executable paths.',
        evidence: 'Checked ufw, nft, iptables, and ip6tables.',
        impact: 'The host has no detected policy control point for inbound traffic.',
        remediation: 'Install one supported firewall and default-deny inbound traffic before exposing services.',
      }),
    );
  } else {
    checks.push(
      check({
        id: 'FW-001',
        title: 'Host firewall tools are installed',
        status: 'PASS',
        description: 'At least one supported firewall control point is present on this host.',
        evidence: `installed: ${present.join(', ')}${unreadable.length ? `; unreadable: ${unreadable.join(', ')}` : ''}`,
        impact: 'A policy can be enforced through an installed control point.',
        remediation: 'Keep one implementation authoritative and remove unused firewall packages where practical.',
      }),
    );
  }

  if (implementation) {
    checks.push(
      check({
        id: 'FW-002',
        title: `A firewall policy is enforcing through ${implementation}`,
        status: 'PASS',
        description: `The auditor selected ${implementation} as the implementation actually enforcing inbound policy.`,
        evidence: `active implementation: ${implementation}`,
        impact: 'Inbound traffic is subject to the recorded policy instead of being implicitly accepted.',
        remediation: 'Keep the selected implementation enabled at boot and review changes before deployment.',
      }),
    );
  } else if (unreadable.length > 0) {
    checks.push(
      check({
        id: 'FW-002',
        title: 'Firewall enforcement could not be confirmed',
        status: 'ERROR',
        description:
          'Firewall tools are installed, but the policy was not readable with the current privileges. Unreadable policy does not mean the firewall is absent or disabled; its state is unknown and this is not a pass.',
        evidence: `permission denied: ${unreadable.join(', ')}`,
        impact: 'The audit cannot prove that an enforcing policy exists. This is not treated as a pass.',
        remediation: 'Rerun with permission to read the firewall policy. Do not disable the firewall to satisfy the check.',
      }),
    );
  } else if (present.length === 0) {
    checks.push(
      notApplicable('FW-002', 'Firewall enforcement', 'No supported firewall tool is installed.'),
    );
  } else {
    checks.push(
      check({
        id: 'FW-002',
        title: 'No enforcing inbound policy was detected',
        status: 'FAIL',
        severity: 'HIGH',
        description: 'Readable firewall state does not show a default-deny inbound policy or an active managed firewall.',
        evidence: `implementation: ${implementation || 'none'}`,
        impact: 'Local services may accept connections from the network.',
        remediation: 'Enable one firewall implementation with a default-deny inbound policy.',
      }),
    );
  }

  const inbound = inboundPolicy(implementation, parsed);
  if (!implementation) {
    checks.push(
      notApplicable('FW-003', 'Default inbound policy', 'No enforcing firewall implementation was selected.'),
    );
  } else if (['deny', 'reject', 'drop'].includes(String(inbound).toLowerCase())) {
    checks.push(
      check({
        id: 'FW-003',
        title: 'Default inbound policy denies traffic',
        status: 'PASS',
        description: `${implementation} denies inbound traffic that is not explicitly allowed.`,
        evidence: `implementation: ${implementation}; inbound policy: ${inbound}`,
        impact: 'New services stay unreachable from the network until an explicit allow is added.',
        remediation: 'Keep the default-deny policy and limit every allow to the required source and port.',
      }),
    );
  } else if (['allow', 'accept'].includes(String(inbound).toLowerCase())) {
    checks.push(
      check({
        id: 'FW-003',
        title: 'Default inbound policy allows traffic',
        status: 'FAIL',
        severity: 'HIGH',
        description: `${implementation} accepts inbound traffic by default.`,
        evidence: `implementation: ${implementation}; inbound policy: ${inbound}`,
        impact: 'Services that start later become reachable unless a later deny rule matches.',
        remediation: 'Change the default inbound policy to deny and keep explicit allows for required services.',
      }),
    );
  } else {
    checks.push(
      check({
        id: 'FW-003',
        title: 'Default inbound policy could not be read',
        status: 'WARNING',
        severity: 'MEDIUM',
        description: `${implementation} is enforcing, but the default inbound policy was not reported in a recognized form.`,
        evidence: `implementation: ${implementation}; inbound policy: ${inbound || 'unknown'}`,
        impact: 'The default treatment of unmatched inbound traffic is not confirmed.',
        remediation: 'Review the firewall status manually and keep an explicit default-deny inbound policy.',
      }),
    );
  }

  const accepts = unrestrictedAccepts(implementation, parsed);
  if (!implementation) {
    checks.push(
      notApplicable(
        'FW-004',
        'Unrestricted inbound accept rules',
        'No enforcing firewall implementation was selected.',
      ),
    );
  } else if (accepts.length === 0) {
    checks.push(
      check({
        id: 'FW-004',
        title: 'No unrestricted inbound accept rules were found',
        status: 'PASS',
        description: `The selected ${implementation} policy does not accept inbound traffic from any source.`,
        evidence: 'No unrestricted inbound accepts were parsed.',
        impact: 'Inbound exposure is limited to source-restricted rules or absent.',
        remediation: 'Keep every inbound allow scoped to a required administrative source and port.',
      }),
    );
  } else {
    const rated = accepts.map((item) => {
      const [service, severity] = portRisk(item.port);
      return { ...item, service, severity: item.port ? severity : 'HIGH' };
    });
    const severity = worst(rated, 'severity', SEVERITY_RANK);
    const worstStatus = severity === 'HIGH' || severity === 'CRITICAL' ? 'FAIL' : 'WARNING';
    checks.push(
      check({
        id: 'FW-004',
        title: 'Unrestricted inbound accept rules are present',
        status: worstStatus,
        severity,
        description: `${implementation} accepts inbound traffic from any source on one or more ports.`,
        evidence: rated
          .slice(0, 20)
          .map((item) => `${item.service} port ${item.port ?? 'any'} from ${item.source}`)
          .join('; '),
        impact: 'Every listener on the listed ports is reachable from any network that can route to this host.',
        remediation: 'Restrict each rule to known administrative sources or remove it when the service is local only.',
      }),
    );
  }

  const ip6 = parsed.ip6;
  const policy6 = ip6?.policies?.INPUT?.toLowerCase() || null;
  if (unavailable(ip6tables)) {
    checks.push(
      check({
        id: 'FW-005',
        title: 'IPv6 inbound policy was not available',
        status: 'SKIPPED',
        description: 'ip6tables policy was not readable on this host.',
        evidence: `availability: ${ip6tables?.availability || 'unknown'}`,
        impact: 'IPv6 exposure is not confirmed by this check.',
        remediation: 'Review IPv6 firewall policy separately if IPv6 is enabled on this host.',
      }),
    );
  } else if (denied(ip6tables)) {
    checks.push(
      check({
        id: 'FW-005',
        title: 'IPv6 inbound policy needs privileges',
        status: 'ERROR',
        description: 'ip6tables is installed, but the current user cannot read its policy.',
        evidence: 'ip6tables permission denied',
        impact: 'IPv6 exposure cannot be confirmed or cleared.',
        remediation: 'Rerun with permission to read ip6tables. Do not disable IPv6 policy to satisfy the check.',
      }),
    );
  } else if (!ip6) {
    checks.push(
      check({
        id: 'FW-005',
        title: 'IPv6 inbound policy was not parsed',
        status: 'SKIPPED',
        description: 'ip6tables returned output that did not contain a recognized policy.',
        evidence: 'No IPv6 INPUT policy was parsed.',
        impact: 'IPv6 exposure is not confirmed by this check.',
        remediation: 'Review IPv6 firewall policy separately if IPv6 is enabled on this host.',
      }),
    );
  } else if (['drop', 'reject'].includes(policy6)) {
    checks.push(
      check({
        id: 'FW-005',
        title: 'IPv6 inbound policy is restrictive',
        status: 'PASS',
        description: 'ip6tables denies inbound traffic that is not explicitly allowed.',
        evidence: `ip6tables INPUT policy: ${policy6}`,
        impact: 'IPv6 does not bypass the IPv4 default-deny posture.',
        remediation: 'Keep IPv4 and IPv6 policy aligned and review both after firewall changes.',
      }),
    );
  } else if (policy6 === 'accept') {
    checks.push(
      check({
        id: 'FW-005',
        title: 'IPv6 inbound policy is ACCEPT',
        status: 'FAIL',
        severity: 'HIGH',
        description: 'ip6tables accepts inbound traffic by default.',
        evidence: `ip6tables INPUT policy: ${policy6}; ipv4 INPUT: ${parsed.ip4?.policies?.INPUT || 'unknown'}`,
        impact: 'Services blocked on IPv4 can remain reachable over IPv6.',
        remediation: 'Apply the same default-deny inbound posture to IPv6.',
      }),
    );
  } else {
    checks.push(
      check({
        id: 'FW-005',
        title: 'IPv6 inbound policy could not be determined',
        status: 'WARNING',
        severity: 'MEDIUM',
        description: 'ip6tables was readable, but its INPUT policy was not reported in a recognized form.',
        evidence: `ip6tables INPUT policy: ${policy6 || 'unknown'}`,
        impact: 'IPv6 traffic may not follow the IPv4 policy.',
        remediation: 'Set an explicit default-deny INPUT policy for IPv6.',
      }),
    );
  }

  if (present.length === 0) {
    checks.push(notApplicable('FW-006', 'Firewall policy readability', 'No supported firewall tool is installed.'));
  } else if (unreadable.length === 0) {
    checks.push(
      check({
        id: 'FW-006',
        title: 'Installed firewall policy is readable',
        status: 'PASS',
        description: 'Every installed firewall tool returned readable policy output.',
        evidence: `readable: ${present.join(', ')}`,
        impact: 'The audit can evaluate the complete available policy.',
        remediation: 'Keep read access limited to the auditor account and avoid running the whole dashboard as root.',
      }),
    );
  } else if (implementation) {
    checks.push(
      check({
        id: 'FW-006',
        title: 'Some firewall policy is unreadable',
        status: 'WARNING',
        severity: 'LOW',
        description: 'At least one installed firewall tool could not be read, but an enforcing implementation was still identified.',
        evidence: `readable: ${present.filter((name) => !unreadable.includes(name)).join(', ') || 'none'}; unreadable: ${unreadable.join(', ')}`,
        impact: 'The selected implementation is assessed, but a secondary policy may be incomplete.',
        remediation: 'Review the unreadable implementation separately if it is expected to enforce policy.',
      }),
    );
  } else {
    checks.push(
      check({
        id: 'FW-006',
        title: 'Firewall policy could not be read',
        status: 'ERROR',
        description:
          'One or more firewall tools are installed, but no enforcing policy was readable. Unreadable policy does not mean the firewall is absent or disabled; its state is unknown and this is not a pass.',
        evidence: `permission denied: ${unreadable.join(', ')}`,
        impact: 'Inbound exposure cannot be confirmed or cleared until the policy is readable.',
        remediation: 'Rerun with permission to read the firewall policy. This is not reported as a pass.',
      }),
    );
  }

  const outbound = parsed.ufw?.status === 'active'
    ? parsed.ufw?.defaults?.outgoing
    : parsed.ip4?.policies?.OUTPUT?.toLowerCase();
  checks.push(
    outbound
      ? check({
          id: 'FW-007',
          title: 'Default outbound policy was recorded',
          status: 'PASS',
          description: 'The default outbound policy is recorded for visibility. It is not a weakness by itself.',
          evidence: `outbound policy: ${outbound}`,
          impact: 'Operators can compare the outbound posture with the services this host needs.',
          remediation: 'Keep outbound allows only as broad as DNS, updates, and administration require.',
        })
      : check({
          id: 'FW-007',
          title: 'Default outbound policy was not reported',
          status: 'SKIPPED',
          description: 'The default outbound policy was not present in the readable firewall output.',
          evidence: 'No outbound policy value was parsed.',
          impact: 'Outbound filtering is not assessed by this check.',
          remediation: 'Review outbound policy separately if the host requires egress filtering.',
        }),
  );

  const exposed = listeners.filter(
    (listener) => !listener.loopback && (listener.wildcard || listener.address),
  );
  if (listeners.length === 0) {
    checks.push(
      check({
        id: 'FW-008',
        title: 'Listening socket inventory was not available',
        status: 'SKIPPED',
        description: 'ss did not return a listener inventory for this host.',
        evidence: 'No listening sockets were parsed from ss -tulpen.',
        impact: 'Network exposure is not confirmed by this check.',
        remediation: 'Confirm that ss is installed and rerun the audit.',
      }),
    );
  } else if (exposed.length === 0) {
    checks.push(
      check({
        id: 'FW-008',
        title: 'No non-loopback listeners were found',
        status: 'PASS',
        description: 'Every parsed TCP or UDP listener is bound to a loopback address.',
        evidence: `listeners: ${listeners.length}`,
        impact: 'Network clients cannot reach the parsed listeners directly.',
        remediation: 'Keep administrative services bound to loopback unless remote access is required.',
      }),
    );
  } else {
    const rated = exposed.map((listener) => {
      const [service, severity] = portRisk(listener.port);
      return { ...listener, service, severity };
    });
    const severity = worst(rated, 'severity', SEVERITY_RANK);
    checks.push(
      check({
        id: 'FW-008',
        title: 'Listening services are reachable beyond loopback',
        status: severity === 'HIGH' || severity === 'CRITICAL' ? 'FAIL' : 'WARNING',
        severity,
        description: 'One or more TCP or UDP listeners are bound to a wildcard or non-loopback address.',
        evidence: rated
          .slice(0, 20)
          .map(
            (item) =>
              `${item.protocol}/${item.port} ${item.service} on ${item.address}${item.process ? ` (${item.process})` : ''}`,
          )
          .join('; '),
        impact: 'The listed services can be reached from any network allowed by the firewall policy.',
        remediation: 'Bind administrative services to loopback or restrict them with a source-limited firewall rule.',
      }),
    );
  }

  return checks;
}
