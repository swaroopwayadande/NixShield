const REFERENCE = 'https://man.openbsd.org/sshd_config';

const SEVERITY_RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

const INSECURE_DIRECTIVES = [
  ['permituserenvironment', 'yes', 'MEDIUM', 'User environment files can inject login settings.'],
  ['gatewayports', 'yes', 'MEDIUM', 'Remote hosts can reach services through tunneled connections.'],
  ['strictmodes', 'no', 'MEDIUM', 'Permission and ownership checks on user files are relaxed.'],
  ['hostbasedauthentication', 'yes', 'MEDIUM', 'Host-based trust can bypass per-user authentication review.'],
  ['usedns', 'yes', 'LOW', 'Reverse DNS lookups can delay or alter access decisions.'],
  ['permitunnel', 'yes', 'LOW', 'A deprecated tunnel directive is enabled.'],
];

const WEAK_CIPHERS = new Set([
  '3des-cbc',
  'arcfour',
  'arcfour128',
  'arcfour256',
  'blowfish-cbc',
  'cast128-cbc',
  'des-cbc',
]);

const WEAK_MACS = new Set([
  'hmac-md5',
  'hmac-md5-96',
  'hmac-sha1',
  'hmac-sha1-96',
  'hmac-ripemd160',
  'umac-64@openssh.com',
]);

function result(fields) {
  return {
    module: 'SSH',
    reference: REFERENCE,
    severity: 'INFO',
    ...fields,
    evidence: String(fields.evidence ?? ''),
  };
}

function notApplicable(id, title, reason) {
  return result({
    id,
    title,
    status: 'NOT_APPLICABLE',
    description: `${reason} This is not a pass: the control was not assessed, so no security conclusion is drawn from it.`,
    evidence: reason,
    impact: 'This check was not assessed on the current host.',
    remediation: 'Install and configure OpenSSH server, then rerun the audit.',
  });
}

function worstSeverity(severities) {
  return severities.reduce(
    (worst, severity) =>
      (SEVERITY_RANK[severity] ?? 0) > (SEVERITY_RANK[worst] ?? 0) ? severity : worst,
    'INFO',
  );
}

function setting(settings, key) {
  return settings?.[key]?.value;
}

function valueFrom(effective, fileValues, key) {
  return effective?.[key] ?? fileValues?.[key]?.value ?? null;
}

function splitList(value) {
  if (!value) return [];
  return String(value)
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

function fileEvidence(files) {
  return files.map((file) => `${file.path} ${file.mode ?? 'unknown-mode'} uid=${file.uid ?? '?'}`).join('; ');
}

function evaluateCrypto(effective, fileValues) {
  const ciphers = splitList(valueFrom(effective, fileValues, 'ciphers'));
  const macs = splitList(valueFrom(effective, fileValues, 'macs'));
  const kex = splitList(valueFrom(effective, fileValues, 'kexalgorithms'));

  if (ciphers.length === 0 && macs.length === 0 && kex.length === 0) {
    return result({
      id: 'SSH-012',
      title: 'Cryptographic algorithm inspection',
      status: 'SKIPPED',
      description: 'The effective cipher, MAC, and key-exchange lists could not be read from sshd -T or the configuration file.',
      evidence: 'No algorithm lists were available.',
      impact: 'Weak algorithm settings cannot be confirmed or cleared from this audit.',
      remediation: 'Rerun with permission to execute sshd -T on the installed OpenSSH server.',
    });
  }

  const weak = [];
  for (const name of ciphers) {
    const lower = name.toLowerCase();
    if (WEAK_CIPHERS.has(lower)) weak.push({ type: 'cipher', name, severity: 'HIGH' });
    else if (lower.endsWith('-cbc')) weak.push({ type: 'cipher', name, severity: 'MEDIUM' });
  }
  for (const name of macs) {
    if (WEAK_MACS.has(name.toLowerCase())) weak.push({ type: 'MAC', name, severity: 'MEDIUM' });
  }
  for (const name of kex) {
    const lower = name.toLowerCase();
    if (lower.includes('group1-sha1') || lower.includes('gss-group1-sha1')) {
      weak.push({ type: 'key exchange', name, severity: 'HIGH' });
    } else if (lower.includes('group14-sha1') || lower.endsWith('-sha1')) {
      weak.push({ type: 'key exchange', name, severity: 'MEDIUM' });
    }
  }

  if (weak.length === 0) {
    return result({
      id: 'SSH-012',
      title: 'Cryptographic algorithms are current',
      status: 'PASS',
      description: 'No deprecated ciphers, MACs, or key-exchange methods were found in the effective algorithm lists.',
      evidence: `ciphers: ${ciphers.join(' ') || 'not reported'}; macs: ${macs.join(' ') || 'not reported'}; kex: ${kex.join(' ') || 'not reported'}`,
      impact: 'Modern algorithms reduce exposure to downgrade and cryptanalytic attacks.',
      remediation: 'Keep the OpenSSH defaults current and remove legacy algorithm names from explicit configuration.',
    });
  }

  const severity = worstSeverity(weak.map((item) => item.severity));
  return result({
    id: 'SSH-012',
    title: 'Weak cryptographic algorithms are enabled',
    status: severity === 'HIGH' || severity === 'CRITICAL' ? 'FAIL' : 'WARNING',
    severity,
    description: 'The effective SSH configuration enables algorithms that are deprecated or considered weak.',
    evidence: weak.map((item) => `${item.type}: ${item.name}`).join('; '),
    impact: 'Weak ciphers, MACs, or key exchange methods can be attacked or downgraded on exposed SSH services.',
    remediation: 'Remove legacy algorithms and use the current OpenSSH defaults for Ciphers, MACs, and KexAlgorithms.',
  });
}

function evaluateDirectives(effective, fileValues) {
  const found = [];
  for (const [key, unsafe, severity, reason] of INSECURE_DIRECTIVES) {
    const value = valueFrom(effective, fileValues, key);
    if (value && String(value).toLowerCase() === unsafe) found.push({ key, value, severity, reason });
  }
  if (found.length === 0) {
    return result({
      id: 'SSH-013',
      title: 'No additional insecure directives detected',
      status: 'PASS',
      description: 'The inspected effective configuration does not enable the high-confidence insecure directives tracked by this check.',
      evidence: 'No insecure directive values were present.',
      impact: 'The checked directives are not adding avoidable attack surface.',
      remediation: 'Keep these directives at their secure defaults and review configuration changes.',
    });
  }
  const severity = worstSeverity(found.map((item) => item.severity));
  return result({
    id: 'SSH-013',
    title: 'Insecure SSH configuration directives are enabled',
    status: severity === 'HIGH' || severity === 'CRITICAL' ? 'FAIL' : 'WARNING',
    severity,
    description: 'One or more SSH directives that weaken the daemon policy are enabled.',
    evidence: found.map((item) => `${item.key} ${item.value}`).join('; '),
    impact: found.map((item) => item.reason).join(' '),
    remediation: 'Disable the listed directives unless a documented operational requirement justifies them.',
  });
}

function serviceCheck(service) {
  const state = service?.state;
  if (!service?.serverInstalled) {
    return notApplicable(
      'SSH-002',
      'SSH service running status',
      'The control was not assessed because no SSH daemon or SSH configuration exists on this host.',
    );
  }
  if (state === 'active') {
    return result({
      id: 'SSH-002',
      title: 'SSH service is running',
      status: 'PASS',
      description: `systemd reports ${service.unit || 'the SSH unit'} as active.`,
      evidence: `state=${state} unit=${service.unit || 'unknown'}`,
      impact: 'The daemon is accepting connections using the effective configuration recorded in this audit.',
      remediation: 'Keep SSH enabled only where remote administration is required, and prefer key authentication.',
    });
  }
  if (state === 'inactive') {
    return result({
      id: 'SSH-002',
      title: 'SSH service is installed but not running',
      status: 'WARNING',
      severity: 'LOW',
      description: 'OpenSSH server is installed, but systemd reports the unit as inactive.',
      evidence: `state=${state} unit=${service.unit || 'unknown'}`,
      impact: 'Remote administration is unavailable, but the configuration still applies when the service starts.',
      remediation: 'Start SSH only when remote access is required. This audit does not change service state.',
    });
  }
  if (state === 'failed') {
    return result({
      id: 'SSH-002',
      title: 'SSH service has failed',
      status: 'FAIL',
      severity: 'MEDIUM',
      description: 'systemd reports the SSH unit as failed.',
      evidence: `state=${state} unit=${service.unit || 'unknown'}`,
      impact: 'Remote administration is unavailable and the unit may restart with the recorded configuration.',
      remediation: 'Review the unit failure and configuration separately. This audit does not restart services.',
    });
  }
  if (state === 'permission_denied') {
    return result({
      id: 'SSH-002',
      title: 'SSH service state could not be read',
      status: 'ERROR',
      description:
        'systemctl could not be queried because elevated privileges are unavailable. The SSH service state is unknown; this is not a pass and does not prove that SSH is stopped.',
      evidence: service.detail || 'permission denied',
      impact: 'The running state of the SSH daemon is unknown.',
      remediation: 'Rerun with permission to query systemd. An unreadable state is not reported as a pass.',
    });
  }
  return result({
    id: 'SSH-002',
    title: 'SSH service state is unavailable',
    status: 'SKIPPED',
    description: 'systemd did not return a usable SSH unit state.',
    evidence: service.detail || `state=${state || 'unknown'}`,
    impact: 'The running state of the SSH daemon could not be confirmed.',
    remediation: 'Verify that systemd is available and that ssh.service or sshd.service exists.',
  });
}

export function evaluateSshChecks({
  settings,
  effective,
  fileValues,
  service,
  files,
  validation,
  sshdPath,
  configPath,
}) {
  const checks = [];
  const installed = Boolean(service?.serverInstalled);

  checks.push(
    result({
      id: 'SSH-001',
      title: 'OpenSSH server installation status',
      status: 'PASS',
      description: installed
        ? 'OpenSSH server is installed and available for configuration review.'
        : 'OpenSSH server is not installed. No daemon-side SSH exposure exists on this host.',
      evidence: installed
        ? `sshd=${sshdPath || 'resolved on standard path'}`
        : 'sshd was not found on the standard executable paths.',
      impact: installed
        ? 'The daemon is present and may accept remote connections if enabled.'
        : 'Remote shell exposure through OpenSSH is absent while the server remains uninstalled.',
      remediation: installed
        ? 'Keep OpenSSH patched and review the effective configuration after every change.'
        : 'If remote administration is not required, keep the server uninstalled.',
    }),
  );

  checks.push(serviceCheck(service));

  if (!installed) {
    const reason =
      'The control was not assessed because no SSH daemon or SSH configuration exists on this host.';
    for (const [id, title] of [
      ['SSH-003', 'PermitRootLogin'],
      ['SSH-004', 'PasswordAuthentication'],
      ['SSH-005', 'PubkeyAuthentication'],
      ['SSH-006', 'PermitEmptyPasswords'],
      ['SSH-007', 'X11Forwarding'],
      ['SSH-008', 'MaxAuthTries'],
      ['SSH-009', 'LoginGraceTime'],
      ['SSH-010', 'SSH configuration file permissions'],
      ['SSH-011', 'SSH configuration file ownership'],
      ['SSH-012', 'Cryptographic algorithm inspection'],
      ['SSH-013', 'Insecure SSH configuration directives'],
      ['SSH-014', 'Effective SSH configuration validation'],
    ]) {
      checks.push(notApplicable(id, title, reason));
    }
  } else {
    const rootLogin = setting(settings, 'permitrootlogin');
    const password = setting(settings, 'passwordauthentication');
    if (!rootLogin) {
      checks.push(notApplicable('SSH-003', 'PermitRootLogin', 'The effective PermitRootLogin value was not available.'));
    } else if (rootLogin === 'no' || rootLogin === 'forced-commands-only') {
      checks.push(
        result({
          id: 'SSH-003',
          title: 'PermitRootLogin is restricted',
          status: 'PASS',
          description: 'Direct root login is disabled or restricted to forced commands.',
          evidence: `PermitRootLogin ${rootLogin}`,
          impact: 'Administrative access must use a named account or a constrained workflow.',
          remediation: 'Keep PermitRootLogin set to no unless a documented break-glass workflow requires otherwise.',
        }),
      );
    } else if (rootLogin === 'prohibit-password' || rootLogin === 'without-password') {
      checks.push(
        result({
          id: 'SSH-003',
          title: 'Root login with public keys is permitted',
          status: 'WARNING',
          severity: 'LOW',
          description: 'Password login for root is disabled, but root may still authenticate with a key.',
          evidence: `PermitRootLogin ${rootLogin}`,
          impact: 'Theft of an authorized root key bypasses a personal administrative account audit trail.',
          remediation: 'Set PermitRootLogin to no unless a documented break-glass key is required.',
        }),
      );
    } else if (rootLogin === 'yes') {
      const severity = password === 'yes' ? 'CRITICAL' : 'HIGH';
      checks.push(
        result({
          id: 'SSH-003',
          title: 'Root login is enabled',
          status: 'FAIL',
          severity,
          description:
            password === 'yes'
              ? 'The effective configuration permits direct root login with a password.'
              : 'PermitRootLogin is yes, so direct root login is enabled.',
          evidence: `PermitRootLogin ${rootLogin}; PasswordAuthentication ${password ?? 'unknown'}`,
          impact: 'Direct root authentication increases the risk of unauthorized administrative access.',
          remediation: 'Set PermitRootLogin to no and administer the host through a named account.',
        }),
      );
    } else {
      checks.push(
        result({
          id: 'SSH-003',
          title: 'PermitRootLogin has an unrecognized value',
          status: 'WARNING',
          severity: 'MEDIUM',
          description: 'The effective PermitRootLogin value is not a standard OpenSSH value.',
          evidence: `PermitRootLogin ${rootLogin}`,
          impact: 'The daemon may reject the configuration or apply different behavior across versions.',
          remediation: 'Set PermitRootLogin explicitly to no and confirm the value with sshd -T.',
        }),
      );
    }

    if (!password) {
      checks.push(notApplicable('SSH-004', 'PasswordAuthentication', 'The effective PasswordAuthentication value was not available.'));
    } else if (password === 'yes') {
      checks.push(
        result({
          id: 'SSH-004',
          title: 'PasswordAuthentication is enabled',
          status: 'FAIL',
          severity: 'MEDIUM',
          description: 'PasswordAuthentication is yes in the effective configuration.',
          evidence: `PasswordAuthentication ${password}`,
          impact: 'Every allowed account can be targeted by online password guessing.',
          remediation: 'Set PasswordAuthentication to no after confirming key-based access for administrators.',
        }),
      );
    } else if (password === 'no') {
      checks.push(
        result({
          id: 'SSH-004',
          title: 'PasswordAuthentication is disabled',
          status: 'PASS',
          description: 'The effective configuration does not accept SSH passwords.',
          evidence: `PasswordAuthentication ${password}`,
          impact: 'Online password guessing against SSH is not available through this method.',
          remediation: 'Keep password authentication disabled and maintain administrator keys.',
        }),
      );
    } else {
      checks.push(
        result({
          id: 'SSH-004',
          title: 'PasswordAuthentication has an unrecognized value',
          status: 'WARNING',
          severity: 'MEDIUM',
          description: 'The effective PasswordAuthentication value is not yes or no.',
          evidence: `PasswordAuthentication ${password}`,
          impact: 'The effective authentication policy may differ from the intended policy.',
          remediation: 'Set PasswordAuthentication explicitly to no or yes and recheck sshd -T.',
        }),
      );
    }

    const pubkey = setting(settings, 'pubkeyauthentication');
    if (!pubkey) {
      checks.push(notApplicable('SSH-005', 'PubkeyAuthentication', 'The effective PubkeyAuthentication value was not available.'));
    } else if (pubkey === 'yes') {
      checks.push(
        result({
          id: 'SSH-005',
          title: 'Public-key authentication is enabled',
          status: 'PASS',
          description: 'PubkeyAuthentication is yes in the effective configuration.',
          evidence: `PubkeyAuthentication ${pubkey}`,
          impact: 'Administrators can use the preferred non-password authentication method.',
          remediation: 'Keep key authentication enabled and protect authorized_keys files.',
        }),
      );
    } else {
      checks.push(
        result({
          id: 'SSH-005',
          title: 'Public-key authentication is disabled',
          status: 'WARNING',
          severity: password === 'yes' ? 'HIGH' : 'MEDIUM',
          description: 'PubkeyAuthentication is no, so the daemon cannot use key-based authentication.',
          evidence: `PubkeyAuthentication ${pubkey}; PasswordAuthentication ${password ?? 'unknown'}`,
          impact: 'Operators may be forced toward reusable passwords or remote administration may have no working method.',
          remediation: 'Enable PubkeyAuthentication and install administrator keys before disabling passwords.',
        }),
      );
    }

    const empty = setting(settings, 'permitemptypasswords');
    if (!empty) {
      checks.push(notApplicable('SSH-006', 'PermitEmptyPasswords', 'The effective PermitEmptyPasswords value was not available.'));
    } else if (empty === 'yes') {
      checks.push(
        result({
          id: 'SSH-006',
          title: 'Empty passwords are permitted',
          status: 'FAIL',
          severity: 'CRITICAL',
          description: 'PermitEmptyPasswords is yes.',
          evidence: `PermitEmptyPasswords ${empty}`,
          impact: 'Accounts with an empty password can authenticate without a secret.',
          remediation: 'Set PermitEmptyPasswords to no and lock any account with an empty password field.',
        }),
      );
    } else {
      checks.push(
        result({
          id: 'SSH-006',
          title: 'Empty passwords are refused',
          status: 'PASS',
          description: 'PermitEmptyPasswords is not enabled.',
          evidence: `PermitEmptyPasswords ${empty}`,
          impact: 'Accounts cannot authenticate to SSH with an empty password.',
          remediation: 'Keep PermitEmptyPasswords set to no.',
        }),
      );
    }

    const x11 = setting(settings, 'x11forwarding');
    if (!x11) {
      checks.push(notApplicable('SSH-007', 'X11Forwarding', 'The effective X11Forwarding value was not available.'));
    } else if (x11 === 'yes') {
      checks.push(
        result({
          id: 'SSH-007',
          title: 'X11 forwarding is enabled',
          status: 'WARNING',
          severity: 'LOW',
          description: 'X11Forwarding is yes in the effective configuration.',
          evidence: `X11Forwarding ${x11}`,
          impact: 'Untrusted X11 clients expand the attack surface of an SSH session.',
          remediation: 'Set X11Forwarding to no unless graphical forwarding is explicitly required.',
        }),
      );
    } else {
      checks.push(
        result({
          id: 'SSH-007',
          title: 'X11 forwarding is disabled',
          status: 'PASS',
          description: 'X11Forwarding is not enabled.',
          evidence: `X11Forwarding ${x11}`,
          impact: 'SSH sessions do not expose the X11 forwarding path.',
          remediation: 'Keep X11Forwarding disabled unless a documented requirement exists.',
        }),
      );
    }

    const tries = setting(settings, 'maxauthtries');
    const parsedTries = Number(tries);
    if (!tries) {
      checks.push(notApplicable('SSH-008', 'MaxAuthTries', 'The effective MaxAuthTries value was not available.'));
    } else if (!Number.isInteger(parsedTries) || String(parsedTries) !== String(Number(tries))) {
      checks.push(
        result({
          id: 'SSH-008',
          title: 'MaxAuthTries is not a valid integer',
          status: 'FAIL',
          severity: 'MEDIUM',
          description: 'The effective MaxAuthTries value could not be parsed as an integer.',
          evidence: `MaxAuthTries ${tries}`,
          impact: 'An invalid limit can cause the daemon to reject the configuration or keep a weak default.',
          remediation: 'Set MaxAuthTries to a small integer such as 4.',
        }),
      );
    } else if (parsedTries < 1) {
      checks.push(
        result({
          id: 'SSH-008',
          title: 'MaxAuthTries does not limit authentication attempts',
          status: 'FAIL',
          severity: 'HIGH',
          description: 'MaxAuthTries is below 1.',
          evidence: `MaxAuthTries ${parsedTries}`,
          impact: 'Authentication throttling does not provide a meaningful attempt limit.',
          remediation: 'Set MaxAuthTries to 4 or another small positive integer.',
        }),
      );
    } else if (parsedTries > 10) {
      checks.push(
        result({
          id: 'SSH-008',
          title: 'MaxAuthTries allows a long guessing sequence',
          status: 'FAIL',
          severity: 'MEDIUM',
          description: `MaxAuthTries is ${parsedTries}.`,
          evidence: `MaxAuthTries ${parsedTries}`,
          impact: 'A high attempt limit gives online guessing more room before disconnection.',
          remediation: 'Set MaxAuthTries to 4.',
        }),
      );
    } else if (parsedTries > 6) {
      checks.push(
        result({
          id: 'SSH-008',
          title: 'MaxAuthTries is above the OpenSSH default',
          status: 'WARNING',
          severity: 'LOW',
          description: `MaxAuthTries is ${parsedTries}. The OpenSSH default is 6.`,
          evidence: `MaxAuthTries ${parsedTries}`,
          impact: 'The connection permits more failures than the default before it is dropped.',
          remediation: 'Set MaxAuthTries to 4 or keep the default of 6.',
        }),
      );
    } else {
      checks.push(
        result({
          id: 'SSH-008',
          title: 'MaxAuthTries is within a safe range',
          status: 'PASS',
          description: `MaxAuthTries is ${parsedTries}.`,
          evidence: `MaxAuthTries ${parsedTries}`,
          impact: 'Authentication attempts are limited before the connection is dropped.',
          remediation: 'Keep MaxAuthTries at 4 or the OpenSSH default of 6.',
        }),
      );
    }

    const grace = setting(settings, 'logingracetime');
    const graceSeconds = Number(grace);
    if (!grace) {
      checks.push(notApplicable('SSH-009', 'LoginGraceTime', 'The effective LoginGraceTime value was not available.'));
    } else if (!Number.isInteger(graceSeconds) || graceSeconds < 0) {
      checks.push(
        result({
          id: 'SSH-009',
          title: 'LoginGraceTime is invalid',
          status: 'WARNING',
          severity: 'LOW',
          description: 'The effective LoginGraceTime value could not be parsed as a non-negative integer.',
          evidence: `LoginGraceTime ${grace}`,
          impact: 'The daemon may reject the configuration or apply an unexpected timeout.',
          remediation: 'Set LoginGraceTime to 60 or another short positive value.',
        }),
      );
    } else if (graceSeconds === 0) {
      checks.push(
        result({
          id: 'SSH-009',
          title: 'LoginGraceTime has no limit',
          status: 'FAIL',
          severity: 'MEDIUM',
          description: 'LoginGraceTime is 0, so unauthenticated connections are not time-limited.',
          evidence: `LoginGraceTime ${graceSeconds}`,
          impact: 'Unauthenticated sessions can hold resources indefinitely.',
          remediation: 'Set LoginGraceTime to 60 seconds or another short limit.',
        }),
      );
    } else if (graceSeconds > 120) {
      checks.push(
        result({
          id: 'SSH-009',
          title: 'LoginGraceTime is longer than needed',
          status: 'WARNING',
          severity: 'LOW',
          description: `LoginGraceTime is ${graceSeconds} seconds.`,
          evidence: `LoginGraceTime ${graceSeconds}`,
          impact: 'Longer unauthenticated windows increase resource exhaustion exposure.',
          remediation: 'Set LoginGraceTime to 60 seconds.',
        }),
      );
    } else {
      checks.push(
        result({
          id: 'SSH-009',
          title: 'LoginGraceTime is bounded',
          status: 'PASS',
          description: `LoginGraceTime is ${graceSeconds} seconds.`,
          evidence: `LoginGraceTime ${graceSeconds}`,
          impact: 'Unauthenticated connections are dropped after a short window.',
          remediation: 'Keep LoginGraceTime at 60 seconds or another short value.',
        }),
      );
    }

    const presentFiles = (files || []).filter((file) => file.exists);
    if (presentFiles.length === 0) {
      checks.push(notApplicable('SSH-010', 'SSH configuration file permissions', 'No readable SSH configuration file was found.'));
      checks.push(notApplicable('SSH-011', 'SSH configuration file ownership', 'No readable SSH configuration file was found.'));
    } else {
      const writable = presentFiles.filter((file) => file.worldWritable);
      const groupWritable = presentFiles.filter((file) => file.groupWritable && !file.worldWritable);
      if (writable.length > 0) {
        checks.push(
          result({
            id: 'SSH-010',
            title: 'SSH configuration file is world-writable',
            status: 'FAIL',
            severity: 'CRITICAL',
            description: 'One or more SSH configuration files can be modified by every local account.',
            evidence: fileEvidence(writable),
            impact: 'Any local user can change authentication policy or authorized settings.',
            remediation: 'Restore root ownership and mode 0644 or stricter on the listed files.',
          }),
        );
      } else if (groupWritable.length > 0) {
        checks.push(
          result({
            id: 'SSH-010',
            title: 'SSH configuration file is group-writable',
            status: 'WARNING',
            severity: 'MEDIUM',
            description: 'One or more SSH configuration files are writable by their group.',
            evidence: fileEvidence(groupWritable),
            impact: 'Members of the owning group can alter the SSH policy.',
            remediation: 'Remove group write permission. Mode 0644 and root ownership are the usual baseline.',
          }),
        );
      } else {
        checks.push(
          result({
            id: 'SSH-010',
            title: 'SSH configuration file permissions are restrictive',
            status: 'PASS',
            description: 'The inspected SSH configuration files are not group- or world-writable.',
            evidence: fileEvidence(presentFiles),
            impact: 'Unprivileged accounts cannot modify the SSH policy.',
            remediation: 'Keep SSH configuration files at mode 0644 or stricter with root ownership.',
          }),
        );
      }

      const wrongOwner = presentFiles.filter((file) => file.uid !== 0 && file.uid !== null);
      const unknownOwner = presentFiles.filter((file) => file.uid === null);
      if (wrongOwner.length > 0) {
        checks.push(
          result({
            id: 'SSH-011',
            title: 'SSH configuration file is not owned by root',
            status: 'FAIL',
            severity: 'HIGH',
            description: 'One or more SSH configuration files are owned by a non-root account.',
            evidence: fileEvidence(wrongOwner),
            impact: 'The owning account can change how the privileged SSH daemon authenticates users.',
            remediation: 'Change ownership to root:root without changing unrelated files.',
          }),
        );
      } else if (unknownOwner.length === presentFiles.length) {
        checks.push(
          result({
            id: 'SSH-011',
            title: 'SSH configuration file ownership could not be read',
            status: 'ERROR',
            description: 'Ownership metadata was not readable for the SSH configuration files.',
            evidence: fileEvidence(unknownOwner),
            impact: 'The audit cannot confirm whether an unprivileged account controls the policy.',
            remediation: 'Rerun with permission to stat the SSH configuration files.',
          }),
        );
      } else {
        checks.push(
          result({
            id: 'SSH-011',
            title: 'SSH configuration files are owned by root',
            status: 'PASS',
            description: 'The inspected SSH configuration files are owned by uid 0.',
            evidence: fileEvidence(presentFiles),
            impact: 'Only root can change the SSH daemon policy.',
            remediation: 'Keep SSH configuration files owned by root.',
          }),
        );
      }
    }

    checks.push(evaluateCrypto(effective, fileValues));
    checks.push(evaluateDirectives(effective, fileValues));

    if (!validation || validation.availability === 'missing') {
      checks.push(notApplicable('SSH-014', 'Effective SSH configuration validation', 'sshd -t could not be executed.'));
    } else if (validation.availability === 'ok' && validation.code === 0) {
      checks.push(
        result({
          id: 'SSH-014',
          title: 'SSH configuration validation passed',
          status: 'PASS',
          description: 'sshd -t accepted the effective configuration.',
          evidence: 'sshd -t exited with code 0.',
          impact: 'The daemon can load the inspected configuration without syntax errors.',
          remediation: 'Keep validating with sshd -t after every configuration change.',
        }),
      );
    } else if (validation.availability === 'ok') {
      const detail = `${validation.stderr || validation.stdout || 'sshd -t reported an error'}`.trim().slice(0, 600);
      checks.push(
        result({
          id: 'SSH-014',
          title: 'SSH configuration validation failed',
          status: 'FAIL',
          severity: 'HIGH',
          description: 'sshd -t rejected the configuration.',
          evidence: detail,
          impact: 'A reload or restart can fail or leave the daemon in an unintended state.',
          remediation: 'Fix the reported configuration error and rerun sshd -t before restarting SSH.',
        }),
      );
    } else if (validation.availability === 'permission_denied') {
      checks.push(
        result({
          id: 'SSH-014',
          title: 'SSH configuration validation needs privileges',
          status: 'ERROR',
          description: 'sshd -t could not run with the current privileges.',
          evidence: validation.stderr || 'permission denied',
          impact: 'Configuration validity is unknown.',
          remediation: 'Rerun with permission to execute sshd -t. An unreadable validation is not reported as a pass.',
        }),
      );
    } else {
      checks.push(
        result({
          id: 'SSH-014',
          title: 'SSH configuration validation did not complete',
          status: 'ERROR',
          description: `sshd -t ended with availability ${validation.availability}.`,
          evidence: validation.stderr || validation.availability,
          impact: 'Configuration validity could not be confirmed.',
          remediation: 'Review the server log and rerun the audit. This audit does not restart SSH.',
        }),
      );
    }
  }

  return checks;
}
