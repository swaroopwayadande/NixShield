import { formatMode } from '../../utils/paths.js';

const REFERENCE = 'https://www.cisecurity.org/benchmark/distribution_independent_linux';

// The engine is deliberately pure: it only reads the facts collected by the
// scanner. It never touches the filesystem, reads file contents, or executes a
// command. Evidence is restricted to paths, modes, ownership, flags, an owning
// package name for privileged binaries, and mount option names.
function check(fields) {
  return {
    module: 'PERMISSIONS',
    reference: REFERENCE,
    severity: 'INFO',
    ...fields,
    evidence: String(fields.evidence ?? ''),
  };
}

function modeText(mode) {
  return typeof mode === 'number' && Number.isFinite(mode) ? formatMode(mode) : 'unknown';
}

function isSet(item, key, bit) {
  if (typeof item?.[key] === 'boolean') return item[key];
  return ((Number(item?.mode) || 0) & bit) !== 0;
}

function describe(item, flags = []) {
  const parts = [
    `${item.path} mode=${modeText(item.mode)} uid=${item.uid ?? 'unknown'} gid=${item.gid ?? 'unknown'}`,
  ];
  if (flags.length > 0) parts.push(flags.join(','));
  return parts.join(' ');
}

function describePackage(item) {
  const info = item.package || {};
  const status = info.status || 'unknown';
  const suffix = info.name ? `package=${info.name}` : `ownership=${status}${info.reason ? `:${info.reason}` : ''}`;
  return `${describe(item, [`suid=${Boolean(item.suid)}`, `sgid=${Boolean(item.sgid)}`])} ${suffix}`;
}

function list(items, render, limit = 20) {
  const shown = items.slice(0, limit).map(render);
  if (items.length > limit) shown.push(`+${items.length - limit} more`);
  return shown.join('; ') || 'none';
}

function supervise(facts) {
  return {
    truncated: Boolean(facts.scan?.truncated),
    denied: Number(facts.scan?.deniedCount) || 0,
    visited: Number(facts.scan?.visited) || 0,
    maxFiles: facts.scan?.maxFiles ?? null,
    timeoutMs: facts.scan?.timeoutMs ?? null,
  };
}

// PERM-001: root-owned system files such as passwd, group, crontab and
// sshd_config. Shadow, sudoers and SSH key material have dedicated checks.
function evaluateSensitiveFiles(facts) {
  const id = 'PERM-001';
  const title = 'Sensitive file ownership and mode';
  const files = (facts.sensitiveFiles || []).filter((item) => item && item.category === 'general');
  const readable = files.filter(
    (item) => item.exists !== false && !item.symlink && typeof item.mode === 'number',
  );
  const denied = files.filter((item) => item.error && item.error !== 'ENOENT');
  const basis = {
    id,
    title,
    impact:
      'A world-writable or unprivately owned system file can change authentication, scheduling, or service policy for every account.',
    remediation:
      'Restore root:root ownership and mode 0644 or stricter. Remove write access for group and other without deleting the file.',
  };

  if (readable.length === 0) {
    return check({
      ...basis,
      status: denied.length > 0 ? 'ERROR' : 'SKIPPED',
      description:
        denied.length > 0
          ? 'Sensitive system files were found but their metadata could not be read.'
          : 'No sensitive system files were available for inspection.',
      evidence:
        denied.length > 0
          ? list(denied, (item) => `${item.path} error=${item.error}`)
          : 'No general sensitive files were inspected.',
    });
  }

  const world = readable.filter((item) => isSet(item, 'worldWritable', 0o002));
  const wrongOwner = readable.filter(
    (item) => Number.isInteger(item.uid) && item.uid !== 0 && !world.includes(item),
  );
  const group = readable.filter(
    (item) =>
      !world.includes(item) &&
      !wrongOwner.includes(item) &&
      isSet(item, 'groupWritable', 0o020),
  );
  const evidence = list(readable, (item) =>
    describe(item, [
      isSet(item, 'worldWritable', 0o002) ? 'world-writable' : null,
      isSet(item, 'groupWritable', 0o020) ? 'group-writable' : null,
    ].filter(Boolean)),
  );

  if (world.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'CRITICAL',
      title: 'Sensitive system file is world-writable',
      description: 'One or more sensitive system files can be modified by every local account.',
      evidence: list(world, (item) => describe(item, ['world-writable'])),
    });
  }
  if (wrongOwner.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'HIGH',
      title: 'Sensitive system file is not owned by root',
      description: 'One or more sensitive system files are owned by a non-root account.',
      evidence: list(wrongOwner, (item) => describe(item, [`uid=${item.uid}`])),
    });
  }
  if (group.length > 0) {
    return check({
      ...basis,
      status: 'WARNING',
      severity: 'MEDIUM',
      title: 'Sensitive system file is group-writable',
      description: 'One or more sensitive system files are writable by their owning group.',
      evidence: list(group, (item) => describe(item, ['group-writable'])),
    });
  }
  return check({
    ...basis,
    status: 'PASS',
    description: 'Inspected sensitive system files are root-owned and not group- or world-writable.',
    evidence,
  });
}

// PERM-002: shadow and gshadow. A mode of 0640 root:shadow is accepted when
// the shadow gid is known; 0600 root:root is equally acceptable.
function evaluateShadow(facts) {
  const id = 'PERM-002';
  const title = 'Shadow and gshadow restrictive permissions';
  const files = (facts.sensitiveFiles || []).filter(
    (item) => item && (item.category === 'shadow' || item.category === 'gshadow'),
  );
  const basis = {
    id,
    title,
    impact: 'Broad shadow permissions expose password hashes or allow changes to password state.',
    remediation:
      'Restore mode 0600 with root:root, or mode 0640 with root:shadow. This audit never reports hash contents.',
  };
  if (files.length === 0) {
    return check({
      ...basis,
      status: 'SKIPPED',
      description: 'No shadow or gshadow file was available for inspection.',
      evidence: 'No shadow or gshadow files were inspected.',
    });
  }

  const denied = files.filter((item) => item.error && item.error !== 'ENOENT' && typeof item.mode !== 'number');
  const readable = files.filter((item) => item.exists !== false && !item.symlink && typeof item.mode === 'number');
  if (readable.length === 0) {
    return check({
      ...basis,
      status: denied.length > 0 ? 'ERROR' : 'SKIPPED',
      description: 'Shadow file metadata could not be read.',
      evidence: list(denied, (item) => `${item.path} error=${item.error}`),
    });
  }

  const world = readable.filter((item) => isSet(item, 'worldWritable', 0o002));
  const shadowGid = facts.shadowGid;
  const broad = readable.filter((item) => {
    if (world.includes(item)) return false;
    const groupReadAllowed = Number.isInteger(shadowGid) && item.gid === shadowGid;
    return (
      isSet(item, 'worldReadable', 0o004) ||
      isSet(item, 'groupWritable', 0o020) ||
      (isSet(item, 'groupReadable', 0o040) && !groupReadAllowed) ||
      (Number.isInteger(item.uid) && item.uid !== 0)
    );
  });
  const evidence = list(readable, (item) =>
    describe(item, [
      isSet(item, 'worldWritable', 0o002) ? 'world-writable' : null,
      isSet(item, 'groupReadable', 0o040) && Number.isInteger(shadowGid) && item.gid === shadowGid
        ? 'shadow-group-read'
        : null,
    ].filter(Boolean)),
  );

  if (world.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'CRITICAL',
      title: 'Shadow file is world-writable',
      description: 'Every local account can modify a shadow file.',
      evidence: list(world, (item) => describe(item, ['world-writable'])),
    });
  }
  if (broad.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'HIGH',
      title: 'Shadow file permissions are too broad',
      description: 'A shadow file is readable or writable beyond root and the optional shadow group.',
      evidence: list(broad, (item) => describe(item)),
    });
  }
  return check({
    ...basis,
    status: 'PASS',
    description: 'Shadow files restrict access to root, with only an allowed shadow group where present.',
    evidence,
  });
}

// PERM-003: sudoers and sudoers.d. World-writable sudoers files escalate to
// CRITICAL; a world-writable sudoers.d directory is HIGH.
function evaluateSudoers(facts) {
  const id = 'PERM-003';
  const title = 'sudoers and sudoers.d permissions';
  const files = (facts.sensitiveFiles || []).filter(
    (item) => item && item.category === 'sudoers' && item.exists !== false && typeof item.mode === 'number',
  );
  const basis = {
    id,
    title,
    impact: 'Users who can change sudoers or sudoers.d can grant themselves administrative rights.',
    remediation: 'Restore root ownership and mode 0440 on files and 0755 or stricter on the sudoers.d directory.',
  };
  if (files.length === 0) {
    return check({
      ...basis,
      status: 'SKIPPED',
      description: 'No sudoers file or sudoers.d entry was available for inspection.',
      evidence: 'No sudoers files were inspected.',
    });
  }

  const worldFiles = files.filter(
    (item) => !item.isDir && isSet(item, 'worldWritable', 0o002),
  );
  const worldDirs = files.filter(
    (item) => item.isDir && isSet(item, 'worldWritable', 0o002) && !worldFiles.includes(item),
  );
  const groupWritable = files.filter(
    (item) =>
      !worldFiles.includes(item) &&
      !worldDirs.includes(item) &&
      isSet(item, 'groupWritable', 0o020),
  );
  const wrongOwner = files.filter(
    (item) =>
      !worldFiles.includes(item) &&
      !worldDirs.includes(item) &&
      !groupWritable.includes(item) &&
      Number.isInteger(item.uid) &&
      item.uid !== 0,
  );

  if (worldFiles.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'CRITICAL',
      title: 'sudoers file is world-writable',
      description: 'Every local account can change the sudo policy.',
      evidence: list(worldFiles, (item) => describe(item, ['world-writable'])),
    });
  }
  if (worldDirs.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'HIGH',
      title: 'sudoers.d directory is world-writable',
      description: 'Every local account can add or replace sudo policy fragments.',
      evidence: list(worldDirs, (item) => describe(item, ['world-writable'])),
    });
  }
  if (groupWritable.length > 0 || wrongOwner.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'HIGH',
      title: 'sudoers permissions or ownership are too broad',
      description: 'A sudoers file is group-writable or is not owned by root.',
      evidence: list(
        [...groupWritable, ...wrongOwner],
        (item) => describe(item, [isSet(item, 'groupWritable', 0o020) ? 'group-writable' : `uid=${item.uid}`]),
      ),
    });
  }
  return check({
    ...basis,
    status: 'PASS',
    description: 'Inspected sudoers files and directories are root-owned and not group- or world-writable.',
    evidence: list(files, (item) => describe(item)),
  });
}

// PERM-004: host private keys, user private keys and authorized_keys. Host and
// user private keys require 0600-style access; authorized_keys may be readable
// by other accounts but must not be writable by them.
function evaluateSshKeys(facts) {
  const id = 'PERM-004';
  const title = 'SSH host keys, private keys and authorized_keys permissions';
  const files = (facts.sensitiveFiles || []).filter(
    (item) =>
      item &&
      ['sshHostKey', 'sshPrivateKey', 'authorizedKeys'].includes(item.category) &&
      item.exists !== false &&
      !item.symlink &&
      typeof item.mode === 'number',
  );
  const basis = {
    id,
    title,
    impact:
      'A readable host or user private key permits impersonation; a writable authorized_keys file lets another account add an authentication key.',
    remediation:
      'Use mode 0600 and root ownership for host keys, mode 0600 for user private keys, and mode 0600 or 0644 for authorized_keys. Do not replace key material from this audit.',
  };
  if (files.length === 0) {
    return check({
      ...basis,
      status: 'SKIPPED',
      description: 'No SSH host keys, private keys, or authorized_keys files were available for inspection.',
      evidence: 'No SSH key material was inspected.',
    });
  }

  const worldReadableKeys = files.filter(
    (item) =>
      item.category !== 'authorizedKeys' &&
      isSet(item, 'worldReadable', 0o004),
  );
  const wrongHostOwner = files.filter(
    (item) => item.category === 'sshHostKey' && Number.isInteger(item.uid) && item.uid !== 0,
  );
  const looseOther = files.filter(
    (item) =>
      !worldReadableKeys.includes(item) &&
      isSet(item, 'worldWritable', 0o002),
  );
  const looseGroup = files.filter(
    (item) =>
      !worldReadableKeys.includes(item) &&
      !looseOther.includes(item) &&
      item.category !== 'authorizedKeys' &&
      (isSet(item, 'groupReadable', 0o040) || isSet(item, 'groupWritable', 0o020)),
  );
  const writableAuthorized = files.filter(
    (item) =>
      item.category === 'authorizedKeys' &&
      (isSet(item, 'worldWritable', 0o002) || isSet(item, 'groupWritable', 0o020)) &&
      !looseOther.includes(item),
  );

  if (worldReadableKeys.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'CRITICAL',
      title: 'SSH private key is readable by other accounts',
      description: 'A host or user SSH private key is readable by every local account.',
      evidence: list(worldReadableKeys, (item) => describe(item, ['world-readable'])),
    });
  }
  if (looseOther.length > 0 || writableAuthorized.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'HIGH',
      title: 'SSH key material is writable beyond its owner',
      description: 'A private key or authorized_keys file is writable by group or other accounts.',
      evidence: list([...looseOther, ...writableAuthorized], (item) => describe(item, ['writable'])),
    });
  }
  if (looseGroup.length > 0 || wrongHostOwner.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'HIGH',
      title: 'SSH key permissions or ownership are too broad',
      description: 'A private key is group-accessible or a host key is not owned by root.',
      evidence: list([...looseGroup, ...wrongHostOwner], (item) => describe(item)),
    });
  }
  return check({
    ...basis,
    status: 'PASS',
    description: 'Inspected SSH key files are owner-only for private material and not writable by other accounts.',
    evidence: list(files, (item) => describe(item)),
  });
}

// PERM-005: expected setuid/setgid binaries are baseline evidence. Known
// optional helpers are a WARNING at most. An unexpected binary is only a FAIL
// when it is writable or non-root-owned; known distribution ownership stays a
// WARNING so that ordinary packaged binaries are not reported as weaknesses.
function evaluatePrivilegedBaseline(facts) {
  const id = 'PERM-005';
  const title = 'SUID/SGID baseline and unexpected privileged binaries';
  const binaries = (facts.suidBinaries || []).filter(Boolean);
  const basis = {
    id,
    title,
    impact:
      'Setuid and setgid binaries run with the privileges of their owner or group and enlarge the local attack surface when unmanaged.',
    remediation:
      'Keep baseline binaries packaged, root-owned, and unwritable by other accounts. Remove unused optional helpers; investigate unexpected binaries before clearing any bit.',
  };
  if (binaries.length === 0) {
    return check({
      ...basis,
      status: 'SKIPPED',
      description: 'No setuid or setgid binaries were found in the scanned executable roots.',
      evidence: 'No privileged binaries were inspected.',
    });
  }

  const expected = binaries.filter((item) => item.expected);
  const knownExtra = binaries.filter((item) => !item.expected && item.knownExtra);
  const unexpected = binaries.filter((item) => !item.expected && !item.knownExtra);
  const dangerous = unexpected.filter(
    (item) =>
      isSet(item, 'worldWritable', 0o002) ||
      isSet(item, 'groupWritable', 0o020) ||
      (Number.isInteger(item.uid) && item.uid !== 0),
  );

  if (dangerous.length > 0) {
    const severity = dangerous.some((item) => isSet(item, 'worldWritable', 0o002)) ? 'CRITICAL' : 'HIGH';
    return check({
      ...basis,
      status: 'FAIL',
      severity,
      title: 'Unexpected privileged binary has unsafe mode or ownership',
      description: 'An unexpected setuid or setgid binary is writable by other accounts or is not owned by root.',
      evidence: list(dangerous, (item) => describePackage(item)),
    });
  }
  if (unexpected.length > 0) {
    return check({
      ...basis,
      status: 'WARNING',
      severity: 'MEDIUM',
      title: 'Unexpected setuid or setgid binaries require review',
      description:
        'Privileged binaries outside the known baseline were found. They are not reported as a failure when they are root-owned, have a safe mode, and match a distribution package or have unknown ownership.',
      evidence: list(unexpected, (item) => describePackage(item)),
    });
  }
  if (knownExtra.length > 0) {
    return check({
      ...basis,
      status: 'WARNING',
      severity: 'INFO',
      title: 'Known optional privileged binaries are installed',
      description: 'These helpers are part of the known optional baseline and are not treated as a failure.',
      evidence: list(knownExtra, (item) => describePackage(item)),
    });
  }
  return check({
    ...basis,
    status: 'PASS',
    description: 'Only expected distribution setuid and setgid binaries were found in the scanned roots.',
    evidence: `baseline privileged binaries: ${expected.length}; ${list(expected, (item) => describe(item))}`,
  });
}

// PERM-006: a writable privileged binary is a real defect regardless of
// whether its name is in the baseline allow-list.
function evaluateWritablePrivileged(facts) {
  const id = 'PERM-006';
  const title = 'World-writable or writable SUID/SGID binaries';
  const binaries = (facts.suidBinaries || []).filter(Boolean);
  const basis = {
    id,
    title,
    impact: 'Any account able to write a privileged binary can run code with root or group privileges.',
    remediation:
      'Remove group and other write permission immediately and reinstall the owning package if the binary may have changed.',
  };
  if (binaries.length === 0) {
    return check({
      ...basis,
      status: 'SKIPPED',
      description: 'No setuid or setgid binaries were available to test for writability.',
      evidence: 'No privileged binaries were inspected.',
    });
  }
  const writable = binaries.filter(
    (item) => isSet(item, 'worldWritable', 0o002) || isSet(item, 'groupWritable', 0o020),
  );
  if (writable.length === 0) {
    return check({
      ...basis,
      status: 'PASS',
      description: 'No inspected setuid or setgid binary is writable by group or other accounts.',
      evidence: `privileged binaries inspected: ${binaries.length}`,
    });
  }
  const severity = writable.some((item) => isSet(item, 'worldWritable', 0o002)) ? 'CRITICAL' : 'HIGH';
  return check({
    ...basis,
    status: 'FAIL',
    severity,
    title: 'Privileged binary is writable by other accounts',
    description: 'One or more setuid or setgid binaries are world- or group-writable.',
    evidence: list(
      writable,
      (item) =>
        describe(item, [isSet(item, 'worldWritable', 0o002) ? 'world-writable' : 'group-writable']),
    ),
  });
}

// PERM-007: shared temporary directories must keep the sticky bit so users
// cannot delete or rename files belonging to other accounts.
function evaluateTempDirectories(facts) {
  const id = 'PERM-007';
  const title = 'World-writable temporary directories have a sticky bit';
  const dirs = (facts.tempDirs || []).filter(Boolean);
  const basis = {
    id,
    title,
    impact: 'Without the sticky bit, any local account can delete or rename files owned by other accounts in a shared directory.',
    remediation: 'Restore mode 1777 on the shared temporary directory with root ownership, or remove world write when sharing is not needed.',
  };
  if (dirs.length === 0) {
    return check({
      ...basis,
      status: 'SKIPPED',
      description: 'No shared temporary directory was inspected.',
      evidence: 'No temporary directories were inspected.',
    });
  }

  const denied = dirs.filter((item) => ['EACCES', 'EPERM', 'permission_denied'].includes(item.error));
  const present = dirs.filter(
    (item) => item.exists !== false && !item.error && typeof item.mode === 'number',
  );
  const symlinks = present.filter((item) => item.symlink);
  const withoutSticky = present.filter(
    (item) => !item.symlink && !isSet(item, 'sticky', 0o1000),
  );
  const withSticky = present.filter(
    (item) => !item.symlink && isSet(item, 'sticky', 0o1000),
  );

  if (withoutSticky.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'HIGH',
      title: 'Temporary directory is missing the sticky bit',
      description: 'A shared temporary directory does not have the sticky bit set.',
      evidence: list(withoutSticky, (item) => describe(item, ['no-sticky-bit'])),
    });
  }
  if (symlinks.length > 0) {
    return check({
      ...basis,
      status: 'WARNING',
      severity: 'MEDIUM',
      title: 'Temporary directory path is a symbolic link',
      description: 'The auditor recorded the link with lstat and did not follow it, so its target was not assessed.',
      evidence: list(symlinks, (item) => describe(item, ['symlink-not-followed'])),
    });
  }
  if (present.length === 0) {
    return check({
      ...basis,
      status: denied.length > 0 ? 'ERROR' : 'SKIPPED',
      description:
        denied.length > 0
          ? 'Temporary directory metadata could not be read with the current privileges.'
          : 'The inspected temporary directories are not present on this host.',
      evidence:
        denied.length > 0
          ? list(denied, (item) => `${item.path} error=${item.error}`)
          : list(dirs.filter((item) => item.error), (item) => `${item.path} error=${item.error}`),
    });
  }
  if (denied.length > 0) {
    return check({
      ...basis,
      status: 'ERROR',
      description: 'At least one shared temporary directory could not be checked because access was denied.',
      evidence: `${list(withSticky, (item) => describe(item, ['sticky']))}; unreadable: ${list(denied, (item) => `${item.path} error=${item.error}`)}`,
    });
  }
  return check({
    ...basis,
    status: 'PASS',
    description: 'Every inspected shared temporary directory has the sticky bit set.',
    evidence: list(withSticky, (item) => describe(item, ['sticky'])),
  });
}

// PERM-008: unexpected world-writable locations. Known shared temporary
// directories and privileged binaries are handled by their own checks and are
// not repeated here.
function evaluateWorldWritable(facts) {
  const id = 'PERM-008';
  const title = 'Unexpected world-writable directories and files';
  const paths = (facts.worldWritablePaths || []).filter(Boolean);
  const scan = supervise(facts);
  const basis = {
    id,
    title,
    impact:
      'Unprivileged accounts can change unexpected world-writable paths, which may alter configuration or code used by other users.',
    remediation:
      'Remove world write unless a documented shared workflow requires it, and keep security-relevant paths root-owned.',
  };
  const sensitiveFiles = paths.filter((item) => !item.isDir && item.sensitive);
  const sensitiveDirs = paths.filter((item) => item.isDir && item.sensitive && !sensitiveFiles.includes(item));
  const ordinary = paths.filter(
    (item) => !sensitiveFiles.includes(item) && !sensitiveDirs.includes(item),
  );

  if (sensitiveFiles.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'CRITICAL',
      title: 'Unexpected world-writable sensitive file',
      description: 'A security-relevant file is writable by every local account.',
      evidence: list(sensitiveFiles, (item) => describe(item, ['world-writable'])),
    });
  }
  if (sensitiveDirs.length > 0) {
    return check({
      ...basis,
      status: 'FAIL',
      severity: 'HIGH',
      title: 'Unexpected world-writable sensitive directory',
      description: 'A security-relevant directory is writable by every local account.',
      evidence: list(sensitiveDirs, (item) => describe(item, ['world-writable'])),
    });
  }
  if (ordinary.length > 0) {
    return check({
      ...basis,
      status: 'WARNING',
      severity: 'LOW',
      title: 'Unexpected world-writable paths are present',
      description: 'World-writable paths outside the shared temporary directories were observed and should be reviewed.',
      evidence: list(ordinary, (item) => describe(item, [item.isDir ? 'directory' : 'file', 'world-writable'])),
    });
  }
  if (scan.truncated) {
    return check({
      ...basis,
      status: 'WARNING',
      severity: 'MEDIUM',
      description: 'The bounded scan reached its file or time limit, so an incomplete tree cannot be reported as clear.',
      evidence: `scan visited ${scan.visited} file(s) of an allowed ${scan.maxFiles ?? 'unknown'}; truncated=${scan.truncated}`,
    });
  }
  if (scan.denied > 0) {
    return check({
      ...basis,
      status: 'WARNING',
      severity: 'LOW',
      description: 'No unexpected world-writable paths were found, but some paths could not be read.',
      evidence: `unreadable paths: ${scan.denied}`,
    });
  }
  if (scan.visited === 0) {
    return check({
      ...basis,
      status: 'SKIPPED',
      description: 'No paths were scanned for unexpected world-writable locations.',
      evidence: 'No regular files were visited during the bounded scan.',
    });
  }
  return check({
    ...basis,
    status: 'PASS',
    description: 'No unexpected world-writable paths were found within the bounded scan.',
    evidence: `scan visited ${scan.visited} file(s); maxFiles=${scan.maxFiles ?? 'unknown'}; timeoutMs=${scan.timeoutMs ?? 'unknown'}`,
  });
}

// PERM-009: symlinks are recorded with lstat and never followed. They warrant
// visibility, not an automatic failure.
function evaluateSymlinks(facts) {
  const id = 'PERM-009';
  const title = 'Symlinks on sensitive paths are handled safely';
  const symlinks = (facts.symlinks || []).filter(Boolean);
  return check({
    id,
    title,
    status: symlinks.length > 0 ? 'WARNING' : 'PASS',
    severity: 'INFO',
    description:
      symlinks.length > 0
        ? 'Symbolic links were encountered on inspected paths. The auditor recorded the links with lstat and did not follow them or report their contents.'
        : 'No symbolic links were encountered on inspected sensitive paths. The auditor used lstat and did not follow links.',
    evidence:
      symlinks.length > 0
        ? list(symlinks, (item) => describe(item, [item.sensitive ? 'sensitive-path' : 'inspected-path', 'symlink-not-followed']))
        : 'No symlinks were encountered; lstat was used for all inspected paths.',
    impact:
      'A link can redirect a later privileged edit to a different file, but a link by itself does not prove that the target is unsafe.',
    remediation: 'Review each listed link and replace unexpected links with real root-owned files after confirming the intended target.',
  });
}

// PERM-010: package ownership of unexpected privileged binaries, plus the
// completeness of the bounded scan. Unknown ownership and truncation are never
// reported as a pass.
function evaluateVerification(facts) {
  const id = 'PERM-010';
  const title = 'Package ownership verification and bounded scan completeness';
  const scan = supervise(facts);
  const binaries = (facts.suidBinaries || []).filter(Boolean);
  const unexpected = binaries.filter((item) => !item.expected && !item.knownExtra);
  const unknown = unexpected.filter((item) => item.package?.status !== 'owned');
  const basis = {
    id,
    title,
    impact:
      'Without package ownership or a complete scan, an unexpected privileged binary cannot be confirmed as a legitimate distribution file.',
    remediation:
      'Rerun with dpkg-query available and with a file limit large enough to finish the scan. Investigate any binary that has no owning package.',
  };

  if (scan.truncated) {
    return check({
      ...basis,
      status: 'WARNING',
      severity: 'MEDIUM',
      description: 'The bounded scan stopped at its file or time limit, so completeness is not confirmed.',
      evidence: `truncated=true; visited=${scan.visited}; maxFiles=${scan.maxFiles ?? 'unknown'}; timeoutMs=${scan.timeoutMs ?? 'unknown'}`,
    });
  }
  if (unknown.length > 0) {
    return check({
      ...basis,
      status: 'WARNING',
      severity: 'MEDIUM',
      description:
        'Package ownership could not be confirmed for one or more unexpected privileged binaries. Unknown is not reported as a pass.',
      evidence: list(unknown, (item) => describePackage(item)),
    });
  }
  if (scan.denied > 0) {
    return check({
      ...basis,
      status: 'WARNING',
      severity: 'LOW',
      description: 'The scan completed but some paths were unreadable, so those paths are unverified.',
      evidence: `unreadable paths: ${scan.denied}`,
    });
  }
  return check({
    ...basis,
    status: 'PASS',
    description:
      unexpected.length > 0
        ? 'Every unexpected privileged binary matched an owning distribution package and the bounded scan completed.'
        : 'No unexpected privileged binary required package verification and the bounded scan completed.',
    evidence:
      unexpected.length > 0
        ? list(unexpected, (item) => describePackage(item))
        : `privileged binaries inspected: ${binaries.length}; visited=${scan.visited}`,
  });
}

// PERM-011: mount options on shared temporary filesystems. Only findmnt
// metadata collected by the scanner is consumed. Missing, denied, or partial
// data is never a pass, and Debian-family defaults are not treated as a
// failure. noexec is recorded but is not required for shared temp directories.
function evaluateMountOptions(facts) {
  const id = 'PERM-011';
  const title = 'Mount options for shared temporary filesystems';
  const mounts = (facts.mounts || []).filter(Boolean);
  const family = facts.distribution?.family === 'debian' ? 'debian' : 'other';
  const basis = {
    id,
    title,
    impact:
      'Mount options such as nosuid and nodev can limit privilege escalation through files created by other accounts on shared temporary filesystems.',
    remediation:
      'Review the mount options against local policy before adding nosuid or nodev to a shared temporary filesystem. noexec is not required for shared temporary directories and is not a failure by itself.',
  };
  const render = (items) =>
    list(items, (item) => {
      const options = (Array.isArray(item.options) ? item.options : []).filter(
        (option) => typeof option === 'string' && /^[\w.:@/-]+$/.test(option),
      );
      const shown = options.length > 0 ? options.join(',') : 'none';
      return `${item.path} family=${family} availability=${item.availability || 'unavailable'} options=${shown}`;
    });
  const unusable = new Set(['permission_denied', 'timeout', 'truncated', 'error']);
  const errored = mounts.filter((item) => unusable.has(item.availability));
  const inspected = mounts.filter(
    (item) =>
      item.availability === 'ok' && Array.isArray(item.options) && item.options.length > 0,
  );
  const noexecNote =
    'noexec is recorded in the evidence but is not required for shared temporary directories, so its absence is not a failure.';

  if (errored.length > 0) {
    return check({
      ...basis,
      status: 'ERROR',
      description: `findmnt could not report mount options for at least one temporary filesystem. The result is unknown, not a pass. ${noexecNote}`,
      evidence: render(errored),
    });
  }
  if (mounts.length === 0 || inspected.length === 0) {
    return check({
      ...basis,
      status: 'SKIPPED',
      description: `No usable mount data was available from findmnt. The options are unverified, not a pass. ${noexecNote}`,
      evidence: mounts.length === 0 ? 'No mount data was available.' : render(mounts),
    });
  }

  const hardened = inspected.every((item) => {
    const options = item.options.map((option) => String(option).toLowerCase());
    return options.includes('nosuid') && options.includes('nodev');
  });
  if (hardened) {
    return check({
      ...basis,
      status: 'PASS',
      description: `Every inspected temporary filesystem reports both nosuid and nodev. ${noexecNote}`,
      evidence: render(inspected),
    });
  }
  if (family === 'debian') {
    return check({
      ...basis,
      status: 'SKIPPED',
      description: `Default Debian-family mounts commonly omit nosuid and nodev; their absence is NOT treated as a failure here. The sticky bit is assessed by PERM-007, and this check draws no conclusion about mount hardening. ${noexecNote}`,
      evidence: render(inspected),
    });
  }
  return check({
    ...basis,
    status: 'WARNING',
    description: `The inspected mount options lack nosuid or nodev, so the hardening posture is unverified and should be reviewed against local policy. This is not a pass. ${noexecNote}`,
    evidence: render(inspected),
  });
}

export function evaluatePermissionChecks(facts = {}) {
  const data = facts || {};
  return [
    evaluateSensitiveFiles(data),
    evaluateShadow(data),
    evaluateSudoers(data),
    evaluateSshKeys(data),
    evaluatePrivilegedBaseline(data),
    evaluateWritablePrivileged(data),
    evaluateTempDirectories(data),
    evaluateWorldWritable(data),
    evaluateSymlinks(data),
    evaluateVerification(data),
    evaluateMountOptions(data),
  ];
}
