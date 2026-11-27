import {
  isInteractiveShell,
  parseGroup,
  parsePasswd,
  parseShadowDetails,
  parseShadowStates,
} from '../../utils/accounts.js';

const REFERENCE = 'https://man7.org/linux/man-pages/man5/passwd.5.html';
const ADMIN_GROUPS = ['sudo', 'wheel', 'admin'];
const MIN_USER_UID = 1000;
const MAX_USER_UID = 65534;
const MAX_AGE_DAYS = 365;
const EVIDENCE_LIMIT = 20;
const MAX_RULE_LENGTH = 180;

// Crypt hashes and long opaque tokens are never allowed into a check record.
const REDACTIONS = [/\$[^$\s:]{1,32}\$[^$\s:]{1,32}\$[^$\s:]{4,}/g, /\b[A-Za-z0-9+/=_-]{24,}\b/g];

// An unreadable source is an unknown result, never a clean one.
const UNVERIFIED_NOTE =
  'Evidence is unavailable, so the result is unknown rather than a pass; root privileges may be required to read it.';

function redact(value) {
  let text = String(value ?? '');
  for (const pattern of REDACTIONS) text = text.replace(pattern, '[redacted]');
  return text;
}

function check(fields) {
  return {
    module: 'USERS',
    reference: REFERENCE,
    severity: 'INFO',
    ...fields,
    evidence: redact(String(fields.evidence ?? '')),
  };
}

function listed(values, fallback = 'none') {
  return values.length > 0 ? values.join(', ') : fallback;
}

function severityFor(status, severity = 'INFO') {
  if (status === 'PASS' || status === 'ERROR' || status === 'SKIPPED' || status === 'NOT_APPLICABLE') return 'INFO';
  return severity;
}

function normalizedRule(text) {
  return redact(String(text ?? '').replace(/\s+/g, ' ').trim()).slice(0, MAX_RULE_LENGTH);
}

function normalizePasswd(value) {
  if (value === undefined || value === null) return null;
  if (typeof value === 'string') return parsePasswd(value);
  if (Array.isArray(value)) return { accounts: value, invalid: [] };
  return { accounts: value.accounts || [], invalid: value.invalid || [] };
}

function normalizeGroups(value) {
  if (value === undefined || value === null) return null;
  if (typeof value === 'string') return parseGroup(value);
  if (Array.isArray(value)) return { groups: value, invalid: [] };
  return { groups: value.groups || [], invalid: value.invalid || [] };
}

function normalizeShadow(value) {
  if (value === undefined || value === null) return null;
  if (typeof value === 'string') return parseShadowStates(value);
  if (Array.isArray(value)) return { states: value, invalid: [] };
  return { states: value.states || [], invalid: value.invalid || [] };
}

function normalizeDetails(value, shadow) {
  const source = value ?? null;
  if (source === null) return shadow?.states?.map((entry) => ({ ...entry })) || [];
  if (typeof source === 'string') return parseShadowDetails(source);
  if (Array.isArray(source)) return source;
  if (Array.isArray(source.entries)) return source.entries;
  if (Array.isArray(source.accounts)) return source.accounts;
  if (Array.isArray(source.details)) return source.details;
  return [];
}

function classifyNopasswd(rule) {
  const commandPart = String(rule || '').replace(/nopasswd\s*:/gi, ' ');
  return /(^|[^A-Za-z])ALL([^A-Za-z]|$)|[*]/.test(commandPart) ? 'broad' : 'specific';
}

function nopasswdEntry(value) {
  if (typeof value === 'string') {
    const rule = normalizedRule(value);
    return { source: 'sudoers', line: null, rule, kind: classifyNopasswd(rule) };
  }
  const rule = normalizedRule(value?.rule ?? value?.text ?? value?.normalized ?? value?.lineText ?? '');
  return {
    source: String(value?.source ?? value?.path ?? 'sudoers'),
    line: value?.line ?? null,
    rule,
    kind: value?.kind === 'broad' || value?.kind === 'specific' ? value.kind : classifyNopasswd(rule),
  };
}

function normalizeSudoers(value) {
  if (!value) return { availability: 'missing', files: [], nopasswd: [], limitations: [] };
  if (typeof value === 'string') {
    const nopasswd = String(value)
      .split('\n')
      .filter((line) => /nopasswd/i.test(line))
      .map((line) => nopasswdEntry(line));
    return { availability: 'ok', files: ['/etc/sudoers'], nopasswd, limitations: [] };
  }
  const nopasswd = value.nopasswd ?? value.entries ?? [];
  return {
    availability: value.availability ?? (value.files?.length > 0 ? 'ok' : 'missing'),
    files: value.files || [],
    nopasswd: Array.isArray(nopasswd) ? nopasswd : [],
    limitations: value.limitations || [],
  };
}

function accountShell(account) {
  return typeof account.shell === 'string' ? account.shell : '';
}

function accountInteractive(account) {
  if (typeof account.interactive === 'boolean') return account.interactive;
  return isInteractiveShell(accountShell(account));
}

function adminMembers(group, accounts) {
  const members = new Set(Array.isArray(group.members) ? group.members : []);
  for (const account of accounts) {
    if (account.gid === group.gid) members.add(account.name);
  }
  return [...members].sort();
}

function accessLabel(access) {
  if (access === 'ok') return 'readable';
  if (access === 'unreadable' || access === 'denied' || access === 'permission_denied') return 'unreadable';
  if (access === 'missing') return 'missing';
  return 'not available';
}

/**
 * Pure check engine for the user and privilege module. It consumes already
 * gathered, hash-free snapshots and returns stable, string-evidence checks.
 */
export function evaluateUserChecks(input = {}) {
  const passwd = normalizePasswd(input.passwd);
  const groups = normalizeGroups(input.groups);
  const shadow = normalizeShadow(input.shadow);
  const details = normalizeDetails(input.shadowDetails ?? input.shadowText ?? null, shadow);
  const sudoers = normalizeSudoers(input.sudoers);
  const accounts = passwd?.accounts || [];
  const groupList = groups?.groups || [];
  const byName = new Map(accounts.map((account) => [account.name, account]));

  const passwdAccess = input.passwdAccess ?? (passwd === null ? 'missing' : 'ok');
  const groupAccess = input.groupAccess ?? (groups === null ? 'missing' : 'ok');
  const shadowAccess =
    input.shadowAccess ?? (shadow === null && input.shadowDetails == null && input.shadowText == null ? 'not-provided' : 'ok');
  const databasesUnavailable = passwdAccess !== 'ok' || groupAccess !== 'ok';
  const shadowUnavailable = shadowAccess === 'unreadable' || shadowAccess === 'missing';

  const adminGroups = ADMIN_GROUPS.map((name) => groupList.find((group) => group.name === name)).filter(Boolean);
  const adminInventory = ADMIN_GROUPS.map((name) => {
    const group = groupList.find((item) => item.name === name);
    if (!group) return `${name}: not defined`;
    return `${name}: ${listed(adminMembers(group, accounts), 'no members')}`;
  });

  const byUid = new Map();
  for (const account of accounts) {
    const bucket = byUid.get(account.uid) || [];
    bucket.push(account);
    byUid.set(account.uid, bucket);
  }
  const duplicates = [...byUid.entries()].filter(([, bucket]) => bucket.length > 1);
  const uidZero = byUid.get(0) || [];

  const systemInAdmin = [];
  const unknownAdminMembers = [];
  for (const group of adminGroups) {
    for (const name of adminMembers(group, accounts)) {
      const account = byName.get(name);
      if (!account) {
        unknownAdminMembers.push(`${group.name}:${name}`);
        continue;
      }
      if (account.uid !== 0 && account.uid < MIN_USER_UID) {
        systemInAdmin.push(`${name} (uid=${account.uid}) in ${group.name}`);
      }
    }
  }

  const interactiveSystem = accounts.filter(
    (account) => account.uid > 0 && account.uid < MIN_USER_UID && accountInteractive(account),
  );
  const interactiveUsers = accounts.filter(
    (account) => account.uid >= MIN_USER_UID && account.uid < MAX_USER_UID && accountInteractive(account),
  );

  const emptyPasswords = [];
  for (const account of accounts) {
    if (account.passwordState === 'empty') emptyPasswords.push(`${account.name} (passwd)`);
  }
  if (shadowAccess === 'ok') {
    const seen = new Set();
    for (const entry of [...(shadow?.states || []), ...details]) {
      if (entry.passwordState !== 'empty' || seen.has(entry.name)) continue;
      seen.add(entry.name);
      emptyPasswords.push(`${entry.name} (shadow)`);
    }
  }
  const hashInPasswd = accounts
    .filter((account) => account.passwordState === 'hash-present')
    .map((account) => account.name);

  const nopasswd = sudoers.nopasswd.map(nopasswdEntry).filter((entry) => entry.rule);
  const broadNopasswd = nopasswd.filter((entry) => entry.kind === 'broad');

  const detailsByName = new Map(details.map((entry) => [entry.name, entry]));
  const weakAging = [];
  const soundAging = [];
  for (const account of interactiveUsers) {
    const entry = detailsByName.get(account.name);
    const maxDays = entry?.maxDays ?? null;
    const lastChange = entry?.lastChange ?? null;
    const label = `${account.name} (maxDays=${maxDays ?? 'missing'}, lastChange=${lastChange ?? 'missing'})`;
    if (entry && Number.isFinite(maxDays) && maxDays >= 0 && maxDays <= MAX_AGE_DAYS && Number.isFinite(lastChange)) {
      soundAging.push(label);
    } else {
      weakAging.push(label);
    }
  }

  const homeAnomalies = accounts.filter((account) => {
    if (!accountInteractive(account)) return false;
    const home = typeof account.home === 'string' ? account.home : '';
    return !home || !home.startsWith('/') || (home === '/' && account.uid !== 0);
  });
  const outOfRange = accounts.filter((account) => accountInteractive(account) && (account.uid < 0 || account.uid >= MAX_USER_UID));

  const status001 = databasesUnavailable ? 'ERROR' : 'PASS';
  const status002 = databasesUnavailable
    ? 'ERROR'
    : uidZero.length === 1 && uidZero[0].name === 'root'
      ? 'PASS'
      : uidZero.length > 1
        ? 'FAIL'
        : 'WARNING';
  const status003 = databasesUnavailable ? 'ERROR' : duplicates.length > 0 ? 'FAIL' : 'PASS';
  const status004 = databasesUnavailable ? 'ERROR' : 'PASS';
  const status005 = databasesUnavailable ? 'ERROR' : systemInAdmin.length > 0 ? 'FAIL' : 'PASS';
  const status006 = databasesUnavailable ? 'ERROR' : interactiveSystem.length > 0 ? 'WARNING' : 'PASS';
  const status007 = passwdAccess !== 'ok' || shadowUnavailable ? 'ERROR' : emptyPasswords.length > 0 ? 'FAIL' : 'PASS';
  const status008 = passwdAccess !== 'ok' ? 'ERROR' : hashInPasswd.length > 0 ? 'FAIL' : 'PASS';
  const status009 = sudoers.availability === 'ok' ? 'PASS' : sudoers.availability === 'missing' ? 'SKIPPED' : 'ERROR';
  const status010 =
    sudoers.availability === 'unreadable' || sudoers.availability === 'partial'
      ? 'ERROR'
      : sudoers.availability !== 'ok'
        ? 'SKIPPED'
        : nopasswd.length > 0
          ? 'WARNING'
          : 'PASS';
  const status011 = shadowUnavailable
    ? 'ERROR'
    : shadowAccess !== 'ok'
      ? 'SKIPPED'
      : weakAging.length > 0
        ? 'WARNING'
        : 'PASS';
  const status012 =
    databasesUnavailable || unknownAdminMembers.length + outOfRange.length + homeAnomalies.length > 0
      ? databasesUnavailable
        ? 'ERROR'
        : 'WARNING'
      : 'PASS';

  return [
    check({
      id: 'USR-001',
      title: 'Account databases readable',
      status: status001,
      description: databasesUnavailable
        ? `The passwd or group database could not be read, so the remaining account checks are incomplete. ${UNVERIFIED_NOTE}`
        : 'The passwd and group databases were read successfully.',
      evidence: `passwd: ${accessLabel(passwdAccess)}; group: ${accessLabel(groupAccess)}`,
      impact: databasesUnavailable
        ? 'Privileged and empty-password accounts may exist without being listed.'
        : 'The account inventory in this audit is based on readable system databases.',
      remediation: databasesUnavailable
        ? 'Grant read access to the account databases and rerun the audit. Unreadable databases are never reported as a pass.'
        : 'Keep the account databases readable by the auditor and protected from unprivileged changes.',
    }),
    check({
      id: 'USR-002',
      title: 'UID 0 accounts',
      status: status002,
      severity: severityFor(status002, uidZero.length > 1 ? 'HIGH' : 'MEDIUM'),
      description: databasesUnavailable
        ? `UID 0 ownership could not be confirmed because the account databases are unavailable. ${UNVERIFIED_NOTE}`
        : uidZero.length === 1 && uidZero[0].name === 'root'
          ? 'Exactly one root account holds UID 0.'
          : uidZero.length > 1
            ? 'More than one account shares UID 0.'
            : 'No account with UID 0 was found, or the UID 0 account is not named root.',
      evidence: databasesUnavailable
        ? `passwd: ${accessLabel(passwdAccess)}; group: ${accessLabel(groupAccess)}`
        : `UID 0 accounts: ${listed(uidZero.map((account) => account.name), 'none')}`,
      impact: databasesUnavailable
        ? 'Unexpected superuser accounts cannot be ruled out.'
        : 'Every UID 0 account has unrestricted root privileges.',
      remediation:
        'Keep exactly one root account with UID 0 and remove or renumber any other UID 0 account after confirming it is not required.',
    }),
    check({
      id: 'USR-003',
      title: 'Duplicate UIDs',
      status: status003,
      severity: severityFor(status003, duplicates.some(([uid]) => uid === 0) ? 'HIGH' : 'MEDIUM'),
      description: databasesUnavailable
        ? `Duplicate UIDs could not be checked without readable account databases. ${UNVERIFIED_NOTE}`
        : duplicates.length > 0
          ? 'One or more UIDs are shared by multiple accounts.'
          : 'Every account has a distinct UID.',
      evidence: databasesUnavailable
        ? `passwd: ${accessLabel(passwdAccess)}`
        : duplicates.length > 0
          ? duplicates.map(([uid, bucket]) => `uid=${uid}: ${bucket.map((account) => account.name).join(', ')}`).join('; ')
          : 'no duplicate UIDs found',
      impact: 'Shared UIDs blur accountability and can grant one account the file rights of another.',
      remediation: 'Assign a unique UID to every account that should remain, starting with any shared UID 0.',
    }),
    check({
      id: 'USR-004',
      title: 'Administrative group membership',
      status: status004,
      description: databasesUnavailable
        ? `Administrative group membership could not be inventoried. ${UNVERIFIED_NOTE}`
        : 'Membership of sudo, wheel, and admin was inventoried. This is an inventory record, not a verdict.',
      evidence: databasesUnavailable
        ? `group: ${accessLabel(groupAccess)}`
        : adminInventory.join('; '),
      impact: 'Members of these groups can administer the host after they authenticate.',
      remediation: 'Review the listed members periodically and confirm each account still needs administrative rights.',
    }),
    check({
      id: 'USR-005',
      title: 'System accounts in administrative groups',
      status: status005,
      severity: severityFor(status005, 'HIGH'),
      description: databasesUnavailable
        ? `Administrative group membership could not be checked. ${UNVERIFIED_NOTE}`
        : systemInAdmin.length > 0
          ? 'One or more system accounts belong to an administrative group.'
          : 'No system account was found in an administrative group.',
      evidence: databasesUnavailable
        ? `group: ${accessLabel(groupAccess)}`
        : systemInAdmin.length > 0
          ? systemInAdmin.join('; ')
          : 'no system accounts in sudo, wheel, or admin',
      impact: 'A service account with administrative rights is a high-value target if that service is compromised.',
      remediation: 'Remove service accounts from administrative groups unless a documented duty requires the membership.',
    }),
    check({
      id: 'USR-006',
      title: 'Interactive shells on system accounts',
      status: status006,
      severity: severityFor(status006, 'MEDIUM'),
      description: databasesUnavailable
        ? `System account shells could not be checked. ${UNVERIFIED_NOTE}`
        : interactiveSystem.length > 0
          ? 'One or more system accounts can start an interactive session.'
          : 'System accounts do not have interactive shells.',
      evidence: databasesUnavailable
        ? `passwd: ${accessLabel(passwdAccess)}`
        : interactiveSystem.length > 0
          ? interactiveSystem.map((account) => `${account.name} (uid=${account.uid}, shell=${accountShell(account)})`).join('; ')
          : 'no interactive shells on system accounts',
      impact: 'A compromised service account is easier to use interactively when it has a login shell.',
      remediation: 'Set unused service shells to nologin and keep an interactive shell only where documentation requires it.',
    }),
    check({
      id: 'USR-007',
      title: 'Empty password fields',
      status: status007,
      severity: severityFor(status007, 'CRITICAL'),
      description:
        passwdAccess !== 'ok' || shadowUnavailable
          ? `An empty password field could not be ruled out because passwd or shadow is unavailable. ${UNVERIFIED_NOTE}`
          : emptyPasswords.length > 0
            ? 'One or more accounts have an empty password field in passwd or shadow.'
            : 'No empty password field was found in the readable account databases.',
      evidence:
        passwdAccess !== 'ok' || shadowUnavailable
          ? `passwd: ${accessLabel(passwdAccess)}; shadow: ${accessLabel(shadowAccess)}`
          : emptyPasswords.length > 0
            ? emptyPasswords.join('; ')
            : `no empty password fields (shadow: ${accessLabel(shadowAccess)})`,
      impact: 'An empty password field can allow authentication without a secret where the system honors it.',
      remediation: 'Lock the listed accounts and set a real authentication method. Do not copy password fields into reports.',
    }),
    check({
      id: 'USR-008',
      title: 'Password hashes stored in passwd',
      status: status008,
      severity: severityFor(status008, 'CRITICAL'),
      description:
        passwdAccess !== 'ok'
          ? `passwd could not be read, so exposed hashes cannot be ruled out. ${UNVERIFIED_NOTE}`
          : hashInPasswd.length > 0
            ? 'One or more accounts store a password hash directly in passwd.'
            : 'No password hash is stored in passwd.',
      evidence:
        passwdAccess !== 'ok'
          ? `passwd: ${accessLabel(passwdAccess)}`
          : hashInPasswd.length > 0
            ? `password hash in passwd: ${hashInPasswd.join(', ')}`
            : 'no password hashes stored in passwd',
      impact: 'passwd is world-readable, so a hash stored there is exposed to every local account.',
      remediation: 'Move authentication to shadow and lock or reset any credential whose hash was exposed in passwd.',
    }),
    check({
      id: 'USR-009',
      title: 'Sudoers configuration present and readable',
      status: status009,
      description:
        sudoers.availability === 'ok'
          ? 'Sudoers configuration was found and read without following links.'
          : sudoers.availability === 'missing'
            ? `No sudoers configuration file was found; privileges could not be inspected. ${UNVERIFIED_NOTE}`
            : `Sudoers configuration could not be read reliably. ${UNVERIFIED_NOTE}`,
      evidence:
        sudoers.availability === 'ok'
          ? `readable sudoers files: ${listed(sudoers.files, 'none')}`
          : `sudoers: ${accessLabel(sudoers.availability)}; ${listed(sudoers.limitations, 'no further detail')}`,
      impact: 'Unreviewed sudoers files can grant privileges that this audit cannot see.',
      remediation:
        'Keep sudoers readable by the auditor and rerun with sufficient privileges. Missing or unreadable sudoers is never a pass.',
    }),
    check({
      id: 'USR-010',
      title: 'NOPASSWD privileges in sudoers',
      status: status010,
      severity: severityFor(status010, broadNopasswd.length > 0 ? 'HIGH' : 'MEDIUM'),
      description:
        sudoers.availability === 'unreadable' || sudoers.availability === 'partial'
          ? `NOPASSWD rules could not be checked because sudoers is not fully readable. ${UNVERIFIED_NOTE}`
          : sudoers.availability !== 'ok'
            ? `No readable sudoers configuration was available for a NOPASSWD review. ${UNVERIFIED_NOTE}`
            : nopasswd.length > 0
              ? 'One or more sudoers rules allow command execution without a password.'
              : 'No NOPASSWD rule was found in the readable sudoers files.',
      evidence:
        sudoers.availability === 'unreadable' || sudoers.availability === 'partial'
          ? `sudoers: ${accessLabel(sudoers.availability)}; ${listed(sudoers.limitations, 'no further detail')}`
          : sudoers.availability !== 'ok'
            ? `sudoers: ${accessLabel(sudoers.availability)}`
            : nopasswd.length > 0
              ? nopasswd
                  .slice(0, EVIDENCE_LIMIT)
                  .map((entry) => `${entry.source}${entry.line ? `:${entry.line}` : ''} NOPASSWD ${entry.rule} (${entry.kind})`)
                  .join('; ')
              : `no NOPASSWD rules found in ${sudoers.files.length} readable sudoers file(s)`,
      impact:
        'A NOPASSWD rule lets the listed account or group run commands without re-authenticating, which weakens accountability.',
      remediation:
        'Require a password for administrative commands, or restrict any NOPASSWD rule to the narrowest specific command and account.',
    }),
    check({
      id: 'USR-011',
      title: 'Password aging policy on interactive accounts',
      status: status011,
      severity: severityFor(status011, 'INFO'),
      description: shadowUnavailable
        ? `Password aging could not be checked because shadow is unavailable. ${UNVERIFIED_NOTE}`
        : shadowAccess !== 'ok'
          ? `Shadow aging data was not supplied for this audit. ${UNVERIFIED_NOTE}`
          : weakAging.length > 0
            ? 'One or more interactive accounts do not have a bounded password lifetime.'
            : 'Interactive accounts have a bounded maximum password age and a recorded last change.',
      evidence: shadowUnavailable
        ? `shadow: ${accessLabel(shadowAccess)}`
        : shadowAccess !== 'ok'
          ? `shadow: ${accessLabel(shadowAccess)}`
          : interactiveUsers.length === 0
            ? 'no interactive user accounts found'
            : [
                weakAging.length > 0 ? `weak aging: ${weakAging.slice(0, EVIDENCE_LIMIT).join('; ')}` : '',
                soundAging.length > 0 ? `bounded aging: ${soundAging.slice(0, EVIDENCE_LIMIT).join('; ')}` : '',
              ]
                .filter(Boolean)
                .join('; '),
      impact: 'Unbounded password lifetimes keep a stolen credential usable indefinitely.',
      remediation: 'Set a maximum password age of 365 days or less and keep last-change fields current on interactive accounts.',
    }),
    check({
      id: 'USR-012',
      title: 'Unusual account indicators',
      status: status012,
      severity: severityFor(status012, 'MEDIUM'),
      description: databasesUnavailable
        ? `Unusual account indicators could not be checked without readable account databases. ${UNVERIFIED_NOTE}`
        : 'Unknown administrative members, interactive accounts outside the expected UID range, and home directory anomalies were reviewed.',
      evidence: databasesUnavailable
        ? `passwd: ${accessLabel(passwdAccess)}; group: ${accessLabel(groupAccess)}`
        : [
            unknownAdminMembers.length > 0 ? `unknown admin member: ${unknownAdminMembers.join(', ')}` : '',
            outOfRange.length > 0 ? `interactive UID outside range: ${outOfRange.map((account) => `${account.name} (uid=${account.uid})`).join(', ')}` : '',
            homeAnomalies.length > 0 ? `home anomaly: ${homeAnomalies.map((account) => `${account.name} (home=${typeof account.home === 'string' ? account.home : ''})`).join(', ')}` : '',
          ]
            .filter(Boolean)
            .join('; ') || 'no unusual account indicators found',
      impact: 'Unexpected members or home paths can hide who can administer the host or where account data is stored.',
      remediation: 'Confirm each listed indicator is intentional and remove stale members or correct anomalous home directories.',
    }),
  ];
}
