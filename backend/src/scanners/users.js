import fs from 'node:fs';
import path from 'node:path';
import {
  isInteractiveShell,
  parseGroup,
  parsePasswd,
  parseShadowDetails,
  parseShadowStates,
} from '../utils/accounts.js';
import { evaluateUserChecks } from '../modules/users/userChecks.js';

const REFERENCE = 'https://man7.org/linux/man-pages/man5/passwd.5.html';
const ADMIN_GROUPS = ['sudo', 'wheel', 'admin'];
const MAX_SUDOERS_FILES = 50;
const MAX_NOPASSWD_EVIDENCE = 20;
const MAX_RULE_LENGTH = 180;

function finding(partial) {
  return { module: 'users', reference: REFERENCE, ...partial };
}

export function evaluateAccounts({ passwd, groups, shadow, shadowAccess }) {
  const findings = [];
  const observations = [];
  const limitations = [];
  const accounts = passwd.accounts;
  const byName = new Map(accounts.map((account) => [account.name, account]));
  const byUid = new Map();
  for (const account of accounts) {
    const list = byUid.get(account.uid) || [];
    list.push(account);
    byUid.set(account.uid, list);
  }

  observations.push({
    check: 'account-count',
    result: String(accounts.length),
    evidence: { parsed: accounts.length, invalidLines: passwd.invalid.length },
  });
  if (passwd.invalid.length > 0) limitations.push(`Ignored ${passwd.invalid.length} malformed passwd line(s).`);
  if (groups.invalid.length > 0) limitations.push(`Ignored ${groups.invalid.length} malformed group line(s).`);

  for (const [uid, list] of byUid) {
    if (list.length < 2) continue;
    const names = list.map((account) => account.name);
    const rootShare = uid === 0;
    findings.push(
      finding({
        title: rootShare ? 'Multiple accounts share UID 0' : 'Multiple accounts share a UID',
        description: rootShare
          ? `UID 0 is assigned to ${names.join(', ')}.`
          : `UID ${uid} is assigned to ${names.join(', ')}.`,
        severity: rootShare ? 'HIGH' : 'MEDIUM',
        affectedResource: `uid:${uid}`,
        risk: rootShare
          ? 'Every UID 0 account runs as root, including file ownership and privilege checks.'
          : 'Shared UIDs blur accountability and can grant one account the file rights of another.',
        remediation: rootShare
          ? 'Keep a single root account. Remove or renumber unexpected UID 0 accounts after confirming they are not required.'
          : 'Assign a unique UID to each account that should remain.',
        evidence: { uid, accounts: names },
      }),
    );
  }

  const uidZero = accounts.filter((account) => account.uid === 0);
  observations.push({
    check: 'uid-0',
    result: uidZero.map((account) => account.name).join(', ') || 'none',
    evidence: { accounts: uidZero.map(publicAccount) },
  });
  for (const account of uidZero) {
    if (account.name === 'root' && uidZero.length === 1) continue;
    if (uidZero.length > 1) continue;
    findings.push(
      finding({
        title: 'Unexpected account has UID 0',
        description: `${account.name} is not named root but its UID is 0.`,
        severity: 'HIGH',
        affectedResource: account.name,
        risk: 'The account has unrestricted root privileges.',
        remediation: 'Confirm the account is intentional. Remove the privileged account if it is not the system root account.',
        evidence: publicAccount(account),
      }),
    );
  }

  for (const account of accounts) {
    if (account.passwordState === 'empty') {
      findings.push(
        finding({
          title: 'Account has an empty password field in passwd',
          description: `${account.name} has an empty password field in /etc/passwd.`,
          severity: 'CRITICAL',
          affectedResource: account.name,
          risk: 'The account may authenticate with no password on systems that still consult this field.',
          remediation: 'Lock the account and move authentication to the shadow file. Do not publish the password field.',
          evidence: { account: account.name, passwordField: 'empty', file: '/etc/passwd' },
        }),
      );
    } else if (account.passwordState === 'hash-present') {
      findings.push(
        finding({
          title: 'Password hash is stored in passwd',
          description: `${account.name} stores a password hash directly in /etc/passwd. The hash was not collected.`,
          severity: 'CRITICAL',
          affectedResource: account.name,
          risk: 'passwd is world-readable, so a hash stored there is exposed to every local user.',
          remediation: 'Move authentication to /etc/shadow and lock or reset the exposed credential.',
          evidence: { account: account.name, passwordField: 'hash-present', file: '/etc/passwd' },
        }),
      );
    }
  }

  if (shadowAccess === 'unreadable') {
    findings.push(
      finding({
        title: 'Shadow file could not be read',
        description:
          '/etc/shadow is not readable with the current privileges. Empty password fields in the shadow file were not checked.',
        severity: 'INFORMATIONAL',
        affectedResource: '/etc/shadow',
        risk: 'The audit cannot confirm or clear empty-password accounts until the shadow file is readable.',
        remediation: 'Rerun as a user that can read the shadow file, typically root. The auditor never prints password hashes.',
        evidence: { file: '/etc/shadow', access: 'permission-denied' },
      }),
    );
    limitations.push('Insufficient permission to inspect /etc/shadow.');
  } else if (shadowAccess === 'missing') {
    limitations.push('/etc/shadow does not exist.');
  } else if (shadow) {
    observations.push({
      check: 'shadow',
      result: 'states-only',
      evidence: { accounts: shadow.states.length, invalidLines: shadow.invalid.length },
    });
    if (shadow.invalid.length > 0) limitations.push(`Ignored ${shadow.invalid.length} malformed shadow line(s).`);
    for (const entry of shadow.states) {
      if (entry.passwordState !== 'empty') continue;
      findings.push(
        finding({
          title: 'Account has an empty shadow password',
          description: `${entry.name} has an empty password field in /etc/shadow. The field value was not stored.`,
          severity: 'CRITICAL',
          affectedResource: entry.name,
          risk: 'The account can authenticate without a password where the system honors an empty shadow field.',
          remediation: 'Lock the account or set a real authentication method. Never copy the shadow entry into a report.',
          evidence: { account: entry.name, passwordField: 'empty', file: '/etc/shadow' },
        }),
      );
    }
  }

  const adminObservations = [];
  for (const groupName of ADMIN_GROUPS) {
    const group = groups.groups.find((item) => item.name === groupName);
    if (!group) continue;
    const members = new Set(group.members);
    for (const account of accounts) {
      if (account.gid === group.gid) members.add(account.name);
    }
    const listed = [...members].sort();
    observations.push({
      check: `${groupName}-group`,
      result: listed.join(', ') || 'empty',
      evidence: { group: groupName, gid: group.gid, members: listed },
    });
    const humans = [];
    for (const name of listed) {
      const account = byName.get(name);
      if (!account) {
        findings.push(
          finding({
            title: 'Administrative group lists an unknown account',
            description: `${groupName} contains ${name}, which is not present in /etc/passwd.`,
            severity: 'MEDIUM',
            affectedResource: `${groupName}:${name}`,
            risk: 'A stale or unexpected member name can hide who is intended to administer the host.',
            remediation: 'Remove unknown members from the administrative group after confirming they are unused.',
            evidence: { group: groupName, member: name },
          }),
        );
        continue;
      }
      const systemAccount = account.uid !== 0 && account.uid < 1000;
      if (systemAccount) {
        findings.push(
          finding({
            title: 'System account belongs to an administrative group',
            description: `${account.name} is a system account and is a member of ${groupName}. Membership alone is not proof of compromise.`,
            severity: 'HIGH',
            affectedResource: account.name,
            risk: 'A service account that can use sudo is a high-value target if the service is compromised.',
            remediation: 'Remove the service account from the administrative group unless a documented duty requires it.',
            evidence: { ...publicAccount(account), group: groupName },
          }),
        );
      } else {
        humans.push(publicAccount(account));
      }
    }
    if (humans.length > 0) adminObservations.push({ group: groupName, members: humans });
  }

  if (adminObservations.length > 0) {
    findings.push(
      finding({
        title: 'Administrative accounts were observed',
        description:
          'One or more named accounts can administer this host through sudo, wheel, or admin. This is an inventory record, not a verdict that the accounts are malicious.',
        severity: 'INFORMATIONAL',
        affectedResource: 'administrative-groups',
        risk: 'Each administrative account is able to change host security controls after it authenticates.',
        remediation: 'Confirm every listed person or break-glass account is still required and uses a personal login.',
        evidence: { groups: adminObservations },
      }),
    );
  }

  const interactiveSystem = accounts.filter(
    (account) => account.uid > 0 && account.uid < 1000 && account.interactive && isInteractiveShell(account.shell),
  );
  if (interactiveSystem.length > 0) {
    findings.push(
      finding({
        title: 'System accounts have interactive shells',
        description: 'Accounts below UID 1000, other than root, have shells that can start an interactive session.',
        severity: 'MEDIUM',
        affectedResource: 'system-shells',
        risk: 'A compromised service account can be easier to use interactively when it has a login shell.',
        remediation: 'Change unused service shells to /usr/sbin/nologin. Keep an interactive shell only where the service documentation requires it.',
        evidence: { accounts: interactiveSystem.map(publicAccount) },
      }),
    );
  }

  const interactiveUsers = accounts.filter((account) => account.uid >= 1000 && account.uid < 65534 && account.interactive);
  observations.push({
    check: 'interactive-users',
    result: String(interactiveUsers.length),
    evidence: { accounts: interactiveUsers.map(publicAccount) },
  });

  return {
    moduleId: 'users',
    status: limitations.length > 0 ? 'partial' : 'completed',
    observations,
    findings,
    limitations,
  };
}

function publicAccount(account) {
  return {
    name: account.name,
    uid: account.uid,
    gid: account.gid,
    home: account.home,
    shell: account.shell,
    interactive: account.interactive,
  };
}

function normalizeSudoersRule(text) {
  return String(text ?? '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, MAX_RULE_LENGTH);
}

function isBroadRule(rule) {
  const commandPart = String(rule).replace(/nopasswd\s*:/gi, ' ');
  return /(^|[^A-Za-z])ALL([^A-Za-z]|$)|[*]/.test(commandPart);
}

/**
 * Extract only normalized NOPASSWD rule evidence from sudoers text. File
 * contents, comments, and hash-like strings are never retained.
 */
export function parseSudoersText(text, source = '/etc/sudoers') {
  const nopasswd = [];
  const lines = String(text || '').split('\n');
  let buffered = '';
  let startLine = 1;

  const consume = () => {
    if (!buffered.trim()) return;
    const commentAt = buffered.indexOf('#');
    const rule = normalizeSudoersRule(commentAt >= 0 ? buffered.slice(0, commentAt) : buffered);
    if (rule && /nopasswd/i.test(rule)) {
      nopasswd.push({ source, line: startLine, rule, kind: isBroadRule(rule) ? 'broad' : 'specific' });
    }
  };

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index].replace(/\r$/, '');
    if (!buffered) startLine = index + 1;
    const continued = /\\\s*$/.test(line);
    buffered += `${continued ? line.replace(/\\\s*$/, '') : line} `;
    if (continued) continue;
    consume();
    buffered = '';
  }
  consume();
  return nopasswd.slice(0, MAX_NOPASSWD_EVIDENCE);
}

async function readSudoersFiles({ sudoersPath, sudoersDir, readFile, lstat, readdir }) {
  const files = [];
  const limitations = [];
  let permissionDenied = false;

  const readCandidate = async (candidate) => {
    try {
      const stat = await lstat(candidate);
      if (stat.isSymbolicLink()) {
        limitations.push(`Skipped symbolic link ${candidate}; links are not followed.`);
        return false;
      }
      if (typeof stat.isFile === 'function' && !stat.isFile()) return false;
    } catch (error) {
      if (error.code !== 'ENOENT') {
        permissionDenied = true;
        limitations.push(`Could not stat ${candidate}: ${error.code || 'unreadable'}`);
        return false;
      }
    }
    try {
      const text = await readFile(candidate, 'utf8');
      files.push({ path: candidate, nopasswd: parseSudoersText(text, candidate) });
      return true;
    } catch (error) {
      if (error.code !== 'ENOENT') {
        permissionDenied = true;
        limitations.push(`Could not read ${candidate}: ${error.code || 'unreadable'}`);
      }
      return false;
    }
  };

  await readCandidate(sudoersPath);

  let names = [];
  try {
    names = await readdir(sudoersDir);
  } catch (error) {
    if (error.code !== 'ENOENT') {
      permissionDenied = true;
      limitations.push(`Could not list ${sudoersDir}: ${error.code || 'unreadable'}`);
    }
  }
  const candidates = names
    .filter((name) => typeof name === 'string' && name && !name.startsWith('.') && !/[\\/\0]/.test(name))
    .sort((left, right) => left.localeCompare(right))
    .slice(0, MAX_SUDOERS_FILES);
  if (names.length > MAX_SUDOERS_FILES) {
    limitations.push(`Sudoers drop-in processing stopped at ${MAX_SUDOERS_FILES} files.`);
  }
  for (const name of candidates) await readCandidate(path.join(sudoersDir, name));

  return {
    availability: files.length > 0 ? (permissionDenied ? 'partial' : 'ok') : permissionDenied ? 'unreadable' : 'missing',
    files: files.map((file) => file.path),
    nopasswd: files.flatMap((file) => file.nopasswd).slice(0, MAX_NOPASSWD_EVIDENCE),
    limitations,
  };
}

async function readOptional(file, readFile) {
  try {
    return { access: 'ok', text: await readFile(file, 'utf8') };
  } catch (error) {
    if (error.code === 'ENOENT') return { access: 'missing', text: '' };
    if (error.code === 'EACCES' || error.code === 'EPERM') return { access: 'unreadable', text: '' };
    return { access: 'unreadable', text: '', detail: error.code || 'unreadable' };
  }
}

export async function auditUsers({
  passwdPath = '/etc/passwd',
  groupPath = '/etc/group',
  shadowPath = '/etc/shadow',
  sudoersPath = '/etc/sudoers',
  sudoersDir = '/etc/sudoers.d',
  readFile = fs.promises.readFile,
  lstat = fs.promises.lstat,
  readdir = fs.promises.readdir,
} = {}) {
  const passwdFile = await readOptional(passwdPath, readFile);
  const groupFile = await readOptional(groupPath, readFile);
  if (passwdFile.access !== 'ok' || groupFile.access !== 'ok') {
    const checks = evaluateUserChecks({
      passwdAccess: passwdFile.access,
      groupAccess: groupFile.access,
      shadowAccess: 'not-assessed',
      sudoers: { availability: 'not-assessed', files: [], nopasswd: [], limitations: [] },
      passwdPath,
      groupPath,
      shadowPath,
      sudoersPath,
    });
    return {
      moduleId: 'users',
      status: 'partial',
      observations: [],
      limitations: ['Account databases could not be read.'],
      findings: [
        finding({
          title: 'Account databases could not be read',
          description: 'The auditor could not read passwd or group, so privilege checks are incomplete.',
          severity: 'MEDIUM',
          affectedResource: passwdPath,
          risk: 'Privileged and empty-password accounts may exist without being listed.',
          remediation: 'Grant read access to /etc/passwd and /etc/group and rerun the audit.',
          evidence: { passwd: passwdFile.access, group: groupFile.access },
        }),
      ],
      checks,
      meta: {
        passwdPath,
        groupPath,
        shadowPath,
        passwdAccess: passwdFile.access,
        groupAccess: groupFile.access,
        shadowAccess: 'not-assessed',
        sudoersPath,
        sudoersDir,
        sudoers: { availability: 'not-assessed', files: [], nopasswdCount: 0, limitations: [] },
      },
    };
  }

  const shadowFile = await readOptional(shadowPath, readFile);
  const shadow = shadowFile.access === 'ok' ? parseShadowStates(shadowFile.text) : null;
  const shadowDetails = shadowFile.access === 'ok' ? parseShadowDetails(shadowFile.text) : null;
  const passwd = parsePasswd(passwdFile.text);
  const groups = parseGroup(groupFile.text);
  const sudoers = await readSudoersFiles({ sudoersPath, sudoersDir, readFile, lstat, readdir });

  const evaluated = evaluateAccounts({
    passwd,
    groups,
    shadow,
    shadowAccess: shadowFile.access,
  });

  const sudoersLimitations = sudoers.limitations.map((entry) => `Sudoers: ${entry}`);
  const limitations = [...evaluated.limitations, ...sudoersLimitations];
  const checks = evaluateUserChecks({
    passwd,
    groups,
    shadow,
    shadowDetails,
    shadowAccess: shadowFile.access,
    passwdAccess: 'ok',
    groupAccess: 'ok',
    sudoers,
    passwdPath,
    groupPath,
    shadowPath,
    sudoersPath,
  });

  return {
    moduleId: 'users',
    status: evaluated.status === 'partial' || limitations.length > 0 ? 'partial' : 'completed',
    observations: evaluated.observations,
    findings: evaluated.findings,
    checks,
    limitations,
    meta: {
      passwdPath,
      groupPath,
      shadowPath,
      shadowAccess: shadowFile.access,
      sudoersPath,
      sudoersDir,
      sudoers: {
        availability: sudoers.availability,
        files: sudoers.files,
        nopasswdCount: sudoers.nopasswd.length,
        limitations: sudoers.limitations,
      },
    },
  };
}
