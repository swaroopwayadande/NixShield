import fs from 'node:fs';
import path from 'node:path';
import { parseGroup, parsePasswd } from '../utils/accounts.js';
import { assertSafeAbsolutePath, formatMode, isExcludedPath } from '../utils/paths.js';
import { evaluatePermissionChecks } from '../modules/permissions/permissionChecks.js';

const REFERENCE = 'https://www.cisecurity.org/benchmark/distribution_independent_linux';

// Shared temporary directories are inspected directly with lstat only. They
// are deliberately never walked, including /dev/shm which sits under /dev.
const TEMP_DIRS = ['/tmp', '/var/tmp', '/dev/shm'];

// Only these distribution IDs are treated as Debian-family. Everything else
// stays 'other' so that mount-option checks never assume a vendor default.
const DEBIAN_IDS = new Set(['debian', 'ubuntu', 'kali', 'parrot']);

const EXPECTED_SUID = new Set([
  'sudo',
  'su',
  'passwd',
  'chsh',
  'chfn',
  'newgrp',
  'gpasswd',
  'mount',
  'umount',
  'pkexec',
  'fusermount',
  'fusermount3',
  'ping',
  'ping6',
  'ssh-keysign',
]);

const KNOWN_EXTRA_SUID = new Set(['newuidmap', 'newgidmap', 'ntfs-3g', 'pppd']);

const EXPECTED_SGID = new Set([
  'chage',
  'crontab',
  'expiry',
  'ssh-agent',
  'unix_chkpwd',
  'wall',
  'write',
  'locate',
  'mail',
]);

const SENSITIVE_NAMES = new Set([
  '/etc/passwd',
  '/etc/shadow',
  '/etc/gshadow',
  '/etc/group',
  '/etc/sudoers',
  '/etc/ssh/sshd_config',
  '/etc/crontab',
]);

const PRIVATE_KEY = /^(id_rsa|id_dsa|id_ecdsa|id_ed25519|id_xmss|id_ecdsa_sk|id_ed25519_sk)$/;

function finding(partial) {
  return { module: 'permissions', reference: REFERENCE, ...partial };
}

function fileEvidence(filePath, stat, extra = {}) {
  return {
    path: filePath,
    mode: formatMode(stat.mode),
    uid: stat.uid,
    gid: stat.gid,
    ...extra,
  };
}

function isTempPath(filePath) {
  return TEMP_DIRS.some((dir) => filePath === dir || filePath.startsWith(`${dir}/`));
}

function isSensitivePath(filePath, sensitiveSet) {
  return (
    sensitiveSet.has(filePath) ||
    SENSITIVE_NAMES.has(filePath) ||
    filePath.includes(`${path.sep}sudoers.d${path.sep}`) ||
    filePath.endsWith(`${path.sep}sudoers`)
  );
}

// Only regular files are categorized as sensitive files. Directories are
// assessed as paths (PERM-008) so a world-writable sudoers.d directory is not
// confused with a sudoers policy file.
function sensitiveCategory(filePath, sensitiveSet, stat) {
  if (!stat.isFile()) return null;
  const base = path.basename(filePath);
  if (base === 'shadow' || base === 'gshadow') return 'shadow';
  if (base === 'sudoers' || filePath.includes(`${path.sep}sudoers.d${path.sep}`)) return 'sudoers';
  if (/^ssh_host_[A-Za-z0-9]+_key$/.test(base)) return 'sshHostKey';
  if (PRIVATE_KEY.test(base)) return 'sshPrivateKey';
  if (base === 'authorized_keys') return 'authorizedKeys';
  if (sensitiveSet.has(filePath) || SENSITIVE_NAMES.has(filePath)) return 'general';
  return null;
}

// Package lookup is used only for unexpected privileged binaries. The runner
// is allow-listed, so a denied, missing or failed query is simply recorded as
// unknown ownership; it is never treated as a clean result.
async function inspectPackage(run, fullPath, cache) {
  if (cache.has(fullPath)) return cache.get(fullPath);
  let info;
  if (typeof run !== 'function') {
    info = { status: 'unknown', name: null, reason: 'no-runner' };
  } else {
    try {
      const result = await run('dpkg-query', ['-S', fullPath]);
      if (!result || result.availability !== 'ok' || result.code !== 0) {
        info = { status: 'unknown', name: null, reason: result?.availability || 'unavailable' };
      } else {
        const line = String(result.stdout || '')
          .split('\n')
          .find((entry) => entry.includes(fullPath) && /^\S+:\s*\//.test(entry));
        const name = line ? line.slice(0, line.indexOf(':')).trim() : '';
        info = name
          ? { status: 'owned', name }
          : { status: 'unknown', name: null, reason: line ? 'unparsable' : 'no-match' };
      }
    } catch {
      info = { status: 'unknown', name: null, reason: 'query-failed' };
    }
  }
  cache.set(fullPath, info);
  return info;
}

// Reads only the distribution identifier from /etc/os-release. An unreadable
// or missing file leaves the family as 'other' rather than guessing.
async function readDistribution(fsImpl) {
  let text = '';
  try {
    text = await fsImpl.readFile('/etc/os-release', 'utf8');
  } catch {
    return { id: 'unknown', family: 'other' };
  }
  const values = {};
  for (const raw of String(text || '').split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const index = line.indexOf('=');
    if (index === -1) continue;
    let value = line.slice(index + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    values[line.slice(0, index)] = value;
  }
  const id = String(values.ID || 'unknown').toLowerCase() || 'unknown';
  return { id, family: DEBIAN_IDS.has(id) ? 'debian' : 'other' };
}

// The only command used here is findmnt with a fixed, allow-listed argument
// shape. Symlinked temporary paths are never queried or followed.
async function collectMountOptions(run, tempDirs) {
  const mounts = [];
  for (const dir of tempDirs || []) {
    if (!dir || dir.exists === false || dir.symlink || typeof dir.path !== 'string') continue;
    if (typeof run !== 'function') {
      mounts.push({ path: dir.path, availability: 'unavailable', options: [] });
      continue;
    }
    try {
      const result = await run('findmnt', ['-T', dir.path, '-o', 'OPTIONS', '-n']);
      const availability = result?.availability || 'unavailable';
      const text = availability === 'ok' ? String(result.stdout || '') : '';
      const firstLine = text.split(/\r?\n/).find((line) => line.trim()) || '';
      const options = firstLine
        .split(',')
        .map((option) => option.trim())
        .filter(Boolean);
      mounts.push({ path: dir.path, availability, options });
    } catch {
      mounts.push({ path: dir.path, availability: 'error', options: [] });
    }
  }
  return mounts;
}

export async function auditPermissions({
  run,
  sensitivePaths = ['/etc/ssh', '/etc/sudoers.d'],
  sensitiveFiles = [...SENSITIVE_NAMES],
  suidPaths = ['/bin', '/sbin', '/usr/bin', '/usr/sbin'],
  sshHomes = ['/root', '/home'],
  maxFiles = 5000,
  timeoutMs = 20000,
  passwdPath = '/etc/passwd',
  groupPath = '/etc/group',
  fsImpl = fs.promises,
} = {}) {
  const started = Date.now();
  const findings = [];
  const observations = [];
  const limitations = [];
  const state = { seen: 0, truncated: false, denied: [] };

  const accounts = await readAccounts(passwdPath, groupPath, fsImpl);
  const shadowGid = accounts.groups.find((group) => group.name === 'shadow')?.gid ?? null;

  const roots = uniqueSafe(sensitivePaths, limitations);
  const suidRoots = uniqueSafe(suidPaths, limitations);
  const homeRoots = uniqueSafe(sshHomes, limitations);
  const sensitiveSet = new Set(uniqueSafe(sensitiveFiles, limitations));
  const visited = new Set();
  const packageCache = new Map();

  // Facts are collected for the pure check engine. They contain metadata
  // only: no file contents, hashes, or raw command output. Mount data holds
  // path, availability, and option names only.
  const facts = {
    sensitiveFiles: [],
    suidBinaries: [],
    tempDirs: [],
    distribution: { id: 'unknown', family: 'other' },
    mounts: [],
    worldWritablePaths: [],
    symlinks: [],
    baseline: { suid: 0, sgid: 0 },
    scan: {
      visited: 0,
      truncated: false,
      deniedCount: 0,
      dirsScanned: roots.length + suidRoots.length,
      maxFiles,
      timeoutMs,
    },
    packageTool: { runProvided: typeof run === 'function' },
    shadowGid,
  };

  function recordPath(full, stat) {
    const mode = stat.mode & 0o7777;
    const category = sensitiveCategory(full, sensitiveSet, stat);
    if (category) {
      facts.sensitiveFiles.push({
        path: full,
        category,
        exists: true,
        symlink: false,
        mode,
        uid: stat.uid,
        gid: stat.gid,
        worldWritable: (mode & 0o002) !== 0,
        groupWritable: (mode & 0o020) !== 0,
        worldReadable: (mode & 0o004) !== 0,
        groupReadable: (mode & 0o040) !== 0,
        isDir: stat.isDirectory(),
      });
    }
    const writable = (mode & 0o002) !== 0;
    const privileged = (mode & 0o6000) !== 0;
    const duplicateFile = Boolean(category) && stat.isFile();
    if (writable && !privileged && !isTempPath(full) && !duplicateFile) {
      facts.worldWritablePaths.push({
        path: full,
        isDir: stat.isDirectory(),
        sensitive: isSensitivePath(full, sensitiveSet),
        mode,
        uid: stat.uid,
        gid: stat.gid,
      });
    }
  }

  async function consider(full, stat) {
    if (visited.has(full)) return;
    visited.add(full);
    if (stat.isSymbolicLink()) {
      facts.symlinks.push({
        path: full,
        mode: stat.mode & 0o7777,
        uid: stat.uid,
        gid: stat.gid,
        sensitive: isSensitivePath(full, sensitiveSet),
      });
      if (sensitiveSet.has(full) || SENSITIVE_NAMES.has(full)) {
        findings.push(
          finding({
            title: 'Sensitive path is a symbolic link',
            description: `${full} is a symbolic link. The auditor did not follow it.`,
            severity: 'LOW',
            affectedResource: full,
            risk: 'A link can point a later privileged edit at a different file.',
            remediation: 'Replace unexpected links with a regular root-owned file after confirming the target.',
            evidence: fileEvidence(full, stat, { symlink: true }),
          }),
        );
      }
      return;
    }
    assessSensitive(full, stat, findings, shadowGid, sensitiveSet);
    assessHostKey(full, stat, findings);
    recordPath(full, stat);
  }

  for (const file of sensitiveSet) {
    try {
      const stat = await fsImpl.lstat(file);
      await consider(file, stat);
    } catch (error) {
      if (error.code === 'EACCES' || error.code === 'EPERM') {
        limitations.push(`Insufficient permission to inspect ${file}.`);
      } else if (error.code !== 'ENOENT') {
        limitations.push(`Could not inspect ${file}: ${error.code || 'unreadable'}`);
      }
    }
  }

  for (const root of roots) {
    await walk(root, fsImpl, state, started, timeoutMs, maxFiles, consider);
  }

  const expectedSuid = [];
  const expectedSgid = [];
  for (const root of suidRoots) {
    await walk(root, fsImpl, state, started, timeoutMs, maxFiles, async (full, stat) => {
      if (!stat.isFile() || stat.isSymbolicLink()) return;
      const suid = (stat.mode & 0o4000) !== 0;
      const sgid = (stat.mode & 0o2000) !== 0;
      if (!suid && !sgid) return;
      const base = path.basename(full);
      const expected = EXPECTED_SUID.has(base) || EXPECTED_SGID.has(base);
      const knownExtra = KNOWN_EXTRA_SUID.has(base);
      // Only unexpected privileged binaries trigger a package query.
      const packageInfo =
        expected || knownExtra
          ? { status: 'not_required', name: null }
          : await inspectPackage(run, full, packageCache);
      facts.suidBinaries.push({
        path: full,
        base,
        suid,
        sgid,
        mode: stat.mode & 0o7777,
        uid: stat.uid,
        gid: stat.gid,
        expected,
        knownExtra,
        worldWritable: (stat.mode & 0o002) !== 0,
        groupWritable: (stat.mode & 0o020) !== 0,
        package: packageInfo,
      });
      const worldWritable = (stat.mode & 0o002) !== 0;
      if (worldWritable && (suid || sgid)) {
        findings.push(
          finding({
            title: 'Privileged binary is world-writable',
            description: `${full} is ${suid ? 'setuid' : 'setgid'} and world-writable.`,
            severity: 'CRITICAL',
            affectedResource: full,
            risk: 'Any local user can replace code that runs with elevated privileges.',
            remediation: 'Remove world write permission immediately and reinstall the package if the binary may have been changed.',
            evidence: fileEvidence(full, stat, { suid, sgid }),
          }),
        );
      }
      if (suid) {
        if (EXPECTED_SUID.has(base)) expectedSuid.push(fileEvidence(full, stat));
        else {
          findings.push(
            finding({
              title: KNOWN_EXTRA_SUID.has(base) ? 'Additional setuid binary is installed' : 'Unexpected setuid binary',
              description: KNOWN_EXTRA_SUID.has(base)
                ? `${full} is a known optional setuid helper. Confirm the package is still required.`
                : `${full} has the setuid bit and is outside the baseline set of Debian administrative tools.`,
              severity: KNOWN_EXTRA_SUID.has(base) ? 'LOW' : 'MEDIUM',
              affectedResource: full,
              risk: 'Setuid binaries run with the file owner privileges, usually root, and increase local attack surface.',
              remediation: 'Remove the package that owns the binary if it is unused. Do not clear the bit on a tool the system still needs.',
              evidence: fileEvidence(full, stat, { suid: true }),
            }),
          );
        }
      }
      if (sgid) {
        if (EXPECTED_SGID.has(base)) expectedSgid.push(fileEvidence(full, stat));
        else if (!suid) {
          findings.push(
            finding({
              title: 'Unexpected setgid binary',
              description: `${full} has the setgid bit and is not in the usual administrative set.`,
              severity: 'MEDIUM',
              affectedResource: full,
              risk: 'Setgid binaries run with the file group privileges.',
              remediation: 'Confirm the package requires the setgid bit. Remove it when the service is unused.',
              evidence: fileEvidence(full, stat, { sgid: true }),
            }),
          );
        }
      }
    });
  }

  if (expectedSuid.length > 0) {
    findings.push(
      finding({
        title: 'Baseline setuid binaries are present',
        description: 'These setuid binaries match the expected administrative set. They are listed as evidence, not as individual weaknesses.',
        severity: 'INFORMATIONAL',
        affectedResource: 'suid-baseline',
        risk: 'Each listed binary remains a privileged execution path and should stay packaged and unmodified.',
        remediation: 'Keep the binaries owned by root and writable only by root. Reinstall the package if a mode looks different from the vendor package.',
        evidence: { count: expectedSuid.length, files: expectedSuid.slice(0, 40) },
      }),
    );
  }
  if (expectedSgid.length > 0) {
    observations.push({
      check: 'sgid-baseline',
      result: String(expectedSgid.length),
      evidence: { files: expectedSgid.slice(0, 40) },
    });
  }
  facts.baseline.suid = expectedSuid.length;
  facts.baseline.sgid = expectedSgid.length;

  const sshDirs = await sshDirectories(homeRoots, accounts.accounts, fsImpl, limitations);
  for (const directory of sshDirs) {
    await inspectSshDir(directory, fsImpl, findings, observations, limitations, accounts.accounts, facts);
  }

  for (const temp of TEMP_DIRS) {
    try {
      const stat = await fsImpl.lstat(temp);
      facts.tempDirs.push({
        path: temp,
        exists: true,
        symlink: stat.isSymbolicLink(),
        mode: stat.mode & 0o7777,
        uid: stat.uid,
        gid: stat.gid,
        sticky: (stat.mode & 0o1000) !== 0,
        worldWritable: (stat.mode & 0o002) !== 0,
        isDir: stat.isDirectory(),
      });
    } catch (error) {
      facts.tempDirs.push({
        path: temp,
        exists: error.code === 'ENOENT' ? false : true,
        error: error.code || 'unreadable',
      });
    }
  }

  facts.distribution = await readDistribution(fsImpl);
  facts.mounts = await collectMountOptions(run, facts.tempDirs);

  facts.scan.visited = state.seen;
  facts.scan.truncated = state.truncated;
  facts.scan.deniedCount = state.denied.length;

  if (state.truncated) limitations.push('File inspection stopped at the configured file or time limit.');
  if (state.denied.length > 0) {
    limitations.push(`${state.denied.length} path(s) could not be read because of permissions.`);
    observations.push({
      check: 'unreadable-paths',
      result: String(state.denied.length),
      evidence: { sample: state.denied.slice(0, 10) },
    });
  }
  observations.push({
    check: 'files-visited',
    result: String(state.seen),
    evidence: { maxFiles, timeoutMs },
  });

  const checks = evaluatePermissionChecks(facts);

  return {
    moduleId: 'permissions',
    status: limitations.length > 0 ? 'partial' : 'completed',
    observations,
    findings,
    checks,
    limitations,
    meta: {
      filesVisited: state.seen,
      maxFiles,
      timeoutMs,
      truncated: state.truncated,
      packageOwnership: { runProvided: typeof run === 'function' },
      tempDirectories: facts.tempDirs.map((item) => ({
        path: item.path,
        sticky: Boolean(item.sticky),
        error: item.error || null,
      })),
      distribution: { ...facts.distribution },
      mounts: facts.mounts.map((item) => ({
        path: item.path,
        availability: item.availability,
        options: [...item.options],
      })),
    },
  };
}

function uniqueSafe(paths, limitations) {
  const output = [];
  for (const item of paths) {
    try {
      const normalized = assertSafeAbsolutePath(item);
      if (isExcludedPath(normalized)) {
        limitations.push(`Skipped excluded path ${normalized}.`);
        continue;
      }
      if (!output.includes(normalized)) output.push(normalized);
    } catch (error) {
      limitations.push(error.message);
    }
  }
  return output;
}

async function walk(root, fsImpl, state, started, timeoutMs, maxFiles, visit) {
  const queue = [root];
  while (queue.length > 0) {
    if (Date.now() - started > timeoutMs || state.seen >= maxFiles) {
      state.truncated = true;
      return;
    }
    const current = queue.pop();
    if (isExcludedPath(current)) continue;
    let stat;
    try {
      stat = await fsImpl.lstat(current);
    } catch (error) {
      rememberDenied(state, current, error);
      continue;
    }
    if (stat.isSymbolicLink()) {
      await visit(current, stat);
      continue;
    }
    if (stat.isDirectory()) {
      await visit(current, stat);
      let names = [];
      try {
        names = await fsImpl.readdir(current);
      } catch (error) {
        rememberDenied(state, current, error);
        continue;
      }
      for (const name of names) {
        const child = path.join(current, name);
        if (!isExcludedPath(child)) queue.push(child);
      }
      continue;
    }
    if (!stat.isFile()) continue;
    state.seen += 1;
    await visit(current, stat);
  }
}

function rememberDenied(state, filePath, error) {
  if (error.code === 'ENOENT') return;
  if (state.denied.length >= 50) return;
  state.denied.push({ path: filePath, code: error.code || 'unreadable' });
}

function assessHostKey(full, stat, findings) {
  if (!stat.isFile() || !/\/ssh_host_[A-Za-z0-9]+_key$/.test(full)) return;
  const others = (stat.mode & 0o077) !== 0;
  if (others) {
    findings.push(
      finding({
        title: 'SSH host private key is too permissive',
        description: `${full} is mode ${formatMode(stat.mode)}. Host private keys should be mode 0600.`,
        severity: (stat.mode & 0o004) !== 0 ? 'CRITICAL' : 'HIGH',
        affectedResource: full,
        risk: 'A readable host private key allows impersonation of this SSH server.',
        remediation: 'Restore mode 0600 and root ownership. Do not replace the key automatically.',
        evidence: fileEvidence(full, stat),
      }),
    );
  }
  if (stat.uid !== 0) {
    findings.push(
      finding({
        title: 'SSH host private key is not owned by root',
        description: `${full} is owned by uid ${stat.uid}.`,
        severity: 'HIGH',
        affectedResource: full,
        risk: 'The owner can replace the key the SSH daemon presents to clients.',
        remediation: 'Restore root ownership without changing the key material from this auditor.',
        evidence: fileEvidence(full, stat),
      }),
    );
  }
}

function assessSensitive(full, stat, findings, shadowGid, sensitiveSet) {
  const mode = stat.mode;
  const worldWritable = (mode & 0o002) !== 0;
  if (stat.isDirectory()) {
    if (!worldWritable) return;
    findings.push(
      finding({
        title: 'Sensitive directory is world-writable',
        description: `${full} is writable by every local account.`,
        severity: 'HIGH',
        affectedResource: full,
        risk: 'Local users can add or replace files inside a security-relevant directory.',
        remediation: 'Remove world write permission and keep the directory owned by root.',
        evidence: fileEvidence(full, stat),
      }),
    );
    return;
  }
  if (!stat.isFile()) return;
  const worldReadable = (mode & 0o004) !== 0;
  const groupWritable = (mode & 0o020) !== 0;
  const otherBits = (mode & 0o007) !== 0;
  const sensitive =
    sensitiveSet.has(full) ||
    SENSITIVE_NAMES.has(full) ||
    full.includes(`${path.sep}sudoers.d${path.sep}`) ||
    full.endsWith(`${path.sep}sudoers`);

  if (worldWritable) {
    const critical = sensitive || full.startsWith('/etc/sudoers.d/');
    findings.push(
      finding({
        title: critical ? 'Sensitive file is world-writable' : 'World-writable path under a sensitive root',
        description: `${full} is writable by every local account.`,
        severity: critical ? 'CRITICAL' : 'HIGH',
        affectedResource: full,
        risk: 'Local users can change a security-relevant file or directory.',
        remediation: 'Remove world write permission and restore root ownership. Do not delete the file as part of the audit.',
        evidence: fileEvidence(full, stat),
      }),
    );
  }

  if (!sensitive) return;

  if (stat.uid !== 0) {
    findings.push(
      finding({
        title: 'Sensitive file is not owned by root',
        description: `${full} is owned by uid ${stat.uid}.`,
        severity: 'HIGH',
        affectedResource: full,
        risk: 'The owner can change authentication, privilege, or schedule configuration.',
        remediation: 'Restore root ownership after confirming the file is the vendor or administrator copy.',
        evidence: fileEvidence(full, stat),
      }),
    );
  }

  if (path.basename(full) === 'shadow' || path.basename(full) === 'gshadow') {
    const groupAllowed = shadowGid !== null && stat.gid === shadowGid;
    const groupRead = (mode & 0o040) !== 0;
    if (otherBits || groupWritable || (groupRead && !groupAllowed)) {
      findings.push(
        finding({
          title: 'Shadow file permissions are too broad',
          description: `${full} is mode ${formatMode(mode)}. Other users should have no access.`,
          severity: worldWritable || worldReadable ? 'CRITICAL' : 'HIGH',
          affectedResource: full,
          risk: 'Broad shadow permissions expose or allow changes to password state.',
          remediation: 'Restore mode 0640 and root:shadow, or mode 0600 and root:root. The auditor does not read hashes into the report.',
          evidence: fileEvidence(full, stat, { shadowGroup: groupAllowed }),
        }),
      );
    }
  } else if (path.basename(full) === 'sudoers' || full.includes(`${path.sep}sudoers.d${path.sep}`)) {
    if (groupWritable || worldWritable || worldReadable || (mode & 0o007) !== 0) {
      findings.push(
        finding({
          title: 'sudoers permissions are too broad',
          description: `${full} is mode ${formatMode(mode)}. The usual mode is 0440.`,
          severity: worldWritable || groupWritable ? 'CRITICAL' : 'MEDIUM',
          affectedResource: full,
          risk: 'Users who can change sudoers can grant themselves administrative rights.',
          remediation: 'Restore mode 0440 and root ownership.',
          evidence: fileEvidence(full, stat),
        }),
      );
    }
  } else if (groupWritable) {
    findings.push(
      finding({
        title: 'Sensitive file is group-writable',
        description: `${full} is writable by its group.`,
        severity: 'MEDIUM',
        affectedResource: full,
        risk: 'Group members can alter a security policy file.',
        remediation: 'Remove group write permission.',
        evidence: fileEvidence(full, stat),
      }),
    );
  }
}

async function sshDirectories(homeRoots, accounts, fsImpl, limitations) {
  const dirs = new Set();
  for (const root of homeRoots) {
    const homes = accounts.filter((account) => account.home === root || account.home.startsWith(`${root}/`));
    if (homes.length > 0) {
      for (const account of homes) dirs.add(path.join(account.home, '.ssh'));
      continue;
    }
    if (path.basename(root) === 'home') {
      try {
        const names = await fsImpl.readdir(root);
        for (const name of names) {
          if (name.startsWith('.')) continue;
          dirs.add(path.join(root, name, '.ssh'));
        }
      } catch (error) {
        if (error.code !== 'ENOENT') limitations.push(`Could not list ${root}: ${error.code || 'unreadable'}`);
      }
    } else {
      dirs.add(path.join(root, '.ssh'));
    }
  }
  return [...dirs];
}

async function inspectSshDir(directory, fsImpl, findings, observations, limitations, accounts, facts = null) {
  let stat;
  try {
    stat = await fsImpl.lstat(directory);
  } catch (error) {
    if (error.code !== 'ENOENT' && error.code !== 'EACCES' && error.code !== 'EPERM') {
      limitations.push(`Could not inspect ${directory}.`);
    }
    if (error.code === 'EACCES' || error.code === 'EPERM') {
      limitations.push(`Insufficient permission to inspect ${directory}.`);
    }
    return;
  }
  if (stat.isSymbolicLink()) {
    if (facts) {
      facts.symlinks.push({
        path: directory,
        mode: stat.mode & 0o7777,
        uid: stat.uid,
        gid: stat.gid,
        sensitive: true,
      });
    }
    findings.push(
      finding({
        title: 'SSH directory is a symbolic link',
        description: `${directory} is a symbolic link and was not followed.`,
        severity: 'MEDIUM',
        affectedResource: directory,
        risk: 'A linked SSH directory can redirect key material to another location.',
        remediation: 'Use a real directory owned by the account, with mode 0700.',
        evidence: fileEvidence(directory, stat, { symlink: true }),
      }),
    );
    return;
  }
  if (!stat.isDirectory()) return;
  const loose = (stat.mode & 0o077) !== 0;
  if (loose) {
    findings.push(
      finding({
        title: 'SSH directory is accessible beyond the owner',
        description: `${directory} is mode ${formatMode(stat.mode)}. Private key directories should be mode 0700.`,
        severity: (stat.mode & 0o002) !== 0 ? 'HIGH' : 'MEDIUM',
        affectedResource: directory,
        risk: 'Other accounts may read or replace SSH keys and authorized_keys.',
        remediation: 'Set the directory to mode 0700 and the account owner.',
        evidence: fileEvidence(directory, stat),
      }),
    );
  }
  let names = [];
  try {
    names = await fsImpl.readdir(directory);
  } catch (error) {
    limitations.push(`Could not list ${directory}: ${error.code || 'unreadable'}`);
    return;
  }
  const home = path.dirname(directory);
  const owner = accounts.find((account) => account.home === home);
  for (const name of names) {
    const full = path.join(directory, name);
    let item;
    try {
      item = await fsImpl.lstat(full);
    } catch {
      continue;
    }
    if (item.isSymbolicLink()) {
      if (facts) {
        facts.symlinks.push({
          path: full,
          mode: item.mode & 0o7777,
          uid: item.uid,
          gid: item.gid,
          sensitive: true,
        });
      }
      observations.push({ check: 'ssh-symlink-skipped', result: full, evidence: { path: full } });
      continue;
    }
    if (!item.isFile()) continue;
    const privateKey = PRIVATE_KEY.test(name);
    const authorized = name === 'authorized_keys';
    if (!privateKey && !authorized) continue;
    if (facts) {
      const mode = item.mode & 0o7777;
      facts.sensitiveFiles.push({
        path: full,
        category: privateKey ? 'sshPrivateKey' : 'authorizedKeys',
        exists: true,
        symlink: false,
        mode,
        uid: item.uid,
        gid: item.gid,
        worldWritable: (mode & 0o002) !== 0,
        groupWritable: (mode & 0o020) !== 0,
        worldReadable: (mode & 0o004) !== 0,
        groupReadable: (mode & 0o040) !== 0,
        isDir: false,
      });
    }
    const other = (item.mode & 0o077) !== 0;
    if (!other) continue;
    findings.push(
      finding({
        title: privateKey ? 'SSH private key is too permissive' : 'authorized_keys is too permissive',
        description: `${full} is mode ${formatMode(item.mode)}.`,
        severity: privateKey && (item.mode & 0o004) !== 0 ? 'CRITICAL' : 'HIGH',
        affectedResource: full,
        risk: privateKey
          ? 'Another local account can read a private key and reuse it for authentication.'
          : 'Another local account can add an authorized public key.',
        remediation: 'Set private keys and authorized_keys to mode 0600 and the directory to mode 0700.',
        evidence: fileEvidence(full, item, { ownerUid: owner?.uid ?? null }),
      }),
    );
  }
}

async function readAccounts(passwdPath, groupPath, fsImpl) {
  try {
    const [passwd, group] = await Promise.all([
      fsImpl.readFile(passwdPath, 'utf8'),
      fsImpl.readFile(groupPath, 'utf8'),
    ]);
    return { accounts: parsePasswd(passwd).accounts, groups: parseGroup(group).groups };
  } catch {
    return { accounts: [], groups: [] };
  }
}
