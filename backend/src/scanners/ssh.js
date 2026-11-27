import fs from 'node:fs';
import path from 'node:path';
import { assertSafeAbsolutePath } from '../utils/paths.js';
import { formatMode } from '../utils/paths.js';
import { resolveBinary } from '../utils/command.js';
import { evaluateSshChecks } from '../modules/ssh/sshChecks.js';

const KEYS = [
  'permitrootlogin',
  'passwordauthentication',
  'permitemptypasswords',
  'pubkeyauthentication',
  'maxauthtries',
  'kbdinteractiveauthentication',
  'x11forwarding',
  'logingracetime',
];

const DEFAULTS = {
  permitrootlogin: 'prohibit-password',
  passwordauthentication: 'yes',
  permitemptypasswords: 'no',
  pubkeyauthentication: 'yes',
  maxauthtries: '6',
  kbdinteractiveauthentication: 'yes',
  x11forwarding: 'no',
  logingracetime: '120',
};

const SSH_REFERENCE = 'https://man.openbsd.org/sshd_config';

function stripInlineComment(line) {
  let quote = '';
  for (let i = 0; i < line.length; i += 1) {
    const char = line[i];
    if (quote) {
      if (char === quote) quote = '';
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === '#' && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i).trim();
  }
  return line.trim();
}

export function parseSshdConfigText(text, source) {
  const entries = [];
  const lines = String(text || '').split('\n');
  for (let index = 0; index < lines.length; index += 1) {
    const cleaned = stripInlineComment(lines[index].trim());
    if (!cleaned) continue;
    const match = cleaned.match(/^(\S+)\s*(.*)$/);
    if (!match) continue;
    const key = match[1].toLowerCase();
    let value = (match[2] || '').trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    entries.push({ key, value, source, line: index + 1 });
  }
  return entries;
}

function globToRegExp(pattern) {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replaceAll('*', '.*').replaceAll('?', '.');
  return new RegExp(`^${escaped}$`);
}

function assertInsideRoot(candidate, includeRoot) {
  const normalized = assertSafeAbsolutePath(candidate);
  if (normalized !== includeRoot && !normalized.startsWith(`${includeRoot}/`)) {
    throw new Error(`Include is outside ${includeRoot}: ${candidate}`);
  }
  return normalized;
}

async function expandInclude(token, includingFile, io, includeRoot) {
  const raw = token.trim();
  if (!raw || raw.includes('\0')) return [];
  const baseDir = path.dirname(includingFile);
  const candidate = path.isAbsolute(raw) ? raw : path.resolve(baseDir, raw);
  const normalized = path.normalize(candidate);
  if (!normalized.startsWith('/') || normalized.split('/').includes('..')) {
    throw new Error(`Include path is not allowed: ${token}`);
  }
  const hasGlob = /[*?]/.test(path.basename(normalized));
  if (!hasGlob) return [assertInsideRoot(normalized, includeRoot)];
  const directory = assertInsideRoot(path.dirname(normalized), includeRoot);
  const expression = globToRegExp(path.basename(normalized));
  let names = [];
  try {
    names = await io.readdir(directory);
  } catch {
    return [];
  }
  return names
    .filter((name) => expression.test(name))
    .sort((a, b) => a.localeCompare(b))
    .map((name) => assertInsideRoot(path.join(directory, name), includeRoot));
}

export async function loadSshdFiles(configPath, io) {
  const includeRoot = path.dirname(assertSafeAbsolutePath(configPath));
  const files = [];
  const values = {};
  const allValues = {};
  const matchEntries = [];
  const limitations = [];
  const seen = new Set();

  async function visit(file, depth, inMatch) {
    const normalized = assertSafeAbsolutePath(file);
    if (seen.has(normalized)) return;
    if (depth > 8 || files.length >= 40) {
      limitations.push('SSH Include processing stopped at the safety limit.');
      return;
    }
    seen.add(normalized);
    let text;
    try {
      text = await io.readFile(normalized, 'utf8');
    } catch (error) {
      limitations.push(`Could not read ${normalized}: ${error.code || 'unreadable'}`);
      return;
    }
    files.push(normalized);
    let matchState = inMatch;
    for (const entry of parseSshdConfigText(text, normalized)) {
      if (entry.key === 'match') {
        matchState = true;
        matchEntries.push(entry);
        continue;
      }
      if (entry.key === 'include') {
        const tokens = entry.value.split(/\s+/).filter(Boolean);
        for (const token of tokens) {
          try {
            const expanded = await expandInclude(token, normalized, io, includeRoot);
            if (expanded.length === 0) limitations.push(`Include matched no files: ${token}`);
            for (const child of expanded) await visit(child, depth + 1, matchState);
          } catch (error) {
            limitations.push(error.message);
          }
        }
        continue;
      }
      if (matchState) {
        matchEntries.push(entry);
        continue;
      }
      if (!allValues[entry.key]) allValues[entry.key] = entry;
      if (KEYS.includes(entry.key) && !values[entry.key]) values[entry.key] = entry;
    }
  }

  await visit(assertSafeAbsolutePath(configPath), 0, false);
  return { files, values, allValues, matchEntries, limitations };
}

export function parseSshdTestOutput(text) {
  const values = {};
  for (const entry of parseSshdConfigText(text, 'sshd -T')) {
    if (!values[entry.key]) values[entry.key] = entry.value.toLowerCase();
  }
  return values;
}

export function mergeSshSettings({ fileValues, effective, fileWasRead }) {
  const merged = {};
  let assumedDefaults = false;
  for (const key of KEYS) {
    if (effective && effective[key] !== undefined) {
      merged[key] = { value: String(effective[key]).toLowerCase(), source: 'sshd -T' };
      continue;
    }
    if (fileValues && fileValues[key]) {
      merged[key] = {
        value: String(fileValues[key].value).toLowerCase(),
        source: fileValues[key].source,
        line: fileValues[key].line,
      };
      continue;
    }
    if (fileWasRead) {
      assumedDefaults = true;
      merged[key] = { value: DEFAULTS[key], source: 'openssh-default' };
    }
  }
  return { merged, assumedDefaults };
}

function modeDetails(stat) {
  const mode = stat.mode;
  return {
    mode: formatMode(mode),
    uid: stat.uid,
    gid: stat.gid,
    worldWritable: (mode & 0o002) !== 0,
    groupWritable: (mode & 0o020) !== 0,
  };
}

function finding(partial) {
  return {
    module: 'ssh',
    reference: SSH_REFERENCE,
    ...partial,
  };
}

export function evaluateSsh({ settings, service, files, limitations, assumedDefaults }) {
  const observations = [];
  const findings = [];
  const limits = [...(limitations || [])];

  if (!service.serverInstalled && files.length === 0) {
    findings.push(
      finding({
        title: 'OpenSSH server is not installed',
        description:
          'The sshd binary and /etc/ssh/sshd_config were not available, so daemon settings could not be assessed.',
        severity: 'INFORMATIONAL',
        affectedResource: 'sshd',
        risk: 'Remote shell exposure through OpenSSH is not present while the server remains uninstalled.',
        remediation:
          'If remote administration is not required, keep the server uninstalled. If it is required, install OpenSSH and rerun the audit before enabling the service.',
        evidence: {
          binary: 'missing',
          service: service.state,
          detail: service.detail || 'sshd was not found on the standard paths',
        },
      }),
    );
    return { status: 'unavailable', observations, findings, limitations: limits };
  }

  if (assumedDefaults) {
    limits.push(
      'Some keywords were absent. Defaults assume OpenSSH 7.0 or newer. sshd -T is the authoritative effective configuration.',
    );
  }

  const value = (key) => settings[key]?.value;
  const evidenceFor = (key) => ({
    keyword: key,
    value: settings[key]?.value ?? null,
    source: settings[key]?.source ?? null,
    line: settings[key]?.line ?? null,
    service: service.state,
    unit: service.unit || null,
  });

  for (const key of KEYS) {
    if (!settings[key]) continue;
    observations.push({
      check: key,
      result: settings[key].value,
      evidence: evidenceFor(key),
    });
  }

  const rootLogin = value('permitrootlogin');
  const password = value('passwordauthentication');
  const empty = value('permitemptypasswords');
  const pubkey = value('pubkeyauthentication');
  const keyboard = value('kbdinteractiveauthentication');
  const tries = value('maxauthtries');

  if (rootLogin === 'yes' && password === 'yes') {
    findings.push(
      finding({
        title: 'Root login with password authentication is enabled',
        description: 'The effective SSH configuration permits direct root login with a password.',
        severity: 'CRITICAL',
        affectedResource: 'PermitRootLogin',
        risk: 'Internet-exposed SSH can be brute-forced directly against the root account.',
        remediation: 'Set PermitRootLogin to no and use a personal administrative account with a key.',
        evidence: { ...evidenceFor('permitrootlogin'), passwordAuthentication: password },
      }),
    );
  } else if (rootLogin === 'yes') {
    findings.push(
      finding({
        title: 'Root SSH login is enabled',
        description: 'PermitRootLogin is yes. Password authentication itself is not enabled in the effective configuration.',
        severity: 'HIGH',
        affectedResource: 'PermitRootLogin',
        risk: 'A compromised root credential or authentication method grants a direct privileged shell.',
        remediation: 'Set PermitRootLogin to no and administer the host through a named account.',
        evidence: evidenceFor('permitrootlogin'),
      }),
    );
  } else if (rootLogin === 'prohibit-password' || rootLogin === 'without-password') {
    findings.push(
      finding({
        title: 'Root SSH login with public-key authentication is permitted',
        description: 'Root may still open an SSH session with a key. Password login for root is not enabled by this setting.',
        severity: 'LOW',
        affectedResource: 'PermitRootLogin',
        risk: 'Theft of an authorized root key bypasses a personal account audit trail.',
        remediation: 'Set PermitRootLogin to no unless a documented break-glass key workflow requires it.',
        evidence: evidenceFor('permitrootlogin'),
      }),
    );
  } else if (rootLogin && rootLogin !== 'no' && rootLogin !== 'forced-commands-only') {
    findings.push(
      finding({
        title: 'PermitRootLogin has an unrecognized value',
        description: 'The effective PermitRootLogin value is not one of the standard OpenSSH values.',
        severity: 'MEDIUM',
        affectedResource: 'PermitRootLogin',
        risk: 'An unrecognized value can fail closed or behave differently across OpenSSH versions.',
        remediation: 'Set PermitRootLogin explicitly to no and confirm the effective value with sshd -T.',
        evidence: evidenceFor('permitrootlogin'),
      }),
    );
  }

  if (password === 'yes') {
    findings.push(
      finding({
        title: 'SSH password authentication is enabled',
        description: 'PasswordAuthentication is yes in the effective configuration.',
        severity: 'MEDIUM',
        affectedResource: 'PasswordAuthentication',
        risk: 'Password authentication exposes SSH to online guessing against every allowed account.',
        remediation: 'Set PasswordAuthentication to no after confirming key-based access for administrators.',
        evidence: evidenceFor('passwordauthentication'),
      }),
    );
  } else if (password && password !== 'no') {
    findings.push(
      finding({
        title: 'PasswordAuthentication has an unrecognized value',
        description: 'The effective PasswordAuthentication value is not yes or no.',
        severity: 'MEDIUM',
        affectedResource: 'PasswordAuthentication',
        risk: 'The daemon may reject the configuration or fall back to an unexpected authentication policy.',
        remediation: 'Set PasswordAuthentication explicitly to no or yes and recheck sshd -T.',
        evidence: evidenceFor('passwordauthentication'),
      }),
    );
  }

  if (empty === 'yes') {
    findings.push(
      finding({
        title: 'SSH permits empty passwords',
        description: 'PermitEmptyPasswords is yes.',
        severity: 'CRITICAL',
        affectedResource: 'PermitEmptyPasswords',
        risk: 'Accounts with an empty password can authenticate without a secret.',
        remediation: 'Set PermitEmptyPasswords to no and lock any account whose password field is empty.',
        evidence: evidenceFor('permitemptypasswords'),
      }),
    );
  }

  if (pubkey === 'no') {
    findings.push(
      finding({
        title: 'SSH public-key authentication is disabled',
        description: 'PubkeyAuthentication is no, so the daemon cannot use the preferred key-based method.',
        severity: password === 'yes' ? 'HIGH' : 'MEDIUM',
        affectedResource: 'PubkeyAuthentication',
        risk: 'Operators are pushed toward reusable passwords, or remote administration may have no working method.',
        remediation: 'Set PubkeyAuthentication to yes and install administrator keys before disabling passwords.',
        evidence: evidenceFor('pubkeyauthentication'),
      }),
    );
  }

  if (password === 'no' && keyboard === 'yes') {
    findings.push(
      finding({
        title: 'Keyboard-interactive authentication remains enabled',
        description:
          'PasswordAuthentication is no, but keyboard-interactive authentication is still enabled and can prompt for passwords through PAM.',
        severity: 'MEDIUM',
        affectedResource: 'KbdInteractiveAuthentication',
        risk: 'Disabling PasswordAuthentication alone does not stop password guessing when keyboard-interactive login remains available.',
        remediation: 'Set KbdInteractiveAuthentication to no when SSH should accept keys only.',
        evidence: {
          ...evidenceFor('kbdinteractiveauthentication'),
          passwordAuthentication: password,
        },
      }),
    );
  }

  if (tries !== undefined) {
    const parsed = Number(tries);
    if (!Number.isInteger(parsed) || String(parsed) !== String(Number(tries))) {
      findings.push(
        finding({
          title: 'MaxAuthTries is not a valid integer',
          description: 'The effective MaxAuthTries value could not be parsed as an integer.',
          severity: 'MEDIUM',
          affectedResource: 'MaxAuthTries',
          risk: 'An invalid limit can cause the daemon to reject the configuration or keep a weak default.',
          remediation: 'Set MaxAuthTries to a small integer such as 4.',
          evidence: evidenceFor('maxauthtries'),
        }),
      );
    } else if (parsed < 1) {
      findings.push(
        finding({
          title: 'MaxAuthTries does not limit authentication attempts',
          description: 'MaxAuthTries is below 1.',
          severity: 'HIGH',
          affectedResource: 'MaxAuthTries',
          risk: 'Authentication throttling is not providing a meaningful attempt limit.',
          remediation: 'Set MaxAuthTries to 4 or another small positive integer.',
          evidence: evidenceFor('maxauthtries'),
        }),
      );
    } else if (parsed > 10) {
      findings.push(
        finding({
          title: 'MaxAuthTries allows a long password-guessing sequence',
          description: `MaxAuthTries is ${parsed}.`,
          severity: 'MEDIUM',
          affectedResource: 'MaxAuthTries',
          risk: 'A high attempt limit gives online guessing more room before disconnection.',
          remediation: 'Set MaxAuthTries to 4.',
          evidence: evidenceFor('maxauthtries'),
        }),
      );
    } else if (parsed > 6) {
      findings.push(
        finding({
          title: 'MaxAuthTries is above the OpenSSH default',
          description: `MaxAuthTries is ${parsed}. The OpenSSH default is 6.`,
          severity: 'LOW',
          affectedResource: 'MaxAuthTries',
          risk: 'The connection permits more failures than the default before it is dropped.',
          remediation: 'Set MaxAuthTries to 4 or keep the default of 6.',
          evidence: evidenceFor('maxauthtries'),
        }),
      );
    }
  }

  for (const file of files) {
    if (!file.exists) continue;
    if (file.worldWritable) {
      findings.push(
        finding({
          title: 'SSH configuration file is world-writable',
          description: `${file.path} can be modified by every local account.`,
          severity: 'CRITICAL',
          affectedResource: file.path,
          risk: 'Any local user can change authentication policy or authorized settings.',
          remediation: 'Restore root ownership and mode 0644 or stricter. Do not leave the file group- or world-writable.',
          evidence: file,
        }),
      );
    } else if (file.groupWritable) {
      findings.push(
        finding({
          title: 'SSH configuration file is group-writable',
          description: `${file.path} is writable by its group.`,
          severity: 'MEDIUM',
          affectedResource: file.path,
          risk: 'Members of the owning group can alter the SSH policy.',
          remediation: 'Remove group write permission. Mode 0644 and root ownership are the usual baseline.',
          evidence: file,
        }),
      );
    }
    if (file.uid !== 0) {
      findings.push(
        finding({
          title: 'SSH configuration file is not owned by root',
          description: `${file.path} is owned by uid ${file.uid}.`,
          severity: 'HIGH',
          affectedResource: file.path,
          risk: 'The owning account can change how the privileged SSH daemon authenticates users.',
          remediation: 'Change ownership to root:root without changing unrelated files.',
          evidence: file,
        }),
      );
    }
    observations.push({
      check: 'config-permission',
      result: file.mode,
      evidence: file,
    });
  }

  observations.push({
    check: 'service',
    result: service.state,
    evidence: { unit: service.unit || null, serverInstalled: service.serverInstalled, detail: service.detail || null },
  });

  if (service.state === 'active' || service.state === 'inactive' || service.state === 'failed') {
    findings.push(
      finding({
        title:
          service.state === 'active'
            ? 'SSH service is running'
            : service.state === 'failed'
              ? 'SSH service has failed'
              : 'SSH service is not running',
        description: `systemd reports ${service.unit || 'the SSH unit'} as ${service.state}.`,
        severity: service.state === 'failed' ? 'MEDIUM' : 'INFORMATIONAL',
        affectedResource: service.unit || 'ssh.service',
        risk:
          service.state === 'active'
            ? 'The daemon is accepting connections using the effective settings recorded in this module.'
            : 'Remote administration through this unit is currently unavailable.',
        remediation:
          service.state === 'active'
            ? 'Keep the service enabled only where remote access is required, and prefer key authentication.'
            : 'Start the service only if remote access is required. This audit does not start or stop services.',
        evidence: {
          state: service.state,
          unit: service.unit || null,
          detail: service.detail,
        },
      }),
    );
  }

  if (service.state === 'permission_denied') {
    limits.push('systemctl could not be queried because of permissions.');
  }

  const status = limits.length > 0 ? 'partial' : 'completed';
  return { status, observations, findings, limitations: limits };
}

async function describeFiles(pathsToStat, io) {
  const files = [];
  for (const filePath of pathsToStat) {
    try {
      const stat = await io.lstat(filePath);
      if (stat.isSymbolicLink()) {
        files.push({
          path: filePath,
          exists: true,
          symlink: true,
          mode: formatMode(stat.mode),
          uid: stat.uid,
          gid: stat.gid,
          worldWritable: false,
          groupWritable: false,
        });
        continue;
      }
      files.push({ path: filePath, exists: true, symlink: false, ...modeDetails(stat) });
    } catch (error) {
      if (error.code !== 'ENOENT') {
        files.push({
          path: filePath,
          exists: false,
          error: error.code || 'unreadable',
          mode: null,
          uid: null,
          gid: null,
          worldWritable: false,
          groupWritable: false,
        });
      }
    }
  }
  return files;
}

async function readService(run, resolve) {
  if (!resolve('systemctl')) {
    return { state: 'unknown', unit: null, detail: 'systemctl is not installed' };
  }
  for (const unit of ['ssh', 'sshd']) {
    const result = await run('systemctl', ['is-active', unit]);
    if (result.availability === 'permission_denied') {
      return { state: 'permission_denied', unit, detail: result.stderr };
    }
    const value = result.stdout.trim();
    if (['active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading'].includes(value)) {
      return { state: value, unit, detail: null };
    }
  }
  return { state: 'not-found', unit: null, detail: 'Neither ssh.service nor sshd.service reported a usable state' };
}

export async function auditSsh({
  run,
  resolveBinary: resolve = resolveBinary,
  configPath = '/etc/ssh/sshd_config',
  readFile = fs.promises.readFile,
  lstat = fs.promises.lstat,
  readdir = fs.promises.readdir,
} = {}) {
  if (!run) throw new Error('SSH auditor requires a command runner.');
  const io = { readFile, lstat, readdir };
  const sshdPath = resolve('sshd');
  const serverInstalled = Boolean(sshdPath);
  const limitations = [];
  let loaded = { files: [], values: {}, allValues: {}, matchEntries: [], limitations: [] };
  let fileWasRead = false;

  try {
    await lstat(configPath);
    loaded = await loadSshdFiles(configPath, io);
    fileWasRead = loaded.files.length > 0;
    limitations.push(...loaded.limitations);
    if (loaded.matchEntries.length > 0) {
      limitations.push(
        `Match blocks were observed (${loaded.matchEntries.length} directive(s)). sshd -T describes the default connection, not every Match branch.`,
      );
    }
  } catch (error) {
    if (error.code !== 'ENOENT') limitations.push(`sshd_config was not readable: ${error.code || error.message}`);
  }

  const [tested, validation] = await Promise.all([
    run('sshd', ['-T']),
    run('sshd', ['-t']),
  ]);
  let effective = null;
  if (tested.availability === 'ok' && tested.stdout.trim()) {
    effective = parseSshdTestOutput(tested.stdout);
  } else if (tested.availability === 'permission_denied') {
    limitations.push('sshd -T could not be executed with the current privileges.');
  } else if (tested.availability === 'missing') {
    limitations.push('sshd is not installed, so the effective configuration could not be printed.');
  } else if (tested.availability === 'timeout') {
    limitations.push('sshd -T timed out.');
  } else if (serverInstalled) {
    limitations.push('sshd -T did not return an effective configuration.');
  }

  const { merged, assumedDefaults } = mergeSshSettings({
    fileValues: loaded.values,
    effective,
    fileWasRead,
  });
  const described = await describeFiles(loaded.files, io);
  for (const file of described) {
    if (file.symlink) {
      limitations.push(`${file.path} is a symbolic link. The auditor recorded the link and did not follow it.`);
    }
  }
  const service = await readService(run, resolve);
  service.serverInstalled = serverInstalled || fileWasRead;

  const evaluated = evaluateSsh({
    settings: merged,
    service,
    files: described,
    limitations,
    assumedDefaults,
  });

  const checks = evaluateSshChecks({
    settings: merged,
    effective: effective || {},
    fileValues: loaded.allValues || {},
    service,
    files: described,
    validation,
    sshdPath,
    configPath,
  });

  return {
    moduleId: 'ssh',
    status: evaluated.status,
    observations: evaluated.observations,
    findings: evaluated.findings,
    checks,
    limitations: evaluated.limitations,
    meta: {
      sshdPath: sshdPath || null,
      configPath,
      service: { state: service.state, unit: service.unit || null },
      validation: {
        availability: validation.availability,
        code: validation.code,
      },
    },
  };
}
