import fs from 'node:fs';
import os from 'node:os';

function readText(file) {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch {
    return null;
  }
}

function parseOsRelease(text) {
  const values = {};
  if (!text) return values;
  for (const raw of text.split('\n')) {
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
  return values;
}

function memoryFromProc() {
  const text = readText('/proc/meminfo');
  if (!text) return null;
  const total = /MemTotal:\s+(\d+)/.exec(text);
  const available = /MemAvailable:\s+(\d+)/.exec(text);
  return {
    totalKiB: total ? Number(total[1]) : null,
    availableKiB: available ? Number(available[1]) : null,
  };
}

export function getSystemInfo() {
  const release = parseOsRelease(readText('/etc/os-release'));
  const cpus = os.cpus();
  const procMemory = memoryFromProc();
  return {
    distribution: release.PRETTY_NAME || release.NAME || 'Unknown Linux',
    distributionId: release.ID || null,
    distributionVersion: release.VERSION_ID || null,
    osVersion: release.VERSION || release.VERSION_ID || null,
    kernel: os.release(),
    hostname: os.hostname(),
    architecture: os.arch(),
    cpu: cpus[0]?.model || 'unknown',
    cpuCount: cpus.length,
    memoryBytes: os.totalmem(),
    memoryAvailableBytes: procMemory?.availableKiB ? procMemory.availableKiB * 1024 : os.freemem(),
    uptimeSeconds: os.uptime(),
    platform: os.platform(),
    collectedAt: new Date().toISOString(),
  };
}

const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return null;
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(unit === 0 ? 0 : 1)} ${BYTE_UNITS[unit]}`;
}

async function readDiskUsage(mount = '/') {
  try {
    const stats = await fs.promises.statfs(mount);
    const totalBytes = stats.bsize * stats.blocks;
    const freeBytes = stats.bsize * stats.bfree;
    const availableBytes = stats.bsize * stats.bavail;
    const usedBytes = totalBytes - freeBytes;
    return {
      path: mount,
      totalBytes,
      usedBytes,
      availableBytes,
      usedPercent: totalBytes > 0 ? Math.round((usedBytes / totalBytes) * 1000) / 10 : null,
      totalHuman: formatBytes(totalBytes),
      usedHuman: formatBytes(usedBytes),
      availableHuman: formatBytes(availableBytes),
    };
  } catch {
    return null;
  }
}

function currentUser() {
  try {
    const info = os.userInfo();
    return {
      username: info.username,
      uid: info.uid,
      gid: info.gid,
      home: info.homedir,
      shell: info.shell || process.env.SHELL || null,
    };
  } catch {
    return {
      username: process.env.USER || process.env.LOGNAME || 'unknown',
      uid: process.getuid?.() ?? null,
      gid: process.getgid?.() ?? null,
      home: os.homedir(),
      shell: process.env.SHELL || null,
    };
  }
}

export async function getDetailedSystemInfo() {
  const base = getSystemInfo();
  const user = currentUser();
  const uid = process.getuid?.() ?? null;
  const euid = process.geteuid?.() ?? null;
  const isRoot = euid === 0;
  const memoryUsedBytes = Math.max(0, base.memoryBytes - base.memoryAvailableBytes);
  return {
    ...base,
    cpu: { model: base.cpu, cores: base.cpuCount },
    memory: {
      totalBytes: base.memoryBytes,
      usedBytes: memoryUsedBytes,
      availableBytes: base.memoryAvailableBytes,
      usedPercent: base.memoryBytes > 0 ? Math.round((memoryUsedBytes / base.memoryBytes) * 1000) / 10 : null,
      totalHuman: formatBytes(base.memoryBytes),
      usedHuman: formatBytes(memoryUsedBytes),
      availableHuman: formatBytes(base.memoryAvailableBytes),
    },
    disk: await readDiskUsage('/'),
    user,
    privileges: {
      isRoot,
      uid,
      euid,
      sudoUser: process.env.SUDO_USER || null,
      message: isRoot
        ? 'The auditor is running with root privileges. All readable checks can execute.'
        : 'The auditor is running as an unprivileged user. Checks that need root will report insufficient permissions instead of passing.',
    },
  };
}
