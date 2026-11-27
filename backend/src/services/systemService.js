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
