import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { auditUsers, evaluateAccounts } from '../src/scanners/users.js';
import { parseGroup, parsePasswd, parseShadowStates } from '../src/utils/accounts.js';

const tempDirs = [];

function makeDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nixshield-users-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe('user and privilege auditor', () => {
  it('identifies UID 0, sudo membership, and interactive system shells', () => {
    const result = evaluateAccounts({
      passwd: parsePasswd(`root:x:0:0:root:/root:/bin/bash
toor:x:0:0:alternate root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/bin/bash
admin:x:1000:1000:Admin:/home/admin:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
`),
      groups: parseGroup(`root:x:0:
sudo:x:27:admin
shadow:x:42:
`),
      shadow: null,
      shadowAccess: 'unreadable',
    });
    const titles = result.findings.map((item) => item.title);
    expect(titles).toContain('Multiple accounts share UID 0');
    expect(titles).toContain('System accounts have interactive shells');
    expect(titles).toContain('Administrative accounts were observed');
    expect(titles).toContain('Shadow file could not be read');
    const inventory = result.findings.find((item) => item.title === 'Administrative accounts were observed');
    expect(inventory.severity).toBe('INFORMATIONAL');
    expect(inventory.description).toMatch(/not a verdict/i);
    expect(inventory.evidence.groups[0].members.map((item) => item.name)).toEqual(['admin']);
    const systemShell = result.findings.find((item) => item.title === 'System accounts have interactive shells');
    expect(systemShell.evidence.accounts.map((item) => item.name)).toEqual(['backup']);
  });

  it('flags an empty shadow password without storing the hash', () => {
    const marker = '$6$HASHMARKER$abcdefghijklmnopqrstuvwxyz0123456789';
    const shadow = parseShadowStates(`root:${marker}:19000:0:99999:7:::\nblank::19000:0:99999:7:::\nlocked:!:19000:0:99999:7:::\n`);
    expect(JSON.stringify(shadow)).not.toContain('HASHMARKER');
    expect(shadow.states.map((item) => item.passwordState)).toEqual(['set', 'empty', 'locked']);
    const result = evaluateAccounts({
      passwd: parsePasswd(`root:x:0:0:root:/root:/bin/bash
blank:x:1000:1000::/home/blank:/bin/bash
legacy:${marker}:1001:1001::/home/legacy:/bin/bash
`),
      groups: parseGroup('sudo:x:27:\n'),
      shadow,
      shadowAccess: 'ok',
    });
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain('HASHMARKER');
    expect(serialized).not.toContain(marker);
    expect(result.findings.filter((item) => item.title === 'Account has an empty shadow password').map((item) => item.affectedResource)).toEqual([
      'blank',
    ]);
    expect(result.findings.some((item) => item.title === 'Password hash is stored in passwd')).toBe(true);
  });

  it('reads temporary account files and reports an unreadable shadow file', async () => {
    const dir = makeDir();
    const passwdPath = path.join(dir, 'passwd');
    const groupPath = path.join(dir, 'group');
    const shadowPath = path.join(dir, 'shadow');
    fs.writeFileSync(passwdPath, 'root:x:0:0:root:/root:/bin/bash\n');
    fs.writeFileSync(groupPath, 'sudo:x:27:root\n');
    fs.writeFileSync(shadowPath, 'root::1:0:99999:7:::\n');
    fs.chmodSync(shadowPath, 0);
    const result = await auditUsers({ passwdPath, groupPath, shadowPath });
    if (typeof process.getuid === 'function' && process.getuid() === 0) {
      expect(result.findings.some((item) => item.affectedResource === 'root')).toBe(true);
    } else {
      expect(result.findings.some((item) => item.title === 'Shadow file could not be read')).toBe(true);
      expect(JSON.stringify(result)).not.toContain('root::');
    }
    fs.chmodSync(shadowPath, 0o600);
  });
});
