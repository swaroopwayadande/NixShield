import path from 'node:path';

const NON_INTERACTIVE = new Set(['nologin', 'false', 'sync', 'shutdown', 'halt', 'true']);

export function parseColonFile(text) {
  if (typeof text !== 'string') return [];
  const rows = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    rows.push(line.split(':'));
  }
  return rows;
}

export function parsePasswd(text) {
  const accounts = [];
  const invalid = [];
  parseColonFile(text).forEach((fields, index) => {
    if (fields.length < 7) {
      invalid.push(index + 1);
      return;
    }
    const [name, passwordField, uid, gid, gecos, home, shell] = fields;
    const uidNumber = Number(uid);
    const gidNumber = Number(gid);
    if (!name || !Number.isInteger(uidNumber) || !Number.isInteger(gidNumber)) {
      invalid.push(index + 1);
      return;
    }
    accounts.push({
      name,
      passwordState: classifyPasswdField(passwordField),
      uid: uidNumber,
      gid: gidNumber,
      gecos,
      home,
      shell: shell || '',
      interactive: isInteractiveShell(shell || ''),
    });
  });
  return { accounts, invalid };
}

export function parseGroup(text) {
  const groups = [];
  const invalid = [];
  parseColonFile(text).forEach((fields, index) => {
    if (fields.length < 4) {
      invalid.push(index + 1);
      return;
    }
    const [name, , gid, members] = fields;
    const gidNumber = Number(gid);
    if (!name || !Number.isInteger(gidNumber)) {
      invalid.push(index + 1);
      return;
    }
    groups.push({
      name,
      gid: gidNumber,
      members: members ? members.split(',').map((item) => item.trim()).filter(Boolean) : [],
    });
  });
  return { groups, invalid };
}

export function classifyPasswdField(field) {
  if (field === '') return 'empty';
  if (field === 'x') return 'shadow';
  if (field.startsWith('!') || field.startsWith('*')) return 'locked';
  return 'hash-present';
}

export function classifyShadowField(field) {
  if (field === '') return 'empty';
  if (typeof field !== 'string') return 'invalid';
  if (field.startsWith('!') || field.startsWith('*')) return 'locked';
  return 'set';
}

export function parseShadowStates(text) {
  const states = [];
  const invalid = [];
  parseColonFile(text).forEach((fields, index) => {
    if (fields.length < 2) {
      invalid.push(index + 1);
      return;
    }
    states.push({ name: fields[0], passwordState: classifyShadowField(fields[1]) });
  });
  return { states, invalid };
}

export function isInteractiveShell(shell) {
  if (!shell) return true;
  return !NON_INTERACTIVE.has(path.basename(shell));
}
