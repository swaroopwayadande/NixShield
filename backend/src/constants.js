export const MODULES = [
  {
    id: 'ssh',
    name: 'SSH Security',
    description: 'Reviews effective OpenSSH daemon settings, service state, and configuration file permissions.',
  },
  {
    id: 'firewall',
    name: 'Firewall',
    description: 'Detects the firewall that is actually enforcing policy and reviews inbound exposure.',
  },
  {
    id: 'users',
    name: 'User & Privilege',
    description: 'Reviews privileged accounts, administrative groups, shells, and empty password fields.',
  },
  {
    id: 'permissions',
    name: 'File Permissions',
    description: 'Reviews sensitive file modes, ownership, SUID and SGID binaries, and SSH private key permissions.',
  },
];

export const MODULE_IDS = MODULES.map((module) => module.id);

// All four modules are enabled in production. The user and permission engines
// now have dedicated check-result engines, endpoints, and dashboard pages.
export const DEFAULT_AUDIT_MODULES = ['ssh', 'firewall', 'users', 'permissions'];

export const FINDING_STATUSES = ['open', 'acknowledged', 'accepted', 'resolved', 'false_positive'];
