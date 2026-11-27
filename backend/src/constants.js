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

// Phase 1 exposes only the two modules defined by the product brief. The user
// and permission engines remain in the tree but are not scheduled until a
// later phase explicitly enables them.
export const DEFAULT_AUDIT_MODULES = ['ssh', 'firewall'];

export const FINDING_STATUSES = ['open', 'acknowledged', 'accepted', 'resolved', 'false_positive'];
