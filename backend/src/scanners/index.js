import { auditFirewall } from './firewall.js';
import { auditPermissions } from './permissions.js';
import { auditSsh } from './ssh.js';
import { auditUsers } from './users.js';
import { createRunner } from '../utils/command.js';

export function createScanners(config) {
  const run = createRunner({ timeoutMs: config.commandTimeoutMs });
  return {
    ssh: () => auditSsh({ run }),
    firewall: () => auditFirewall({ run }),
    users: () => auditUsers(),
    permissions: () =>
      auditPermissions({
        run,
        sensitivePaths: config.sensitivePaths,
        suidPaths: config.suidPaths,
        sshHomes: config.sshHomes,
        maxFiles: config.maxScanFiles,
        timeoutMs: config.scanTimeoutMs,
      }),
  };
}

export { auditFirewall, auditPermissions, auditSsh, auditUsers };
