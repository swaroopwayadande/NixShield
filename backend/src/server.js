import { createApp } from './app.js';
import { loadConfig } from './config/index.js';
import { openDatabase, writeSettings } from './database/db.js';
import { createScanners } from './scanners/index.js';
import { createScanService } from './services/scanService.js';
import { createLogger } from './utils/logger.js';

const config = loadConfig();
const logger = createLogger();
const db = openDatabase(config.dbPath);
writeSettings(db, {
  bind_host: config.host,
  audit_modules: config.auditModules.join(','),
  max_scan_files: config.maxScanFiles,
  scan_timeout_ms: config.scanTimeoutMs,
  sensitive_paths: config.sensitivePaths.join(','),
  suid_paths: config.suidPaths.join(','),
});
const scans = createScanService({
  db,
  scanners: createScanners(config),
  logger,
  moduleIds: config.auditModules,
});
const app = createApp({ config, db, scans, logger });

const server = app.listen(config.port, config.host, () => {
  logger.info('listening', { host: config.host, port: config.port });
});

function shutdown() {
  server.close(() => {
    db.close();
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
