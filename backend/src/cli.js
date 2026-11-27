import { loadConfig } from './config/index.js';
import { openDatabase } from './database/db.js';
import { createScanners } from './scanners/index.js';
import { createScanService } from './services/scanService.js';
import { createLogger } from './utils/logger.js';

const config = loadConfig();
const logger = createLogger();
const db = openDatabase(config.dbPath);
const scans = createScanService({
  db,
  scanners: createScanners(config),
  logger,
  moduleIds: config.auditModules,
});

try {
  const scan = await scans.runScan();
  console.log(
    JSON.stringify(
      {
        id: scan.id,
        score: scan.score,
        counts: scan.summary?.counts || {},
        comparison: scan.comparison
          ? {
              newCount: scan.comparison.newCount,
              persistentCount: scan.comparison.persistentCount,
              resolvedCount: scan.comparison.resolvedCount,
            }
          : null,
      },
      null,
      2,
    ),
  );
} finally {
  db.close();
}
