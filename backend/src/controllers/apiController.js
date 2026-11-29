import { MODULES } from '../constants.js';
import { AppError } from '../utils/errors.js';
import { sendSuccess } from '../utils/response.js';
import { countSeverities, scoreFindings } from '../utils/scoring.js';
import { getFinding, compareFindings, queryFindings, updateFindingStatus } from '../services/scanService.js';
import { getDetailedSystemInfo } from '../services/systemService.js';
import {
  buildAllReport,
  buildReport,
  renderAllReportHtml,
  renderReportCsv,
  renderReportHtml,
  renderReportPdf,
} from '../services/reportService.js';

function latestCompleted(scans) {
  return scans.listScans(25, 0).find((scan) => scan.status === 'completed') || null;
}

function phaseFindings(scan, moduleIds) {
  return (scan?.findings || []).filter((finding) => moduleIds.includes(finding.module));
}

function moduleDefinition(moduleId) {
  const module = MODULES.find((item) => item.id === moduleId);
  if (!module) throw new AppError(404, 'Audit module not found.', 'NOT_FOUND');
  return module;
}

export function createApiController({ db, scans, config = {} }) {
  return {
    health(req, res) {
      sendSuccess(res, {
        status: 'ok',
        service: 'nixshield',
        time: new Date().toISOString(),
      });
    },

    async system(req, res, next) {
      try {
        sendSuccess(res, { system: await getDetailedSystemInfo() });
      } catch (error) {
        next(error);
      }
    },

    modules(req, res) {
      const scan = latestCompleted(scans);
      sendSuccess(res, {
        modules: MODULES.filter((module) => scans.moduleIds.includes(module.id)).map((module) => ({
          ...module,
          lastResult: scan?.summary?.modules?.[module.id] || null,
        })),
      });
    },

    async overview(req, res, next) {
      try {
        const rows = scans.listScans(10, 0);
        const recentAudits = rows.map((row) => {
          const scan = scans.getScan(row.id);
          const findings = phaseFindings(scan, scans.moduleIds);
          return {
            id: row.id,
            startedAt: row.startedAt,
            completedAt: row.completedAt,
            status: row.status,
            error: row.error,
            score: row.status === 'completed' ? scoreFindings(findings) : null,
            findingCount: findings.length,
          };
        });
        const latest = recentAudits.find((audit) => audit.status === 'completed') || null;
        const latestScan = latest ? scans.getScan(latest.id) : null;
        const findings = phaseFindings(latestScan, scans.moduleIds);
        const severity = countSeverities(findings);
        const summaryModules = latestScan?.summary?.modules || {};
        const modules = MODULES.filter((module) => scans.moduleIds.includes(module.id)).map((module) => {
          const result = summaryModules[module.id] || null;
          return {
            id: module.id,
            name: module.name,
            description: module.description,
            status: result?.status || 'not-scanned',
            findingCount: findings.filter((finding) => finding.module === module.id).length,
            checksObserved: result?.checks?.total ?? (Array.isArray(result?.observations) ? result.observations.length : 0),
            checks: result?.checks || null,
            limitations: result?.limitations || [],
          };
        });
        const checkTotals = latestScan?.summary?.checks || null;
        const system = await getDetailedSystemInfo();
        sendSuccess(res, {
          module: 'OVERVIEW',
          score: latest?.score ?? null,
          checkScore: latestScan?.summary?.checkScore ?? null,
          checkCounts: latestScan?.summary?.checkCounts ?? null,
          lastAudit: latest,
          totals: {
            findings: findings.length,
            checksObserved: checkTotals?.total ?? modules.reduce((total, module) => total + module.checksObserved, 0),
            passed: checkTotals?.passed ?? 0,
            failed: checkTotals?.failed ?? 0,
            warnings: checkTotals?.warnings ?? 0,
            errors: checkTotals?.errors ?? 0,
            skipped: checkTotals?.skipped ?? 0,
            notApplicable: checkTotals?.notApplicable ?? 0,
            ...severity,
          },
          severity,
          modules,
          system,
          recentAudits,
          scoring: {
            base: 100,
            weights: { CRITICAL: 20, HIGH: 10, MEDIUM: 5, LOW: 2, INFORMATIONAL: 0 },
            formula:
              'Start at 100. Deduplicate findings, then subtract 20 per CRITICAL, 10 per HIGH, 5 per MEDIUM, 2 per LOW, and 0 per INFORMATIONAL. Resolved and false-positive findings are not deducted. ERROR and SKIPPED checks are excluded from completed-check scoring.',
            note: 'Scores are heuristic and based on completed read-only checks. They are not an industry certification.',
          },
        });
      } catch (error) {
        next(error);
      }
    },

    async createScan(req, res, next) {
      try {
        const scan = await scans.runScan();
        sendSuccess(res, { scan }, 201);
      } catch (error) {
        next(error);
      }
    },

    moduleAudit(moduleId) {
      return async (req, res, next) => {
        try {
          const module = moduleDefinition(moduleId);
          if (!scans.moduleIds.includes(moduleId)) {
            throw new AppError(404, 'Audit module is not enabled.', 'MODULE_DISABLED');
          }
          const audit = scans.getModuleAudit(moduleId);
          const system = await getDetailedSystemInfo();
          sendSuccess(res, {
            module,
            scan: audit.scan,
            checks: audit.checks,
            summary: audit.summary,
            system,
          });
        } catch (error) {
          next(error);
        }
      };
    },

    runModuleAudit(moduleId) {
      return async (req, res, next) => {
        try {
          const module = moduleDefinition(moduleId);
          if (!scans.moduleIds.includes(module.id)) {
            throw new AppError(404, 'Audit module is not enabled.', 'MODULE_DISABLED');
          }
          const scan = await scans.runScan();
          const audit = scans.getModuleAudit(module.id);
          sendSuccess(
            res,
            { module, scan: audit.scan, checks: audit.checks, summary: audit.summary, run: scan },
            201,
          );
        } catch (error) {
          next(error);
        }
      };
    },

    listScans(req, res) {
      const { limit, offset } = req.valid.query;
      sendSuccess(res, {
        scans: scans.listScans(limit, offset),
        total: scans.countScans(),
        limit,
        offset,
      });
    },

    history(req, res) {
      const { limit, offset } = req.valid.query;
      sendSuccess(res, {
        scans: scans.listScans(limit, offset),
        total: scans.countScans(),
        limit,
        offset,
      });
    },

    deleteHistory(req, res, next) {
      const id = req.valid.params.id;
      const existing = db.prepare(`SELECT id FROM scans WHERE id = ?`).get(id);
      if (!existing) {
        next(new AppError(404, 'Audit not found.', 'NOT_FOUND'));
        return;
      }
      db.prepare(`DELETE FROM scans WHERE id = ?`).run(id);
      sendSuccess(res, { deleted: id });
    },

    compareHistory(req, res, next) {
      const { left: leftId, right: rightId } = req.valid.query;
      const left = scans.getScan(leftId);
      const right = scans.getScan(rightId);
      if (!left || !right) {
        next(new AppError(404, 'One or both audits were not found.', 'NOT_FOUND'));
        return;
      }
      const leftFindings = phaseFindings(left, scans.moduleIds);
      const rightFindings = phaseFindings(right, scans.moduleIds);
      sendSuccess(res, {
        left,
        right,
        comparison: compareFindings(leftFindings, rightFindings, right.id),
      });
    },

    settings(req, res) {
      sendSuccess(res, {
        settings: {
          bindHost: config.host || '127.0.0.1',
          port: config.port || 4780,
          corsOrigin: config.corsOrigin || 'http://127.0.0.1:5173',
          auditModules: scans.moduleIds,
          rateLimitMax: config.rateLimitMax || 180,
          maxScanFiles: config.maxScanFiles || null,
          scanTimeoutMs: config.scanTimeoutMs || null,
          commandTimeoutMs: config.commandTimeoutMs || null,
          readOnly: true,
          database: config.dbPath || null,
        },
      });
    },

    getScan(req, res, next) {
      const scan = scans.getScan(req.valid.params.id);
      if (!scan) {
        next(new AppError(404, 'Scan not found.', 'NOT_FOUND'));
        return;
      }
      sendSuccess(res, { scan });
    },

    listFindings(req, res) {
      const result = queryFindings(db, req.valid.query);
      sendSuccess(res, {
        ...result,
        limit: req.valid.query.limit,
        offset: req.valid.query.offset,
      });
    },

    getOneFinding(req, res, next) {
      const finding = getFinding(db, req.valid.params.id);
      if (!finding) {
        next(new AppError(404, 'Finding not found.', 'NOT_FOUND'));
        return;
      }
      sendSuccess(res, { finding });
    },

    patchStatus(req, res, next) {
      const finding = updateFindingStatus(db, req.valid.params.id, req.valid.body.status);
      if (!finding) {
        next(new AppError(404, 'Finding not found.', 'NOT_FOUND'));
        return;
      }
      scans.rescore(finding.scanId);
      const stored = getFinding(db, finding.id);
      sendSuccess(res, { finding: stored, scan: scans.getScan(finding.scanId) });
    },

    reportAll(format) {
      return (req, res, next) => {
        try {
          const completed = scans
            .listScans(100, 0)
            .filter((row) => row.status === 'completed')
            .map((row) => scans.getScan(row.id));
          const report = buildAllReport(completed);
          if (format === 'json') {
            res
              .setHeader('Content-Disposition', 'attachment; filename="nixshield-all-reports.json"')
              .json(report);
            return;
          }
          res
            .type('html')
            .setHeader('Content-Disposition', 'attachment; filename="nixshield-all-reports.html"')
            .send(renderAllReportHtml(report));
        } catch (error) {
          next(error);
        }
      };
    },

    report(format) {
      return async (req, res, next) => {
        try {
          const scan = scans.getScan(req.valid.params.id);
          if (!scan) {
            next(new AppError(404, 'Scan not found.', 'NOT_FOUND'));
            return;
          }
          const report = buildReport(scan);
          if (format === 'json') {
            res.json(report);
            return;
          }
          if (format === 'html') {
            res.type('html').send(renderReportHtml(report));
            return;
          }
          if (format === 'csv') {
            res
              .type('text/csv')
              .setHeader('Content-Disposition', `attachment; filename="nixshield-${scan.id}.csv"`)
              .send(renderReportCsv(report));
            return;
          }
          const pdf = await renderReportPdf(report);
          res.setHeader('Content-Type', 'application/pdf');
          res.setHeader('Content-Disposition', `attachment; filename="nixshield-${scan.id}.pdf"`);
          res.send(pdf);
        } catch (error) {
          next(error);
        }
      };
    },
  };
}
