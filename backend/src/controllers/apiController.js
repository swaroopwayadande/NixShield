import { MODULES } from '../constants.js';
import { AppError } from '../utils/errors.js';
import { getFinding, queryFindings, updateFindingStatus } from '../services/scanService.js';
import { getSystemInfo } from '../services/systemService.js';
import { buildReport, renderReportHtml, renderReportPdf } from '../services/reportService.js';

function latestCompleted(scans) {
  return scans.listScans(25, 0).find((scan) => scan.status === 'completed') || null;
}

export function createApiController({ db, scans }) {
  return {
    health(req, res) {
      res.json({
        status: 'ok',
        service: 'linux-security-auditor',
        time: new Date().toISOString(),
      });
    },

    system(req, res) {
      res.json({ system: getSystemInfo() });
    },

    modules(req, res) {
      const scan = latestCompleted(scans);
      res.json({
        modules: MODULES.map((module) => ({
          ...module,
          lastResult: scan?.summary?.modules?.[module.id] || null,
        })),
      });
    },

    async createScan(req, res, next) {
      try {
        const scan = await scans.runScan();
        res.status(201).json({ scan });
      } catch (error) {
        next(error);
      }
    },

    listScans(req, res) {
      const { limit, offset } = req.valid.query;
      res.json({
        scans: scans.listScans(limit, offset),
        total: scans.countScans(),
        limit,
        offset,
      });
    },

    getScan(req, res, next) {
      const scan = scans.getScan(req.valid.params.id);
      if (!scan) {
        next(new AppError(404, 'Scan not found.', 'NOT_FOUND'));
        return;
      }
      res.json({ scan });
    },

    listFindings(req, res) {
      const result = queryFindings(db, req.valid.query);
      res.json({ ...result, limit: req.valid.query.limit, offset: req.valid.query.offset });
    },

    getOneFinding(req, res, next) {
      const finding = getFinding(db, req.valid.params.id);
      if (!finding) {
        next(new AppError(404, 'Finding not found.', 'NOT_FOUND'));
        return;
      }
      res.json({ finding });
    },

    patchStatus(req, res, next) {
      const finding = updateFindingStatus(db, req.valid.params.id, req.valid.body.status);
      if (!finding) {
        next(new AppError(404, 'Finding not found.', 'NOT_FOUND'));
        return;
      }
      scans.rescore(finding.scanId);
      const stored = getFinding(db, finding.id);
      res.json({ finding: stored, scan: scans.getScan(finding.scanId) });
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
          const pdf = await renderReportPdf(report);
          res.setHeader('Content-Type', 'application/pdf');
          res.setHeader('Content-Disposition', `attachment; filename="lsa-${scan.id}.pdf"`);
          res.send(pdf);
        } catch (error) {
          next(error);
        }
      };
    },
  };
}
