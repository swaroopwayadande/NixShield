import { randomUUID } from 'node:crypto';
import { DEFAULT_AUDIT_MODULES } from '../constants.js';
import { mapCheck, mapFinding, mapScan } from '../database/db.js';
import { AppError } from '../utils/errors.js';
import { summarizeChecks, scoreChecks } from '../utils/checks.js';
import { finalizeFindings, summarizeFinding } from '../utils/findings.js';
import { countSeverities, scoreFindings } from '../utils/scoring.js';
import { getSystemInfo } from './systemService.js';

const SEVERITY_ORDER = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFORMATIONAL: 4,
};

function carriedStatus(previous) {
  if (previous === 'acknowledged' || previous === 'accepted' || previous === 'false_positive') return previous;
  return 'open';
}

export function createScanService({ db, scanners, logger, moduleIds = DEFAULT_AUDIT_MODULES }) {
  let locked = false;
  const activeModules = moduleIds.filter((moduleId) => Boolean(scanners[moduleId]));

  const insertScan = db.prepare(
    `INSERT INTO scans (id, started_at, completed_at, status, score, summary_json, comparison_json, error, host_json)
     VALUES (@id, @started_at, NULL, 'running', NULL, '{}', NULL, NULL, @host_json)`,
  );
  const finishScan = db.prepare(
    `UPDATE scans
     SET completed_at = @completed_at, status = @status, score = @score,
         summary_json = @summary_json, comparison_json = @comparison_json, error = @error
     WHERE id = @id`,
  );
  const insertFinding = db.prepare(
    `INSERT INTO findings (
      id, scan_id, fingerprint, module, title, description, severity, evidence_json,
      affected_resource, risk, remediation, reference, detected_at, status
    ) VALUES (
      @id, @scan_id, @fingerprint, @module, @title, @description, @severity, @evidence_json,
      @affected_resource, @risk, @remediation, @reference, @detected_at, @status
    )`,
  );
  const insertCheck = db.prepare(
    `INSERT INTO checks (
      id, scan_id, check_key, module, title, severity, status, description,
      evidence, impact, remediation, reference
    ) VALUES (
      @id, @scan_id, @check_key, @module, @title, @severity, @status, @description,
      @evidence, @impact, @remediation, @reference
    )`,
  );
  const previousStatus = db.prepare(
    `SELECT status FROM findings WHERE fingerprint = ? ORDER BY detected_at DESC LIMIT 1`,
  );
  const latestCompleted = db.prepare(
    `SELECT * FROM scans WHERE status = 'completed' ORDER BY started_at DESC LIMIT 1`,
  );

  function listFindings(scanId) {
    return db
      .prepare(
        `SELECT * FROM findings WHERE scan_id = ? ORDER BY CASE severity
          WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2
          WHEN 'LOW' THEN 3 ELSE 4 END, title`,
      )
      .all(scanId)
      .map(mapFinding);
  }

  function persist(scanId, findings, checks) {
    const write = db.transaction((rows, checkRows) => {
      for (const finding of rows) {
        insertFinding.run({
          id: finding.id,
          scan_id: scanId,
          fingerprint: finding.fingerprint,
          module: finding.module,
          title: finding.title,
          description: finding.description,
          severity: finding.severity,
          evidence_json: JSON.stringify(finding.evidence ?? {}),
          affected_resource: finding.affectedResource,
          risk: finding.risk,
          remediation: finding.remediation,
          reference: finding.reference,
          detected_at: finding.detectedAt,
          status: finding.status,
        });
      }
      for (const check of checkRows) {
        insertCheck.run({
          id: randomUUID(),
          scan_id: scanId,
          check_key: check.id,
          module: check.module,
          title: check.title,
          severity: check.severity,
          status: check.status,
          description: check.description,
          evidence: typeof check.evidence === 'string' ? check.evidence : JSON.stringify(check.evidence ?? ''),
          impact: check.impact,
          remediation: check.remediation,
          reference: check.reference || null,
        });
      }
    });
    write(findings, checks);
  }

  function listChecks(scanId, moduleId) {
    const rows = moduleId
      ? db
          .prepare(`SELECT * FROM checks WHERE scan_id = ? AND module = ? ORDER BY check_key`)
          .all(scanId, moduleId)
      : db.prepare(`SELECT * FROM checks WHERE scan_id = ? ORDER BY check_key`).all(scanId);
    return rows.map(mapCheck);
  }

  async function runModule(moduleId) {
    const scanner = scanners[moduleId];
    try {
      const result = await scanner();
      return {
        moduleId,
        status: result.status || 'completed',
        observations: result.observations || [],
        limitations: result.limitations || [],
        checks: (result.checks || []).map((item) => ({ ...item, module: moduleId })),
        listeners: result.listeners || [],
        meta: result.meta || null,
        findings: (result.findings || []).map((item) => ({ ...item, module: moduleId })),
      };
    } catch (error) {
      logger.error('module failed', { moduleId, error: error.message });
      return {
        moduleId,
        status: 'partial',
        observations: [],
        limitations: [error.message],
        checks: [],
        listeners: [],
        meta: null,
        findings: [
          {
            module: moduleId,
            title: 'Module check could not be completed',
            description: 'The auditor caught an unexpected error and did not change the host.',
            severity: 'INFORMATIONAL',
            affectedResource: moduleId,
            risk: 'This portion of the audit is incomplete.',
            remediation: 'Review the server log and rerun the scan. No automatic repair was attempted.',
            reference: 'https://man7.org/linux/man-pages/man2/open.2.html',
            evidence: { error: error.message },
          },
        ],
      };
    }
  }

  async function runScan() {
    if (locked) throw new AppError(409, 'A scan is already running.', 'SCAN_IN_PROGRESS');
    const running = db.prepare(`SELECT id FROM scans WHERE status = 'running'`).get();
    if (running) throw new AppError(409, 'A scan is already running.', 'SCAN_IN_PROGRESS');
    locked = true;
    const id = randomUUID();
    const startedAt = new Date().toISOString();
    let host = {};
    try {
      host = getSystemInfo();
    } catch (error) {
      host = { error: error.message };
    }
    insertScan.run({ id, started_at: startedAt, host_json: JSON.stringify(host) });
    logger.info('scan started', { scanId: id });

    try {
      const previous = latestCompleted.get();
      const previousFindings = previous ? listFindings(previous.id) : [];
      const moduleResults = [];
      for (const moduleId of activeModules) moduleResults.push(await runModule(moduleId));
      const detectedAt = new Date().toISOString();
      const normalized = finalizeFindings(
        moduleResults.flatMap((result) => result.findings),
        detectedAt,
      ).map((item) => {
        const prior = previousStatus.get(item.fingerprint);
        return { ...item, status: carriedStatus(prior?.status) };
      });
      persist(id, normalized, moduleResults.flatMap((result) => result.checks));
      const stored = listFindings(id);
      const storedChecks = listChecks(id);
      const comparison = compareFindings(stored, previousFindings, previous?.id || null);
      const checkScoring = scoreChecks(storedChecks);
      const summary = {
        counts: countSeverities(stored),
        scoredCounts: countSeverities(stored.filter((item) => item.status !== 'resolved' && item.status !== 'false_positive')),
        checks: summarizeChecks(storedChecks),
        checkScore: checkScoring.score,
        checkCounts: checkScoring.counts,
        checkWeights: checkScoring.weights,
        modules: Object.fromEntries(
          moduleResults.map((result) => [
            result.moduleId,
            {
              status: result.status,
              limitations: result.limitations,
              observations: result.observations,
              findingCount: stored.filter((item) => item.module === result.moduleId).length,
              checks: summarizeChecks(storedChecks.filter((item) => item.module === result.moduleId)),
              listeners: result.listeners || [],
              meta: result.meta || null,
            },
          ]),
        ),
        methodology:
          'Heuristic score starts at 100. Duplicate findings are removed. CRITICAL subtracts 20, HIGH 10, MEDIUM 5, LOW 2, and INFORMATIONAL 0. Resolved and false-positive findings do not reduce the score. This is not an industry-certified rating.',
      };
      const score = scoreFindings(stored);
      finishScan.run({
        id,
        completed_at: new Date().toISOString(),
        status: 'completed',
        score,
        summary_json: JSON.stringify(summary),
        comparison_json: JSON.stringify(comparison),
        error: null,
      });
      logger.info('scan completed', { scanId: id, score, findings: stored.length });
      return getScan(id);
    } catch (error) {
      finishScan.run({
        id,
        completed_at: new Date().toISOString(),
        status: 'failed',
        score: null,
        summary_json: '{}',
        comparison_json: null,
        error: error.message,
      });
      logger.error('scan failed', { scanId: id, error: error.message });
      throw error;
    } finally {
      locked = false;
    }
  }

  function getScan(id) {
    const row = db.prepare(`SELECT * FROM scans WHERE id = ?`).get(id);
    if (!row) return null;
    return mapScan(row, listFindings(id), listChecks(id));
  }

  function getModuleAudit(moduleId) {
    const row = db
      .prepare(
        `SELECT s.* FROM scans s
         WHERE s.status = 'completed'
           AND EXISTS (SELECT 1 FROM checks c WHERE c.scan_id = s.id AND c.module = ?)
         ORDER BY s.started_at DESC LIMIT 1`,
      )
      .get(moduleId);
    if (!row) return { scan: null, checks: [], summary: null };
    const checks = listChecks(row.id, moduleId);
    return {
      scan: mapScan(row, listFindings(row.id).filter((item) => item.module === moduleId), checks),
      checks,
      summary: summarizeChecks(checks),
    };
  }

  function listScans(limit, offset) {
    const rows = db
      .prepare(`SELECT * FROM scans ORDER BY started_at DESC LIMIT ? OFFSET ?`)
      .all(limit, offset);
    return rows.map((row) => mapScan(row));
  }

  function countScans() {
    return db.prepare(`SELECT COUNT(*) AS count FROM scans`).get().count;
  }

  function rescore(scanId) {
    const findings = listFindings(scanId);
    const score = scoreFindings(findings);
    const row = db.prepare(`SELECT summary_json FROM scans WHERE id = ?`).get(scanId);
    const summary = JSON.parse(row.summary_json || '{}');
    summary.counts = countSeverities(findings);
    summary.scoredCounts = countSeverities(
      findings.filter((item) => item.status !== 'resolved' && item.status !== 'false_positive'),
    );
    summary.checks = summarizeChecks(listChecks(scanId));
    const scored = scoreChecks(listChecks(scanId));
    summary.checkScore = scored.score;
    summary.checkCounts = scored.counts;
    db.prepare(`UPDATE scans SET score = ?, summary_json = ? WHERE id = ?`).run(score, JSON.stringify(summary), scanId);
  }

  return {
    runScan,
    getScan,
    getModuleAudit,
    listScans,
    countScans,
    listFindings,
    listChecks,
    rescore,
    moduleIds: activeModules,
    isLocked: () => locked,
  };
}

export function compareFindings(current, previous, previousScanId) {
  const previousMap = new Map(previous.map((item) => [item.fingerprint, item]));
  const currentMap = new Map(current.map((item) => [item.fingerprint, item]));
  const added = [];
  const persistent = [];
  const resolved = [];
  for (const finding of current) {
    if (previousMap.has(finding.fingerprint)) persistent.push(summarizeFinding(finding));
    else added.push(summarizeFinding(finding));
  }
  for (const finding of previous) {
    if (!currentMap.has(finding.fingerprint)) resolved.push(summarizeFinding(finding));
  }
  const bySeverity = (left, right) => (SEVERITY_ORDER[left.severity] ?? 9) - (SEVERITY_ORDER[right.severity] ?? 9);
  added.sort(bySeverity);
  persistent.sort(bySeverity);
  resolved.sort(bySeverity);
  return {
    previousScanId,
    newCount: added.length,
    persistentCount: persistent.length,
    resolvedCount: resolved.length,
    newFindings: added.slice(0, 100),
    persistentFindings: persistent.slice(0, 100),
    resolvedFindings: resolved.slice(0, 100),
  };
}

export function queryFindings(db, { scanId, module, severity, status, q, limit, offset }) {
  const clauses = [];
  const params = [];
  if (scanId) {
    clauses.push('scan_id = ?');
    params.push(scanId);
  }
  if (module) {
    clauses.push('module = ?');
    params.push(module);
  }
  if (severity) {
    clauses.push('severity = ?');
    params.push(severity);
  }
  if (status) {
    clauses.push('status = ?');
    params.push(status);
  }
  if (q) {
    clauses.push('(title LIKE ? ESCAPE \'\\\' OR affected_resource LIKE ? ESCAPE \'\\\' OR description LIKE ? ESCAPE \'\\\')');
    const needle = `%${q.replace(/[\\%_]/g, '\\$&')}%`;
    params.push(needle, needle, needle);
  }
  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = db
    .prepare(
      `SELECT * FROM findings ${where}
       ORDER BY detected_at DESC
       LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset);
  const total = db.prepare(`SELECT COUNT(*) AS count FROM findings ${where}`).get(...params).count;
  return { findings: rows.map(mapFinding), total };
}

export function getFinding(db, id) {
  return mapFinding(db.prepare(`SELECT * FROM findings WHERE id = ?`).get(id));
}

export function updateFindingStatus(db, id, status) {
  const existing = db.prepare(`SELECT * FROM findings WHERE id = ?`).get(id);
  if (!existing) return null;
  db.prepare(`UPDATE findings SET status = ? WHERE id = ?`).run(status, id);
  return mapFinding(db.prepare(`SELECT * FROM findings WHERE id = ?`).get(id));
}
