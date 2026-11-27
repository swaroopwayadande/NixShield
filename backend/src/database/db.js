import fs from 'node:fs';
import path from 'node:path';
import Database from 'better-sqlite3';
import { MODULES } from '../constants.js';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS modules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  started_at TEXT NOT NULL,
  completed_at TEXT,
  status TEXT NOT NULL,
  score INTEGER,
  summary_json TEXT NOT NULL DEFAULT '{}',
  comparison_json TEXT,
  error TEXT,
  host_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,
  module TEXT NOT NULL REFERENCES modules(id),
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  severity TEXT NOT NULL,
  evidence_json TEXT NOT NULL,
  affected_resource TEXT,
  risk TEXT NOT NULL,
  remediation TEXT NOT NULL,
  reference TEXT,
  detected_at TEXT NOT NULL,
  status TEXT NOT NULL,
  UNIQUE (scan_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS checks (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  check_key TEXT NOT NULL,
  module TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT NOT NULL,
  description TEXT NOT NULL,
  evidence TEXT NOT NULL,
  impact TEXT NOT NULL,
  remediation TEXT NOT NULL,
  reference TEXT,
  UNIQUE (scan_id, check_key)
);

CREATE TABLE IF NOT EXISTS application_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_checks_scan ON checks(scan_id);
CREATE INDEX IF NOT EXISTS idx_checks_module ON checks(module);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_module ON findings(module);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at);
`;

export function openDatabase(dbPath) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new Database(dbPath);
  db.pragma('foreign_keys = ON');
  db.pragma('journal_mode = WAL');
  db.pragma('busy_timeout = 5000');
  db.exec(SCHEMA);
  const insertModule = db.prepare(
    `INSERT INTO modules (id, name, description) VALUES (@id, @name, @description)
     ON CONFLICT(id) DO UPDATE SET name = excluded.name, description = excluded.description`,
  );
  const seed = db.transaction((modules) => {
    for (const module of modules) insertModule.run(module);
  });
  seed(MODULES);
  db.prepare(
    `INSERT INTO application_settings (key, value) VALUES ('schema_version', '1')
     ON CONFLICT(key) DO NOTHING`,
  ).run();
  db.prepare(
    `UPDATE scans
     SET status = 'failed', completed_at = COALESCE(completed_at, started_at), error = 'Scan was interrupted before it finished.'
     WHERE status = 'running'`,
  ).run();
  return db;
}

export function writeSettings(db, entries) {
  const statement = db.prepare(
    `INSERT INTO application_settings (key, value) VALUES (?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
  );
  const save = db.transaction((rows) => {
    for (const [key, value] of Object.entries(rows)) statement.run(key, String(value));
  });
  save(entries);
}

export function mapFinding(row) {
  if (!row) return null;
  return {
    id: row.id,
    scanId: row.scan_id,
    fingerprint: row.fingerprint,
    module: row.module,
    title: row.title,
    description: row.description,
    severity: row.severity,
    evidence: JSON.parse(row.evidence_json),
    affectedResource: row.affected_resource,
    risk: row.risk,
    remediation: row.remediation,
    reference: row.reference,
    detectedAt: row.detected_at,
    status: row.status,
  };
}

export function mapCheck(row) {
  if (!row) return null;
  return {
    id: row.id,
    checkId: row.check_key,
    scanId: row.scan_id,
    module: row.module,
    title: row.title,
    severity: row.severity,
    status: row.status,
    description: row.description,
    evidence: row.evidence,
    impact: row.impact,
    remediation: row.remediation,
    reference: row.reference,
  };
}

export function mapScan(row, findings, checks) {
  if (!row) return null;
  return {
    id: row.id,
    startedAt: row.started_at,
    completedAt: row.completed_at,
    status: row.status,
    score: row.score,
    error: row.error,
    host: JSON.parse(row.host_json || '{}'),
    summary: JSON.parse(row.summary_json || '{}'),
    comparison: row.comparison_json ? JSON.parse(row.comparison_json) : null,
    ...(findings ? { findings } : {}),
    ...(checks ? { checks } : {}),
  };
}
