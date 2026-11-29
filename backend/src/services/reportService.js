import { createRequire } from 'node:module';
import { escapeHtml } from '../utils/html.js';

const require = createRequire(import.meta.url);

const SEVERITY_COLOR = {
  CRITICAL: '#9f1239',
  HIGH: '#c2410c',
  MEDIUM: '#a16207',
  LOW: '#1d4ed8',
  INFORMATIONAL: '#475569',
};

export function buildReport(scan) {
  return {
    generatedAt: new Date().toISOString(),
    product: 'NixShield',
    methodology: scan.summary?.methodology || '',
    scan: {
      id: scan.id,
      startedAt: scan.startedAt,
      completedAt: scan.completedAt,
      status: scan.status,
      score: scan.score,
      host: scan.host,
    },
    counts: scan.summary?.counts || {},
    comparison: scan.comparison,
    modules: scan.summary?.modules || {},
    findings: scan.findings || [],
    checks: scan.checks || [],
  };
}

export function buildAllReport(scans) {
  return {
    generatedAt: new Date().toISOString(),
    product: 'NixShield',
    report: 'all-completed-audits',
    scanCount: scans.length,
    reports: scans.map(buildReport),
  };
}

function csvCell(value) {
  let text = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replaceAll('"', '""')}"`;
}

export function renderReportCsv(report) {
  const header = [
    'id',
    'scanId',
    'module',
    'severity',
    'status',
    'title',
    'affectedResource',
    'risk',
    'remediation',
    'reference',
    'detectedAt',
    'evidence',
  ];
  const rows = (report.findings || []).map((finding) =>
    [
      finding.id,
      finding.scanId,
      finding.module,
      finding.severity,
      finding.status,
      finding.title,
      finding.affectedResource,
      finding.risk,
      finding.remediation,
      finding.reference,
      finding.detectedAt,
      JSON.stringify(finding.evidence || {}),
    ]
      .map(csvCell)
      .join(','),
  );
  return [header.map(csvCell).join(','), ...rows].join('\r\n') + '\r\n';
}

function renderFindingsHtml(findings) {
  return findings
    .map((finding) => {
      const color = SEVERITY_COLOR[finding.severity] || '#334155';
      return `<article class="finding">
        <header>
          <span class="severity" style="background:${color}">${escapeHtml(finding.severity)}</span>
          <h2>${escapeHtml(finding.title)}</h2>
        </header>
        <p>${escapeHtml(finding.description)}</p>
        <dl>
          <dt>Module</dt><dd>${escapeHtml(finding.module)}</dd>
          <dt>Resource</dt><dd>${escapeHtml(finding.affectedResource)}</dd>
          <dt>Status</dt><dd>${escapeHtml(finding.status)}</dd>
          <dt>Risk</dt><dd>${escapeHtml(finding.risk)}</dd>
          <dt>Remediation</dt><dd>${escapeHtml(finding.remediation)}</dd>
          <dt>Reference</dt><dd>${escapeHtml(finding.reference)}</dd>
        </dl>
        <h3>Evidence</h3>
        <pre>${escapeHtml(JSON.stringify(finding.evidence, null, 2))}</pre>
      </article>`;
    })
    .join('\n');
}

export function renderReportHtml(report) {
  const findings = renderFindingsHtml(report.findings);
  const host = report.scan.host || {};
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>NS report ${escapeHtml(report.scan.id)}</title>
  <style>
    body { margin: 0; font-family: "Segoe UI", sans-serif; color: #142033; background: #f4f7fb; }
    main { max-width: 920px; margin: 0 auto; padding: 32px 20px 64px; }
    h1 { margin-bottom: 0; font-size: 28px; }
    .muted { color: #526277; }
    .score { font-size: 56px; font-weight: 700; margin: 12px 0; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; }
    .card, .finding { background: white; border: 1px solid #d5deea; border-radius: 12px; padding: 16px; }
    .finding { margin-top: 16px; }
    .severity { color: white; border-radius: 999px; padding: 2px 8px; font-size: 12px; letter-spacing: .04em; }
    header { display: flex; gap: 10px; align-items: center; }
    h2 { font-size: 18px; margin: 0; }
    pre { white-space: pre-wrap; background: #0f1724; color: #e8eef7; padding: 12px; border-radius: 8px; overflow: auto; }
    dl { display: grid; grid-template-columns: 140px 1fr; gap: 6px 10px; }
    dt { color: #526277; }
    a { color: #0f4c81; }
  </style>
</head>
<body>
<main>
  <p class="muted">NixShield · read-only report</p>
  <h1>Security audit report</h1>
  <p class="muted">${escapeHtml(host.distribution || 'Linux')} · ${escapeHtml(host.hostname || '')} · ${escapeHtml(report.scan.completedAt || report.scan.startedAt || '')}</p>
  <div class="score">${escapeHtml(report.scan.score ?? 'n/a')}</div>
  <p>${escapeHtml(report.methodology)}</p>
  <section class="grid">
    ${['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL']
      .map(
        (level) =>
          `<div class="card"><strong>${escapeHtml(String(report.counts[level] || 0))}</strong><div class="muted">${escapeHtml(level)}</div></div>`,
      )
      .join('')}
  </section>
  <h2 style="margin-top:28px">Module checks</h2>
  ${Object.entries(report.modules || {})
    .map(([id, module]) => {
      const limits = (module.limitations || []).map((item) => `<li>${escapeHtml(item)}</li>`).join('');
      return `<section class="card"><h2>${escapeHtml(id)}</h2><p class="muted">Status: ${escapeHtml(module.status || '')} · ${escapeHtml(String(module.findingCount ?? 0))} findings</p>${limits ? `<ul>${limits}</ul>` : ''}</section>`;
    })
    .join('')}
  <h2 style="margin-top:28px">Findings</h2>
  ${findings || '<p>No findings were recorded for this scan.</p>'}
</main>
</body>
</html>`;
}

export function renderAllReportHtml(all) {
  const index = all.reports
    .map((report) => {
      const host = report.scan.host || {};
      return `<tr>
        <td>${escapeHtml(report.scan.id)}</td>
        <td>${escapeHtml(report.scan.completedAt || report.scan.startedAt || '')}</td>
        <td>${escapeHtml(String(report.scan.score ?? 'n/a'))}</td>
        <td>${escapeHtml(host.hostname || '')}</td>
        <td>${escapeHtml(String(report.findings.length))}</td>
      </tr>`;
    })
    .join('\n');

  const sections = all.reports
    .map((report) => {
      const host = report.scan.host || {};
      const counts = report.counts || {};
      const findings = renderFindingsHtml(report.findings);
      return `<section class="scan">
        <h2>${escapeHtml(report.scan.id)}</h2>
        <p class="muted">${escapeHtml(host.distribution || 'Linux')} · ${escapeHtml(host.hostname || '')} · ${escapeHtml(report.scan.completedAt || report.scan.startedAt || '')} · score ${escapeHtml(String(report.scan.score ?? 'n/a'))}</p>
        <p>${escapeHtml(report.methodology)}</p>
        <section class="grid">
          ${['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL']
            .map(
              (level) =>
                `<div class="card"><strong>${escapeHtml(String(counts[level] || 0))}</strong><div class="muted">${escapeHtml(level)}</div></div>`,
            )
            .join('')}
        </section>
        <h3>Findings</h3>
        ${findings || '<p>No findings were recorded for this audit.</p>'}
      </section>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>NixShield · all audit reports</title>
  <style>
    body { margin: 0; font-family: "Segoe UI", sans-serif; color: #142033; background: #f4f7fb; }
    main { max-width: 920px; margin: 0 auto; padding: 32px 20px 64px; }
    h1 { margin-bottom: 0; font-size: 28px; }
    h2 { font-size: 18px; margin: 0; }
    h3 { margin-top: 28px; }
    .muted { color: #526277; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; }
    .card, .finding, .scan { background: white; border: 1px solid #d5deea; border-radius: 12px; padding: 16px; }
    .scan { margin-top: 28px; }
    .finding { margin-top: 16px; }
    .severity { color: white; border-radius: 999px; padding: 2px 8px; font-size: 12px; letter-spacing: .04em; }
    header { display: flex; gap: 10px; align-items: center; }
    pre { white-space: pre-wrap; background: #0f1724; color: #e8eef7; padding: 12px; border-radius: 8px; overflow: auto; }
    dl { display: grid; grid-template-columns: 140px 1fr; gap: 6px 10px; }
    dt { color: #526277; }
    table { border-collapse: collapse; width: 100%; margin-top: 16px; background: white; }
    th, td { border: 1px solid #d5deea; padding: 8px; text-align: left; font-size: 13px; }
  </style>
</head>
<body>
<main>
  <p class="muted">NixShield · read-only report</p>
  <h1>All completed audits</h1>
  <p class="muted">${escapeHtml(String(all.scanCount))} audits · generated ${escapeHtml(all.generatedAt)}</p>
  <table>
    <thead><tr><th>Audit</th><th>Completed</th><th>Score</th><th>Host</th><th>Findings</th></tr></thead>
    <tbody>${index}</tbody>
  </table>
  ${sections || '<p>No completed audits were available when this report was generated.</p>'}
</main>
</body>
</html>`;
}

export async function renderReportPdf(report) {
  const PDFDocument = require('pdfkit');
  const doc = new PDFDocument({ margin: 48, size: 'A4' });
  const chunks = [];
  const done = new Promise((resolve, reject) => {
    doc.on('data', (chunk) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);
  });
  const host = report.scan.host || {};
  doc.fontSize(20).text('NixShield');
  doc.moveDown(0.3);
  doc.fontSize(11).fillColor('#334155').text('Read-only defensive audit report');
  doc.fillColor('#111827');
  doc.moveDown();
  doc.fontSize(12).text(`Scan: ${report.scan.id}`);
  doc.text(`Completed: ${report.scan.completedAt || 'incomplete'}`);
  doc.text(`Host: ${host.hostname || 'unknown'} · ${host.distribution || 'Linux'} · ${host.kernel || ''}`);
  doc.moveDown();
  doc.fontSize(28).text(`Score ${report.scan.score ?? 'n/a'}`);
  doc.fontSize(11).text(report.methodology || '', { width: 500 });
  doc.moveDown();
  const counts = report.counts || {};
  doc.fontSize(12).text(
    `Critical ${counts.CRITICAL || 0}   High ${counts.HIGH || 0}   Medium ${counts.MEDIUM || 0}   Low ${counts.LOW || 0}   Informational ${counts.INFORMATIONAL || 0}`,
  );
  doc.moveDown();
  for (const finding of report.findings) {
    doc.fontSize(13).fillColor('#111827').text(`${finding.severity} · ${finding.title}`, { width: 500 });
    doc.fontSize(10).fillColor('#1f2937').text(finding.description, { width: 500 });
    doc.text(`Resource: ${finding.affectedResource || ''}`);
    doc.text(`Risk: ${finding.risk}`);
    doc.text(`Remediation: ${finding.remediation}`);
    doc.text(`Reference: ${finding.reference || ''}`);
    const evidence = JSON.stringify(finding.evidence);
    doc.text(`Evidence: ${evidence.length > 900 ? `${evidence.slice(0, 900)}...` : evidence}`, { width: 500 });
    doc.moveDown();
  }
  if (report.findings.length === 0) doc.fontSize(12).text('No findings were recorded for this scan.');
  doc.end();
  return done;
}
