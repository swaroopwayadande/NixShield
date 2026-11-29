import { Download, FileJson, FileSpreadsheet, FileText, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { getHistory } from '../services/api';
import { formatTime, shortId } from '../utils/format';

const FORMATS = [
  { key: 'json', label: 'JSON', icon: FileJson, hint: 'Structured report data' },
  { key: 'csv', label: 'CSV', icon: FileSpreadsheet, hint: 'Findings spreadsheet' },
  { key: 'html', label: 'HTML', icon: FileText, hint: 'Human-readable report' },
  { key: 'pdf', label: 'PDF', icon: FileText, hint: 'Printable report' },
];

export function ReportsPage() {
  const [scans, setScans] = useState([]);
  const [selectedId, setSelectedId] = useState('');
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const body = await getHistory(100, 0);
      const completed = body.scans.filter((scan) => scan.status === 'completed');
      setScans(completed);
      setSelectedId((current) =>
        current && completed.some((scan) => scan.id === current) ? current : completed[0]?.id ?? '',
      );
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The report list could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const selected = scans.find((scan) => scan.id === selectedId) || null;

  return (
    <section className="mx-auto max-w-4xl">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-xs uppercase tracking-[0.18em] text-cyan-300">Phase 5 · Reports</p>
          <h1 className="mt-1 text-2xl font-semibold text-white">Reports</h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-300">
            Export an existing completed audit. Reports are generated from stored evidence; this page
            never runs a new audit or changes the host.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <a
            href="/api/reports/all/json"
            download
            className="inline-flex items-center gap-2 rounded-md border border-cyan-800 bg-cyan-950/50 px-3 py-2 text-sm text-cyan-100 hover:bg-cyan-900"
          >
            <Download aria-hidden="true" size={15} />
            Download all (JSON)
          </a>
          <a
            href="/api/reports/all/html"
            download
            className="inline-flex items-center gap-2 rounded-md border border-cyan-800 bg-cyan-950/50 px-3 py-2 text-sm text-cyan-100 hover:bg-cyan-900"
          >
            <Download aria-hidden="true" size={15} />
            Download all (HTML)
          </a>
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-md border border-slate-700 px-3 py-2 text-sm text-slate-200 hover:bg-slate-900 disabled:cursor-wait disabled:opacity-60"
          >
            <RefreshCw aria-hidden="true" className={loading ? 'animate-spin' : ''} size={15} />
            Refresh
          </button>
        </div>
      </header>

      {error ? (
        <p role="alert" className="mt-4 rounded-md border border-red-800 bg-red-950 px-3 py-2 text-sm text-red-100">
          {error}
        </p>
      ) : null}

      {loading ? <p className="mt-8 text-sm text-slate-300">Loading completed audits…</p> : null}

      {!loading && scans.length === 0 ? (
        <p className="mt-5 rounded-md border border-cyan-900 bg-cyan-950/40 px-4 py-3 text-sm text-cyan-100">
          No completed audit is available. Run an audit from the SSH or Firewall page first.
        </p>
      ) : null}

      {selected ? (
        <>
          <div className="mt-6 rounded-lg border border-slate-800 bg-[#0c1722] p-5">
            <label className="block" htmlFor="report-scan">
              <span className="mb-1 block text-[11px] uppercase tracking-wide text-slate-500">Completed audit</span>
              <select
                id="report-scan"
                className="w-full rounded-md border border-slate-700 bg-[#071018] px-3 py-2 text-sm text-white"
                value={selectedId}
                onChange={(event) => setSelectedId(event.target.value)}
              >
                {scans.map((scan) => (
                  <option key={scan.id} value={scan.id}>
                    {shortId(scan.id)} · {formatTime(scan.completedAt || scan.startedAt)} · score {scan.score ?? '—'}
                  </option>
                ))}
              </select>
            </label>
            <dl className="mt-4 grid gap-4 sm:grid-cols-3">
              <div>
                <dt className="text-[11px] uppercase tracking-wide text-slate-500">Finding score</dt>
                <dd className="mt-1 text-xl font-semibold text-white">{selected.score ?? '—'}</dd>
              </div>
              <div>
                <dt className="text-[11px] uppercase tracking-wide text-slate-500">Check score</dt>
                <dd className="mt-1 text-xl font-semibold text-white">{selected.summary?.checkScore ?? '—'}</dd>
              </div>
              <div>
                <dt className="text-[11px] uppercase tracking-wide text-slate-500">Findings recorded</dt>
                <dd className="mt-1 text-xl font-semibold text-white">
                  {Object.values(selected.summary?.counts || {}).reduce((total, count) => total + count, 0)}
                </dd>
              </div>
            </dl>
          </div>

          <div className="mt-5 grid gap-3 sm:grid-cols-2">
            {FORMATS.map((format) => {
              const Icon = format.icon;
              return (
                <a
                  key={format.key}
                  href={`/api/reports/${selected.id}/${format.key}`}
                  className="flex items-start gap-3 rounded-lg border border-slate-800 bg-[#0c1722] p-4 hover:border-cyan-800 hover:bg-slate-900"
                >
                  <Icon aria-hidden="true" className="mt-0.5 shrink-0 text-cyan-300" size={18} />
                  <span>
                    <span className="block text-sm font-semibold text-white">{format.label} report</span>
                    <span className="mt-1 block text-xs text-slate-400">{format.hint}</span>
                  </span>
                </a>
              );
            })}
          </div>

          <p className="mt-4 text-xs leading-5 text-slate-400">
            The JSON endpoint returns the report document. CSV, HTML, and PDF are served as file
            downloads. All four are generated from the selected stored scan. Use the buttons above
            to save every completed audit at once as a single JSON or HTML file.
          </p>
        </>
      ) : null}
    </section>
  );
}
