import { RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { SeverityBadge } from '../components/SeverityBadge';
import { getModules, listFindings, updateFindingStatus } from '../services/api';
import { formatTime } from '../utils/format';

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'];
const STATUSES = ['open', 'acknowledged', 'accepted', 'resolved', 'false_positive'];

function Select({ label, value, onChange, options }) {
  return (
    <label className="block">
      <span className="mb-1 block text-[11px] uppercase tracking-wide text-slate-500">{label}</span>
      <select
        className="w-full rounded-md border border-slate-700 bg-[#071018] px-3 py-2 text-sm text-white"
        value={value}
        onChange={(event) => onChange(event.target.value)}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </label>
  );
}

export function FindingsPage() {
  const [modules, setModules] = useState([]);
  const [findings, setFindings] = useState([]);
  const [total, setTotal] = useState(0);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [module, setModule] = useState('');
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [moduleList, body] = await Promise.all([
        getModules(),
        listFindings({
          severity: severity || undefined,
          status: status || undefined,
          module: module || undefined,
          q: query || undefined,
          limit: 200,
          offset: 0,
        }),
      ]);
      setModules(moduleList);
      setFindings(body.findings);
      setTotal(body.total);
      setSelectedId((current) =>
        current && body.findings.some((item) => item.id === current)
          ? current
          : body.findings[0]?.id ?? null,
      );
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The findings could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, [severity, status, module, query]);

  useEffect(() => {
    void load();
  }, [load]);

  async function onStatus(finding, nextStatus) {
    setError(null);
    try {
      await updateFindingStatus(finding.id, nextStatus);
      await load();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The status was not saved.');
    }
  }

  const selected = findings.find((item) => item.id === selectedId) || null;

  return (
    <section className="mx-auto max-w-6xl">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-xs uppercase tracking-[0.18em] text-cyan-300">Phase 4 · Review workspace</p>
          <h1 className="mt-1 text-2xl font-semibold text-white">Findings</h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-300">
            Search stored evidence from completed audits and record your review status. Changing a
            status never changes the host.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-md border border-slate-700 px-3 py-2 text-sm text-slate-200 hover:bg-slate-900 disabled:cursor-wait disabled:opacity-60"
        >
          <RefreshCw aria-hidden="true" className={loading ? 'animate-spin' : ''} size={15} />
          Refresh
        </button>
      </header>

      {error ? (
        <p role="alert" className="mt-4 rounded-md border border-red-800 bg-red-950 px-3 py-2 text-sm text-red-100">
          {error}
        </p>
      ) : null}

      <div className="mt-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Select
          label="Severity"
          value={severity}
          onChange={setSeverity}
          options={[{ value: '', label: 'All severities' }, ...SEVERITIES.map((item) => ({ value: item, label: item }))]}
        />
        <Select
          label="Status"
          value={status}
          onChange={setStatus}
          options={[{ value: '', label: 'All statuses' }, ...STATUSES.map((item) => ({ value: item, label: item.replaceAll('_', ' ') }))]}
        />
        <Select
          label="Module"
          value={module}
          onChange={setModule}
          options={[{ value: '', label: 'All modules' }, ...modules.map((item) => ({ value: item.id, label: item.name }))]}
        />
        <label className="block">
          <span className="mb-1 block text-[11px] uppercase tracking-wide text-slate-500">Search</span>
          <input
            className="w-full rounded-md border border-slate-700 bg-[#071018] px-3 py-2 text-sm text-white"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Title or resource"
            maxLength={200}
          />
        </label>
      </div>

      <p className="mt-3 text-xs text-slate-400">
        {loading ? 'Loading…' : `${total} stored finding${total === 1 ? '' : 's'} match these filters.`}
      </p>

      <div className="mt-4 grid gap-4 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
        <div className="rounded-lg border border-slate-800 bg-[#0c1722]">
          <h2 className="border-b border-slate-800 px-4 py-3 text-sm font-semibold text-white">Results</h2>
          {findings.length === 0 ? (
            <p className="px-4 py-6 text-sm text-slate-300">No findings match these filters.</p>
          ) : (
            <ul className="max-h-[600px] overflow-y-auto">
              {findings.map((finding) => (
                <li key={finding.id} className="border-b border-slate-800 last:border-b-0">
                  <button
                    type="button"
                    onClick={() => setSelectedId(finding.id)}
                    className={`w-full px-4 py-3 text-left hover:bg-slate-900 ${
                      selectedId === finding.id ? 'bg-slate-900' : ''
                    }`}
                  >
                    <span className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={finding.severity} />
                      <span className="text-[11px] uppercase text-slate-500">{finding.status.replaceAll('_', ' ')}</span>
                    </span>
                    <span className="mt-2 block text-sm font-medium text-white">{finding.title}</span>
                    <span className="mt-1 block text-xs text-slate-400">{finding.affectedResource}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        <article className="rounded-lg border border-slate-800 bg-[#0c1722] p-4">
          {selected ? (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={selected.severity} />
                <span className="text-xs uppercase text-slate-500">{selected.status.replaceAll('_', ' ')}</span>
              </div>
              <h2 className="mt-2 text-lg font-semibold text-white">{selected.title}</h2>
              <p className="mt-2 text-sm leading-6 text-slate-200">{selected.description}</p>
              <dl className="mt-4 space-y-3 text-sm">
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">Affected resource</dt>
                  <dd className="mt-1 text-slate-100">{selected.affectedResource || 'Not recorded'}</dd>
                </div>
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">Risk</dt>
                  <dd className="mt-1 leading-6 text-slate-200">{selected.risk}</dd>
                </div>
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">Remediation</dt>
                  <dd className="mt-1 leading-6 text-slate-200">{selected.remediation}</dd>
                </div>
                <div>
                  <dt className="text-xs uppercase tracking-wide text-slate-500">Evidence</dt>
                  <dd className="mt-1">
                    <pre className="overflow-auto rounded-md bg-[#071018] p-3 text-xs leading-5 text-cyan-100">
                      {JSON.stringify(selected.evidence, null, 2)}
                    </pre>
                  </dd>
                </div>
              </dl>
              {selected.reference ? (
                <a className="mt-3 inline-block text-sm text-cyan-300 underline" href={selected.reference} target="_blank" rel="noreferrer">
                  Reference
                </a>
              ) : null}
              <label className="mt-4 block text-xs uppercase tracking-wide text-slate-500" htmlFor="finding-review-status">
                Workflow status
              </label>
              <select
                id="finding-review-status"
                className="mt-2 rounded-md border border-slate-700 bg-[#071018] px-3 py-2 text-sm text-white"
                value={selected.status}
                onChange={(event) => void onStatus(selected, event.target.value)}
              >
                {STATUSES.map((item) => (
                  <option key={item} value={item}>
                    {item.replaceAll('_', ' ')}
                  </option>
                ))}
              </select>
              <p className="mt-2 text-xs text-slate-400">
                Detected {formatTime(selected.detectedAt)}. Saving a status records your review only.
              </p>
            </>
          ) : (
            <p className="text-sm text-slate-300">Select a finding to read its evidence and remediation.</p>
          )}
        </article>
      </div>
    </section>
  );
}
