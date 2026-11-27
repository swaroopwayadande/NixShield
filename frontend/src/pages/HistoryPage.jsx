import { GitCompareArrows, RefreshCw, Trash2 } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { compareHistory, deleteHistory, getHistory } from '../services/api';
import { formatTime, shortId } from '../utils/format';

function Metric({ label, value, tone = 'text-white' }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#0c1722] px-4 py-3">
      <p className="text-[11px] uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-1 text-xl font-semibold ${tone}`}>{value}</p>
    </div>
  );
}

export function HistoryPage() {
  const [scans, setScans] = useState([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState([]);
  const [comparison, setComparison] = useState(null);
  const [comparisonLabel, setComparisonLabel] = useState('');
  const [pendingDelete, setPendingDelete] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [working, setWorking] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const body = await getHistory(100, 0);
      setScans(body.scans);
      setTotal(body.total);
      setSelected((current) => current.filter((id) => body.scans.some((scan) => scan.id === id)).slice(0, 2));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The audit history could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  function toggle(id) {
    setSelected((current) => {
      if (current.includes(id)) return current.filter((item) => item !== id);
      if (current.length >= 2) return [current[1], id];
      return [...current, id];
    });
    setComparison(null);
  }

  async function onCompare() {
    if (selected.length !== 2) return;
    setWorking(true);
    setError(null);
    try {
      const result = await compareHistory(selected[0], selected[1]);
      setComparison(result.comparison);
      setComparisonLabel(`${shortId(result.left.id)} vs ${shortId(result.right.id)}`);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The audits could not be compared.');
    } finally {
      setWorking(false);
    }
  }

  async function onDelete(id) {
    setWorking(true);
    setError(null);
    try {
      await deleteHistory(id);
      setPendingDelete(null);
      setComparison(null);
      await load();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The audit could not be deleted.');
    } finally {
      setWorking(false);
    }
  }

  return (
    <section className="mx-auto max-w-6xl">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-xs uppercase tracking-[0.18em] text-cyan-300">Phase 4 · Audit history</p>
          <h1 className="mt-1 text-2xl font-semibold text-white">Audit History</h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-300">
            Compare two stored audits by finding fingerprint, or remove an audit record. Deleting an
            audit only affects local history, never the host.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void onCompare()}
            disabled={selected.length !== 2 || working}
            className="inline-flex items-center gap-2 rounded-md bg-cyan-700 px-3 py-2 text-sm font-semibold text-white hover:bg-cyan-600 disabled:cursor-not-allowed disabled:bg-slate-700"
          >
            <GitCompareArrows aria-hidden="true" size={15} />
            Compare selected
          </button>
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading || working}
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

      <p className="mt-4 text-xs text-slate-400">
        {loading ? 'Loading…' : `${total} stored audit${total === 1 ? '' : 's'}. Select up to two to compare.`}
      </p>

      {comparison ? (
        <section className="mt-5 rounded-lg border border-slate-800 bg-[#0c1722] p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-semibold text-white">Comparison · {comparisonLabel}</h2>
            <p className="text-xs text-slate-400">Left is the newer audit; right is the baseline.</p>
          </div>
          <div className="mt-4 grid gap-3 sm:grid-cols-3">
            <Metric label="New findings" value={comparison.newCount} tone="text-red-300" />
            <Metric label="Persistent" value={comparison.persistentCount} tone="text-amber-300" />
            <Metric label="Resolved" value={comparison.resolvedCount} tone="text-emerald-300" />
          </div>
          <div className="mt-4 grid gap-4 md:grid-cols-3">
            {[
              ['New', comparison.newFindings],
              ['Persistent', comparison.persistentFindings],
              ['Resolved', comparison.resolvedFindings],
            ].map(([label, items]) => (
              <div key={label}>
                <h3 className="text-xs uppercase tracking-wide text-slate-500">{label}</h3>
                <ul className="mt-2 space-y-1">
                  {items.length === 0 ? (
                    <li className="text-xs text-slate-500">None</li>
                  ) : (
                    items.map((item) => (
                      <li key={`${label}-${item.fingerprint || item.title}`} className="text-xs leading-5 text-slate-300">
                        {item.severity} · {item.title}
                      </li>
                    ))
                  )}
                </ul>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      <section className="mt-5 overflow-hidden rounded-lg border border-slate-800 bg-[#0c1722]">
        {scans.length === 0 ? (
          <p className="px-5 py-6 text-sm text-slate-300">No audits have been recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-sm">
              <thead className="bg-[#10202d] text-[11px] uppercase tracking-wide text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Compare</th>
                  <th className="px-4 py-3 font-medium">Audit</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium">Finding score</th>
                  <th className="px-4 py-3 font-medium">Check score</th>
                  <th className="px-4 py-3 font-medium">Checks</th>
                  <th className="px-4 py-3 font-medium">Completed</th>
                  <th className="px-4 py-3 font-medium">Actions</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((scan) => (
                  <tr key={scan.id} className="border-t border-slate-800">
                    <td className="px-4 py-3">
                      <input
                        type="checkbox"
                        aria-label={`Select audit ${shortId(scan.id)} for comparison`}
                        checked={selected.includes(scan.id)}
                        onChange={() => toggle(scan.id)}
                        className="h-4 w-4 accent-cyan-500"
                      />
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-300">{shortId(scan.id)}</td>
                    <td className="px-4 py-3 text-xs uppercase text-slate-300">{scan.status}</td>
                    <td className="px-4 py-3 text-slate-100">{scan.score ?? '—'}</td>
                    <td className="px-4 py-3 text-slate-100">{scan.summary?.checkScore ?? '—'}</td>
                    <td className="px-4 py-3 text-slate-300">
                      {scan.summary?.checks ? `${scan.summary.checks.total} (${scan.summary.checks.passed} pass)` : '—'}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">{formatTime(scan.completedAt || scan.startedAt)}</td>
                    <td className="px-4 py-3">
                      {pendingDelete === scan.id ? (
                        <span className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => void onDelete(scan.id)}
                            disabled={working}
                            className="rounded border border-red-800 bg-red-950 px-2 py-1 text-xs text-red-100 disabled:opacity-60"
                          >
                            Confirm delete
                          </button>
                          <button
                            type="button"
                            onClick={() => setPendingDelete(null)}
                            className="text-xs text-slate-400 hover:text-white"
                          >
                            Cancel
                          </button>
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setPendingDelete(scan.id)}
                          className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-900"
                        >
                          <Trash2 aria-hidden="true" size={13} />
                          Delete
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </section>
  );
}
