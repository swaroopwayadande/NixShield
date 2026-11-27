import { RefreshCw, Users } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { CheckStatusBadge } from '../components/CheckStatusBadge';
import { SeverityBadge } from '../components/SeverityBadge';
import { getUsersAudit, runUsersAudit, updateFindingStatus } from '../services/api';
import { formatTime } from '../utils/format';

const FILTERS = [
  ['all', 'All checks'],
  ['attention', 'Needs attention'],
  ['FAIL', 'Failed'],
  ['WARNING', 'Warnings'],
  ['PASS', 'Passed'],
  ['other', 'Other'],
];
const STATUSES = ['open', 'acknowledged', 'accepted', 'resolved', 'false_positive'];

function needsAttention(check) {
  return check.status === 'FAIL' || check.status === 'WARNING' || check.status === 'ERROR';
}
function matchesFilter(check, filter) {
  if (filter === 'all') return true;
  if (filter === 'attention') return needsAttention(check);
  if (filter === 'other') return check.status === 'SKIPPED' || check.status === 'NOT_APPLICABLE';
  return check.status === filter;
}
function Metric({ label, value, detail, tone = 'text-white' }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#0c1722] px-4 py-3">
      <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-1 truncate text-lg font-semibold ${tone}`} title={String(value)}>{value}</p>
      {detail ? <p className="mt-1 truncate text-xs text-slate-400" title={String(detail)}>{detail}</p> : null}
    </div>
  );
}

export function UsersPage() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [filter, setFilter] = useState('all');
  const [selectedCheckId, setSelectedCheckId] = useState(null);
  const [selectedFindingId, setSelectedFindingId] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const next = await getUsersAudit();
      setData(next);
      setSelectedCheckId((current) => {
        if (current && next.checks.some((check) => check.id === current)) return current;
        return next.checks.find(needsAttention)?.id ?? next.checks[0]?.id ?? null;
      });
      const findings = next.scan?.findings || [];
      setSelectedFindingId((current) =>
        current && findings.some((item) => item.id === current) ? current : findings[0]?.id ?? null,
      );
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The users audit could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function onRun() {
    setRunning(true);
    setError(null);
    try {
      await runUsersAudit();
      await load();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The users audit did not finish.');
    } finally {
      setRunning(false);
    }
  }

  async function onStatus(finding, status) {
    setError(null);
    try {
      await updateFindingStatus(finding.id, status);
      await load();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The status was not saved.');
    }
  }

  const checks = data?.checks || [];
  const findings = data?.scan?.findings || [];
  const summary = data?.summary || {};
  const visible = useMemo(() => checks.filter((check) => matchesFilter(check, filter)), [checks, filter]);
  const selectedCheck = checks.find((check) => check.id === selectedCheckId) || null;
  const selectedFinding = findings.find((item) => item.id === selectedFindingId) || null;

  return (
    <section className="mx-auto max-w-6xl">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-xs uppercase tracking-[0.18em] text-cyan-300">Module 3 of 4</p>
          <h1 className="mt-1 text-2xl font-semibold text-white">Users &amp; Privilege</h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-300">
            Review local accounts, UID 0 usage, administrative group membership, sudoers policy,
            password status, and aging. Evidence is read-only and never includes password hashes.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void onRun()}
          disabled={running || loading}
          className="inline-flex items-center gap-2 rounded-md bg-cyan-700 px-4 py-2 text-sm font-semibold text-white hover:bg-cyan-600 disabled:cursor-wait disabled:bg-slate-700"
        >
          {running ? (
            <RefreshCw aria-hidden="true" className="animate-spin" size={16} />
          ) : (
            <Users aria-hidden="true" size={16} />
          )}
          {running ? 'Auditing…' : 'Run read-only audit'}
        </button>
      </header>

      {error ? (
        <p role="alert" className="mt-4 rounded-md border border-red-800 bg-red-950 px-3 py-2 text-sm text-red-100">
          {error}
        </p>
      ) : null}
      {loading ? <p className="mt-8 text-sm text-slate-300">Loading the users audit…</p> : null}

      {data ? (
        <>
          <div className="mt-6 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <Metric label="Host" value={data.system?.hostname || 'Unavailable'} detail={data.system?.distribution} />
            <Metric label="Last audit" value={formatTime(data.scan?.completedAt)} detail={data.scan ? `Scan ${String(data.scan.id).slice(0, 8)}` : 'No checks stored'} />
            <Metric label="Checks" value={summary.total ?? 0} detail={`${summary.passed ?? 0} pass · ${summary.failed ?? 0} fail · ${summary.warnings ?? 0} warnings`} />
            <Metric label="Not assessed" value={(summary.errors ?? 0) + (summary.skipped ?? 0) + (summary.notApplicable ?? 0)} detail={`${summary.errors ?? 0} errors · ${summary.skipped ?? 0} skipped · ${summary.notApplicable ?? 0} N/A`} tone="text-slate-200" />
          </div>

          {checks.length === 0 ? (
            <p className="mt-5 rounded-md border border-cyan-900 bg-cyan-950/40 px-4 py-3 text-sm text-cyan-100">
              No user checks are stored yet. Run the read-only audit to collect them.
            </p>
          ) : (
            <>
              <div className="mt-6 flex flex-wrap gap-2">
                {FILTERS.map(([value, label]) => {
                  const count = value === 'all' ? checks.length : checks.filter((check) => matchesFilter(check, value)).length;
                  return (
                    <button
                      key={value}
                      type="button"
                      onClick={() => setFilter(value)}
                      className={`rounded-md border px-3 py-1.5 text-xs font-medium ${filter === value ? 'border-cyan-700 bg-cyan-950 text-cyan-100' : 'border-slate-800 text-slate-300 hover:bg-slate-900'}`}
                    >
                      {label} ({count})
                    </button>
                  );
                })}
              </div>

              <div className="mt-4 grid gap-4 lg:grid-cols-[minmax(0,0.85fr)_minmax(0,1.15fr)]">
                <div className="rounded-lg border border-slate-800 bg-[#0c1722]">
                  <h2 className="border-b border-slate-800 px-4 py-3 text-sm font-semibold text-white">Check results</h2>
                  <ul className="max-h-[520px] overflow-y-auto">
                    {visible.map((check) => (
                      <li key={check.id} className="border-b border-slate-800 last:border-b-0">
                        <button
                          type="button"
                          onClick={() => setSelectedCheckId(check.id)}
                          className={`w-full px-4 py-3 text-left hover:bg-slate-900 ${selectedCheckId === check.id ? 'bg-slate-900' : ''}`}
                        >
                          <span className="flex items-center justify-between gap-2">
                            <CheckStatusBadge status={check.status} />
                            <span className="font-mono text-[11px] text-slate-500">{check.checkId}</span>
                          </span>
                          <span className="mt-2 block text-sm font-medium text-white">{check.title}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>

                <article className="rounded-lg border border-slate-800 bg-[#0c1722] p-4">
                  {selectedCheck ? (
                    <>
                      <div className="flex flex-wrap items-center gap-2">
                        <CheckStatusBadge status={selectedCheck.status} />
                        {selectedCheck.severity !== 'INFO' ? <SeverityBadge severity={selectedCheck.severity} /> : null}
                        <span className="font-mono text-xs text-slate-500">{selectedCheck.checkId}</span>
                      </div>
                      <h2 className="mt-2 text-lg font-semibold text-white">{selectedCheck.title}</h2>
                      <p className="mt-2 text-sm leading-6 text-slate-200">{selectedCheck.description}</p>
                      <dl className="mt-4 space-y-3 text-sm">
                        <div>
                          <dt className="text-xs uppercase tracking-wide text-slate-500">Evidence</dt>
                          <dd><pre className="mt-1 overflow-auto rounded-md bg-[#071018] p-3 text-xs leading-5 text-cyan-100">{selectedCheck.evidence}</pre></dd>
                        </div>
                        <div>
                          <dt className="text-xs uppercase tracking-wide text-slate-500">Impact</dt>
                          <dd className="mt-1 leading-6 text-slate-200">{selectedCheck.impact}</dd>
                        </div>
                        <div>
                          <dt className="text-xs uppercase tracking-wide text-slate-500">Remediation</dt>
                          <dd className="mt-1 leading-6 text-slate-200">{selectedCheck.remediation}</dd>
                        </div>
                      </dl>
                    </>
                  ) : (
                    <p className="text-sm text-slate-300">Select a check to read its evidence.</p>
                  )}
                </article>
              </div>
            </>
          )}

          <section className="mt-6 rounded-lg border border-slate-800 bg-[#0c1722]">
            <div className="border-b border-slate-800 px-4 py-3">
              <h2 className="text-sm font-semibold text-white">Stored findings</h2>
              <p className="mt-1 text-xs text-slate-400">Record your review status. No account is changed by this action.</p>
            </div>
            {findings.length === 0 ? (
              <p className="px-4 py-6 text-sm text-slate-300">No findings are stored for the latest users audit.</p>
            ) : (
              <div className="grid gap-4 p-4 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
                <ul className="overflow-hidden rounded-md border border-slate-800">
                  {findings.map((finding) => (
                    <li key={finding.id} className="border-b border-slate-800 last:border-b-0">
                      <button type="button" onClick={() => setSelectedFindingId(finding.id)} className={`w-full px-4 py-3 text-left hover:bg-slate-900 ${selectedFindingId === finding.id ? 'bg-slate-900' : ''}`}>
                        <SeverityBadge severity={finding.severity} />
                        <span className="mt-2 block text-sm font-medium text-white">{finding.title}</span>
                        <span className="mt-1 block text-xs text-slate-400">{finding.affectedResource}</span>
                      </button>
                    </li>
                  ))}
                </ul>
                <div className="rounded-md border border-slate-800 p-4">
                  {selectedFinding ? (
                    <>
                      <SeverityBadge severity={selectedFinding.severity} />
                      <h3 className="mt-2 text-base font-semibold text-white">{selectedFinding.title}</h3>
                      <p className="mt-2 text-sm leading-6 text-slate-200">{selectedFinding.description}</p>
                      <p className="mt-3 text-sm leading-6 text-slate-200"><span className="text-xs uppercase text-slate-500">Risk: </span>{selectedFinding.risk}</p>
                      <p className="mt-2 text-sm leading-6 text-slate-200"><span className="text-xs uppercase text-slate-500">Remediation: </span>{selectedFinding.remediation}</p>
                      <label className="mt-4 block text-xs uppercase tracking-wide text-slate-500" htmlFor="users-finding-status">Workflow status</label>
                      <select id="users-finding-status" className="mt-2 rounded-md border border-slate-700 bg-[#071018] px-3 py-2 text-sm text-white" value={selectedFinding.status} onChange={(event) => void onStatus(selectedFinding, event.target.value)}>
                        {STATUSES.map((status) => <option key={status} value={status}>{status.replaceAll('_', ' ')}</option>)}
                      </select>
                    </>
                  ) : (
                    <p className="text-sm text-slate-300">Select a finding to read its evidence.</p>
                  )}
                </div>
              </div>
            )}
          </section>
        </>
      ) : null}
    </section>
  );
}
