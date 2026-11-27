import { RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ModuleCard } from '../components/ModuleCard';
import { ScoreGauge } from '../components/ScoreGauge';
import { SeverityChart } from '../components/SeverityChart';
import { StatCard } from '../components/StatCard';
import { SystemInfoPanel } from '../components/SystemInfoPanel';
import { getOverview } from '../services/api';
import { formatTime, shortId } from '../utils/format';

const STATUS_STYLES = {
  completed: 'text-emerald-300',
  partial: 'text-amber-300',
  failed: 'text-red-300',
  running: 'text-cyan-300',
};

export function OverviewPage() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await getOverview());
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The overview could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const totals = data?.totals || {};
  const lastAudit = data?.lastAudit || null;

  return (
    <section className="mx-auto max-w-6xl">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-xs uppercase tracking-[0.18em] text-cyan-300">Phase 1 · Read-only audit</p>
          <h1 className="mt-1 text-2xl font-semibold text-white">Security Overview</h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-300">
            Live posture for the SSH and firewall modules on this host. Every number comes from the
            latest completed audit stored in SQLite.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-md border border-slate-700 px-3 py-2 text-sm text-slate-200 hover:bg-slate-900 disabled:cursor-wait disabled:opacity-60"
          >
            <RefreshCw aria-hidden="true" className={loading ? 'animate-spin' : ''} size={15} />
            Refresh
          </button>
          <Link
            to="/ssh"
            className="inline-flex items-center gap-2 rounded-md bg-cyan-700 px-4 py-2 text-sm font-semibold text-white hover:bg-cyan-600"
          >
            Open SSH audit
          </Link>
        </div>
      </header>

      {error ? (
        <p role="alert" className="mt-4 rounded-md border border-red-800 bg-red-950 px-3 py-2 text-sm text-red-100">
          {error}
        </p>
      ) : null}

      {loading && !data ? <p className="mt-8 text-sm text-slate-300">Loading host posture…</p> : null}

      {data ? (
        <>
          {!lastAudit ? (
            <p className="mt-5 rounded-md border border-cyan-900 bg-cyan-950/40 px-4 py-3 text-sm text-cyan-100">
              No completed audit is stored yet. Open the SSH module and run the read-only audit to
              collect the first real results.
            </p>
          ) : null}

          <div className="mt-6 grid gap-4 xl:grid-cols-[280px_minmax(0,1fr)]">
            <div className="flex flex-col items-center justify-center rounded-lg border border-slate-800 bg-[#0b1218] p-5 text-center">
              <ScoreGauge score={data.score} />
              <p className="mt-2 text-xs text-slate-400">Weighted finding score</p>
              <p className="mt-1 text-xs text-slate-500">
                Last audit {formatTime(lastAudit?.completedAt)}
              </p>
            </div>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
              <StatCard label="Critical" value={totals.CRITICAL ?? 0} tone="critical" detail="Highest-risk findings" />
              <StatCard label="High" value={totals.HIGH ?? 0} tone="high" detail="Urgent remediation" />
              <StatCard label="Medium" value={totals.MEDIUM ?? 0} tone="medium" detail="Planned remediation" />
              <StatCard label="Low" value={totals.LOW ?? 0} tone="low" detail="Hardening opportunities" />
              <StatCard
                label="Passed checks"
                value={totals.passed ?? 0}
                tone="success"
                detail="Controls that met the baseline"
              />
              <StatCard
                label="Failed checks"
                value={totals.failed ?? 0}
                tone="critical"
                detail="Confirmed control failures"
              />
              <StatCard
                label="Warnings"
                value={totals.warnings ?? 0}
                tone="medium"
                detail="Weaker configurations and review items"
              />
              <StatCard
                label="Checks not assessed"
                value={(totals.errors ?? 0) + (totals.skipped ?? 0) + (totals.notApplicable ?? 0)}
                detail={`${totals.errors ?? 0} errors · ${totals.skipped ?? 0} skipped · ${totals.notApplicable ?? 0} N/A`}
              />
              <StatCard
                label="Total checks"
                value={totals.checksObserved ?? 0}
                detail={`${totals.findings ?? 0} stored findings`}
              />
              <StatCard
                label="Check-based score"
                value={data.checkScore ?? '—'}
                tone="success"
                detail="Deductions from FAIL and WARNING checks"
              />
            </div>
          </div>

          <div className="mt-8">
            <div className="flex items-end justify-between gap-3">
              <div>
                <h2 className="text-lg font-semibold text-white">Audit modules</h2>
                <p className="mt-1 text-sm text-slate-400">Only the modules implemented in this phase are listed.</p>
              </div>
            </div>
            <div className="mt-4 grid gap-4 lg:grid-cols-2">
              {data.modules.map((module) => (
                <ModuleCard
                  key={module.id}
                  module={module}
                  href={
                    module.id === 'ssh'
                      ? '/ssh'
                      : module.id === 'firewall'
                        ? '/firewall'
                        : module.id === 'users'
                          ? '/users'
                          : module.id === 'permissions'
                            ? '/permissions'
                            : undefined
                  }
                />
              ))}
            </div>
          </div>

          <div className="mt-8 grid gap-4 lg:grid-cols-2">
            <section className="rounded-lg border border-slate-800 bg-[#0b1218] p-5">
              <h2 className="text-base font-semibold text-white">Severity distribution</h2>
              <p className="mt-1 text-xs text-slate-400">Deduplicated findings from the latest completed audit.</p>
              <div className="mt-4">
                <SeverityChart severity={data.severity} />
              </div>
            </section>

            <section className="rounded-lg border border-slate-800 bg-[#0b1218] p-5">
              <h2 className="text-base font-semibold text-white">Score calculation</h2>
              <p className="mt-1 text-xs text-slate-400">Transparent deduction model, starting at 100.</p>
              <ul className="mt-4 space-y-2 text-sm">
                {Object.entries(data.scoring.weights).map(([severity, points]) => (
                  <li key={severity} className="flex items-center justify-between gap-3 border-b border-slate-800 pb-2 last:border-b-0">
                    <span className="text-slate-300">{severity}</span>
                    <span className="text-slate-400">
                      {data.severity[severity] ?? 0} × −{points} = −{(data.severity[severity] ?? 0) * points}
                    </span>
                  </li>
                ))}
              </ul>
              <p className="mt-3 text-xs leading-5 text-slate-400">{data.scoring.formula}</p>
              {data.checkCounts ? (
                <p className="mt-2 text-xs leading-5 text-cyan-200/80">
                  Check-based score: {data.checkScore} from {data.checkCounts.total} recorded checks.
                  ERROR, SKIPPED, and NOT_APPLICABLE checks are not counted as failures.
                </p>
              ) : null}
              <p className="mt-2 text-xs leading-5 text-amber-300/80">{data.scoring.note}</p>
            </section>
          </div>

          <div className="mt-8">
            <SystemInfoPanel system={data.system} />
          </div>

          <section className="mt-8 rounded-lg border border-slate-800 bg-[#0b1218]">
            <div className="border-b border-slate-800 px-5 py-4">
              <h2 className="text-base font-semibold text-white">Recent audit activity</h2>
              <p className="mt-1 text-xs text-slate-400">Stored history for the enabled modules.</p>
            </div>
            {data.recentAudits.length === 0 ? (
              <p className="px-5 py-6 text-sm text-slate-300">No audits have been recorded yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[560px] text-left text-sm">
                  <thead className="bg-[#10202d] text-[11px] uppercase tracking-wide text-slate-400">
                    <tr>
                      <th className="px-5 py-3 font-medium">Audit</th>
                      <th className="px-5 py-3 font-medium">Status</th>
                      <th className="px-5 py-3 font-medium">Score</th>
                      <th className="px-5 py-3 font-medium">Findings</th>
                      <th className="px-5 py-3 font-medium">Completed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.recentAudits.map((audit) => (
                      <tr key={audit.id} className="border-t border-slate-800">
                        <td className="px-5 py-3 font-mono text-xs text-slate-300">{shortId(audit.id)}</td>
                        <td className={`px-5 py-3 text-xs font-medium uppercase ${STATUS_STYLES[audit.status] || 'text-slate-400'}`}>
                          {audit.status}
                        </td>
                        <td className="px-5 py-3 text-slate-100">{audit.score ?? '—'}</td>
                        <td className="px-5 py-3 text-slate-300">{audit.findingCount}</td>
                        <td className="px-5 py-3 text-slate-400">{formatTime(audit.completedAt || audit.startedAt)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      ) : null}
    </section>
  );
}
