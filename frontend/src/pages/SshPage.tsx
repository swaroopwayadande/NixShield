import { RefreshCw, ShieldCheck } from 'lucide-react';
import { useEffect, useState } from 'react';
import { SeverityBadge } from '../components/SeverityBadge';
import { loadSshDashboard, runScan, updateFindingStatus } from '../services/api';
import type { Finding, FindingStatus, SshDashboard } from '../types/audit';

const CONTROLS = [
  ['permitrootlogin', 'PermitRootLogin'],
  ['passwordauthentication', 'PasswordAuthentication'],
  ['permitemptypasswords', 'PermitEmptyPasswords'],
  ['pubkeyauthentication', 'PubkeyAuthentication'],
  ['maxauthtries', 'MaxAuthTries'],
  ['kbdinteractiveauthentication', 'Keyboard-interactive authentication'],
  ['service', 'SSH service status'],
  ['config-permission', 'Configuration file mode'],
] as const;

const STATUSES: FindingStatus[] = ['open', 'acknowledged', 'accepted', 'resolved', 'false_positive'];

function formatTime(value: string | null | undefined) {
  if (!value) return 'No scan yet';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

export function SshPage() {
  const [data, setData] = useState<SshDashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  async function refresh() {
    const next = await loadSshDashboard();
    setData(next);
    setSelectedId((current) => current && next.findings.some((item) => item.id === current) ? current : next.findings[0]?.id ?? null);
  }

  useEffect(() => {
    let active = true;
    loadSshDashboard()
      .then((next) => {
        if (!active) return;
        setData(next);
        setSelectedId(next.findings[0]?.id ?? null);
      })
      .catch((cause: unknown) => {
        if (active) setError(cause instanceof Error ? cause.message : 'The SSH audit could not be loaded.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  async function onRun() {
    setRunning(true);
    setError(null);
    try {
      await runScan();
      await refresh();
    } catch (cause: unknown) {
      setError(cause instanceof Error ? cause.message : 'The scan did not finish.');
    } finally {
      setRunning(false);
    }
  }

  async function onStatus(finding: Finding, status: FindingStatus) {
    setError(null);
    try {
      await updateFindingStatus(finding.id, status);
      await refresh();
    } catch (cause: unknown) {
      setError(cause instanceof Error ? cause.message : 'The status was not saved.');
    }
  }

  const selected = data?.findings.find((item) => item.id === selectedId) ?? null;
  const observations = new Map((data?.module.lastResult?.observations || []).map((item) => [item.check, item.result]));

  return (
    <section className="mx-auto max-w-6xl">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-xs uppercase tracking-[0.18em] text-cyan-300">Module 1 of 4</p>
          <h1 className="mt-1 text-2xl font-semibold text-white">SSH Security</h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-300">
            Reviews effective OpenSSH settings, service state, and configuration file permissions. Evidence comes from the
            latest read-only scan on this host.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void onRun()}
          disabled={running || loading}
          className="inline-flex items-center gap-2 rounded-md bg-cyan-700 px-4 py-2 text-sm font-semibold text-white hover:bg-cyan-600 disabled:cursor-wait disabled:bg-slate-700"
        >
          {running ? <RefreshCw aria-hidden="true" className="animate-spin" size={16} /> : <ShieldCheck aria-hidden="true" size={16} />}
          {running ? 'Auditing…' : 'Run read-only audit'}
        </button>
      </header>

      {error ? (
        <p role="alert" className="mt-4 rounded-md border border-red-800 bg-red-950 px-3 py-2 text-sm text-red-100">
          {error}
        </p>
      ) : null}

      {loading ? <p className="mt-8 text-sm text-slate-300">Loading the SSH audit…</p> : null}

      {data ? (
        <>
          <div className="mt-6 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <Metric label="Host" value={data.system.hostname} detail={data.system.distribution} />
            <Metric label="Kernel" value={data.system.kernel} detail={data.system.architecture} />
            <Metric label="Module status" value={data.module.lastResult?.status || 'not scanned'} detail={`${data.findings.length} SSH findings`} />
            <Metric label="Last scan" value={formatTime(data.scan?.completedAt || data.scan?.startedAt)} detail={data.scan ? `Host score ${data.scan.score ?? '—'}` : 'Run an audit to collect evidence'} />
          </div>

          <div className="mt-6 overflow-hidden rounded-lg border border-slate-800">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">SSH controls inspected by this module</caption>
              <thead className="bg-[#10202d] text-xs uppercase tracking-wide text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Control</th>
                  <th className="px-4 py-3 font-medium">Observed value</th>
                </tr>
              </thead>
              <tbody>
                {CONTROLS.map(([key, label]) => (
                  <tr key={key} className="border-t border-slate-800">
                    <th className="px-4 py-3 font-medium text-slate-100" scope="row">
                      {label}
                    </th>
                    <td className="px-4 py-3 text-slate-300">{observations.get(key) || 'Not assessed'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {(data.module.lastResult?.limitations || []).length > 0 ? (
            <ul className="mt-4 space-y-2">
              {data.module.lastResult?.limitations.map((item) => (
                <li key={item} className="rounded-md border border-amber-900 bg-amber-950/60 px-3 py-2 text-sm text-amber-100">
                  {item}
                </li>
              ))}
            </ul>
          ) : null}

          <div className="mt-6 grid gap-4 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
            <div className="rounded-lg border border-slate-800 bg-[#0c1722]">
              <h2 className="border-b border-slate-800 px-4 py-3 text-sm font-semibold text-white">SSH findings</h2>
              {data.findings.length === 0 ? (
                <p className="px-4 py-6 text-sm text-slate-300">No SSH findings are stored. Run a read-only audit.</p>
              ) : (
                <ul>
                  {data.findings.map((finding) => (
                    <li key={finding.id} className="border-b border-slate-800 last:border-b-0">
                      <button
                        type="button"
                        onClick={() => setSelectedId(finding.id)}
                        className={`w-full px-4 py-3 text-left hover:bg-slate-900 ${selectedId === finding.id ? 'bg-slate-900' : ''}`}
                      >
                        <SeverityBadge severity={finding.severity} />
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
                    <h2 className="text-lg font-semibold text-white">{selected.title}</h2>
                  </div>
                  <p className="mt-3 text-sm leading-6 text-slate-200">{selected.description}</p>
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
                  </dl>
                  <h3 className="mt-5 text-xs uppercase tracking-wide text-slate-500">Evidence</h3>
                  <pre className="mt-2 overflow-auto rounded-md bg-[#071018] p-3 text-xs leading-5 text-cyan-100">
                    {JSON.stringify(selected.evidence, null, 2)}
                  </pre>
                  {selected.reference ? (
                    <a className="mt-3 inline-block text-sm text-cyan-300 underline" href={selected.reference} target="_blank" rel="noreferrer">
                      Reference
                    </a>
                  ) : null}
                  <label className="mt-5 block text-xs uppercase tracking-wide text-slate-500" htmlFor="finding-status">
                    Workflow status
                  </label>
                  <select
                    id="finding-status"
                    className="mt-2 rounded-md border border-slate-700 bg-[#071018] px-3 py-2 text-sm text-white"
                    value={selected.status}
                    onChange={(event) => void onStatus(selected, event.target.value as FindingStatus)}
                  >
                    {STATUSES.map((status) => (
                      <option key={status} value={status}>
                        {status.replaceAll('_', ' ')}
                      </option>
                    ))}
                  </select>
                  <p className="mt-2 text-xs text-slate-400">Saving a status records your review. It does not change the host.</p>
                </>
              ) : (
                <p className="text-sm text-slate-300">Select a finding to read its evidence and remediation.</p>
              )}
            </article>
          </div>
        </>
      ) : null}
    </section>
  );
}

function Metric({ label, value, detail }: { label: string; value: string; detail: string }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#0c1722] px-4 py-3">
      <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
      <p className="mt-1 truncate text-sm font-semibold text-white" title={value}>
        {value}
      </p>
      <p className="mt-1 truncate text-xs text-slate-400" title={detail}>
        {detail}
      </p>
    </div>
  );
}
