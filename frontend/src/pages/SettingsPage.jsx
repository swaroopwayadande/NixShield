import { RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { getModules, getSettings, getSystemInfo } from '../services/api';

function Row({ label, value, note }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 py-3 last:border-b-0">
      <div>
        <dt className="text-sm font-medium text-slate-100">{label}</dt>
        {note ? <dd className="mt-1 text-xs leading-5 text-slate-400">{note}</dd> : null}
      </div>
      <dd className="max-w-[60%] break-all font-mono text-xs text-cyan-100">{String(value ?? 'Not reported')}</dd>
    </div>
  );
}

export function SettingsPage() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [settings, system, modules] = await Promise.all([getSettings(), getSystemInfo(), getModules()]);
      setData({ settings, system, modules });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The settings could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <section className="mx-auto max-w-4xl">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-xs uppercase tracking-[0.18em] text-cyan-300">Phase 4 · Settings</p>
          <h1 className="mt-1 text-2xl font-semibold text-white">Settings</h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-300">
            The running configuration is shown for verification. This page is read-only; change
            options in <span className="font-mono text-cyan-100">.env</span> and restart the API.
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

      {loading ? <p className="mt-8 text-sm text-slate-300">Loading configuration…</p> : null}

      {data ? (
        <>
          <section className="mt-6 rounded-lg border border-slate-800 bg-[#0c1722] p-5">
            <h2 className="text-base font-semibold text-white">Running configuration</h2>
            <dl className="mt-3">
              <Row label="Bind host" value={data.settings.bindHost} note="Only loopback addresses are accepted." />
              <Row label="API port" value={data.settings.port} />
              <Row label="Allowed browser origin" value={data.settings.corsOrigin} />
              <Row
                label="Enabled audit modules"
                value={data.settings.auditModules.join(', ') || 'none'}
                note="User and privilege plus file-permission engines stay disabled in this phase."
              />
              <Row label="Request limit per minute" value={data.settings.rateLimitMax} />
              <Row label="Command timeout" value={data.settings.scanTimeoutMs ? `${data.settings.scanTimeoutMs} ms` : 'Not reported'} />
              <Row label="File scan limit" value={data.settings.maxScanFiles ?? 'Not reported'} />
              <Row label="Database" value={data.settings.database ?? 'Not reported'} />
              <Row label="Host changes" value={data.settings.readOnly ? 'Disabled (read-only)' : 'Unknown'} />
            </dl>
          </section>

          <section className="mt-5 rounded-lg border border-slate-800 bg-[#0c1722] p-5">
            <h2 className="text-base font-semibold text-white">Host context</h2>
            <dl className="mt-3">
              <Row label="Hostname" value={data.system.hostname} />
              <Row label="Distribution" value={data.system.distribution} />
              <Row label="Kernel" value={data.system.kernel} />
              <Row label="Architecture" value={data.system.architecture} />
              <Row label="Current user" value={`${data.system.user?.username || 'unknown'} (uid ${data.system.user?.uid ?? '?'})`} />
              <Row
                label="Privilege status"
                value={data.system.privileges?.isRoot ? 'root' : 'unprivileged'}
                note={data.system.privileges?.message}
              />
            </dl>
          </section>

          <section className="mt-5 rounded-lg border border-slate-800 bg-[#0c1722] p-5">
            <h2 className="text-base font-semibold text-white">Registered modules</h2>
            <ul className="mt-3 divide-y divide-slate-800">
              {data.modules.map((module) => (
                <li key={module.id} className="py-3">
                  <p className="text-sm font-medium text-white">{module.name}</p>
                  <p className="mt-1 text-xs leading-5 text-slate-400">{module.description}</p>
                  <p className="mt-1 text-xs text-slate-500">
                    Last result: {module.lastResult?.status || 'no completed audit'}
                  </p>
                </li>
              ))}
            </ul>
          </section>
        </>
      ) : null}
    </section>
  );
}
