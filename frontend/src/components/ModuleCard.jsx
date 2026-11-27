import { ArrowRight, Lock } from 'lucide-react';
import { Link } from 'react-router-dom';

const STATUS = {
  completed: 'border-emerald-800 bg-emerald-950/40 text-emerald-200',
  partial: 'border-amber-800 bg-amber-950/40 text-amber-200',
  unavailable: 'border-slate-700 bg-slate-900 text-slate-300',
  failed: 'border-red-800 bg-red-950/40 text-red-200',
  'not-scanned': 'border-slate-800 bg-slate-900 text-slate-400',
};

export function ModuleCard({ module, href }) {
  const statusClass = STATUS[module.status] || STATUS['not-scanned'];
  return (
    <article className="flex h-full flex-col rounded-lg border border-slate-800 bg-[#0b1218] p-5">
      <div className="flex items-start justify-between gap-3">
        <h3 className="text-base font-semibold text-white">{module.name}</h3>
        <span className={`rounded border px-2 py-0.5 text-[11px] font-medium uppercase tracking-wide ${statusClass}`}>
          {String(module.status).replaceAll('-', ' ')}
        </span>
      </div>
      <p className="mt-2 text-sm leading-6 text-slate-400">{module.description}</p>
      <dl className="mt-4 grid grid-cols-2 gap-3 text-sm">
        <div>
          <dt className="text-[11px] uppercase tracking-wide text-slate-500">Findings</dt>
          <dd className="mt-1 text-lg font-semibold text-white">{module.findingCount}</dd>
        </div>
        <div>
          <dt className="text-[11px] uppercase tracking-wide text-slate-500">Observed checks</dt>
          <dd className="mt-1 text-lg font-semibold text-white">{module.checksObserved}</dd>
        </div>
      </dl>
      {module.limitations?.length ? (
        <p className="mt-3 rounded border border-amber-900/60 bg-amber-950/30 px-2.5 py-2 text-xs leading-5 text-amber-200">
          {module.limitations[0]}
        </p>
      ) : null}
      <div className="mt-auto pt-4">
        {href ? (
          <Link
            to={href}
            className="inline-flex items-center gap-2 text-sm font-medium text-cyan-300 hover:text-cyan-200"
          >
            Open module
            <ArrowRight aria-hidden="true" size={15} />
          </Link>
        ) : (
          <span className="inline-flex items-center gap-2 text-sm text-slate-500">
            <Lock aria-hidden="true" size={14} />
            Available in Phase 3
          </span>
        )}
      </div>
    </article>
  );
}
