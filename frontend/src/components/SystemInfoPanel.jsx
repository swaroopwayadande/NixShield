function InfoItem({ label, value, detail }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="mt-1 truncate text-sm font-medium text-slate-100" title={String(value ?? 'Unavailable')}>
        {value ?? 'Unavailable'}
      </dd>
      {detail ? <p className="mt-0.5 truncate text-xs text-slate-500">{detail}</p> : null}
    </div>
  );
}

export function SystemInfoPanel({ system }) {
  if (!system) return null;
  const root = system.privileges?.isRoot;
  return (
    <section className="rounded-lg border border-slate-800 bg-[#0b1218] p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-white">System information</h2>
          <p className="mt-1 text-xs text-slate-400">Collected from this host at request time.</p>
        </div>
        <span
          className={`rounded border px-2.5 py-1 text-xs font-medium ${
            root
              ? 'border-orange-800 bg-orange-950/40 text-orange-200'
              : 'border-slate-700 bg-slate-900 text-slate-300'
          }`}
        >
          {root ? 'Running as root' : 'Unprivileged user'}
        </span>
      </div>
      <dl className="mt-5 grid gap-x-6 gap-y-5 sm:grid-cols-2 xl:grid-cols-3">
        <InfoItem label="Distribution" value={system.distribution} detail={system.osVersion} />
        <InfoItem label="Kernel" value={system.kernel} />
        <InfoItem label="Hostname" value={system.hostname} />
        <InfoItem label="Architecture" value={system.architecture} />
        <InfoItem
          label="CPU"
          value={system.cpu?.model}
          detail={system.cpu?.cores ? `${system.cpu.cores} logical cores` : null}
        />
        <InfoItem
          label="Memory"
          value={`${system.memory?.usedHuman || '—'} / ${system.memory?.totalHuman || '—'}`}
          detail={
            typeof system.memory?.usedPercent === 'number' ? `${system.memory.usedPercent}% used` : null
          }
        />
        <InfoItem
          label="Disk (/)"
          value={
            system.disk
              ? `${system.disk.usedHuman || '—'} / ${system.disk.totalHuman || '—'}`
              : 'Unavailable'
          }
          detail={system.disk?.usedPercent != null ? `${system.disk.usedPercent}% used` : null}
        />
        <InfoItem
          label="Current user"
          value={system.user?.username}
          detail={system.user?.uid != null ? `uid ${system.user.uid}` : null}
        />
        <InfoItem
          label="Privilege status"
          value={root ? 'Root (euid 0)' : `euid ${system.privileges?.euid ?? 'unknown'}`}
          detail={system.privileges?.message}
        />
      </dl>
    </section>
  );
}
