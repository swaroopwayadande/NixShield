const TONES = {
  critical: 'border-red-900/70 bg-red-950/30 text-red-200',
  high: 'border-orange-900/70 bg-orange-950/30 text-orange-200',
  medium: 'border-amber-900/70 bg-amber-950/30 text-amber-200',
  low: 'border-sky-900/70 bg-sky-950/30 text-sky-200',
  neutral: 'border-slate-800 bg-[#0b1218] text-slate-100',
  success: 'border-emerald-900/70 bg-emerald-950/30 text-emerald-200',
};

export function StatCard({ label, value, detail, tone = 'neutral' }) {
  return (
    <div className={`rounded-lg border p-4 ${TONES[tone] || TONES.neutral}`}>
      <p className="text-[11px] uppercase tracking-[0.14em] text-slate-400">{label}</p>
      <p className="mt-2 text-2xl font-semibold">{value}</p>
      {detail ? <p className="mt-1 text-xs leading-5 text-slate-400">{detail}</p> : null}
    </div>
  );
}
