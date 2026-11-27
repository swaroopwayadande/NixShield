const STYLES = {
  PASS: 'border-emerald-700 bg-emerald-950 text-emerald-100',
  FAIL: 'border-red-700 bg-red-950 text-red-100',
  WARNING: 'border-amber-700 bg-amber-950 text-amber-100',
  ERROR: 'border-fuchsia-800 bg-fuchsia-950 text-fuchsia-100',
  SKIPPED: 'border-slate-600 bg-slate-800 text-slate-100',
  NOT_APPLICABLE: 'border-slate-700 bg-slate-900 text-slate-300',
};

const LABELS = {
  PASS: 'Pass',
  FAIL: 'Fail',
  WARNING: 'Warning',
  ERROR: 'Error',
  SKIPPED: 'Skipped',
  NOT_APPLICABLE: 'N/A',
};

export function CheckStatusBadge({ status }) {
  return (
    <span
      className={`inline-flex min-w-[52px] justify-center rounded border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${
        STYLES[status] || STYLES.NOT_APPLICABLE
      }`}
    >
      {LABELS[status] || status}
    </span>
  );
}
