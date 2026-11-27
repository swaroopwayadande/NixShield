import type { Severity } from '../types/audit';

const STYLES: Record<Severity, string> = {
  CRITICAL: 'border-red-700 bg-red-950 text-red-100',
  HIGH: 'border-orange-700 bg-orange-950 text-orange-100',
  MEDIUM: 'border-amber-700 bg-amber-950 text-amber-100',
  LOW: 'border-sky-800 bg-sky-950 text-sky-100',
  INFORMATIONAL: 'border-slate-600 bg-slate-800 text-slate-100',
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex rounded border px-2 py-0.5 text-xs font-semibold ${STYLES[severity]}`}>
      {severity}
    </span>
  );
}
