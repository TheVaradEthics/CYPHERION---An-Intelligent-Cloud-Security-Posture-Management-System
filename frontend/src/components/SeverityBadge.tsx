import type { Severity } from '../types';

const styles: Record<Severity, string> = {
  critical: 'bg-red-500/15 text-red-300 ring-red-500/40',
  high: 'bg-orange-500/15 text-orange-300 ring-orange-500/40',
  medium: 'bg-amber-500/15 text-amber-300 ring-amber-500/40',
  low: 'bg-sky-500/15 text-sky-300 ring-sky-500/40',
};

export default function SeverityBadge({ severity }: { severity: Severity | string }) {
  const key = (severity || '').toLowerCase() as Severity;
  return (
    <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold capitalize ring-1 ${styles[key] ?? 'bg-slate-500/15 text-slate-300 ring-slate-500/40'}`}>
      {severity}
    </span>
  );
}
