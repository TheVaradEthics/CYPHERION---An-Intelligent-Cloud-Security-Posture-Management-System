import type { LucideIcon } from 'lucide-react';
import { useCountUp } from '../hooks/useCountUp';

export default function StatCard({
  label,
  value,
  sub,
  icon: Icon,
  accent = 'text-cyan-400 bg-cyan-400/10 ring-cyan-400/20',
  animate = true,
}: {
  label: string;
  value: string | number;
  sub?: string;
  icon: LucideIcon;
  accent?: string;
  animate?: boolean;
}) {
  const numeric = typeof value === 'number' ? value : null;
  const counted = useCountUp(numeric ?? 0);
  // String values (e.g. "0%") pass through unchanged; numbers count up.
  const shown = numeric === null ? value : animate ? counted : numeric;

  return (
    <div className="card card-hover group relative overflow-hidden p-5">
      <div className="pointer-events-none absolute -right-8 -top-8 h-24 w-24 rounded-full bg-cyan-400/5 blur-2xl transition group-hover:bg-cyan-400/10" />
      <div className="relative flex items-center justify-between">
        <p className="text-sm font-medium text-slate-400">{label}</p>
        <span className={`rounded-xl p-2 ring-1 ${accent} transition-transform duration-300 group-hover:scale-110`}>
          <Icon className="h-5 w-5" />
        </span>
      </div>
      <p className="relative mt-2 font-display text-3xl font-bold tracking-tight text-white tabular-nums">
        {shown}
      </p>
      {sub && <p className="relative mt-1 text-xs text-slate-400">{sub}</p>}
    </div>
  );
}
