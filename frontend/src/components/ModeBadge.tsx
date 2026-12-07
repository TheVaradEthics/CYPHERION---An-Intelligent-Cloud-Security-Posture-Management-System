import type { Mode } from '../types';

export default function ModeBadge({ mode }: { mode?: Mode | null }) {
  const m = mode ?? 'demo';
  const isLive = m === 'live';
  return (
    <span
      title={isLive ? 'Connected to a real AWS account — live findings' : 'Demo mode — synthetic data, no real AWS account connected'}
      className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-bold tracking-wide ${
        isLive
          ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/40'
          : 'bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/40'
      }`}
    >
      <span className={`h-2 w-2 rounded-full ${isLive ? 'bg-emerald-400' : 'bg-amber-400 animate-pulse'}`} />
      {isLive ? 'LIVE — Real AWS Data' : 'DEMO — Synthetic Data'}
    </span>
  );
}
