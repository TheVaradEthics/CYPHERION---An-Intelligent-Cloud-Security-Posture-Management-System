import { useEffect, useRef, useState } from 'react';

const VERDICTS = [
  { min: 80, label: 'Strong posture', color: '#22D3EE', glow: 'drop-shadow(0 0 18px rgba(34,211,238,0.45))' },
  { min: 60, label: 'Moderate posture', color: '#8B5CF6', glow: 'drop-shadow(0 0 18px rgba(139,92,246,0.45))' },
  { min: 40, label: 'Weak posture — action needed', color: '#F59E0B', glow: 'drop-shadow(0 0 18px rgba(245,158,11,0.45))' },
  { min: 0, label: 'Critical posture — urgent action needed', color: '#EF4444', glow: 'drop-shadow(0 0 18px rgba(239,68,68,0.5))' },
];

export default function ScoreGauge({ score, size = 180, label = 'Security Score' }: { score: number; size?: number; label?: string }) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const verdict = VERDICTS.find((v) => clamped >= v.min) ?? VERDICTS[3];
  const [animated, setAnimated] = useState(0);
  const raf = useRef<number>(0);

  useEffect(() => {
    const start = performance.now();
    const tick = (now: number) => {
      const p = Math.min(1, (now - start) / 1100);
      const eased = 1 - Math.pow(1 - p, 3);
      setAnimated(Math.round(clamped * eased));
      if (p < 1) raf.current = requestAnimationFrame(tick);
    };
    raf.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf.current);
  }, [clamped]);

  const r = 78;
  const circumference = 2 * Math.PI * r;
  const offset = circumference - (animated / 100) * circumference;
  const gradId = `gauge-${label.replace(/\W+/g, '')}`;

  return (
    <div className="flex flex-col items-center" role="img" aria-label={`${label}: ${clamped} out of 100`}>
      <div className="relative" style={{ filter: verdict.glow }}>
        <svg width={size} height={size} viewBox="0 0 180 180">
          <defs>
            <linearGradient id={gradId} x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#22D3EE" />
              <stop offset="55%" stopColor={verdict.color} />
              <stop offset="100%" stopColor={verdict.color} />
            </linearGradient>
          </defs>
          <circle cx="90" cy="90" r={r} fill="none" stroke="#1E293B" strokeWidth="13" />
          {/* tick ring */}
          {Array.from({ length: 24 }).map((_, i) => {
            const a = (i / 24) * Math.PI * 2;
            const x1 = 90 + Math.cos(a) * 66;
            const y1 = 90 + Math.sin(a) * 66;
            const x2 = 90 + Math.cos(a) * 70;
            const y2 = 90 + Math.sin(a) * 70;
            return <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} stroke="#334155" strokeWidth="1.5" />;
          })}
          <circle
            cx="90" cy="90" r={r} fill="none" stroke={`url(#${gradId})`} strokeWidth="13" strokeLinecap="round"
            strokeDasharray={circumference} strokeDashoffset={offset}
            transform="rotate(-90 90 90)" style={{ transition: 'stroke-dashoffset 0.15s linear' }}
          />
          <text x="90" y="88" textAnchor="middle" fill="#FFFFFF" fontSize="38" fontWeight="700" fontFamily="'Space Grotesk', sans-serif">{animated}</text>
          <text x="90" y="112" textAnchor="middle" fill="#94A3B8" fontSize="12">/ 100</text>
        </svg>
        {clamped < 40 && (
          <span className="absolute -right-1 -top-1 flex h-6 w-6 items-center justify-center rounded-full bg-red-500 text-xs font-bold text-white animate-pulse-ring" title="Critical">
            !
          </span>
        )}
      </div>
      <p className="mt-2 font-display text-sm font-semibold text-slate-200">{label}</p>
      <p className="mt-0.5 text-xs font-medium" style={{ color: verdict.color }}>{verdict.label}</p>
    </div>
  );
}
