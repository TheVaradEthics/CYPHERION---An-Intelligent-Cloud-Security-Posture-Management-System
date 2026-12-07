import type { ReactNode } from 'react';
import type { LucideIcon } from 'lucide-react';

/**
 * The single page-header pattern for the whole app, so every page lines
 * up the same way: icon chip + display title + subtitle + gradient
 * accent bar, with actions right-aligned on the same baseline.
 */
export default function PageHeader({
  title,
  subtitle,
  icon: Icon,
  accent = 'from-cyan-400 to-violet-500',
  badge,
  actions,
}: {
  title: string;
  subtitle?: ReactNode;
  icon?: LucideIcon;
  /** Tailwind gradient stops, e.g. "from-cyan-400 to-violet-500" */
  accent?: string;
  badge?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="animate-fade-up">
      <div className="flex flex-wrap items-end justify-between gap-x-4 gap-y-3">
        <div className="min-w-0">
          <div className="flex items-center gap-3">
            {Icon && (
              <span className={`rounded-xl bg-gradient-to-br ${accent} p-2 text-white shadow-lg ring-1 ring-white/20`}>
                <Icon className="h-5 w-5" />
              </span>
            )}
            <h1 className="page-title">{title}</h1>
            {badge}
          </div>
          {subtitle && <p className="mt-1.5 text-sm leading-relaxed text-slate-400">{subtitle}</p>}
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </div>
      <span className={`mt-3 block h-1 w-16 rounded-full bg-gradient-to-r ${accent}`} aria-hidden />
    </div>
  );
}
