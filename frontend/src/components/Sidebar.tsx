import { Link, NavLink } from 'react-router-dom';
import {
  LayoutDashboard, Server, AlertTriangle, GitBranch, Brain, ShieldCheck,
  Wrench, Activity, FileText, Bell, Settings, Shield, X,
} from 'lucide-react';

export const NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/assets', label: 'Assets', icon: Server },
  { to: '/findings', label: 'Findings', icon: AlertTriangle },
  { to: '/attack-paths', label: 'Attack Paths', icon: GitBranch },
  { to: '/risk', label: 'Risk Intelligence', icon: Brain },
  { to: '/compliance', label: 'Compliance', icon: ShieldCheck },
  { to: '/remediation', label: 'Remediation', icon: Wrench },
  { to: '/monitoring', label: 'Monitoring', icon: Activity },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/notifications', label: 'Notifications', icon: Bell },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export default function Sidebar({
  open,
  onClose,
  posture,
}: {
  open: boolean;
  onClose: () => void;
  posture?: { score: number; critical: number; findings: number } | null;
}) {
  return (
    <>
      {open && <div className="fixed inset-0 z-30 bg-black/60 lg:hidden" onClick={onClose} aria-hidden />}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 shrink-0 flex-col border-r border-slate-800/70 bg-navy-950/95 backdrop-blur transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
          open ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex items-center justify-between px-5 pb-4 pt-5">
          <div className="flex items-center gap-2.5">
            <span className="rounded-xl bg-gradient-to-br from-cyan-400 to-violet-500 p-2 text-white shadow-lg shadow-cyan-500/30 ring-1 ring-white/20">
              <Shield className="h-6 w-6" />
            </span>
            <div>
              <p className="font-display text-lg font-bold tracking-tight text-white">
                CYPHER<span className="bg-gradient-to-r from-cyan-300 to-violet-400 bg-clip-text text-transparent">ION</span>
              </p>
              <p className="text-[11px] uppercase tracking-widest text-slate-500">Cloud Security Posture</p>
            </div>
          </div>
          <button onClick={onClose} className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 lg:hidden" aria-label="Close menu">
            <X className="h-5 w-5" />
          </button>
        </div>
        <p className="px-6 pb-2 pt-1 text-[11px] font-semibold uppercase tracking-widest text-slate-600">Security</p>
        <nav className="flex-1 space-y-1 overflow-y-auto px-3 pb-4" aria-label="Main navigation">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              onClick={onClose}
              className={({ isActive }) =>
                `group relative flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-all ${
                  isActive
                    ? 'bg-gradient-to-r from-cyan-400/15 to-violet-500/10 text-cyan-200 ring-1 ring-cyan-400/30'
                    : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100 hover:translate-x-0.5'
                }`
              }
            >
              {({ isActive }) => (
                <>
                  {isActive && <span className="absolute left-0 top-1/2 h-6 w-1 -translate-y-1/2 rounded-r-full bg-gradient-to-b from-cyan-400 to-violet-500" />}
                  <Icon className={`h-5 w-5 shrink-0 transition-transform group-hover:scale-110 ${isActive ? 'text-cyan-300' : ''}`} />
                  {label}
                </>
              )}
            </NavLink>
          ))}
        </nav>
        {posture && (
          <div className="px-3 pb-3">
            <Link
              to="/"
              onClick={onClose}
              className="block rounded-xl border border-slate-800 bg-gradient-to-br from-slate-900/80 to-navy-900/80 p-3.5 transition hover:border-cyan-400/40"
            >
              <div className="flex items-end justify-between">
                <p className="text-[11px] font-semibold uppercase tracking-widest text-slate-500">Posture</p>
                <span
                  className={`font-display text-2xl font-bold leading-none tabular-nums ${
                    posture.score < 40 ? 'text-red-400' : posture.score < 70 ? 'text-amber-400' : 'text-emerald-400'
                  }`}
                >
                  {posture.score}
                  <span className="text-sm text-slate-500">/100</span>
                </span>
              </div>
              <div className="mt-2.5 h-1.5 overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full rounded-full transition-all duration-700 ${
                    posture.score < 40
                      ? 'bg-gradient-to-r from-red-500 to-orange-400'
                      : posture.score < 70
                        ? 'bg-gradient-to-r from-amber-500 to-yellow-400'
                        : 'bg-gradient-to-r from-emerald-500 to-cyan-400'
                  }`}
                  style={{ width: `${Math.max(2, Math.min(100, posture.score))}%` }}
                />
              </div>
              <p className="mt-2 text-xs text-slate-400">
                <span className="font-semibold text-red-300">{posture.critical} critical</span> · {posture.findings} open findings
              </p>
            </Link>
          </div>
        )}
        <div className="px-3 pb-4">
          <div className="rounded-xl border border-slate-800 bg-gradient-to-br from-slate-900/80 to-navy-900/80 p-3.5">
            <p className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
              <Shield className="h-3.5 w-3.5 text-cyan-400" /> CSPM for AWS
            </p>
            <p className="mt-1 text-[11px] leading-relaxed text-slate-500">CIS · NIST · ISO 27001 mapped, demo data is synthetic.</p>
          </div>
        </div>
      </aside>
    </>
  );
}
