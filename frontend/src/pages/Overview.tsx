import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, AreaChart, Area,
} from 'recharts';
import {
  Server, AlertTriangle, ShieldCheck, Cloud, Flame,
  LayoutDashboard, Wrench, RefreshCw, TrendingDown, ShieldAlert,
  Play, FileText, GitBranch, Radio
} from 'lucide-react';
import { dashboardApi, apiErrorMessage } from '../services/api';
import type { DashboardOverview } from '../types';
import StatCard from '../components/StatCard';
import ScoreGauge from '../components/ScoreGauge';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorBanner from '../components/ErrorBanner';
import EmptyState from '../components/EmptyState';
import PageHeader from '../components/PageHeader';

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#EF4444', high: '#F97316', medium: '#F59E0B', low: '#38BDF8',
};

export default function Overview() {
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = () => {
    setLoading(true);
    setError('');
    dashboardApi
      .overview()
      .then(setData)
      .catch((e) => setError(apiErrorMessage(e)))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  if (loading) return <LoadingSpinner label="Loading security posture…" />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (!data) return <EmptyState title="No posture data yet" description="Seed demo data or connect an AWS account to see your posture." />;

  const donut = [
    { name: 'Critical', value: data.findings_by_severity.critical, fill: SEVERITY_COLORS.critical },
    { name: 'High', value: data.findings_by_severity.high, fill: SEVERITY_COLORS.high },
    { name: 'Medium', value: data.findings_by_severity.medium, fill: SEVERITY_COLORS.medium },
    { name: 'Low', value: data.findings_by_severity.low, fill: SEVERITY_COLORS.low },
  ].filter((d) => d.value > 0);

  const fixedPct = data.remediation_progress.total > 0
    ? Math.round((data.remediation_progress.fixed / data.remediation_progress.total) * 100)
    : 0;

  const maxRisk = Math.max(1, ...data.top_risky_resources.map((r) => r.risk_score));
  const isHighAlert = data.security_score < 40 || data.critical_count > 0;

  return (
    <div className="space-y-6">
      <PageHeader
        title="SOC Command Center & Posture Overview"
        subtitle={data.mode === 'live'
          ? 'Live telemetry from connected AWS environment. 42 CIS benchmark controls evaluated.'
          : 'Demo Mode — synthetic AWS telemetry. Strict cryptographic isolation active.'}
        icon={LayoutDashboard}
        accent="from-cyan-400 to-violet-500"
        badge={
          isHighAlert ? (
            <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-500/15 px-3 py-1 text-xs font-bold text-rose-300 ring-1 ring-rose-500/40 animate-pulse-ring">
              <ShieldAlert className="h-3.5 w-3.5" /> SOC Threat Level: Elevated Alert
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-3 py-1 text-xs font-bold text-emerald-300 ring-1 ring-emerald-500/40">
              <ShieldCheck className="h-3.5 w-3.5" /> SOC Threat Level: Nominal
            </span>
          )
        }
        actions={
          <div className="flex items-center gap-2">
            <button onClick={load} className="btn-ghost flex items-center gap-1.5 text-xs">
              <RefreshCw className="h-3.5 w-3.5" /> Refresh Telemetry
            </button>
          </div>
        }
      />

      {/* Quick Action SOC Operations Ribbon */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Link
          to="/monitoring"
          className="flex items-center justify-between rounded-2xl border border-slate-800 bg-navy-900/80 p-4 transition-all hover:border-cyan-400/50 hover:bg-slate-900"
        >
          <div className="flex items-center gap-3">
            <div className="rounded-xl bg-cyan-400/15 p-2.5 text-cyan-400">
              <Play className="h-4 w-4" />
            </div>
            <div>
              <p className="font-semibold text-white text-xs">Run Continuous Scan</p>
              <p className="text-[11px] text-slate-400">Evaluate 42 CIS detection rules</p>
            </div>
          </div>
          <span className="text-cyan-400 font-mono text-xs">→</span>
        </Link>

        <Link
          to="/reports"
          className="flex items-center justify-between rounded-2xl border border-slate-800 bg-navy-900/80 p-4 transition-all hover:border-violet-400/50 hover:bg-slate-900"
        >
          <div className="flex items-center gap-3">
            <div className="rounded-xl bg-violet-400/15 p-2.5 text-violet-400">
              <FileText className="h-4 w-4" />
            </div>
            <div>
              <p className="font-semibold text-white text-xs">Generate Posture Report</p>
              <p className="text-[11px] text-slate-400">Instant PDF, CSV, or SIEM JSON</p>
            </div>
          </div>
          <span className="text-violet-400 font-mono text-xs">→</span>
        </Link>

        <Link
          to="/attack-paths"
          className="flex items-center justify-between rounded-2xl border border-slate-800 bg-navy-900/80 p-4 transition-all hover:border-rose-400/50 hover:bg-slate-900"
        >
          <div className="flex items-center gap-3">
            <div className="rounded-xl bg-rose-400/15 p-2.5 text-rose-400">
              <GitBranch className="h-4 w-4" />
            </div>
            <div>
              <p className="font-semibold text-white text-xs">Attack Path Visualizer</p>
              <p className="text-[11px] text-slate-400">Explore multi-hop kill chains</p>
            </div>
          </div>
          <span className="text-rose-400 font-mono text-xs">→</span>
        </Link>
      </div>

      {/* Row 1: Gauge & Key Metrics */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <div className={`card p-5 animate-fade-up stagger-1 ${data.security_score < 40 ? 'card-glow-red' : 'card-glow-cyan'}`}>
          <ScoreGauge score={data.security_score} />
        </div>
        <div className="grid grid-cols-2 gap-4 sm:col-span-1 xl:col-span-4 xl:grid-cols-4">
          <StatCard label="AWS Accounts" value={data.accounts_count} icon={Cloud} sub="Monitored accounts" />
          <StatCard label="Discovered Assets" value={data.assets_count} icon={Server} sub="Discovered resources" accent="text-violet-400 bg-violet-400/10" />
          <StatCard label="Open Findings" value={data.findings_count} icon={AlertTriangle} sub={`${data.critical_count} critical`} accent="text-red-400 bg-red-400/10" />
          <StatCard label="Compliance Score" value={`${Math.round(data.compliance_pct)}%`} icon={ShieldCheck} sub="CIS benchmark coverage" accent="text-emerald-400 bg-emerald-400/10" />
        </div>
      </div>

      {/* Row 2: Charts */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 xl:grid-cols-3">
        <div className="card card-hover p-5 animate-fade-up stagger-2">
          <h2 className="section-title">Findings by Severity</h2>
          {donut.length === 0 ? (
            <EmptyState title="No findings" description="No open findings to chart." />
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={donut} dataKey="value" nameKey="name" innerRadius={60} outerRadius={90} paddingAngle={2}>
                    {donut.map((d) => <Cell key={d.name} fill={d.fill} stroke="#0A1628" strokeWidth={2} />)}
                  </Pie>
                  <Tooltip contentStyle={{ background: '#0F1F3A', border: '1px solid #1E3557', borderRadius: 8 }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
          <div className="mt-2 flex flex-wrap justify-center gap-4 text-xs text-slate-300 font-medium">
            {donut.map((d) => (
              <span key={d.name} className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full" style={{ background: d.fill }} /> {d.name}: {d.value}
              </span>
            ))}
          </div>
        </div>

        <div className="card card-hover p-5 animate-fade-up stagger-3">
          <h2 className="section-title">Findings by AWS Service</h2>
          {data.findings_by_service.length === 0 ? (
            <EmptyState title="No service data" description="No findings grouped by service yet." />
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.findings_by_service} layout="vertical" margin={{ left: 8, right: 16 }}>
                  <defs>
                    <linearGradient id="serviceBar" x1="0%" y1="0%" x2="100%" y2="0%">
                      <stop offset="0%" stopColor="#22D3EE" />
                      <stop offset="100%" stopColor="#8B5CF6" />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis type="number" stroke="#94A3B8" fontSize={11} />
                  <YAxis type="category" dataKey="service" stroke="#94A3B8" fontSize={11} width={85} />
                  <Tooltip contentStyle={{ background: '#0F1F3A', border: '1px solid #1E3557', borderRadius: 8 }} cursor={{ fill: 'rgba(148,163,184,0.08)' }} />
                  <Bar dataKey="count" fill="url(#serviceBar)" radius={[0, 6, 6, 0]} animationDuration={900} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="card card-hover p-5 animate-fade-up stagger-4">
          <h2 className="section-title">Posture History Trend</h2>
          {data.posture_history.length === 0 ? (
            <EmptyState title="No history yet" description="Security score history will appear after scans run." />
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.posture_history} margin={{ left: 0, right: 16 }}>
                  <defs>
                    <linearGradient id="postureFill" x1="0%" y1="0%" x2="0%" y2="100%">
                      <stop offset="0%" stopColor="#8B5CF6" stopOpacity={0.45} />
                      <stop offset="100%" stopColor="#8B5CF6" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="date" stroke="#94A3B8" fontSize={11} />
                  <YAxis domain={[0, 100]} stroke="#94A3B8" fontSize={11} />
                  <Tooltip contentStyle={{ background: '#0F1F3A', border: '1px solid #1E3557', borderRadius: 8 }} />
                  <Area type="monotone" dataKey="score" stroke="#A78BFA" strokeWidth={2.5} fill="url(#postureFill)" dot={{ r: 3, fill: '#8B5CF6' }} animationDuration={900} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Row 3: Recent Scans, Top Risky Resources, Remediation Progress */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 xl:grid-cols-3">
        <div className="card card-hover p-5 animate-fade-up stagger-5">
          <div className="flex items-center justify-between">
            <h2 className="section-title">Recent Scans</h2>
            <Link to="/monitoring" className="text-xs text-cyan-300 hover:underline">View all →</Link>
          </div>
          {data.recent_scans.length === 0 ? (
            <EmptyState title="No scans yet" description="Run your first scan from Monitoring." />
          ) : (
            <ul className="mt-3 divide-y divide-slate-800">
              {data.recent_scans.map((s) => (
                <li key={s.id} className="flex items-center justify-between gap-3 py-3 text-sm">
                  <div className="min-w-0">
                    <p className="truncate font-semibold text-white text-xs">{s.account_name}</p>
                    <p className="text-[11px] text-slate-500">{s.started_at ? new Date(s.started_at).toLocaleString() : ''}</p>
                  </div>
                  <span className="shrink-0 rounded-full bg-slate-800 px-2.5 py-0.5 text-xs font-semibold capitalize text-cyan-300">{s.status}</span>
                  <span className="shrink-0 text-xs text-slate-400">{s.findings_count} findings</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="card card-hover p-5 animate-fade-up stagger-5">
          <div className="flex items-center justify-between">
            <h2 className="section-title flex items-center gap-2">
              <Flame className="h-4 w-4 text-rose-400" /> Top Risky Resources
            </h2>
            <Link to="/risk" className="text-xs text-cyan-300 hover:underline">Risk Modeling →</Link>
          </div>
          {data.top_risky_resources.length === 0 ? (
            <EmptyState title="No risky resources" description="Nothing stands out right now." />
          ) : (
            <ul className="mt-3 space-y-2.5">
              {data.top_risky_resources.map((r) => (
                <li key={r.id} className="rounded-xl bg-slate-950/70 p-3 text-sm transition hover:bg-slate-900 border border-slate-800/60">
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <p className="truncate font-semibold text-white text-xs">{r.name}</p>
                      <p className="text-[11px] text-slate-500">{r.service}</p>
                    </div>
                    <span className={`shrink-0 font-display font-bold tabular-nums text-sm ${r.risk_score >= 80 ? 'text-rose-400' : r.risk_score >= 50 ? 'text-amber-400' : 'text-slate-300'}`}>
                      {r.risk_score}
                    </span>
                  </div>
                  <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full transition-all duration-700 ${r.risk_score >= 80 ? 'bg-gradient-to-r from-rose-500 to-amber-500' : r.risk_score >= 50 ? 'bg-gradient-to-r from-amber-500 to-yellow-400' : 'bg-gradient-to-r from-cyan-400 to-violet-500'}`}
                      style={{ width: `${Math.min(100, (r.risk_score / maxRisk) * 100)}%` }}
                    />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="card card-hover p-5 animate-fade-up stagger-5 flex flex-col justify-between">
          <div>
            <h2 className="section-title flex items-center gap-2">
              <Wrench className="h-4 w-4 text-cyan-400" /> Remediation Progress
            </h2>
            <div className="mt-4 flex items-center justify-between text-xs text-slate-300">
              <span>{data.remediation_progress.fixed} of {data.remediation_progress.total} resolved</span>
              <span className="font-display font-bold text-white text-sm">{fixedPct}%</span>
            </div>
            <div className="mt-2 h-2.5 overflow-hidden rounded-full bg-slate-800">
              <div className="h-full rounded-full bg-gradient-to-r from-cyan-400 via-sky-400 to-violet-500 transition-all duration-700" style={{ width: `${fixedPct}%` }} />
            </div>
          </div>
          <Link to="/remediation" className="mt-4 inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-300 hover:text-cyan-200">
            <span>Manage Remediation Approvals</span>
            <span>→</span>
          </Link>
        </div>
      </div>
    </div>
  );
}
