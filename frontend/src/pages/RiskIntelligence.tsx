import { useEffect, useState } from 'react';
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell,
} from 'recharts';
import {
  Brain, Flame, ShieldAlert, Cpu, Network,
  Layers, Lock, Sparkles
} from 'lucide-react';
import { riskApi, apiErrorMessage } from '../services/api';
import type { RiskOverview } from '../types';
import ScoreGauge from '../components/ScoreGauge';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorBanner from '../components/ErrorBanner';
import EmptyState from '../components/EmptyState';
import PageHeader from '../components/PageHeader';

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#EF4444',
  high: '#F97316',
  medium: '#F59E0B',
  low: '#38BDF8',
};

export default function RiskIntelligence() {
  const [data, setData] = useState<RiskOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = () => {
    setLoading(true);
    setError('');
    riskApi
      .overview()
      .then(setData)
      .catch((e) => setError(apiErrorMessage(e)))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  if (loading) return <LoadingSpinner label="Evaluating risk matrices…" />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (!data) return <EmptyState title="No risk data" description="Run a scan to compute risk scores." />;

  const donut = [
    { name: 'Critical', value: data.findings_by_severity.critical, fill: SEVERITY_COLORS.critical },
    { name: 'High', value: data.findings_by_severity.high, fill: SEVERITY_COLORS.high },
    { name: 'Medium', value: data.findings_by_severity.medium, fill: SEVERITY_COLORS.medium },
    { name: 'Low', value: data.findings_by_severity.low, fill: SEVERITY_COLORS.low },
  ].filter((d) => d.value > 0);

  const totalFindings =
    data.findings_by_severity.critical +
    data.findings_by_severity.high +
    data.findings_by_severity.medium +
    data.findings_by_severity.low;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Risk Intelligence & Threat Modeling"
        subtitle="Quantitative risk scoring, exposure vectors, and resource-level criticality distributions."
        icon={Brain}
        accent="from-amber-400 to-orange-500"
        actions={
          <div className="flex items-center gap-2">
            <span className="flex items-center gap-1.5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs font-bold text-amber-300">
              <Sparkles className="h-3.5 w-3.5 text-amber-400" />
              <span>Overall Posture: {data.overall_score}/100</span>
            </span>
          </div>
        }
      />

      {/* Row 1: Gauge & Algorithmic Explanation */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="card p-6 flex flex-col items-center justify-center animate-fade-up">
          <ScoreGauge score={data.overall_score} label="Aggregate Risk Score" />
          <p className="mt-3 text-center text-xs text-slate-400 max-w-[240px]">
            Lower score is safer. High scores reflect critical unauthenticated exposures.
          </p>
        </div>

        <div className="card p-6 animate-fade-up lg:col-span-2 flex flex-col justify-between">
          <div>
            <h2 className="section-title flex items-center gap-2">
              <Cpu className="h-4 w-4 text-cyan-400" />
              <span>Risk Scoring Methodology & Mathematical Model</span>
            </h2>
            <div className="mt-3 rounded-xl border border-slate-800 bg-slate-950/70 p-4 font-mono text-xs text-cyan-200 leading-relaxed">
              {data.score_explanation}
            </div>
            <p className="mt-3 text-xs leading-relaxed text-slate-400">
              Cypherion applies a non-linear vulnerability exposure formula: each active finding is weighted by severity
              multiplier (Critical = 10, High = 7, Medium = 4, Low = 1), scaled by the underlying AWS asset criticality score (0–100),
              and normalized against total discovered infrastructure.
            </p>
          </div>

          {/* 4 Factor Badges */}
          <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4 pt-4 border-t border-slate-800">
            <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-2.5 text-center">
              <ShieldAlert className="h-4 w-4 text-rose-400 mx-auto" />
              <div className="mt-1 text-[11px] font-bold text-white">Severity Factor</div>
              <div className="text-[10px] text-slate-400">1x to 10x Base</div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-2.5 text-center">
              <Network className="h-4 w-4 text-amber-400 mx-auto" />
              <div className="mt-1 text-[11px] font-bold text-white">Exposure Vector</div>
              <div className="text-[10px] text-slate-400">Internet 0.0.0.0/0</div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-2.5 text-center">
              <Lock className="h-4 w-4 text-violet-400 mx-auto" />
              <div className="mt-1 text-[11px] font-bold text-white">IAM Blast Radius</div>
              <div className="text-[10px] text-slate-400">Admin Privileges</div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-2.5 text-center">
              <Layers className="h-4 w-4 text-cyan-400 mx-auto" />
              <div className="mt-1 text-[11px] font-bold text-white">Chained Paths</div>
              <div className="text-[10px] text-slate-400">Multi-Hop Multiplier</div>
            </div>
          </div>
        </div>
      </div>

      {/* Row 2: Charts */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Severity Distribution */}
        <div className="card p-6 animate-fade-up">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 className="section-title">Findings by Severity</h2>
            <span className="text-xs font-semibold text-slate-400">{totalFindings} Total Findings</span>
          </div>
          {donut.length === 0 ? (
            <EmptyState title="No findings" description="No active findings to chart." />
          ) : (
            <div className="mt-4">
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={donut}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={65}
                      outerRadius={95}
                      paddingAngle={3}
                    >
                      {donut.map((d) => (
                        <Cell key={d.name} fill={d.fill} stroke="#0A1628" strokeWidth={2} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        background: '#0F1F3A',
                        border: '1px solid #1E3557',
                        borderRadius: 12,
                        color: '#F1F5F9',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="mt-3 flex flex-wrap justify-center gap-4 text-xs font-medium text-slate-300">
                {donut.map((d) => (
                  <span key={d.name} className="flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-full" style={{ background: d.fill }} />
                    <span>{d.name}:</span>
                    <strong className="text-white">{d.value}</strong>
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Service Concentration Bar Chart */}
        <div className="card p-6 animate-fade-up">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 className="section-title">Exposure Concentration by AWS Service</h2>
            <span className="text-xs font-semibold text-slate-400">{data.findings_by_service.length} Services Evaluated</span>
          </div>
          {data.findings_by_service.length === 0 ? (
            <EmptyState title="No service data" description="Findings will be charted as services are scanned." />
          ) : (
            <div className="mt-4 h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.findings_by_service} layout="vertical" margin={{ left: 12, right: 20 }}>
                  <defs>
                    <linearGradient id="riskServiceBar" x1="0%" y1="0%" x2="100%" y2="0%">
                      <stop offset="0%" stopColor="#8B5CF6" />
                      <stop offset="100%" stopColor="#22D3EE" />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis type="number" stroke="#94A3B8" fontSize={11} />
                  <YAxis type="category" dataKey="service" stroke="#94A3B8" fontSize={11} width={85} />
                  <Tooltip
                    contentStyle={{
                      background: '#0F1F3A',
                      border: '1px solid #1E3557',
                      borderRadius: 12,
                      color: '#F1F5F9',
                    }}
                  />
                  <Bar dataKey="count" fill="url(#riskServiceBar)" radius={[0, 8, 8, 0]} animationDuration={900} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Row 3: Top Risky Resources Heatmap */}
      <div className="card p-6 animate-fade-up">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h2 className="section-title flex items-center gap-2">
            <Flame className="h-5 w-5 text-rose-400" />
            <span>Highest Risk AWS Resources</span>
          </h2>
          <span className="text-xs text-slate-400">Target assets with highest threat concentration</span>
        </div>

        {data.top_risky_resources.length === 0 ? (
          <EmptyState title="No high-risk resources" description="All inspected assets fall below elevated risk thresholds." />
        ) : (
          <ul className="mt-4 space-y-3">
            {data.top_risky_resources.map((r) => (
              <li
                key={r.id}
                className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 rounded-xl border border-slate-800/80 bg-slate-950/70 p-4 transition-all hover:border-slate-700"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] font-bold text-cyan-300">
                      {r.service}
                    </span>
                    <p className="font-semibold text-white truncate text-sm">{r.name}</p>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">Critical resource carrying active misconfiguration findings</p>
                </div>

                <div className="flex items-center gap-4 shrink-0">
                  <div className="h-2.5 w-48 overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full transition-all duration-700 ${
                        r.risk_score >= 80
                          ? 'bg-gradient-to-r from-rose-500 to-amber-500'
                          : r.risk_score >= 50
                          ? 'bg-gradient-to-r from-amber-500 to-yellow-400'
                          : 'bg-gradient-to-r from-cyan-400 to-violet-500'
                      }`}
                      style={{ width: `${Math.min(100, r.risk_score)}%` }}
                    />
                  </div>
                  <span
                    className={`w-12 text-right font-display font-bold text-base tabular-nums ${
                      r.risk_score >= 80 ? 'text-rose-400' : r.risk_score >= 50 ? 'text-amber-400' : 'text-cyan-300'
                    }`}
                  >
                    {r.risk_score}
                  </span>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
