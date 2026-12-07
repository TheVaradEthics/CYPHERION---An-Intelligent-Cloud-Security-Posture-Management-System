import { useEffect, useState } from 'react';
import {
  ShieldCheck, CheckCircle2, XCircle, MinusCircle,
  HelpCircle, Sparkles, Filter, Award
} from 'lucide-react';
import { complianceApi, apiErrorMessage } from '../services/api';
import type { ComplianceReport, Framework } from '../types';
import StatCard from '../components/StatCard';
import ScoreGauge from '../components/ScoreGauge';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorBanner from '../components/ErrorBanner';
import EmptyState from '../components/EmptyState';
import { FilterSelect } from '../components/SearchFilter';
import PageHeader from '../components/PageHeader';

const FRAMEWORKS = [
  { value: 'CIS', label: 'CIS AWS Foundations Benchmark' },
  { value: 'NIST', label: 'NIST Cybersecurity Framework (CSF)' },
  { value: 'ISO27001', label: 'ISO/IEC 27001:2022' },
];

const STATUS_STYLES: Record<string, string> = {
  passed: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40',
  failed: 'bg-rose-500/15 text-rose-300 ring-rose-500/40',
  not_applicable: 'bg-slate-500/15 text-slate-300 ring-slate-500/40',
};

export default function Compliance() {
  const [framework, setFramework] = useState('CIS');
  const [frameworks, setFrameworks] = useState<Framework[]>([]);
  const [report, setReport] = useState<ComplianceReport | null>(null);
  const [statusFilter, setStatusFilter] = useState('');
  const [verifiedOnly, setVerifiedOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    complianceApi.frameworks().then(setFrameworks).catch(() => setFrameworks([]));
  }, []);

  useEffect(() => {
    setLoading(true);
    setError('');
    complianceApi
      .get(framework)
      .then(setReport)
      .catch((e) => setError(apiErrorMessage(e)))
      .finally(() => setLoading(false));
  }, [framework]);

  const rawControls = report?.controls ?? [];
  const controls = rawControls.filter((c) => {
    if (statusFilter && c.status !== statusFilter) return false;
    if (verifiedOnly && !c.verified) return false;
    return true;
  });

  const verifiedCount = rawControls.filter((c) => c.verified).length;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Compliance & Regulatory Benchmarks"
        subtitle="Evaluate AWS posture against CIS AWS Foundations Benchmark, NIST CSF, and ISO 27001 controls."
        icon={ShieldCheck}
        accent="from-emerald-400 to-teal-500"
        actions={
          <div className="flex flex-wrap items-center gap-3">
            <div className="card px-3 py-1.5 flex items-center gap-2">
              <FilterSelect
                label="Framework"
                value={framework}
                onChange={(v) => {
                  setFramework(v);
                  setStatusFilter('');
                }}
                options={
                  frameworks.length > 0
                    ? frameworks.map((f) => ({
                        value: f.name,
                        label: `${f.name} ${f.version ? `(${f.version})` : ''}`,
                      }))
                    : FRAMEWORKS
                }
              />
            </div>
          </div>
        }
      />

      {error && <ErrorBanner message={error} onRetry={() => setFramework((f) => f)} />}
      {loading ? (
        <LoadingSpinner label="Evaluating compliance controls…" />
      ) : !report ? (
        <EmptyState title="No compliance data" description="Compliance data appears after running a scan." />
      ) : (
        <>
          {/* Top Gauge and Stat Cards */}
          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-5">
            <div className="card p-5 flex flex-col items-center justify-center">
              <ScoreGauge score={report.compliance_pct} label={`${report.framework} Compliance`} />
            </div>
            <div className="grid grid-cols-2 gap-4 sm:col-span-1 lg:col-span-4 lg:grid-cols-4">
              <StatCard
                label="Total Controls"
                value={report.total_controls}
                icon={ShieldCheck}
                sub={`Evaluated coverage ${Math.round(report.coverage_pct)}%`}
              />
              <StatCard
                label="Passing Controls"
                value={report.passed}
                icon={CheckCircle2}
                sub="Rules conforming"
                accent="text-emerald-400 bg-emerald-400/10"
              />
              <StatCard
                label="Non-Compliant"
                value={report.failed}
                icon={XCircle}
                sub="Critical fixes required"
                accent="text-rose-400 bg-rose-400/10"
              />
              <StatCard
                label="Out of Scope"
                value={report.not_applicable}
                icon={MinusCircle}
                sub="Not provisioned"
                accent="text-slate-400 bg-slate-400/10"
              />
            </div>
          </div>

          {/* CIS Honesty & Benchmark Integrity Callout */}
          {framework === 'CIS' && (
            <div className="rounded-2xl border border-emerald-500/30 bg-emerald-950/20 p-4 backdrop-blur-sm">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <Award className="h-5 w-5 text-emerald-400 shrink-0" />
                  <div>
                    <h3 className="text-sm font-bold text-emerald-200">
                      CIS AWS Foundations Benchmark v1.5.0 Integrity Assurance
                    </h3>
                    <p className="text-xs text-emerald-300/80">
                      Cypherion maintains strictly verified control mappings (e.g. 2.1.1, 4.1, 4.2, 1.10, 1.16). Unverified or synthetic rule mappings are flagged for review.
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setVerifiedOnly(!verifiedOnly)}
                    className={`flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-bold transition ${
                      verifiedOnly
                        ? 'border-emerald-400 bg-emerald-500/30 text-emerald-100'
                        : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                    }`}
                  >
                    <ShieldCheck className="h-4 w-4" />
                    <span>{verifiedOnly ? `Showing ${verifiedCount} Verified Controls` : `Filter: 10 Verified Controls (${verifiedCount})`}</span>
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Controls List Card */}
          <div className="card p-6">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
              <div className="flex items-center gap-2">
                <Sparkles className="h-4 w-4 text-cyan-400" />
                <h2 className="section-title">
                  Framework Controls ({controls.length} of {report.total_controls})
                </h2>
              </div>
              <div className="flex items-center gap-3">
                <Filter className="h-4 w-4 text-slate-500" />
                <FilterSelect
                  label="Status"
                  value={statusFilter}
                  onChange={setStatusFilter}
                  options={[
                    { value: '', label: 'All statuses' },
                    { value: 'passed', label: 'Passed only' },
                    { value: 'failed', label: 'Failed / Non-compliant' },
                    { value: 'not_applicable', label: 'Not applicable' },
                  ]}
                />
              </div>
            </div>

            {controls.length === 0 ? (
              <EmptyState
                title="No controls match criteria"
                description="Adjust your status filter or disable the verified-only filter."
              />
            ) : (
              <div className="mt-5 space-y-4">
                {controls.map((c) => (
                  <div
                    key={c.id}
                    className="rounded-2xl border border-slate-800 bg-slate-950/70 p-5 transition-all hover:border-slate-700"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <span
                          className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-bold uppercase tracking-wider ring-1 ${
                            STATUS_STYLES[c.status] ?? STATUS_STYLES.not_applicable
                          }`}
                        >
                          {c.status.replace('_', ' ')}
                        </span>
                        <span className="font-mono text-xs font-bold text-cyan-300 rounded bg-cyan-950/50 px-2 py-0.5 border border-cyan-800/40">
                          {c.control_id}
                        </span>
                        <span className="text-xs text-slate-400 font-medium">{c.framework}</span>
                      </div>

                      {/* Verified Badge */}
                      {c.verified ? (
                        <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-3 py-1 text-xs font-bold text-emerald-300 ring-1 ring-emerald-500/40">
                          <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                          <span>CIS Verified (v1.5.0)</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full bg-slate-800/80 px-2.5 py-0.5 text-xs font-medium text-slate-400 ring-1 ring-slate-700">
                          <HelpCircle className="h-3 w-3 text-slate-500" />
                          <span>Mapping to be verified</span>
                        </span>
                      )}
                    </div>

                    <h3 className="mt-3 text-sm font-bold text-white">{c.title}</h3>
                    {c.description && (
                      <p className="mt-1 text-xs leading-relaxed text-slate-400">{c.description}</p>
                    )}

                    {c.recommendation && (
                      <div className="mt-3 rounded-xl border border-slate-800 bg-slate-900/80 px-3.5 py-2.5 text-xs text-slate-300">
                        <span className="font-bold text-cyan-300">Remediation Guidance: </span>
                        <span>{c.recommendation}</span>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
