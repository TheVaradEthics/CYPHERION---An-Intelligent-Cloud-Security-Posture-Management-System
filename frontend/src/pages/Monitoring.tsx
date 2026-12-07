import { useEffect, useState, type FormEvent } from 'react';
import {
  Activity, Play, Trash2, GitCompare, ShieldAlert,
  Clock, Power, CheckCircle2, ChevronDown, ChevronRight,
  RefreshCw, Radio, Layers
} from 'lucide-react';
import { scansApi, monitoringApi, awsApi, apiErrorMessage } from '../services/api';
import type { Scan, MonitorSchedule, AwsAccount, DriftSummary, DriftFindingItem, MitreTechnique, Severity } from '../types';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorBanner from '../components/ErrorBanner';
import EmptyState from '../components/EmptyState';
import PageHeader from '../components/PageHeader';
import SeverityBadge from '../components/SeverityBadge';

export default function Monitoring() {
  const [history, setHistory] = useState<Scan[]>([]);
  const [schedules, setSchedules] = useState<MonitorSchedule[]>([]);
  const [accounts, setAccounts] = useState<AwsAccount[]>([]);
  const [drift, setDrift] = useState<DriftSummary | null>(null);
  const [mitreTechniques, setMitreTechniques] = useState<MitreTechnique[]>([]);
  const [loading, setLoading] = useState(true);
  const [driftLoading, setDriftLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState<{ text: string; type: 'success' | 'error' | 'info' } | null>(null);
  const [scanBusy, setScanBusy] = useState(false);
  const [togglingSchedId, setTogglingSchedId] = useState<string | number | null>(null);

  // Form states
  const [accountId, setAccountId] = useState('');
  const [regions, setRegions] = useState('us-east-1');
  const [schedName, setSchedName] = useState('');
  const [schedCron, setSchedCron] = useState('0 9 * * *');
  const [schedAccountId, setSchedAccountId] = useState('');
  const [schedRegions, setSchedRegions] = useState('us-east-1');

  // UI accordion / tab states
  const [showDriftDetails, setShowDriftDetails] = useState(false);
  const [selectedTactic, setSelectedTactic] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError('');
    Promise.all([
      monitoringApi.history().then((r) => setHistory(r.items)),
      monitoringApi.schedules().then((r) => setSchedules(r.items)),
      awsApi.accounts().then((r) => {
        setAccounts(r.items);
        if (r.items.length > 0) {
          const firstAcc = String(r.items[0].account_id ?? r.items[0].id);
          setAccountId((curr) => curr || firstAcc);
          setSchedAccountId((curr) => curr || firstAcc);
        }
      }),
      monitoringApi.drift().then(setDrift).catch(() => setDrift(null)),
      monitoringApi.mitre().then(setMitreTechniques).catch(() => setMitreTechniques([])),
    ])
      .catch((e) => setError(apiErrorMessage(e)))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  const refreshDrift = () => {
    setDriftLoading(true);
    monitoringApi
      .drift(accountId || undefined)
      .then(setDrift)
      .catch((e) => setNotice({ text: `Drift refresh failed: ${apiErrorMessage(e)}`, type: 'error' }))
      .finally(() => setDriftLoading(false));
  };

  const triggerScan = async (e: FormEvent) => {
    e.preventDefault();
    if (!accountId) {
      setNotice({ text: 'Select an AWS account to scan.', type: 'info' });
      return;
    }
    setScanBusy(true);
    setNotice(null);
    try {
      const scan = await scansApi.create(accountId, regions.split(',').map((r) => r.trim()).filter(Boolean));
      setNotice({
        text: `Scan #${scan.id} initiated for account ${accountId}. Posture engine is evaluating 42 CIS benchmark rules.`,
        type: 'success',
      });
      load();
    } catch (err) {
      setNotice({ text: `Scan failed to start: ${apiErrorMessage(err)}`, type: 'error' });
    } finally {
      setScanBusy(false);
    }
  };

  const createSchedule = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      await monitoringApi.createSchedule({
        name: schedName,
        account_id: schedAccountId,
        cron: schedCron,
        regions: schedRegions.split(',').map((r) => r.trim()).filter(Boolean),
      });
      setNotice({ text: `Continuous monitoring schedule "${schedName}" established.`, type: 'success' });
      setSchedName('');
      load();
    } catch (err) {
      setNotice({ text: `Failed to create schedule: ${apiErrorMessage(err)}`, type: 'error' });
    }
  };

  const toggleSchedule = async (s: MonitorSchedule) => {
    setTogglingSchedId(s.id);
    const newStatus = s.enabled === false ? true : false;
    try {
      await monitoringApi.updateSchedule(s.id, { enabled: newStatus });
      setSchedules((prev) =>
        prev.map((item) => (item.id === s.id ? { ...item, enabled: newStatus } : item))
      );
      setNotice({
        text: `Schedule "${s.name}" is now ${newStatus ? 'ACTIVE' : 'PAUSED'}.`,
        type: 'info',
      });
    } catch (err) {
      setNotice({ text: `Failed to toggle schedule: ${apiErrorMessage(err)}`, type: 'error' });
    } finally {
      setTogglingSchedId(null);
    }
  };

  const deleteSchedule = async (id: string | number) => {
    if (!window.confirm('Delete this schedule? Continuous posture checks under this cron will cease.')) return;
    try {
      await monitoringApi.deleteSchedule(id);
      setNotice({ text: 'Schedule deleted.', type: 'info' });
      load();
    } catch (err) {
      setNotice({ text: `Delete failed: ${apiErrorMessage(err)}`, type: 'error' });
    }
  };

  const inputCls =
    'w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400 focus:outline-none transition';

  if (loading) return <LoadingSpinner label="Loading continuous monitoring posture…" />;

  // Group MITRE techniques by tactic
  const tacticsMap = mitreTechniques.reduce((acc, t) => {
    const tactic = t.tactic || 'General';
    if (!acc[tactic]) acc[tactic] = [];
    acc[tactic].push(t);
    return acc;
  }, {} as Record<string, MitreTechnique[]>);

  const tacticsList = Object.keys(tacticsMap).sort();
  const activeTactic = selectedTactic || tacticsList[0] || 'Initial Access';

  return (
    <div className="space-y-6">
      <PageHeader
        title="Continuous Monitoring & Drift Engine"
        subtitle="Orchestrate automated scanning cron jobs, detect configuration drift across scans, and inspect MITRE ATT&CK mappings."
        icon={Activity}
        accent="from-sky-400 to-cyan-500"
        actions={
          <div className="flex items-center gap-2">
            <button onClick={load} className="btn-ghost flex items-center gap-1.5 text-xs">
              <RefreshCw className="h-3.5 w-3.5" /> Refresh Status
            </button>
          </div>
        }
      />

      {error && <ErrorBanner message={error} onRetry={load} />}
      {notice && (
        <div
          className={`flex items-center gap-2 rounded-xl border px-4 py-3 text-sm animate-fade-in ${
            notice.type === 'success'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
              : notice.type === 'error'
              ? 'border-red-500/40 bg-red-500/10 text-red-300'
              : 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300'
          }`}
          role="status"
        >
          <Radio className="h-4 w-4 shrink-0 animate-pulse text-cyan-400" />
          <span>{notice.text}</span>
        </div>
      )}

      {/* SECTION 1: CONFIGURATION DRIFT DETECTION */}
      <div className="card p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="flex items-center gap-3">
            <span className="rounded-xl bg-cyan-400/15 p-2 text-cyan-300 ring-1 ring-cyan-400/30">
              <GitCompare className="h-5 w-5" />
            </span>
            <div>
              <h2 className="section-title">Configuration Drift Detection</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Autonomous posture comparison between consecutive scan cycles. Pinpoints new risks and verified remediations.
              </p>
            </div>
          </div>
          <button
            onClick={refreshDrift}
            disabled={driftLoading}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${driftLoading ? 'animate-spin' : ''}`} />
            <span>Re-compute Drift</span>
          </button>
        </div>

        {drift ? (
          <div className="mt-5 space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="rounded-2xl border border-rose-500/30 bg-rose-500/10 p-4">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold uppercase tracking-wider text-rose-300">New Detected Drift</span>
                  <ShieldAlert className="h-4 w-4 text-rose-400" />
                </div>
                <p className="mt-2 text-3xl font-display font-bold text-white">{drift.new_count ?? 0}</p>
                <p className="mt-1 text-xs text-rose-200/80">New violations introduced since previous baseline</p>
              </div>

              <div className="rounded-2xl border border-emerald-500/30 bg-emerald-500/10 p-4">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold uppercase tracking-wider text-emerald-300">Remediated / Closed</span>
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                </div>
                <p className="mt-2 text-3xl font-display font-bold text-white">{drift.resolved_count ?? 0}</p>
                <p className="mt-1 text-xs text-emerald-200/80">Findings resolved and verified fixed</p>
              </div>

              <div className="rounded-2xl border border-cyan-500/30 bg-cyan-500/10 p-4">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold uppercase tracking-wider text-cyan-300">Persisting Findings</span>
                  <Layers className="h-4 w-4 text-cyan-400" />
                </div>
                <p className="mt-2 text-3xl font-display font-bold text-white">{drift.persisting_count ?? 0}</p>
                <p className="mt-1 text-xs text-cyan-200/80">Outstanding issues requiring remediation</p>
              </div>
            </div>

            {((drift.new_findings?.length || drift.new?.length || 0) > 0 ||
              (drift.resolved_findings?.length || drift.resolved?.length || 0) > 0) && (
              <div className="mt-4 pt-3 border-t border-slate-800/80">
                <button
                  onClick={() => setShowDriftDetails(!showDriftDetails)}
                  className="flex items-center gap-1.5 text-xs font-semibold text-cyan-300 hover:text-cyan-200"
                >
                  {showDriftDetails ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                  <span>{showDriftDetails ? 'Hide' : 'Inspect'} Drift Findings Details</span>
                </button>

                {showDriftDetails && (
                  <div className="mt-3 space-y-4">
                    {((drift.new_findings || drift.new || []).length > 0) && (
                      <div>
                        <h4 className="text-xs font-bold uppercase tracking-wider text-rose-400">Newly Introduced Violations</h4>
                        <ul className="mt-2 space-y-1.5">
                          {(drift.new_findings || drift.new || []).map((f: DriftFindingItem) => (
                            <li key={String(f.id || f.finding_id || f.title)} className="flex items-center justify-between gap-2 rounded-xl bg-slate-950/70 p-3 text-xs border border-rose-500/20">
                              <div className="min-w-0">
                                <span className="font-semibold text-slate-100">{f.title}</span>
                                <span className="block text-slate-400">{f.resource_name} ({f.service})</span>
                              </div>
                              <SeverityBadge severity={(f.severity as Severity) || 'medium'} />
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {((drift.resolved_findings || drift.resolved || []).length > 0) && (
                      <div>
                        <h4 className="text-xs font-bold uppercase tracking-wider text-emerald-400">Remediated / Closed In Latest Scan</h4>
                        <ul className="mt-2 space-y-1.5">
                          {(drift.resolved_findings || drift.resolved || []).map((f: DriftFindingItem) => (
                            <li key={String(f.id || f.finding_id || f.title)} className="flex items-center justify-between gap-2 rounded-xl bg-slate-950/70 p-3 text-xs border border-emerald-500/20">
                              <div className="min-w-0">
                                <span className="font-semibold text-slate-100">{f.title}</span>
                                <span className="block text-slate-400">{f.resource_name} ({f.service})</span>
                              </div>
                              <span className="rounded-full bg-emerald-500/20 text-emerald-300 px-2 py-0.5 text-[10px] font-bold uppercase">Fixed</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        ) : (
          <div className="mt-4 text-center py-6 text-sm text-slate-400">
            No drift comparisons available. Run at least two scans to evaluate posture deltas.
          </div>
        )}
      </div>

      {/* SECTION 2: TRIGGER MANUAL SCAN & SCAN SCHEDULER */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Trigger Manual Scan */}
        <div className="card p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
              <Play className="h-5 w-5 text-cyan-400" />
              <h2 className="section-title">Trigger Manual Posture Scan</h2>
            </div>
            <p className="mt-2 text-xs text-slate-400">
              Immediately sweep your AWS environment across selected regions against the 42 CIS security controls.
            </p>

            <form onSubmit={triggerScan} className="mt-4 space-y-4">
              <div>
                <label className="text-xs font-semibold uppercase tracking-wider text-slate-300">AWS Account Target</label>
                <select
                  value={accountId}
                  onChange={(e) => setAccountId(e.target.value)}
                  className={`${inputCls} mt-1.5`}
                  required
                >
                  <option value="">Select connected account…</option>
                  {accounts.map((a) => (
                    <option key={a.id} value={String(a.account_id ?? a.id)}>
                      {a.name ?? a.account_id ?? a.id} ({a.account_id ?? a.id})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="text-xs font-semibold uppercase tracking-wider text-slate-300">Target AWS Regions</label>
                <input
                  value={regions}
                  onChange={(e) => setRegions(e.target.value)}
                  className={`${inputCls} mt-1.5`}
                  placeholder="us-east-1, us-west-2, eu-west-1"
                />
                <p className="mt-1 text-[11px] text-slate-500">Comma-separated region identifiers.</p>
              </div>

              <button
                type="submit"
                disabled={scanBusy || accounts.length === 0}
                className="w-full flex items-center justify-center gap-2 btn-primary py-3"
              >
                {scanBusy ? (
                  <>
                    <Activity className="h-4 w-4 animate-spin" />
                    <span>Executing AWS Evaluation…</span>
                  </>
                ) : (
                  <>
                    <Play className="h-4 w-4" />
                    <span>Run Scan Now</span>
                  </>
                )}
              </button>
            </form>
          </div>
          {accounts.length === 0 && (
            <p className="mt-4 text-xs text-amber-300/80">
              No AWS account detected. Connect one in Settings or seed synthetic Demo data to scan.
            </p>
          )}
        </div>

        {/* Create Schedule */}
        <div className="card p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
              <Clock className="h-5 w-5 text-violet-400" />
              <h2 className="section-title">Schedule Automated Scan (Cron)</h2>
            </div>
            <p className="mt-2 text-xs text-slate-400">
              Configure background jobs to periodically scan resources and track configuration drift.
            </p>

            <form onSubmit={createSchedule} className="mt-4 space-y-3">
              <div>
                <label className="text-xs font-semibold uppercase tracking-wider text-slate-300">Schedule Name</label>
                <input
                  value={schedName}
                  onChange={(e) => setSchedName(e.target.value)}
                  className={`${inputCls} mt-1`}
                  placeholder="Daily SOC Audit Scan"
                  required
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-slate-300">Account</label>
                  <select
                    value={schedAccountId}
                    onChange={(e) => setSchedAccountId(e.target.value)}
                    className={`${inputCls} mt-1`}
                    required
                  >
                    <option value="">Select account…</option>
                    {accounts.map((a) => (
                      <option key={a.id} value={String(a.account_id ?? a.id)}>
                        {a.name ?? a.account_id ?? a.id}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="text-xs font-semibold uppercase tracking-wider text-slate-300">Cron Expression</label>
                  <input
                    value={schedCron}
                    onChange={(e) => setSchedCron(e.target.value)}
                    className={`${inputCls} mt-1 font-mono`}
                    placeholder="0 9 * * *"
                    required
                  />
                </div>
              </div>

              <div>
                <label className="text-xs font-semibold uppercase tracking-wider text-slate-300">Regions</label>
                <input
                  value={schedRegions}
                  onChange={(e) => setSchedRegions(e.target.value)}
                  className={`${inputCls} mt-1`}
                  placeholder="us-east-1"
                />
              </div>

              <button type="submit" disabled={accounts.length === 0} className="w-full btn-violet py-2.5 mt-2">
                Create Schedule
              </button>
            </form>
          </div>
          <p className="mt-3 text-[11px] text-slate-500">
            Standard 5-part cron syntax (e.g. <code className="text-cyan-300">0 9 * * *</code> = 09:00 UTC daily; <code className="text-cyan-300">0 */6 * * *</code> = every 6 hours).
          </p>
        </div>
      </div>

      {/* SECTION 3: ACTIVE MONITORING SCHEDULES */}
      <div className="card p-6">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div>
            <h2 className="section-title">Active Monitoring Schedules ({schedules.length})</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Toggle schedules on or off without deleting their configuration.
            </p>
          </div>
        </div>

        {schedules.length === 0 ? (
          <EmptyState
            title="No automated schedules active"
            description="Create a schedule above to run recurrent posture evaluations."
          />
        ) : (
          <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
            {schedules.map((s) => {
              const isActive = s.enabled !== false;
              const isToggling = togglingSchedId === s.id;
              return (
                <div
                  key={s.id}
                  className={`flex items-center justify-between gap-4 rounded-xl border p-4 transition-all ${
                    isActive ? 'border-cyan-500/30 bg-slate-900/70' : 'border-slate-800 bg-slate-950/40 opacity-70'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className={`h-2.5 w-2.5 rounded-full ${isActive ? 'bg-emerald-400 shadow-sm shadow-emerald-400' : 'bg-slate-600'}`} />
                      <p className="font-semibold text-slate-100 truncate">{s.name}</p>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                      <span className="font-mono rounded bg-slate-800 px-2 py-0.5 text-cyan-300">{s.cron}</span>
                      <span>·</span>
                      <span>Account: {s.account_id}</span>
                      <span>·</span>
                      <span>Regions: {(s.regions ?? []).join(', ') || 'us-east-1'}</span>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <button
                      onClick={() => toggleSchedule(s)}
                      disabled={isToggling}
                      className={`flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-semibold ring-1 transition ${
                        isActive
                          ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40 hover:bg-emerald-500/25'
                          : 'bg-slate-800 text-slate-400 ring-slate-700 hover:bg-slate-700'
                      }`}
                      title={isActive ? 'Click to Pause' : 'Click to Enable'}
                    >
                      <Power className="h-3.5 w-3.5" />
                      <span>{isActive ? 'Active' : 'Paused'}</span>
                    </button>
                    <button
                      onClick={() => deleteSchedule(s.id)}
                      className="rounded-lg border border-red-500/40 p-1.5 text-red-300 hover:bg-red-500/10 transition"
                      aria-label={`Delete schedule ${s.name}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* SECTION 4: MITRE ATT&CK MATRIX MAPPING */}
      <div className="card p-6">
        <div className="border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <Layers className="h-5 w-5 text-violet-400" />
            <h2 className="section-title">MITRE ATT&CK for Cloud Coverage</h2>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Real-time mapping of detection rules across the Enterprise ATT&CK matrix tactics. Select a tactic to explore covered techniques and mapped rules.
          </p>
        </div>

        {/* Tactic Pills */}
        <div className="mt-4 flex flex-wrap gap-2">
          {tacticsList.map((tactic) => {
            const count = tacticsMap[tactic]?.length ?? 0;
            const isSelected = tactic === activeTactic;
            return (
              <button
                key={tactic}
                onClick={() => setSelectedTactic(tactic)}
                className={`rounded-xl px-3.5 py-2 text-xs font-semibold transition-all ${
                  isSelected
                    ? 'bg-gradient-to-r from-cyan-500 to-violet-600 text-white shadow-md shadow-cyan-500/20'
                    : 'bg-slate-900 border border-slate-800 text-slate-300 hover:bg-slate-800'
                }`}
              >
                <span>{tactic}</span>
                <span className="ml-2 rounded-full bg-black/30 px-1.5 py-0.5 text-[10px]">{count}</span>
              </button>
            );
          })}
        </div>

        {/* Selected Tactic Technique List */}
        <div className="mt-4 rounded-2xl border border-slate-800 bg-slate-950/60 p-4">
          <h3 className="text-xs font-bold uppercase tracking-wider text-cyan-300 mb-3">
            {activeTactic} Techniques & Rules
          </h3>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {(tacticsMap[activeTactic] ?? []).map((tech) => (
              <div key={tech.id} className="rounded-xl border border-slate-800/80 bg-slate-900/60 p-3.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-violet-400">{tech.id}</span>
                  <span className="text-[10px] uppercase font-bold text-slate-500">{tech.tactic}</span>
                </div>
                <h4 className="mt-1 text-sm font-semibold text-slate-100">{tech.name}</h4>
                <p className="mt-1 text-xs text-slate-400 line-clamp-2">{tech.description}</p>
                {tech.mapped_rules && tech.mapped_rules.length > 0 && (
                  <div className="mt-2.5 pt-2 border-t border-slate-800/60">
                    <span className="text-[10px] uppercase tracking-wider text-slate-500">Mapped Rules:</span>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {tech.mapped_rules.map((rId) => (
                        <span key={rId} className="rounded bg-cyan-950/60 border border-cyan-800/40 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                          {rId}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* SECTION 5: HISTORICAL SCAN AUDIT LOG */}
      <div className="card p-6">
        <h2 className="section-title">Posture Scan Execution History</h2>
        {history.length === 0 ? (
          <EmptyState
            title="No scan executions logged"
            description="Trigger a manual scan or await scheduled cron execution."
          />
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full min-w-[560px] text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs font-bold uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-3">Scan ID</th>
                  <th className="px-4 py-3">Account</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Started</th>
                  <th className="px-4 py-3">Finished</th>
                  <th className="px-4 py-3">Findings</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {history.map((s) => (
                  <tr key={s.id} className="transition-colors hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-mono text-xs text-cyan-300">#{s.id}</td>
                    <td className="px-4 py-3 font-medium text-slate-100">
                      {s.account_name ?? s.account_id ?? s.id}
                    </td>
                    <td className="px-4 py-3">
                      <span className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-semibold capitalize ring-1 ${
                        s.status === 'completed'
                          ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40'
                          : s.status === 'running'
                          ? 'bg-cyan-500/15 text-cyan-300 ring-cyan-500/40'
                          : 'bg-slate-800 text-slate-300 ring-slate-700'
                      }`}>
                        {s.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">
                      {s.started_at ? new Date(s.started_at).toLocaleString() : '—'}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">
                      {s.finished_at ? new Date(s.finished_at).toLocaleString() : '—'}
                    </td>
                    <td className="px-4 py-3 font-bold text-slate-200">
                      {s.findings_count ?? '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
