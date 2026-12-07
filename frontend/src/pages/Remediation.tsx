import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  CheckCircle2, Play, Wrench, X, ShieldAlert,
  Terminal, Filter, Sparkles, Check, Copy
} from 'lucide-react';
import { remediationApi, apiErrorMessage } from '../services/api';
import type { RemediationItem } from '../types';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorBanner from '../components/ErrorBanner';
import EmptyState from '../components/EmptyState';
import PageHeader from '../components/PageHeader';

export default function Remediation() {
  const [items, setItems] = useState<RemediationItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState<{ text: string; type: 'success' | 'error' | 'info' } | null>(null);
  const [busyId, setBusyId] = useState<string | number | null>(null);
  const [confirm, setConfirm] = useState<RemediationItem | null>(null);
  const [simResult, setSimResult] = useState<{ item: RemediationItem; result: unknown } | null>(null);
  const [statusFilter, setStatusFilter] = useState<'all' | 'pending' | 'approved' | 'executed'>('all');
  const [copiedId, setCopiedId] = useState<string | number | null>(null);

  const load = () => {
    setLoading(true);
    setError('');
    remediationApi
      .list()
      .then((r) => setItems(r.items))
      .catch((e) => setError(apiErrorMessage(e)))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  const approve = async (item: RemediationItem) => {
    setBusyId(item.id);
    setNotice(null);
    try {
      await remediationApi.approve(item.finding_id);
      setNotice({
        text: `Remediation for "${item.finding_title}" was successfully approved. It is now eligible for execution.`,
        type: 'success',
      });
      load();
    } catch (e) {
      setNotice({ text: `Approval failed: ${apiErrorMessage(e)}`, type: 'error' });
    } finally {
      setBusyId(null);
    }
  };

  const execute = async (item: RemediationItem) => {
    setBusyId(item.id);
    setNotice(null);
    try {
      const result = await remediationApi.execute(item.finding_id);
      setSimResult({ item, result });
      load();
    } catch (e) {
      setNotice({ text: `Execution failed: ${apiErrorMessage(e)}`, type: 'error' });
    } finally {
      setBusyId(null);
      setConfirm(null);
    }
  };

  const copyAction = async (item: RemediationItem) => {
    try {
      await navigator.clipboard.writeText(item.action);
      setCopiedId(item.id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      /* clipboard unavailable */
    }
  };

  if (loading) return <LoadingSpinner label="Loading remediation queue…" />;

  const filteredItems = items.filter((item) => {
    const s = item.status?.toLowerCase() || '';
    if (statusFilter === 'all') return true;
    if (statusFilter === 'pending') return s === 'proposed' || s === 'open' || s === 'pending';
    if (statusFilter === 'approved') return s === 'approved';
    if (statusFilter === 'executed') return s.includes('executed') || s.includes('resolved') || s.includes('simulated');
    return true;
  });

  const pendingCount = items.filter((i) => {
    const s = i.status?.toLowerCase() || '';
    return s === 'proposed' || s === 'open' || s === 'pending';
  }).length;

  const approvedCount = items.filter((i) => (i.status?.toLowerCase() || '') === 'approved').length;
  const executedCount = items.filter((i) => {
    const s = i.status?.toLowerCase() || '';
    return s.includes('executed') || s.includes('resolved') || s.includes('simulated');
  }).length;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Remediation Engine & Approval Gate"
        subtitle="Review, approve, and execute automated remediations. Live AWS operations are strictly approval-gated."
        icon={Wrench}
        accent="from-amber-400 to-orange-500"
        actions={
          <div className="flex items-center gap-2">
            <span className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs font-bold text-amber-300">
              {pendingCount} Awaiting Approval
            </span>
            <span className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-bold text-emerald-300">
              {approvedCount} Ready to Execute
            </span>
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
          <Sparkles className="h-4 w-4 shrink-0" />
          <span>{notice.text}</span>
        </div>
      )}

      {/* Safety Gate Architecture Banner */}
      <div className="rounded-2xl border border-amber-500/30 bg-amber-950/20 p-5 backdrop-blur-sm">
        <div className="flex items-start gap-3">
          <ShieldAlert className="h-5 w-5 text-amber-400 shrink-0 mt-0.5" />
          <div className="text-xs leading-relaxed text-slate-300">
            <span className="font-bold text-amber-300 uppercase tracking-wider block text-sm">
              Approval-Gated Safety Architecture
            </span>
            Cypherion guarantees zero unauthorized AWS infrastructure mutation. Proposed fixes must be formally
            approved by an authorized SOC operator before execution. In Demo Mode, execution runs as an idempotent simulation.
            In Live Mode, execution calls require explicit confirmation and never auto-execute destructive rollbacks.
          </div>
        </div>
      </div>

      {/* Filter Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-4 card p-4">
        <div className="flex items-center gap-2 text-xs">
          <Filter className="h-4 w-4 text-slate-500" />
          <span className="font-bold uppercase tracking-wider text-slate-400">Filter Queue:</span>
        </div>
        <div className="flex flex-wrap gap-2">
          {(
            [
              ['all', `All (${items.length})`],
              ['pending', `Pending Approval (${pendingCount})`],
              ['approved', `Approved (${approvedCount})`],
              ['executed', `Executed / Closed (${executedCount})`],
            ] as const
          ).map(([fKey, fLabel]) => (
            <button
              key={fKey}
              onClick={() => setStatusFilter(fKey)}
              className={`rounded-xl px-3.5 py-1.5 text-xs font-semibold transition ${
                statusFilter === fKey
                  ? 'bg-cyan-500 text-slate-950 shadow-md shadow-cyan-500/20'
                  : 'bg-slate-900 border border-slate-800 text-slate-300 hover:bg-slate-800'
              }`}
            >
              {fLabel}
            </button>
          ))}
        </div>
      </div>

      {/* Remediation Items Queue */}
      {filteredItems.length === 0 ? (
        <EmptyState
          title="No remediation tasks in queue"
          description={
            statusFilter === 'all'
              ? 'Findings with automated remediation recipes appear here. Trigger a scan from Monitoring or seed demo data.'
              : `No items matching the "${statusFilter}" filter.`
          }
          action={
            <Link to="/findings" className="btn-primary">
              Browse Findings
            </Link>
          }
        />
      ) : (
        <div className="space-y-4">
          {filteredItems.map((item) => {
            const isApproved = (item.status?.toLowerCase() || '') === 'approved';
            const isExecuted =
              (item.status?.toLowerCase() || '').includes('executed') ||
              (item.status?.toLowerCase() || '').includes('simulated') ||
              (item.status?.toLowerCase() || '').includes('resolved');
            const isBusy = busyId === item.id;

            return (
              <div
                key={item.id}
                className="relative overflow-hidden rounded-2xl border border-slate-800 bg-navy-900/80 p-5 shadow-xl transition-all hover:border-slate-700"
              >
                <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-bold uppercase tracking-wider ring-1 ${
                          isExecuted
                            ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40'
                            : isApproved
                            ? 'bg-cyan-500/15 text-cyan-300 ring-cyan-500/40'
                            : 'bg-amber-500/15 text-amber-300 ring-amber-500/40'
                        }`}
                      >
                        {item.status}
                      </span>
                      <span className="font-mono text-xs text-slate-400">Finding #{item.finding_id}</span>
                      <span className="text-xs text-slate-500">
                        · Logged {item.created_at ? new Date(item.created_at).toLocaleDateString() : '—'}
                      </span>
                    </div>

                    <h3 className="mt-2 text-base font-bold text-white">{item.finding_title}</h3>

                    {/* Action Prescription Box */}
                    <div className="mt-3 rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-bold uppercase tracking-wider text-cyan-300 flex items-center gap-1.5">
                          <Terminal className="h-3.5 w-3.5" /> Proposed Remediation Recipe
                        </span>
                        <button
                          onClick={() => copyAction(item)}
                          className="flex items-center gap-1 text-[11px] text-slate-400 hover:text-cyan-300"
                        >
                          {copiedId === item.id ? (
                            <>
                              <Check className="h-3 w-3 text-emerald-400" />
                              <span className="text-emerald-400">Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="h-3 w-3" />
                              <span>Copy recipe</span>
                            </>
                          )}
                        </button>
                      </div>
                      <p className="mt-1 font-mono text-xs leading-relaxed text-slate-300">{item.action}</p>
                    </div>
                  </div>

                  {/* Action Controls */}
                  <div className="flex shrink-0 flex-row sm:flex-col gap-2 justify-end sm:min-w-[140px]">
                    {!isApproved && !isExecuted && (
                      <button
                        disabled={isBusy}
                        onClick={() => approve(item)}
                        className="flex flex-1 items-center justify-center gap-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-3 py-2 text-xs font-bold text-emerald-200 transition hover:bg-emerald-500/25 disabled:opacity-50"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        <span>{isBusy ? 'Approving…' : 'Approve Fix'}</span>
                      </button>
                    )}

                    {!isExecuted && (
                      <button
                        disabled={isBusy}
                        onClick={() => setConfirm(item)}
                        className="flex flex-1 items-center justify-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-violet-600 px-3 py-2 text-xs font-bold text-white shadow-md shadow-cyan-500/20 transition hover:from-cyan-400 hover:to-violet-500 disabled:opacity-50"
                      >
                        <Play className="h-3.5 w-3.5" />
                        <span>Execute</span>
                      </button>
                    )}

                    {isExecuted && (
                      <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-center text-xs font-bold text-emerald-300">
                        Remediated
                      </div>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Confirmation Modal */}
      {confirm && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-lg rounded-2xl border border-slate-700 bg-navy-900 p-6 shadow-2xl animate-fade-in">
            <h2 className="section-title text-white">Execute Guarded Remediation</h2>
            <p className="mt-2 text-sm leading-relaxed text-slate-300">
              Apply remediation recipe for finding <strong className="text-white">“{confirm.finding_title}”</strong>?
            </p>
            <div className="mt-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 text-xs text-amber-200 leading-relaxed">
              <strong className="block text-amber-300 mb-1">Execution Safety Policy:</strong>
              {confirm.action || 'Applies targeted infrastructure hardening.'}
              <div className="mt-2 pt-2 border-t border-amber-500/20 text-[11px] text-amber-300/80">
                In Demo Mode this executes as a verifiable simulation. In Live Mode, execution operates under verified read/write IAM policies.
              </div>
            </div>
            <div className="mt-6 flex justify-end gap-3">
              <button
                onClick={() => setConfirm(null)}
                className="rounded-xl border border-slate-700 px-4 py-2 text-xs font-semibold text-slate-300 hover:bg-slate-800 transition"
              >
                Cancel
              </button>
              <button
                onClick={() => execute(confirm)}
                disabled={busyId === confirm.id}
                className="btn-primary"
              >
                {busyId === confirm.id ? 'Executing Fix…' : 'Confirm & Execute'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Execution Result Modal */}
      {simResult && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-xl rounded-2xl border border-slate-700 bg-navy-900 p-6 shadow-2xl animate-fade-in">
            <div className="flex items-start justify-between border-b border-slate-800 pb-3">
              <div>
                <h2 className="section-title text-white">Remediation Execution Record</h2>
                <p className="text-xs text-cyan-300">Target: {simResult.item.finding_title}</p>
              </div>
              <button
                onClick={() => setSimResult(null)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 transition"
                aria-label="Close"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <p className="mt-3 text-xs leading-relaxed text-slate-300">
              The remediation workflow successfully completed. The state transition has been recorded to the audit trail.
            </p>
            <pre className="mt-3 max-h-64 overflow-auto rounded-xl bg-slate-950 p-3.5 text-xs leading-relaxed text-cyan-100 border border-slate-800 font-mono">
              {typeof simResult.result === 'string'
                ? simResult.result
                : JSON.stringify(simResult.result, null, 2)}
            </pre>
            <div className="mt-5 flex justify-end">
              <button onClick={() => setSimResult(null)} className="btn-primary">
                Acknowledge & Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
