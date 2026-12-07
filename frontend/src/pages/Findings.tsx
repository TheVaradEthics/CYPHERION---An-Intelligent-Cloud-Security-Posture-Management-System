import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, Check, Copy, X, ShieldCheck, ShieldAlert, Wrench, Layers } from 'lucide-react';
import { findingsApi, apiErrorMessage } from '../services/api';
import type { Finding, FindingStatus } from '../types';
import SearchFilter, { FilterSelect } from '../components/SearchFilter';
import FindingsTable from '../components/FindingsTable';
import SeverityBadge from '../components/SeverityBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorBanner from '../components/ErrorBanner';
import EmptyState from '../components/EmptyState';
import PageHeader from '../components/PageHeader';

const PAGE_SIZE = 20;
const SEVERITIES = ['', 'critical', 'high', 'medium', 'low'];
const STATUSES = ['', 'open', 'acknowledged', 'resolved', 'suppressed'];

function CodeBlock({ title, content }: { title: string; content: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard unavailable */
    }
  };
  return (
    <div className="mt-3">
      <div className="flex items-center justify-between">
        <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">{title}</p>
        <button
          onClick={copy}
          className="flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 transition"
        >
          {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-xl bg-slate-950 p-3.5 text-xs leading-relaxed text-cyan-100 border border-slate-800">
        {content}
      </pre>
    </div>
  );
}

export default function Findings() {
  const [items, setItems] = useState<Finding[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [service, setService] = useState('');
  const [status, setStatus] = useState('');
  const [cisVerifiedOnly, setCisVerifiedOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selected, setSelected] = useState<Finding | null>(null);
  const [updating, setUpdating] = useState(false);
  const [updateMsg, setUpdateMsg] = useState('');

  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search), 400);
    return () => clearTimeout(t);
  }, [search]);

  const load = useCallback(() => {
    setLoading(true);
    setError('');
    findingsApi
      .list({
        severity: severity || undefined,
        service: service || undefined,
        status: status || undefined,
        search: debouncedSearch || undefined,
        page,
        size: PAGE_SIZE,
      })
      .then((r) => {
        setItems(r.items);
        setTotal(r.total);
      })
      .catch((e) => setError(apiErrorMessage(e)))
      .finally(() => setLoading(false));
  }, [severity, service, status, debouncedSearch, page]);

  useEffect(load, [load]);

  const changeStatus = async (s: FindingStatus) => {
    if (!selected) return;
    setUpdating(true);
    setUpdateMsg('');
    try {
      const updated = await findingsApi.updateStatus(selected.id, s);
      setSelected(updated);
      setItems((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
      setUpdateMsg(`Status updated to ${s}.`);
    } catch (e) {
      setUpdateMsg(`Failed: ${apiErrorMessage(e)}`);
    } finally {
      setUpdating(false);
    }
  };

  const displayedItems = cisVerifiedOnly ? items.filter((f) => f.cis_verified) : items;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const services = Array.from(
    new Set(['S3', 'EC2', 'IAM', 'RDS', 'Lambda', 'VPC', 'CloudTrail', 'KMS', 'EKS', 'ECS', ...items.map((f) => f.service)]),
  ).sort();

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Findings & Vulnerabilities"
        subtitle={`${total} active misconfiguration findings mapped across 42 detection rules and MITRE techniques.`}
        icon={AlertTriangle}
        accent="from-red-500 to-orange-400"
        actions={
          <div className="flex items-center gap-2">
            <button
              onClick={() => setCisVerifiedOnly(!cisVerifiedOnly)}
              className={`flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                cisVerifiedOnly
                  ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                  : 'border-slate-800 bg-slate-900/60 text-slate-400 hover:bg-slate-800 hover:text-slate-200'
              }`}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>{cisVerifiedOnly ? 'Showing 10 Verified CIS Only' : 'Filter: 10 Verified CIS'}</span>
            </button>
          </div>
        }
      />

      <SearchFilter
        search={search}
        onSearchChange={(v) => {
          setSearch(v);
          setPage(1);
        }}
        placeholder="Search findings by title, rule or resource…"
      >
        <FilterSelect
          label="Severity"
          value={severity}
          onChange={(v) => {
            setSeverity(v);
            setPage(1);
          }}
          options={SEVERITIES.map((s) => ({
            value: s,
            label: s ? s[0].toUpperCase() + s.slice(1) : 'All severities',
          }))}
        />
        <FilterSelect
          label="Service"
          value={service}
          onChange={(v) => {
            setService(v);
            setPage(1);
          }}
          options={[{ value: '', label: 'All services' }, ...services.map((s) => ({ value: s, label: s }))]}
        />
        <FilterSelect
          label="Status"
          value={status}
          onChange={(v) => {
            setStatus(v);
            setPage(1);
          }}
          options={STATUSES.map((s) => ({
            value: s,
            label: s ? s[0].toUpperCase() + s.slice(1) : 'All statuses',
          }))}
        />
      </SearchFilter>

      {error && <ErrorBanner message={error} onRetry={load} />}
      {loading ? (
        <LoadingSpinner label="Loading findings…" />
      ) : displayedItems.length === 0 ? (
        <EmptyState
          title="No findings match"
          description={
            cisVerifiedOnly
              ? 'No findings match the verified CIS benchmark filter. Try disabling the filter.'
              : 'Adjust the filters or run a scan to discover findings.'
          }
        />
      ) : (
        <>
          <FindingsTable findings={displayedItems} onSelect={setSelected} />
          <div className="flex items-center justify-between text-sm text-slate-400">
            <span>
              Page {page} of {totalPages} · Showing {displayedItems.length} of {total} findings
            </span>
            <div className="flex gap-2">
              <button disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="btn-sm">
                Previous
              </button>
              <button disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)} className="btn-sm">
                Next
              </button>
            </div>
          </div>
        </>
      )}

      {/* Detail Side-Drawer */}
      {selected && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm" onClick={() => setSelected(null)}>
          <div
            className="h-full w-full max-w-2xl overflow-y-auto bg-navy-900 border-l border-slate-800 p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3 border-b border-slate-800 pb-4">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={selected.severity} />
                  <span className="font-mono text-xs text-cyan-300 font-semibold">{selected.rule_id}</span>
                  <span className="text-xs text-slate-400">· {selected.service}</span>
                </div>
                <h2 className="section-title mt-2 text-white">{selected.title}</h2>
              </div>
              <button
                onClick={() => setSelected(null)}
                className="shrink-0 rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 transition"
                aria-label="Close"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            {/* MITRE ATT&CK Techniques */}
            {selected.mitre_techniques && selected.mitre_techniques.length > 0 && (
              <div className="mt-4 flex items-center gap-2 rounded-xl bg-violet-950/30 border border-violet-800/40 p-3">
                <Layers className="h-4 w-4 text-violet-400 shrink-0" />
                <div className="min-w-0">
                  <span className="text-xs font-bold uppercase tracking-wider text-violet-300">
                    MITRE ATT&CK Mapping
                  </span>
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {selected.mitre_techniques.map((t) => (
                      <span key={t} className="rounded-md bg-violet-900/60 border border-violet-700/50 px-2 py-0.5 font-mono text-xs text-violet-200">
                        {t}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            )}

            <dl className="mt-4 grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                <dt className="text-xs text-slate-500 font-semibold uppercase">Risk Score</dt>
                <dd className="mt-1 text-2xl font-display font-bold text-white">{selected.risk_score}</dd>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                <dt className="text-xs text-slate-500 font-semibold uppercase">Status</dt>
                <dd className="mt-1 font-semibold capitalize text-slate-100">{selected.status}</dd>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 sm:col-span-2">
                <dt className="text-xs text-slate-500 font-semibold uppercase">CIS Benchmark Status</dt>
                <dd className="mt-1">
                  {selected.cis_verified ? (
                    <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-400">
                      <ShieldCheck className="h-4 w-4" />
                      <span>CIS {selected.cis_control} (Verified v1.5.0)</span>
                    </span>
                  ) : selected.cis_control ? (
                    <span className="inline-flex items-center gap-1 text-xs font-medium text-slate-400">
                      <span>CIS {selected.cis_control} (Mapping to be verified)</span>
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-xs text-slate-500">
                      <ShieldAlert className="h-3.5 w-3.5" />
                      <span>Mapping to be verified</span>
                    </span>
                  )}
                </dd>
              </div>
            </dl>

            <div className="mt-4">
              <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">Description</p>
              <p className="mt-1 text-sm leading-relaxed text-slate-300">{selected.description}</p>
            </div>

            <div className="mt-3">
              <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">Target Resource</p>
              <p className="mt-1 font-mono text-xs text-cyan-300 break-all rounded-lg bg-slate-950/80 p-2.5 border border-slate-800">
                {selected.resource_name}
              </p>
            </div>

            <div className="mt-4">
              <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">Evaluated Evidence</p>
              <pre className="mt-1 max-h-48 overflow-x-auto rounded-xl bg-slate-950 p-3 text-xs leading-relaxed text-slate-200 border border-slate-800">
                {typeof selected.evidence === 'string'
                  ? selected.evidence
                  : JSON.stringify(selected.evidence ?? {}, null, 2)}
              </pre>
            </div>

            {selected.remediation && (
              <div className="mt-5 card p-5 border-cyan-500/30">
                <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                  <h3 className="text-sm font-bold text-white flex items-center gap-2">
                    <Wrench className="h-4 w-4 text-cyan-400" />
                    <span>Remediation Guidance</span>
                  </h3>
                  <Link
                    to="/remediation"
                    className="text-xs font-semibold text-cyan-300 hover:text-cyan-200 hover:underline"
                  >
                    Open in Remediation Queue →
                  </Link>
                </div>

                {selected.remediation.steps?.length > 0 && (
                  <ol className="mt-3 list-decimal space-y-1.5 pl-5 text-xs text-slate-300">
                    {selected.remediation.steps.map((s, i) => (
                      <li key={i}>{s}</li>
                    ))}
                  </ol>
                )}

                {selected.remediation.cli_commands?.length > 0 && (
                  <CodeBlock title="Remediation AWS CLI Command" content={selected.remediation.cli_commands.join('\n')} />
                )}

                {selected.remediation.terraform && (
                  <CodeBlock title="Terraform Infrastructure Fix" content={selected.remediation.terraform} />
                )}
              </div>
            )}

            <div className="mt-5 pt-4 border-t border-slate-800">
              <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">Update Finding Status</p>
              <div className="mt-2 flex flex-wrap gap-2">
                {(['open', 'acknowledged', 'resolved', 'suppressed'] as FindingStatus[]).map((s) => (
                  <button
                    key={s}
                    disabled={updating || selected.status === s}
                    onClick={() => changeStatus(s)}
                    className={`rounded-xl px-3 py-1.5 text-xs font-semibold capitalize ring-1 transition disabled:opacity-40 ${
                      selected.status === s
                        ? 'bg-cyan-400/20 text-cyan-300 ring-cyan-400/40'
                        : 'bg-slate-800 text-slate-200 ring-slate-700 hover:bg-slate-700'
                    }`}
                  >
                    {s}
                  </button>
                ))}
              </div>
              {updateMsg && (
                <p className="mt-2 text-xs text-cyan-300 animate-fade-in" role="status">
                  {updateMsg}
                </p>
              )}
              <p className="mt-2 text-[11px] text-slate-500">
                Created: {selected.created_at ? new Date(selected.created_at).toLocaleString() : '—'}
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
