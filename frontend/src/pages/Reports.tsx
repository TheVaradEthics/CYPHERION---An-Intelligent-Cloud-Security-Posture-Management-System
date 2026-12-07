import { useEffect, useState } from 'react';
import { Download, FileDown, FileText, Loader2, Sparkles, CheckCircle, Clock } from 'lucide-react';
import { reportsApi, apiErrorMessage } from '../services/api';
import type { Report } from '../types';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorBanner from '../components/ErrorBanner';
import EmptyState from '../components/EmptyState';
import PageHeader from '../components/PageHeader';

type Format = 'csv' | 'json' | 'pdf';

const FORMAT_META: Record<Format, { label: string; ext: string; badgeCls: string; borderCls: string; iconColor: string; desc: string }> = {
  pdf: {
    label: 'PDF Executive Brief',
    ext: '.pdf',
    badgeCls: 'bg-rose-500/15 text-rose-300 ring-rose-500/40',
    borderCls: 'border-rose-500/30 hover:border-rose-500/60',
    iconColor: 'text-rose-400',
    desc: 'Print-ready security executive summary with posture score gauge, critical risk breakdown, and compliance overview.',
  },
  csv: {
    label: 'CSV Data Sheet',
    ext: '.csv',
    badgeCls: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40',
    borderCls: 'border-emerald-500/30 hover:border-emerald-500/60',
    iconColor: 'text-emerald-400',
    desc: 'Structured spreadsheet export with finding IDs, rule classifications, resource ARNs, and remediation steps.',
  },
  json: {
    label: 'JSON Machine Export',
    ext: '.json',
    badgeCls: 'bg-amber-500/15 text-amber-300 ring-amber-500/40',
    borderCls: 'border-amber-500/30 hover:border-amber-500/60',
    iconColor: 'text-amber-400',
    desc: 'Raw machine-readable JSON schema optimized for SIEM ingestion, CI/CD pipeline gating, or automated webhook processing.',
  },
};

export default function Reports() {
  const [reports, setReports] = useState<Report[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState<{ text: string; type: 'success' | 'info' | 'error' } | null>(null);
  const [generating, setGenerating] = useState<Format | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | number | null>(null);

  const load = () => {
    setLoading(true);
    setError('');
    reportsApi
      .list()
      .then(setReports)
      .catch((e) => setError(apiErrorMessage(e)))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  const generate = async (format: Format) => {
    setGenerating(format);
    setNotice(null);
    try {
      const filename = await reportsApi.generate(format);
      setNotice({ text: `Report generated and downloaded: ${filename}`, type: 'success' });
      load();
    } catch (e) {
      setNotice({ text: `Report generation failed: ${apiErrorMessage(e)}`, type: 'error' });
    } finally {
      setGenerating(null);
    }
  };

  const downloadPast = async (r: Report) => {
    setDownloadingId(r.id);
    setNotice(null);
    try {
      const filename = await reportsApi.download(r.id, r.name);
      setNotice({ text: `Downloaded report: ${filename}`, type: 'success' });
    } catch (e) {
      setNotice({ text: `Download failed: ${apiErrorMessage(e)}`, type: 'error' });
    } finally {
      setDownloadingId(null);
    }
  };

  if (loading) return <LoadingSpinner label="Loading reports…" />;

  const totalFindingsReported = reports.reduce((acc, r) => acc + (r.findings_count || 0), 0);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Reports & Exports"
        subtitle="Generate executive PDFs, SIEM-ready JSON feeds, and audit-ready CSV spreadsheets on demand."
        icon={FileText}
        accent="from-indigo-400 to-violet-500"
        actions={
          <div className="flex items-center gap-3 text-xs text-slate-400">
            <span className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-1.5">
              <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
              <span>{reports.length} generated</span>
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
          {notice.type === 'success' ? (
            <CheckCircle className="h-4 w-4 shrink-0" />
          ) : (
            <FileDown className="h-4 w-4 shrink-0" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      {/* Generation Cards */}
      <div className="grid grid-cols-1 gap-5 md:grid-cols-3">
        {(Object.entries(FORMAT_META) as [Format, typeof FORMAT_META[Format]][]).map(([fmt, meta]) => {
          const isBusy = generating === fmt;
          return (
            <div
              key={fmt}
              className={`relative flex flex-col justify-between overflow-hidden rounded-2xl border bg-navy-900/80 p-6 shadow-xl backdrop-blur-sm transition-all duration-300 ${meta.borderCls}`}
            >
              <div className="pointer-events-none absolute -right-8 -top-8 h-28 w-28 rounded-full bg-cyan-500/5 blur-2xl" />
              <div>
                <div className="flex items-center justify-between">
                  <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-bold uppercase tracking-wider ring-1 ${meta.badgeCls}`}>
                    {fmt.toUpperCase()}
                  </span>
                  <span className="text-xs font-mono text-slate-500">{meta.ext}</span>
                </div>
                <h3 className="mt-4 font-display text-lg font-bold text-white">{meta.label}</h3>
                <p className="mt-2 text-xs leading-relaxed text-slate-400">{meta.desc}</p>
              </div>

              <div className="mt-6 pt-4 border-t border-slate-800/80">
                <button
                  onClick={() => generate(fmt)}
                  disabled={generating !== null || downloadingId !== null}
                  className="group flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-violet-600 px-4 py-2.5 text-xs font-bold uppercase tracking-wider text-white shadow-lg shadow-cyan-500/20 transition-all hover:from-cyan-400 hover:to-violet-500 disabled:opacity-50"
                >
                  {isBusy ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      <span>Generating & Compiling…</span>
                    </>
                  ) : (
                    <>
                      <Download className="h-4 w-4 transition-transform group-hover:translate-y-0.5" />
                      <span>Generate {fmt.toUpperCase()}</span>
                    </>
                  )}
                </button>
              </div>
            </div>
          );
        })}
      </div>

      {/* Past Reports Table with Direct Download */}
      <div className="card p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <h2 className="section-title">Archived Reports & Historical Exports</h2>
            <p className="mt-1 text-xs text-slate-400">
              Every generated export is saved for auditor retrieval. Click Download to retrieve any past snapshot.
            </p>
          </div>
          {reports.length > 0 && (
            <div className="flex items-center gap-4 text-xs">
              <span className="text-slate-400">
                Total exports: <strong className="text-white">{reports.length}</strong>
              </span>
              <span className="text-slate-400">
                Aggregated findings: <strong className="text-cyan-300">{totalFindingsReported}</strong>
              </span>
            </div>
          )}
        </div>

        {reports.length === 0 ? (
          <EmptyState
            title="No reports generated yet"
            description="Select any format above to generate an audit report. It will be immediately downloaded and cataloged here."
          />
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs font-bold uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-3">Format</th>
                  <th className="px-4 py-3">Report Name / Target</th>
                  <th className="px-4 py-3">Findings Included</th>
                  <th className="px-4 py-3">Generated Timestamp</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {reports.map((r) => {
                  const fmt = (r.format?.toLowerCase() || 'pdf') as Format;
                  const meta = FORMAT_META[fmt] || FORMAT_META.pdf;
                  const isDownloading = downloadingId === r.id;
                  const reportDisplayName = r.name || `cypherion-audit-report-${r.id}.${fmt}`;
                  return (
                    <tr key={r.id} className="transition-colors hover:bg-slate-800/40">
                      <td className="px-4 py-3.5">
                        <span className={`inline-flex items-center rounded-md px-2.5 py-1 text-xs font-bold uppercase tracking-wide ring-1 ${meta.badgeCls}`}>
                          {fmt.toUpperCase()}
                        </span>
                      </td>
                      <td className="px-4 py-3.5 font-medium text-slate-200">
                        <div className="flex items-center gap-2">
                          <FileText className="h-4 w-4 text-slate-400" />
                          <span className="font-mono text-xs text-slate-300">{reportDisplayName}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3.5">
                        <span className="inline-flex items-center gap-1 rounded-full bg-slate-800/80 px-2.5 py-0.5 text-xs font-semibold text-cyan-300 ring-1 ring-slate-700">
                          {r.findings_count} findings
                        </span>
                      </td>
                      <td className="px-4 py-3.5 text-xs text-slate-400">
                        <div className="flex items-center gap-1.5">
                          <Clock className="h-3.5 w-3.5 text-slate-500" />
                          <span>{r.created_at ? new Date(r.created_at).toLocaleString() : '—'}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3.5 text-right">
                        <button
                          onClick={() => downloadPast(r)}
                          disabled={downloadingId !== null}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 transition-colors hover:bg-cyan-500/20 disabled:opacity-50"
                          title="Download past report"
                        >
                          {isDownloading ? (
                            <>
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                              <span>Fetching…</span>
                            </>
                          ) : (
                            <>
                              <Download className="h-3.5 w-3.5" />
                              <span>Download</span>
                            </>
                          )}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
