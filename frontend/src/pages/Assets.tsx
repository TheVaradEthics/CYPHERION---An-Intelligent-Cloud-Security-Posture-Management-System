import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Server, X, ShieldAlert, ExternalLink, Globe } from 'lucide-react';
import { assetsApi, apiErrorMessage } from '../services/api';
import type { Asset } from '../types';
import SearchFilter, { FilterSelect } from '../components/SearchFilter';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorBanner from '../components/ErrorBanner';
import EmptyState from '../components/EmptyState';
import PageHeader from '../components/PageHeader';

const SERVICES = ['', 'EC2', 'S3', 'IAM', 'RDS', 'Lambda', 'VPC', 'CloudTrail', 'KMS', 'EKS', 'ECS'];
const PAGE_SIZE = 20;

export default function Assets() {
  const [items, setItems] = useState<Asset[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [service, setService] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selected, setSelected] = useState<Asset | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search), 400);
    return () => clearTimeout(t);
  }, [search]);

  const load = useCallback(() => {
    setLoading(true);
    setError('');
    assetsApi
      .list({ service: service || undefined, search: debouncedSearch || undefined, page, size: PAGE_SIZE })
      .then((r) => {
        setItems(r.items);
        setTotal(r.total);
      })
      .catch((e) => setError(apiErrorMessage(e)))
      .finally(() => setLoading(false));
  }, [service, debouncedSearch, page]);

  useEffect(load, [load]);

  const openDetail = (a: Asset) => {
    setSelected(a);
    setDetailLoading(true);
    assetsApi
      .get(a.id)
      .then(setSelected)
      .catch(() => undefined)
      .finally(() => setDetailLoading(false));
  };

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="space-y-6">
      <PageHeader
        title="Asset Inventory & Resource Topology"
        subtitle={`${total} discovered cloud resources across active AWS regions with evaluated risk scores.`}
        icon={Server}
        accent="from-cyan-400 to-sky-500"
      />

      <SearchFilter
        search={search}
        onSearchChange={(v) => {
          setSearch(v);
          setPage(1);
        }}
        placeholder="Search resources by name, ARN or resource type…"
      >
        <FilterSelect
          label="Service"
          value={service}
          onChange={(v) => {
            setService(v);
            setPage(1);
          }}
          options={SERVICES.map((s) => ({ value: s, label: s || 'All AWS services' }))}
        />
      </SearchFilter>

      {error && <ErrorBanner message={error} onRetry={load} />}
      {loading ? (
        <LoadingSpinner label="Auditing asset inventory…" />
      ) : items.length === 0 ? (
        <EmptyState
          title="No resources found"
          description="Try broadening your search query or trigger an on-demand scan from Monitoring."
        />
      ) : (
        <>
          <div className="overflow-x-auto card">
            <table className="w-full min-w-[780px] text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs font-bold uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-3.5">Resource Name & ARN</th>
                  <th className="px-4 py-3.5">AWS Service</th>
                  <th className="px-4 py-3.5">Resource Type</th>
                  <th className="px-4 py-3.5">Region</th>
                  <th className="px-4 py-3.5">Risk Score</th>
                  <th className="px-4 py-3.5">Discovered</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {items.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => openDetail(a)}
                    className="cursor-pointer transition-colors hover:bg-slate-800/40"
                  >
                    <td className="max-w-[280px] px-4 py-3.5">
                      <span className="block truncate font-semibold text-white">{a.name}</span>
                      <span className="block max-w-[280px] truncate font-mono text-[11px] text-slate-400">{a.arn}</span>
                    </td>
                    <td className="px-4 py-3.5">
                      <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-300">
                        {a.service}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 text-xs text-slate-300">{a.resource_type}</td>
                    <td className="px-4 py-3.5 text-xs text-slate-400">
                      <span className="flex items-center gap-1 font-mono">
                        <Globe className="h-3 w-3 text-slate-500" />
                        <span>{a.region}</span>
                      </span>
                    </td>
                    <td className="px-4 py-3.5">
                      <span
                        className={`font-display font-bold tabular-nums ${
                          a.risk_score >= 80 ? 'text-rose-400' : a.risk_score >= 50 ? 'text-amber-400' : 'text-slate-300'
                        }`}
                      >
                        {a.risk_score}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3.5 text-xs text-slate-400">
                      {a.created_at ? new Date(a.created_at).toLocaleDateString() : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between text-sm text-slate-400">
            <span>
              Page {page} of {totalPages} · {total} assets total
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

      {/* Asset Detail Drawer */}
      {selected && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm" onClick={() => setSelected(null)}>
          <div
            className="h-full w-full max-w-md overflow-y-auto bg-navy-900 border-l border-slate-800 p-6 shadow-2xl flex flex-col justify-between"
            onClick={(e) => e.stopPropagation()}
          >
            <div>
              <div className="flex items-start justify-between border-b border-slate-800 pb-3">
                <div>
                  <h2 className="section-title text-white">{selected.name}</h2>
                  <p className="font-mono text-xs text-cyan-300 mt-0.5">{selected.service}</p>
                </div>
                <button
                  onClick={() => setSelected(null)}
                  className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 transition"
                  aria-label="Close"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>

              {detailLoading && <LoadingSpinner label="Auditing resource detail…" />}

              <dl className="mt-4 space-y-3 text-xs">
                {(
                  [
                    ['Resource Name', selected.name],
                    ['AWS Service', selected.service],
                    ['Resource Type', selected.resource_type],
                    ['Region', selected.region],
                    ['AWS Account ID', String(selected.account_id)],
                    ['Evaluated Risk Score', String(selected.risk_score)],
                    ['Discovered Timestamp', selected.created_at ? new Date(selected.created_at).toLocaleString() : '—'],
                  ] as const
                ).map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
                    <dt className="text-slate-400 font-medium uppercase tracking-wider text-[11px]">{k}</dt>
                    <dd className="text-right font-semibold text-slate-100">{v}</dd>
                  </div>
                ))}
              </dl>

              <div className="mt-4">
                <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">Amazon Resource Name (ARN)</p>
                <p className="mt-1 break-all rounded-xl bg-slate-950 p-3 font-mono text-xs text-cyan-200 border border-slate-800">
                  {selected.arn}
                </p>
              </div>
            </div>

            <div className="mt-6 pt-4 border-t border-slate-800">
              <Link
                to={`/findings?search=${encodeURIComponent(selected.name)}`}
                className="w-full flex items-center justify-center gap-2 btn-primary py-2.5"
              >
                <ShieldAlert className="h-4 w-4" />
                <span>View Findings for this Resource</span>
                <ExternalLink className="h-3.5 w-3.5" />
              </Link>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
