import { ShieldCheck, ShieldAlert } from 'lucide-react';
import type { Finding } from '../types';
import SeverityBadge from './SeverityBadge';

const statusStyles: Record<string, string> = {
  open: 'bg-red-500/15 text-red-300 ring-red-500/40',
  acknowledged: 'bg-amber-500/15 text-amber-300 ring-amber-500/40',
  resolved: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40',
  suppressed: 'bg-slate-500/15 text-slate-300 ring-slate-500/40',
};

export default function FindingsTable({
  findings,
  onSelect,
}: {
  findings: Finding[];
  onSelect?: (f: Finding) => void;
}) {
  return (
    <div className="overflow-x-auto card">
      <table className="w-full min-w-[800px] text-left text-sm">
        <thead>
          <tr className="border-b border-slate-800 text-xs font-bold uppercase tracking-wider text-slate-400">
            <th className="px-4 py-3.5">Severity</th>
            <th className="px-4 py-3.5">Finding & Rule</th>
            <th className="px-4 py-3.5">CIS Benchmark</th>
            <th className="px-4 py-3.5">Service</th>
            <th className="px-4 py-3.5">Target Resource</th>
            <th className="px-4 py-3.5">Risk</th>
            <th className="px-4 py-3.5">Status</th>
            <th className="px-4 py-3.5">Created</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/60">
          {findings.map((f) => (
            <tr
              key={f.id}
              onClick={() => onSelect?.(f)}
              className="cursor-pointer transition-colors hover:bg-slate-800/40"
            >
              <td className="px-4 py-3.5">
                <SeverityBadge severity={f.severity} />
              </td>
              <td className="max-w-[300px] px-4 py-3.5 font-medium text-slate-100">
                <span className="block truncate font-semibold text-white">{f.title}</span>
                <div className="mt-1 flex flex-wrap items-center gap-1.5">
                  <span className="font-mono text-[11px] text-cyan-300">{f.rule_id}</span>
                  {f.mitre_techniques && f.mitre_techniques.slice(0, 2).map((t) => (
                    <span key={t} className="rounded bg-violet-950/70 border border-violet-800/40 px-1.5 py-0.2 text-[10px] font-mono text-violet-300">
                      {t}
                    </span>
                  ))}
                </div>
              </td>
              <td className="px-4 py-3.5 whitespace-nowrap">
                {f.cis_verified ? (
                  <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/15 px-2 py-0.5 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/40">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>CIS {f.cis_control}</span>
                  </span>
                ) : f.cis_control ? (
                  <span className="inline-flex items-center gap-1 rounded-md bg-slate-800 px-2 py-0.5 text-xs font-medium text-slate-400 ring-1 ring-slate-700">
                    <span>CIS {f.cis_control} (eval)</span>
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-xs text-slate-500">
                    <ShieldAlert className="h-3 w-3" />
                    <span>To be verified</span>
                  </span>
                )}
              </td>
              <td className="px-4 py-3.5 text-slate-300 font-medium">{f.service}</td>
              <td className="max-w-[180px] truncate px-4 py-3.5 font-mono text-xs text-slate-400">
                {f.resource_name}
              </td>
              <td className="px-4 py-3.5">
                <span className={`font-display font-bold tabular-nums ${
                  f.risk_score >= 80 ? 'text-red-400' : f.risk_score >= 50 ? 'text-amber-400' : 'text-slate-300'
                }`}>
                  {f.risk_score}
                </span>
              </td>
              <td className="px-4 py-3.5">
                <span className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-semibold capitalize ring-1 ${statusStyles[f.status] ?? statusStyles.open}`}>
                  {f.status}
                </span>
              </td>
              <td className="whitespace-nowrap px-4 py-3.5 text-xs text-slate-400">
                {f.created_at ? new Date(f.created_at).toLocaleDateString() : '—'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
