import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ReactFlow, Background, Controls, MarkerType,
  type Node, type Edge,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { GitBranch, ShieldAlert, Crosshair, ArrowRight, Zap, Target } from 'lucide-react';
import { attackPathsApi, apiErrorMessage } from '../services/api';
import type { AttackPath } from '../types';
import SeverityBadge from '../components/SeverityBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorBanner from '../components/ErrorBanner';
import EmptyState from '../components/EmptyState';
import PageHeader from '../components/PageHeader';

const ROLE_COLORS: Record<string, { border: string; bg: string; text: string; glow: string }> = {
  entry: {
    border: '#F59E0B',
    bg: 'rgba(245, 158, 11, 0.12)',
    text: '#FDE68A',
    glow: '0 0 16px rgba(245, 158, 11, 0.25)',
  },
  intermediate: {
    border: '#8B5CF6',
    bg: 'rgba(139, 92, 246, 0.12)',
    text: '#DDD6FE',
    glow: '0 0 16px rgba(139, 92, 246, 0.25)',
  },
  target: {
    border: '#EF4444',
    bg: 'rgba(239, 68, 68, 0.15)',
    text: '#FECACA',
    glow: '0 0 20px rgba(239, 68, 68, 0.35)',
  },
};

function layoutNodes(path: AttackPath, activeNodeId: string | null): Node[] {
  const byRole = (role: string) => path.nodes.filter((n) => n.role === role);
  const columns: Array<{ role: string; x: number }> = [
    { role: 'entry', x: 20 },
    { role: 'intermediate', x: 340 },
    { role: 'target', x: 680 },
  ];
  const placed = new Set<string>();
  const nodes: Node[] = [];

  columns.forEach(({ role, x }) => {
    byRole(role).forEach((n, i) => {
      placed.add(n.id);
      const conf = ROLE_COLORS[role] ?? ROLE_COLORS.intermediate;
      const isSelected = activeNodeId === n.id;

      nodes.push({
        id: n.id,
        position: { x, y: 30 + i * 130 },
        data: {
          label: (
            <div className="p-1">
              <div className="flex items-center justify-between text-[10px] font-bold uppercase tracking-wider text-slate-400">
                <span style={{ color: conf.border }}>{role.toUpperCase()}</span>
                <span className="font-mono text-cyan-300">{n.type}</span>
              </div>
              <div className="mt-1 font-semibold text-slate-100 text-xs break-words">{n.label}</div>
            </div>
          ),
        },
        style: {
          background: isSelected ? 'rgba(30, 58, 138, 0.85)' : '#0F1F3A',
          color: '#F1F5F9',
          border: `2px solid ${isSelected ? '#38BDF8' : conf.border}`,
          borderRadius: 12,
          padding: 8,
          fontSize: 12,
          width: 240,
          boxShadow: isSelected ? '0 0 24px rgba(56, 189, 248, 0.5)' : conf.glow,
          transition: 'all 0.2s ease',
        },
      });
    });
  });

  path.nodes
    .filter((n) => !placed.has(n.id))
    .forEach((n, i) => {
      const conf = ROLE_COLORS.intermediate;
      const isSelected = activeNodeId === n.id;
      nodes.push({
        id: n.id,
        position: { x: 340, y: 30 + (byRole('intermediate').length + i) * 130 },
        data: {
          label: (
            <div className="p-1">
              <div className="flex items-center justify-between text-[10px] font-bold uppercase tracking-wider text-slate-400">
                <span style={{ color: conf.border }}>INTERMEDIATE</span>
                <span className="font-mono text-cyan-300">{n.type}</span>
              </div>
              <div className="mt-1 font-semibold text-slate-100 text-xs break-words">{n.label}</div>
            </div>
          ),
        },
        style: {
          background: isSelected ? 'rgba(30, 58, 138, 0.85)' : '#0F1F3A',
          color: '#F1F5F9',
          border: `2px solid ${isSelected ? '#38BDF8' : conf.border}`,
          borderRadius: 12,
          padding: 8,
          fontSize: 12,
          width: 240,
          boxShadow: isSelected ? '0 0 24px rgba(56, 189, 248, 0.5)' : conf.glow,
          transition: 'all 0.2s ease',
        },
      });
    });

  return nodes;
}

export default function AttackPaths() {
  const [paths, setPaths] = useState<AttackPath[]>([]);
  const [selected, setSelected] = useState<AttackPath | null>(null);
  const [activeNodeId, setActiveNodeId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(() => {
    setLoading(true);
    setError('');
    attackPathsApi
      .list()
      .then((r) => {
        setPaths(r.items);
        if (r.items.length > 0) setSelected(r.items[0]);
      })
      .catch((e) => setError(apiErrorMessage(e)))
      .finally(() => setLoading(false));
  }, []);

  useEffect(load, [load]);

  const nodes = useMemo(() => (selected ? layoutNodes(selected, activeNodeId) : []), [selected, activeNodeId]);
  const edges: Edge[] = useMemo(
    () =>
      (selected?.edges ?? []).map((e, i) => ({
        id: `e-${i}`,
        source: e.from,
        target: e.to,
        label: e.label,
        animated: true,
        markerEnd: { type: MarkerType.ArrowClosed, color: '#22D3EE' },
        style: { stroke: '#22D3EE', strokeWidth: 2 },
        labelStyle: { fill: '#38BDF8', fontSize: 11, fontWeight: 600 },
        labelBgStyle: { fill: '#0A1628', fillOpacity: 0.9, rx: 6, ry: 6 },
        labelBgPadding: [4, 6] as [number, number],
      })),
    [selected],
  );

  if (loading) return <LoadingSpinner label="Compiling attack graph topologies…" />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (paths.length === 0) {
    return (
      <EmptyState
        title="No attack paths identified"
        description="Attack paths model chained exploit chains toward sensitive AWS assets. Run a scan or seed demo data."
      />
    );
  }

  const activeNode = selected?.nodes.find((n) => n.id === activeNodeId);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Attack Path & Kill-Chain Analysis"
        subtitle="Graph analysis uncovering multi-hop attack vectors from internet-exposed entry points to high-value AWS targets."
        icon={GitBranch}
        accent="from-violet-500 to-fuchsia-500"
        actions={
          <div className="flex items-center gap-2 text-xs">
            <span className="flex items-center gap-1.5 rounded-xl border border-violet-500/40 bg-violet-500/10 px-3 py-1.5 font-bold text-violet-300">
              <Zap className="h-3.5 w-3.5 text-violet-400" />
              <span>{paths.length} Chained Exploits</span>
            </span>
          </div>
        }
      />

      {/* Path Selector Ribbon */}
      <div className="flex flex-wrap gap-2.5">
        {paths.map((p) => {
          const isSelected = selected?.id === p.id;
          return (
            <button
              key={p.id}
              onClick={() => {
                setSelected(p);
                setActiveNodeId(null);
              }}
              className={`rounded-2xl border px-4 py-3 text-left transition-all ${
                isSelected
                  ? 'border-cyan-400/60 bg-cyan-400/15 text-white shadow-lg shadow-cyan-500/20'
                  : 'border-slate-800 bg-slate-900/60 text-slate-300 hover:border-slate-700 hover:bg-slate-800'
              }`}
            >
              <span className="block text-sm font-bold truncate max-w-[280px]">{p.title}</span>
              <div className="mt-1 flex items-center gap-2.5 text-xs text-slate-400">
                <SeverityBadge severity={p.severity} />
                <span className="font-mono font-bold text-cyan-300">Risk {p.risk_score}</span>
                <span>·</span>
                <span>{p.nodes?.length ?? 0} hops</span>
              </div>
            </button>
          );
        })}
      </div>

      {selected && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          {/* React Flow Interactive Graph Canvas */}
          <div className="overflow-hidden card lg:col-span-2 flex flex-col justify-between">
            {/* Legend Header */}
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 px-5 py-3 text-xs text-slate-300 bg-navy-950/80">
              <div className="flex items-center gap-4">
                <span className="flex items-center gap-1.5">
                  <span className="h-3 w-3 rounded-full bg-amber-400 shadow-sm shadow-amber-400/50" />
                  <span className="font-medium text-slate-200">1. Entry Point</span>
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="h-3 w-3 rounded-full bg-violet-400 shadow-sm shadow-violet-400/50" />
                  <span className="font-medium text-slate-200">2. Intermediate Pivot</span>
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="h-3 w-3 rounded-full bg-red-400 shadow-sm shadow-red-400/50" />
                  <span className="font-medium text-slate-200">3. Target Asset</span>
                </span>
              </div>
              <div className="text-[11px] text-slate-500">
                Drag nodes to reposition · Click a node to inspect
              </div>
            </div>

            {/* Canvas */}
            <div className="h-[520px] bg-navy-950/90 relative">
              <ReactFlow
                nodes={nodes}
                edges={edges}
                fitView
                colorMode="dark"
                nodesDraggable
                onNodeClick={(_, node) => setActiveNodeId(node.id)}
              >
                <Background gap={24} size={1} color="#1E3557" />
                <Controls />
              </ReactFlow>
            </div>
          </div>

          {/* Right Rail: Exploit Narrative & Traversal Steps */}
          <div className="card p-6 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div className="flex items-center gap-2">
                  <Crosshair className="h-5 w-5 text-rose-400" />
                  <h2 className="section-title text-white">Exploit Narrative</h2>
                </div>
                <div className="flex items-center gap-1.5">
                  <SeverityBadge severity={selected.severity} />
                  <span className="font-display font-bold text-white text-sm">Score {selected.risk_score}</span>
                </div>
              </div>

              <h3 className="mt-3 text-base font-bold text-white">{selected.title}</h3>
              <p className="mt-2 text-xs leading-relaxed text-slate-300">{selected.explanation}</p>

              {/* Hop-by-Hop Kill Chain */}
              <div className="mt-5">
                <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                  <Target className="h-3.5 w-3.5 text-cyan-400" />
                  <span>Kill-Chain Steps ({selected.nodes.length} Hops)</span>
                </h4>
                <ol className="mt-3 space-y-2">
                  {selected.nodes.map((n, i) => {
                    const isSelected = activeNodeId === n.id;
                    const roleColor = ROLE_COLORS[n.role] ?? ROLE_COLORS.intermediate;
                    return (
                      <li
                        key={n.id}
                        onClick={() => setActiveNodeId(n.id)}
                        className={`flex items-start gap-3 rounded-xl p-2.5 text-xs transition cursor-pointer border ${
                          isSelected
                            ? 'border-cyan-400/50 bg-cyan-950/40'
                            : 'border-slate-800/80 bg-slate-950/60 hover:bg-slate-900'
                        }`}
                      >
                        <span
                          className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-bold text-white"
                          style={{ background: roleColor.border }}
                        >
                          {i + 1}
                        </span>
                        <div className="min-w-0 flex-1">
                          <p className="font-semibold text-slate-100 truncate">{n.label}</p>
                          <p className="text-[11px] text-slate-400">
                            {n.type} · <span className="capitalize" style={{ color: roleColor.border }}>{n.role}</span>
                          </p>
                        </div>
                      </li>
                    );
                  })}
                </ol>
              </div>

              {/* Transition Edges */}
              {selected.edges.length > 0 && (
                <div className="mt-4 pt-3 border-t border-slate-800">
                  <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">Pivots & Privileges</h4>
                  <ul className="mt-2 space-y-1.5 text-xs text-slate-300">
                    {selected.edges.map((e, i) => (
                      <li key={i} className="flex items-center gap-2 rounded-lg bg-slate-950/80 px-3 py-2 border border-slate-800/60">
                        <ArrowRight className="h-3.5 w-3.5 text-cyan-400 shrink-0" />
                        <span className="font-semibold text-cyan-200">{e.label || 'Exploits relation'}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            {/* Active Node Inspector */}
            {activeNode && (
              <div className="mt-5 rounded-xl border border-cyan-500/40 bg-cyan-950/30 p-3.5 animate-fade-in">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-bold text-cyan-300 uppercase tracking-wider">Inspecting Node:</span>
                  <span className="font-mono text-slate-400">{activeNode.id}</span>
                </div>
                <p className="mt-1 font-semibold text-white text-xs">{activeNode.label}</p>
                <p className="text-[11px] text-slate-300 mt-0.5">Role: {activeNode.role} | Type: {activeNode.type}</p>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
