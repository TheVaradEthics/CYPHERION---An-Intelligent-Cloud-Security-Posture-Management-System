import { useEffect, useState, type FormEvent } from 'react';
import {
  Cloud, Database, Settings as SettingsIcon, Trash2, User, RefreshCw, Loader2,
  Users, Key, Lock, CheckCircle2
} from 'lucide-react';
import { awsApi, demoApi, authApi, apiErrorMessage } from '../services/api';
import { useAuth } from '../contexts/AuthContext';
import type { AwsAccount, AwsRegion, User as UserType } from '../types';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorBanner from '../components/ErrorBanner';
import EmptyState from '../components/EmptyState';
import PageHeader from '../components/PageHeader';

export default function Settings() {
  const { user } = useAuth();
  const [accounts, setAccounts] = useState<AwsAccount[]>([]);
  const [regions, setRegions] = useState<AwsRegion[]>([]);
  const [teamUsers, setTeamUsers] = useState<UserType[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState<{ text: string; type: 'success' | 'error' | 'info' } | null>(null);
  const [roleArn, setRoleArn] = useState('');
  const [externalId, setExternalId] = useState('');
  const [selectedRegions, setSelectedRegions] = useState<string[]>(['us-east-1']);
  const [connecting, setConnecting] = useState(false);
  const [demoBusy, setDemoBusy] = useState<'seed' | 'reset' | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);

  const load = () => {
    setLoading(true);
    setError('');
    Promise.all([
      awsApi.accounts().then((r) => setAccounts(r.items)),
      awsApi.regions().then(setRegions).catch(() => setRegions([])),
      authApi.users().then(setTeamUsers).catch(() => setTeamUsers([])),
    ])
      .catch((e) => setError(apiErrorMessage(e)))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  const toggleRegion = (code: string) => {
    setSelectedRegions((prev) => (prev.includes(code) ? prev.filter((r) => r !== code) : [...prev, code]));
  };

  const connect = async (e: FormEvent) => {
    e.preventDefault();
    setConnecting(true);
    setNotice(null);
    try {
      await awsApi.connect(roleArn.trim(), externalId.trim(), selectedRegions);
      setNotice({
        text: 'AWS account connected successfully. Go to Monitoring to run your first security scan.',
        type: 'success',
      });
      setRoleArn('');
      setExternalId('');
      load();
    } catch (err) {
      setNotice({ text: `Connection failed: ${apiErrorMessage(err)}`, type: 'error' });
    } finally {
      setConnecting(false);
    }
  };

  const deleteAccount = async (id: string | number) => {
    if (!window.confirm('Disconnect this AWS account? Background scans will cease.')) return;
    try {
      await awsApi.deleteAccount(id);
      setNotice({ text: 'AWS account disconnected.', type: 'info' });
      load();
    } catch (err) {
      setNotice({ text: `Disconnect failed: ${apiErrorMessage(err)}`, type: 'error' });
    }
  };

  const seed = async () => {
    setDemoBusy('seed');
    setNotice(null);
    try {
      await demoApi.seed();
      setNotice({
        text: 'Demo data seeded! Check Overview, Findings, and Attack Paths to explore synthetic findings.',
        type: 'success',
      });
      load();
    } catch (err) {
      setNotice({ text: `Seed failed: ${apiErrorMessage(err)}`, type: 'error' });
    } finally {
      setDemoBusy(null);
    }
  };

  const reset = async () => {
    setDemoBusy('reset');
    setNotice(null);
    try {
      await demoApi.reset();
      setNotice({ text: 'Demo data reset. All synthetic findings and scans cleared.', type: 'info' });
      setConfirmReset(false);
      load();
    } catch (err) {
      setNotice({ text: `Reset failed: ${apiErrorMessage(err)}`, type: 'error' });
    } finally {
      setDemoBusy(null);
    }
  };

  const inputCls = 'input';

  if (loading) return <LoadingSpinner label="Loading platform configuration…" />;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Platform Settings & RBAC"
        subtitle="Manage cross-account AWS IAM roles, user access controls, and synthetic demo environments."
        icon={SettingsIcon}
        accent="from-cyan-400 to-violet-500"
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
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{notice.text}</span>
        </div>
      )}

      {/* Row 1: Profile & Demo Data */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* User Profile Card */}
        <div className="card p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
              <User className="h-5 w-5 text-cyan-400" />
              <h2 className="section-title">Active Operator Profile</h2>
            </div>
            <dl className="mt-4 space-y-3 text-sm">
              <div className="flex justify-between items-center border-b border-slate-800/80 pb-2.5">
                <dt className="text-slate-400 text-xs font-semibold uppercase tracking-wider">Full Name</dt>
                <dd className="font-semibold text-white">{user?.full_name || 'Operator'}</dd>
              </div>
              <div className="flex justify-between items-center border-b border-slate-800/80 pb-2.5">
                <dt className="text-slate-400 text-xs font-semibold uppercase tracking-wider">Email Address</dt>
                <dd className="font-mono text-xs text-cyan-300">{user?.email || '—'}</dd>
              </div>
              <div className="flex justify-between items-center">
                <dt className="text-slate-400 text-xs font-semibold uppercase tracking-wider">Assigned Role</dt>
                <dd>
                  <span className="rounded-full bg-cyan-400/15 px-3 py-1 text-xs font-bold uppercase tracking-wider text-cyan-300 ring-1 ring-cyan-400/40">
                    {user?.role || 'admin'}
                  </span>
                </dd>
              </div>
            </dl>
          </div>
          <div className="mt-4 pt-3 border-t border-slate-800/80 text-xs text-slate-500">
            Authenticated via JSON Web Token (JWT) with automatic background token rotation.
          </div>
        </div>

        {/* Demo Mode Management Card */}
        <div className="card p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Database className="h-5 w-5 text-violet-400" />
                <h2 className="section-title">Synthetic Demo Sandbox</h2>
              </div>
              <span className="rounded-full bg-violet-500/15 px-2.5 py-0.5 text-xs font-bold text-violet-300 ring-1 ring-violet-500/30">
                Safe Sandbox
              </span>
            </div>
            <p className="mt-3 text-xs leading-relaxed text-slate-400">
              Demo Mode generates synthetic AWS resources and realistic misconfiguration findings across S3, IAM, EC2, and RDS.
              It allows full exploration of all 11 pages without requiring an AWS subscription.
            </p>

            <div className="mt-5 flex flex-wrap items-center gap-3">
              <button
                onClick={seed}
                disabled={demoBusy !== null}
                className="flex items-center gap-2 btn-violet py-2.5"
              >
                {demoBusy === 'seed' ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
                <span>Seed Synthetic Demo Data</span>
              </button>

              {!confirmReset ? (
                <button
                  onClick={() => setConfirmReset(true)}
                  className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs font-bold text-rose-300 hover:bg-rose-500/20 transition"
                >
                  Reset Demo Data
                </button>
              ) : (
                <span className="flex items-center gap-2">
                  <button
                    onClick={reset}
                    disabled={demoBusy !== null}
                    className="btn-danger py-2 text-xs"
                  >
                    {demoBusy === 'reset' ? 'Resetting…' : 'Confirm Wipe'}
                  </button>
                  <button
                    onClick={() => setConfirmReset(false)}
                    className="rounded-xl border border-slate-700 px-3 py-2 text-xs font-semibold text-slate-300 hover:bg-slate-800 transition"
                  >
                    Cancel
                  </button>
                </span>
              )}
            </div>
          </div>
          <div className="mt-4 pt-3 border-t border-slate-800/80 text-[11px] text-amber-300/80 flex items-center gap-1.5">
            <Lock className="h-3.5 w-3.5 shrink-0" />
            <span>Strict Isolation Guarantee: Demo data is tagged with source=demo and never routed to live AWS APIs.</span>
          </div>
        </div>
      </div>

      {/* Row 2: Connect AWS Account Form */}
      <div className="card p-6">
        <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
          <Cloud className="h-5 w-5 text-cyan-400" />
          <h2 className="section-title">Connect Live AWS Account (IAM AssumeRole)</h2>
        </div>
        <p className="mt-2 text-xs leading-relaxed text-slate-400">
          Cypherion employs least-privilege security principles via cross-account IAM Role assumption with an External ID.
          Do NOT enter AWS secret keys or root credentials.
        </p>

        <form onSubmit={connect} className="mt-5 space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="text-xs font-bold uppercase tracking-wider text-slate-300">IAM Role ARN</label>
              <input
                value={roleArn}
                onChange={(e) => setRoleArn(e.target.value)}
                className={`${inputCls} mt-1.5 font-mono text-xs`}
                placeholder="arn:aws:iam::123456789012:role/CypherionCSPMReadOnly"
                required
              />
            </div>
            <div>
              <label className="text-xs font-bold uppercase tracking-wider text-slate-300">External ID (Secret Token)</label>
              <input
                value={externalId}
                onChange={(e) => setExternalId(e.target.value)}
                className={`${inputCls} mt-1.5 font-mono text-xs`}
                placeholder="cypherion-enterprise-token-xyz"
                required
              />
            </div>
          </div>

          <div>
            <label className="text-xs font-bold uppercase tracking-wider text-slate-300 block mb-2">
              Select Regions to Audit
            </label>
            {regions.length === 0 ? (
              <p className="text-xs text-slate-500">Region metadata loading from backend…</p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {regions.map((r) => {
                  const isSelected = selectedRegions.includes(r.code);
                  return (
                    <button
                      type="button"
                      key={r.code}
                      onClick={() => toggleRegion(r.code)}
                      className={`rounded-xl px-3 py-1.5 text-xs font-medium transition ${
                        isSelected
                          ? 'bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-400/50'
                          : 'bg-slate-900 border border-slate-800 text-slate-400 hover:bg-slate-800'
                      }`}
                    >
                      <span className="font-mono font-semibold">{r.code}</span>
                      <span className="text-[11px] text-slate-400 ml-1.5">({r.name})</span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          <div className="pt-2">
            <button
              type="submit"
              disabled={connecting || selectedRegions.length === 0}
              className="btn-primary py-2.5 px-6"
            >
              {connecting ? 'Authenticating IAM Role…' : 'Establish AWS Connection'}
            </button>
          </div>
        </form>
      </div>

      {/* Row 3: Connected AWS Accounts */}
      <div className="card p-6">
        <h2 className="section-title">Connected AWS Accounts ({accounts.length})</h2>
        {accounts.length === 0 ? (
          <EmptyState
            title="No AWS accounts linked"
            description="Connect an AWS IAM role above or explore using synthetic Demo Mode."
          />
        ) : (
          <ul className="mt-4 space-y-3">
            {accounts.map((a) => (
              <li
                key={a.id}
                className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 rounded-xl border border-slate-800 bg-slate-950/70 p-4 transition hover:border-slate-700"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <Cloud className="h-4 w-4 text-cyan-400 shrink-0" />
                    <p className="font-bold text-white text-sm">{a.name ?? a.account_id ?? a.id}</p>
                    <span className="font-mono text-xs rounded bg-slate-800 px-2 py-0.5 text-cyan-300">
                      ID: {a.account_id ?? a.id}
                    </span>
                  </div>
                  <p className="mt-1 truncate font-mono text-xs text-slate-400">{a.role_arn ?? 'arn:aws:iam::synthetic'}</p>
                  <p className="mt-1 text-xs text-slate-500">
                    Regions enabled: {(a.regions ?? []).join(', ') || 'us-east-1'}
                  </p>
                </div>
                <button
                  onClick={() => deleteAccount(a.id)}
                  className="flex items-center gap-1.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-bold text-rose-300 hover:bg-rose-500/20 transition self-start sm:self-center"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>Disconnect</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>

      {/* Row 4: Team RBAC Management & User Roster */}
      <div className="card p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2">
            <Users className="h-5 w-5 text-cyan-400" />
            <div>
              <h2 className="section-title">Role-Based Access Control (RBAC) & Team Directory</h2>
              <p className="text-xs text-slate-400">
                Authorized platform accounts and privilege tier assignments.
              </p>
            </div>
          </div>
          <span className="rounded-full bg-cyan-400/10 px-3 py-1 text-xs font-bold text-cyan-300 ring-1 ring-cyan-400/30">
            {teamUsers.length} Users Enrolled
          </span>
        </div>

        {teamUsers.length === 0 ? (
          <div className="py-6 text-center text-xs text-slate-400">
            No additional users registered. Self-register on the Login page to add operators.
          </div>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full min-w-[560px] text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs font-bold uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-3">Operator</th>
                  <th className="px-4 py-3">Email Address</th>
                  <th className="px-4 py-3">Role Tier</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {teamUsers.map((u) => (
                  <tr key={u.id} className="transition-colors hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-semibold text-white">{u.full_name || 'Operator'}</td>
                    <td className="px-4 py-3 font-mono text-xs text-cyan-300">{u.email}</td>
                    <td className="px-4 py-3">
                      <span className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-bold uppercase tracking-wider ring-1 ${
                        u.role === 'admin'
                          ? 'bg-rose-500/15 text-rose-300 ring-rose-500/40'
                          : u.role === 'analyst'
                          ? 'bg-violet-500/15 text-violet-300 ring-violet-500/40'
                          : 'bg-slate-800 text-slate-300 ring-slate-700'
                      }`}>
                        {u.role}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400">
                        <span className="h-2 w-2 rounded-full bg-emerald-400" />
                        <span>Active</span>
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">
                      {u.created_at ? new Date(u.created_at).toLocaleDateString() : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* RBAC Privilege Matrix Reference */}
        <div className="mt-5 rounded-2xl border border-slate-800 bg-slate-950/60 p-4">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <Key className="h-3.5 w-3.5 text-cyan-400" />
            <span>Privilege Tier Matrix</span>
          </h3>
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <span className="font-bold text-rose-300 uppercase">Administrator (admin)</span>
              <p className="mt-1 text-slate-400 text-[11px] leading-relaxed">
                Full authority. Can connect/disconnect AWS accounts, approve & execute remediations, create scan schedules, and seed/reset demo states.
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <span className="font-bold text-violet-300 uppercase">Security Analyst (analyst)</span>
              <p className="mt-1 text-slate-400 text-[11px] leading-relaxed">
                Operational authority. Can trigger on-demand scans, update finding statuses, inspect attack paths, and generate audit reports.
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <span className="font-bold text-slate-300 uppercase">Auditor / Viewer (viewer)</span>
              <p className="mt-1 text-slate-400 text-[11px] leading-relaxed">
                Read-only access. Can inspect dashboards, review compliance benchmarks, and download published posture reports.
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
