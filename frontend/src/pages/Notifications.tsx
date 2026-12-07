import { useEffect, useState } from 'react';
import { Bell, CheckCheck, Clock, ShieldAlert } from 'lucide-react';
import { notificationsApi, apiErrorMessage } from '../services/api';
import type { NotificationItem } from '../types';
import LoadingSpinner from '../components/LoadingSpinner';
import ErrorBanner from '../components/ErrorBanner';
import EmptyState from '../components/EmptyState';
import SeverityBadge from '../components/SeverityBadge';
import PageHeader from '../components/PageHeader';

export default function Notifications() {
  const [items, setItems] = useState<NotificationItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [filter, setFilter] = useState<'all' | 'unread'>('all');

  const load = () => {
    setLoading(true);
    setError('');
    notificationsApi
      .list()
      .then(setItems)
      .catch((e) => setError(apiErrorMessage(e)))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  const markRead = async (id: string | number) => {
    try {
      await notificationsApi.markRead(id);
      setItems((prev) => prev.map((n) => (n.id === id ? { ...n, is_read: true } : n)));
    } catch (e) {
      setError(apiErrorMessage(e));
    }
  };

  const markAllRead = async () => {
    const unread = items.filter((n) => !n.is_read);
    await Promise.all(unread.map((n) => notificationsApi.markRead(n.id).catch(() => undefined)));
    setItems((prev) => prev.map((n) => ({ ...n, is_read: true })));
  };

  const shown = filter === 'unread' ? items.filter((n) => !n.is_read) : items;
  const unreadCount = items.filter((n) => !n.is_read).length;

  if (loading) return <LoadingSpinner label="Loading notification feeds…" />;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Alert Feeds & Notifications"
        subtitle={
          unreadCount > 0
            ? `${unreadCount} unread alert${unreadCount === 1 ? '' : 's'} requiring SOC review.`
            : 'All caught up. Zero unread security alerts.'
        }
        icon={Bell}
        accent="from-pink-500 to-rose-400"
        actions={
          <div className="flex items-center gap-3">
            <div className="flex rounded-xl border border-slate-700 bg-slate-900/60 p-1">
              {(['all', 'unread'] as const).map((f) => (
                <button
                  key={f}
                  onClick={() => setFilter(f)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-bold capitalize transition ${
                    filter === f ? 'bg-cyan-400/20 text-cyan-300 ring-1 ring-cyan-400/40' : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {f === 'unread' ? `Unread (${unreadCount})` : `All (${items.length})`}
                </button>
              ))}
            </div>
            {unreadCount > 0 && (
              <button onClick={markAllRead} className="btn-sm flex items-center gap-1.5 text-xs">
                <CheckCheck className="h-4 w-4" /> Mark all read
              </button>
            )}
          </div>
        }
      />

      {error && <ErrorBanner message={error} onRetry={load} />}

      {shown.length === 0 ? (
        <EmptyState
          title={filter === 'unread' ? 'No unread security alerts' : 'No notifications yet'}
          description="Critical findings, automated scan completions, and configuration drift alerts will stream here."
        />
      ) : (
        <ul className="space-y-3">
          {shown.map((n) => (
            <li
              key={n.id}
              className={`flex items-start gap-4 rounded-2xl border p-4 transition-all ${
                n.is_read
                  ? 'border-slate-800/80 bg-navy-900/40 opacity-80'
                  : 'border-cyan-400/40 bg-navy-900/90 shadow-lg shadow-cyan-500/5'
              }`}
            >
              <span
                className={`mt-0.5 rounded-xl p-2.5 shrink-0 ${
                  n.is_read ? 'bg-slate-800 text-slate-500' : 'bg-cyan-400/15 text-cyan-400 ring-1 ring-cyan-400/30'
                }`}
              >
                {n.is_read ? <Bell className="h-4 w-4" /> : <ShieldAlert className="h-4 w-4" />}
              </span>

              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <p className="font-semibold text-white text-sm">{n.title}</p>
                  <SeverityBadge severity={((n.severity || n.type || 'medium') as any)} />
                  {!n.is_read && (
                    <span className="rounded-full bg-cyan-400 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-slate-950">
                      New
                    </span>
                  )}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-slate-300">{n.message}</p>
                <div className="mt-2 flex items-center gap-1.5 text-[11px] text-slate-500">
                  <Clock className="h-3 w-3" />
                  <span>{n.created_at ? new Date(n.created_at).toLocaleString() : 'Recent'}</span>
                </div>
              </div>

              {!n.is_read && (
                <button
                  onClick={() => markRead(n.id)}
                  className="shrink-0 rounded-xl border border-slate-700 bg-slate-800/60 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-800 transition"
                >
                  Mark read
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
