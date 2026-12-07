import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Outlet, useNavigate } from 'react-router-dom';
import { Bell, LogOut, Menu, Search, User } from 'lucide-react';
import Sidebar, { NAV_ITEMS } from './Sidebar';
import ModeBadge from './ModeBadge';
import { useAuth } from '../contexts/AuthContext';
import { dashboardApi, notificationsApi, apiErrorMessage } from '../services/api';
import type { Mode } from '../types';

function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate();
  const { logout } = useAuth();
  const [query, setQuery] = useState('');
  const [index, setIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const items = useMemo(() => {
    const q = query.trim().toLowerCase();
    const pages = NAV_ITEMS.map((n) => ({ label: n.label, hint: 'Go to page', to: n.to }));
    const actions = [{ label: 'Log out', hint: 'End session', to: '__logout' }];
    const all = [...pages, ...actions];
    return q ? all.filter((i) => i.label.toLowerCase().includes(q)) : all;
  }, [query]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setIndex(0);
      setTimeout(() => inputRef.current?.focus(), 30);
    }
  }, [open ]);

  useEffect(() => setIndex(0), [query]);

  if (!open) return null;

  const run = (to: string) => {
    onClose();
    if (to === '__logout') {
      logout();
      navigate('/login');
    } else {
      navigate(to);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-4 pt-[14vh] backdrop-blur-sm animate-fade-in" onClick={onClose}>
      <div
        className="w-full max-w-lg overflow-hidden rounded-2xl border border-slate-700 bg-navy-900 shadow-2xl shadow-black/60"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-label="Quick navigation"
      >
        <div className="flex items-center gap-3 border-b border-slate-800 px-4 py-3">
          <Search className="h-5 w-5 shrink-0 text-cyan-400" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') { e.preventDefault(); setIndex((i) => Math.min(items.length - 1, i + 1)); }
              else if (e.key === 'ArrowUp') { e.preventDefault(); setIndex((i) => Math.max(0, i - 1)); }
              else if (e.key === 'Enter' && items[index]) { run(items[index].to); }
              else if (e.key === 'Escape') { onClose(); }
            }}
            placeholder="Jump to a page — try “attack” or “risk”…"
            className="w-full bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
          />
          <kbd className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-400">ESC</kbd>
        </div>
        <ul className="max-h-72 overflow-y-auto p-2">
          {items.length === 0 && <li className="px-3 py-4 text-sm text-slate-500">No matching page.</li>}
          {items.map((item, i) => (
            <li key={item.to}>
              <button
                onClick={() => run(item.to)}
                onMouseEnter={() => setIndex(i)}
                className={`flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-left text-sm ${
                  i === index ? 'bg-cyan-400/10 text-cyan-200' : 'text-slate-300'
                }`}
              >
                <span className="font-medium">{item.label}</span>
                <span className="text-xs text-slate-500">{item.hint}</span>
              </button>
            </li>
          ))}
        </ul>
        <p className="border-t border-slate-800 px-4 py-2 text-[11px] text-slate-500">↑ ↓ to move · Enter to open · Ctrl/⌘ K to toggle</p>
      </div>
    </div>
  );
}

export default function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [mode, setMode] = useState<Mode | null>(null);
  const [posture, setPosture] = useState<{ score: number; critical: number; findings: number } | null>(null);
  const [unread, setUnread] = useState(0);
  const [paletteOpen, setPaletteOpen] = useState(false);

  useEffect(() => {
    dashboardApi
      .overview()
      .then((d) => {
        setMode(d.mode);
        setPosture({ score: d.security_score, critical: d.critical_count, findings: d.findings_count });
      })
      .catch(() => setMode('demo'));
    notificationsApi
      .list()
      .then((items) => setUnread(items.filter((n) => !n.is_read).length))
      .catch(() => setUnread(0));
  }, []);

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, []);

  return (
    <div className="app-backdrop flex min-h-screen text-slate-100">
      <Sidebar open={sidebarOpen} onClose={() => setSidebarOpen(false)} posture={posture} />
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex items-center gap-3 border-b border-slate-800/70 bg-navy-950/85 px-4 py-3 backdrop-blur-xl sm:px-6">
          <span className="pointer-events-none absolute inset-x-0 bottom-0 h-px bg-gradient-to-r from-transparent via-cyan-400/50 to-transparent" />
          <button
            onClick={() => setSidebarOpen(true)}
            className="rounded-lg p-2 text-slate-400 hover:bg-slate-800 lg:hidden"
            aria-label="Open menu"
          >
            <Menu className="h-5 w-5" />
          </button>
          <div className="min-w-0 flex-1">
            <ModeBadge mode={mode} />
          </div>
          <button
            onClick={() => setPaletteOpen(true)}
            className="hidden items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-1.5 text-sm text-slate-400 transition hover:border-slate-600 hover:text-slate-200 md:flex"
          >
            <Search className="h-4 w-4" />
            <span>Search…</span>
            <kbd className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">⌘K</kbd>
          </button>
          <button
            onClick={() => navigate('/notifications')}
            className="relative rounded-lg p-2 text-slate-400 transition hover:bg-slate-800 hover:text-slate-100"
            aria-label="Notifications"
          >
            <Bell className="h-5 w-5" />
            {unread > 0 && (
              <span className="absolute -right-0.5 -top-0.5 flex h-5 w-5 items-center justify-center rounded-full bg-red-500 text-[10px] font-bold text-white">
                {unread > 9 ? '9+' : unread}
              </span>
            )}
          </button>
          <div className="hidden items-center gap-2.5 card py-1.5 pl-1.5 pr-3 sm:flex">
            <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-400 to-violet-500 text-xs font-bold text-white">
              {(user?.full_name || user?.email || 'U').trim().charAt(0).toUpperCase()}
            </span>
            <span className="max-w-[180px] truncate text-sm text-slate-200">{user?.full_name || user?.email || 'User'}</span>
            <span className="rounded bg-violet-500/15 px-1.5 py-0.5 text-[11px] font-semibold uppercase text-violet-300">{user?.role || 'user'}</span>
          </div>
          <button
            onClick={() => { logout(); navigate('/login'); }}
            className="flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm font-medium text-slate-400 transition hover:bg-slate-800 hover:text-red-300"
          >
            <LogOut className="h-4 w-4" />
            <span className="hidden sm:inline">Logout</span>
          </button>
        </header>
        <main className="mx-auto w-full max-w-[1680px] flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <Outlet />
        </main>
        <footer className="border-t border-slate-800/70 px-6 py-3 text-center text-xs text-slate-600">
          Cypherion — Intelligent CSPM Platform for AWS · Demo data is synthetic; never enter real production credentials in demo mode.
        </footer>
      </div>
      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </div>
  );
}

export type { ReactNode };
