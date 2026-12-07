import { useState, type FormEvent } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { Shield, Database, Loader2 } from 'lucide-react';
import { useAuth, DEMO_EMAIL, DEMO_PASSWORD } from '../contexts/AuthContext';
import { demoApi, apiErrorMessage } from '../services/api';

export default function Login() {
  const { login, loginDemo } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [isRegister, setIsRegister] = useState(false);
  const [fullName, setFullName] = useState('');
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');
  const [busy, setBusy] = useState(false);
  const [seeding, setSeeding] = useState(false);
  const { register } = useAuth();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      if (isRegister) await register(username, password, fullName || username);
      else await login(username, password);
      navigate('/', { replace: true });
    } catch (err) {
      setError(apiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const demoLogin = async () => {
    setError('');
    setBusy(true);
    try {
      await loginDemo();
      navigate('/', { replace: true });
    } catch (err) {
      setError(apiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const seedDemo = async () => {
    setError('');
    setInfo('');
    setSeeding(true);
    try {
      await demoApi.seed();
      setInfo('Demo data seeded. You can now log in with the demo account.');
    } catch (err) {
      setError(`Seeding failed: ${apiErrorMessage(err)} (if the backend needs auth, log in with the demo account first, then seed from Settings).`);
    } finally {
      setSeeding(false);
    }
  };

  const inputCls = 'input';

  return (
    <div className="app-backdrop relative flex min-h-screen items-center justify-center overflow-hidden px-4 py-10">
      <div className="pointer-events-none absolute -top-32 left-1/2 h-72 w-72 -translate-x-1/2 rounded-full bg-cyan-400/15 blur-3xl" />
      <div className="pointer-events-none absolute -bottom-24 -left-16 h-64 w-64 rounded-full bg-violet-500/15 blur-3xl" />
      <div className="relative w-full max-w-md animate-fade-up">
        <div className="mb-8 flex flex-col items-center text-center">
          <span className="rounded-2xl bg-gradient-to-br from-cyan-400 to-violet-500 p-3 text-white shadow-lg shadow-cyan-500/30 ring-1 ring-white/20 animate-float-slow">
            <Shield className="h-8 w-8" />
          </span>
          <h1 className="mt-4 font-display text-3xl font-bold tracking-tight text-white">
            CYPHER<span className="bg-gradient-to-r from-cyan-300 to-violet-400 bg-clip-text text-transparent">ION</span>
          </h1>
          <p className="mt-1 text-sm text-slate-400">Intelligent Cloud Security Posture Management for AWS</p>
        </div>

        <div className="card p-6 shadow-2xl shadow-black/40">
          <h2 className="font-display text-lg font-semibold text-white">{isRegister ? 'Create an account' : 'Sign in'}</h2>
          <p className="mt-0.5 text-sm text-slate-400">
            {isRegister ? 'Register to start scanning your AWS posture.' : 'Access your security posture dashboard.'}
          </p>

          {error && (
            <div className="mt-4 notice-error" role="alert">
              {error}
            </div>
          )}
          {info && (
            <div className="mt-4 notice-success" role="status">
              {info}
            </div>
          )}

          <form onSubmit={submit} className="mt-5 space-y-4">
            {isRegister && (
              <div>
                <label className="mb-1 block text-sm font-medium text-slate-300" htmlFor="fullName">Full name</label>
                <input id="fullName" value={fullName} onChange={(e) => setFullName(e.target.value)} className={inputCls} placeholder="Varad Payghan" autoComplete="name" />
              </div>
            )}
            <div>
              <label className="mb-1 block text-sm font-medium text-slate-300" htmlFor="username">Email / username</label>
              <input
                id="username" type="text" value={username} onChange={(e) => setUsername(e.target.value)}
                className={inputCls} placeholder="demo@cypherion.local" autoComplete="username" required
              />
            </div>
            <div>
              <label className="mb-1 block text-sm font-medium text-slate-300" htmlFor="password">Password</label>
              <input
                id="password" type="password" value={password} onChange={(e) => setPassword(e.target.value)}
                className={inputCls} placeholder="••••••••" autoComplete={isRegister ? 'new-password' : 'current-password'} required
              />
            </div>
            <button
              type="submit" disabled={busy}
              className="btn-primary w-full"
            >
              {busy && <Loader2 className="h-4 w-4 animate-spin" />}
              {isRegister ? 'Create account' : 'Sign in'}
            </button>
          </form>

          <div className="my-5 flex items-center gap-3 text-xs text-slate-500">
            <span className="h-px flex-1 bg-slate-800" /> or <span className="h-px flex-1 bg-slate-800" />
          </div>

          <button
            onClick={() => { setUsername(DEMO_EMAIL); setPassword(DEMO_PASSWORD); }}
            className="w-full rounded-lg border border-violet-500/40 bg-violet-500/10 px-4 py-2.5 text-sm font-semibold text-violet-200 hover:bg-violet-500/20"
          >
            Fill demo credentials
          </button>
          <button
            onClick={demoLogin} disabled={busy}
            className="btn-violet mt-2 w-full"
          >
            Login with demo account
          </button>
          <button
            onClick={seedDemo} disabled={seeding}
            className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700 px-4 py-2.5 text-sm font-semibold text-slate-200 hover:bg-slate-800 disabled:opacity-60"
          >
            {seeding ? <Loader2 className="h-4 w-4 animate-spin" /> : <Database className="h-4 w-4" />}
            Seed demo data
          </button>
          <p className="mt-2 text-center text-xs text-slate-500">Demo account: {DEMO_EMAIL} / {DEMO_PASSWORD}</p>

          <button
            onClick={() => { setIsRegister(!isRegister); setError(''); }}
            className="mt-4 w-full text-center text-sm text-cyan-300 hover:underline"
          >
            {isRegister ? 'Already have an account? Sign in' : "Don't have an account? Register"}
          </button>
        </div>
        <p className="mt-4 text-center text-xs text-slate-600">
          <Link to="/login" className="hover:text-slate-400">Cypherion</Link> · CIS · NIST · ISO 27001
        </p>
      </div>
    </div>
  );
}
