import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { authApi, apiErrorMessage } from '../services/api';
import type { User } from '../types';

export const DEMO_EMAIL = 'demo@cypherion.local';
export const DEMO_PASSWORD = 'Demo@1234';

interface AuthContextValue {
  user: User | null;
  token: string | null;
  loading: boolean;
  login: (username: string, password: string) => Promise<void>;
  loginDemo: () => Promise<void>;
  register: (email: string, password: string, fullName: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(() => localStorage.getItem('cypherion_access_token'));
  const [loading, setLoading] = useState(true);

  const logout = useCallback(() => {
    localStorage.removeItem('cypherion_access_token');
    localStorage.removeItem('cypherion_refresh_token');
    setToken(null);
    setUser(null);
  }, []);

  useEffect(() => {
    if (!token) {
      setLoading(false);
      return;
    }
    authApi
      .me()
      .then((u) => setUser(u))
      .catch(() => logout())
      .finally(() => setLoading(false));
  }, [token, logout]);

  const storeTokens = (access: string, refresh: string) => {
    localStorage.setItem('cypherion_access_token', access);
    localStorage.setItem('cypherion_refresh_token', refresh);
    setToken(access);
  };

  const login = useCallback(async (username: string, password: string) => {
    const data = await authApi.login(username, password);
    storeTokens(data.access_token, data.refresh_token);
    try {
      setUser(await authApi.me());
    } catch {
      setUser(null);
    }
  }, []);

  const loginDemo = useCallback(async () => {
    await login(DEMO_EMAIL, DEMO_PASSWORD);
  }, [login]);

  const register = useCallback(async (email: string, password: string, fullName: string) => {
    const data = await authApi.register(email, password, fullName);
    storeTokens(data.access_token, data.refresh_token);
    try {
      setUser(await authApi.me());
    } catch {
      setUser(null);
    }
  }, []);

  const value = useMemo(
    () => ({ user, token, loading, login, loginDemo, register, logout }),
    [user, token, loading, login, loginDemo, register, logout],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}

export { apiErrorMessage };
