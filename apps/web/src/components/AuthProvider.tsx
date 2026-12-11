'use client';

import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { fetchSession, loginWithCredentials, logoutSession, setCsrfToken } from '../lib/api-client';
import { ApiClientError, type AuthPrincipal } from '../lib/types';

export type AuthStatus = 'loading' | 'authenticated' | 'unauthenticated' | 'expired' | 'error';

export interface AuthContextValue {
  status: AuthStatus;
  principal: AuthPrincipal | null;
  errorMessage: string | null;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  markSessionExpired: () => void;
  retryBootstrap: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>('loading');
  const [principal, setPrincipal] = useState<AuthPrincipal | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const bootstrap = useCallback(async () => {
    setStatus('loading');
    setErrorMessage(null);
    try {
      const user = await fetchSession();
      setPrincipal(user);
      setStatus('authenticated');
    } catch (err) {
      setPrincipal(null);
      setCsrfToken(null);
      if (err instanceof ApiClientError) {
        if (err.code === 'UNAUTHORIZED') {
          setStatus('unauthenticated');
          return;
        }
        setErrorMessage(err.message);
        setStatus('error');
        return;
      }
      setErrorMessage('Unable to verify session status.');
      setStatus('error');
    }
  }, []);

  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);

  const login = useCallback(async (email: string, password: string) => {
    const user = await loginWithCredentials(email, password);
    setPrincipal(user);
    setErrorMessage(null);
    setStatus('authenticated');
  }, []);

  const logout = useCallback(async () => {
    try {
      await logoutSession();
    } catch (error) {
      if (!(error instanceof ApiClientError) || error.code !== 'UNAUTHORIZED') throw error;
    }
    setPrincipal(null);
    setCsrfToken(null);
    setErrorMessage(null);
    setStatus('unauthenticated');
  }, []);

  const markSessionExpired = useCallback(() => {
    setPrincipal(null);
    setCsrfToken(null);
    setErrorMessage('Your session has expired. Please sign in again.');
    setStatus('expired');
  }, []);

  return (
    <AuthContext.Provider
      value={{
        status,
        principal,
        errorMessage,
        login,
        logout,
        markSessionExpired,
        retryBootstrap: bootstrap,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return ctx;
}
