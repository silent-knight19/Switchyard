'use client';

import React, { useState } from 'react';
import { ApiClientError } from '../lib/types';
import { Brand } from './AppShell';
import { useAuth } from './AuthProvider';

export function LoginForm({ expiredMessage }: { expiredMessage?: string | null }) {
  const { login } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !password) {
      setError('Email and password are required.');
      return;
    }

    setSubmitting(true);
    try {
      await login(trimmedEmail, password);
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.code === 'RATE_LIMITED') {
          setError('Too many sign-in attempts. Please wait a moment before trying again.');
        } else {
          setError(err.message);
        }
      } else {
        setError('Sign-in failed. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="auth-page">
      <aside className="auth-intro">
        <Brand />
        <div className="auth-editorial">
          <h2>
            The inference
            <br />
            control plane.
          </h2>
          <p>Route model requests, control spend, and see where every attempt went.</p>
        </div>
        <ol className="routing-diagram" aria-label="Request path">
          <li>Your application</li>
          <li>Switchyard</li>
          <li>Model provider</li>
        </ol>
      </aside>
      <main className="auth-card" aria-labelledby="login-heading">
        <div className="auth-mobile-brand">
          <Brand />
        </div>
        <h1 id="login-heading" className="auth-title">
          Sign in
        </h1>
        <p className="auth-subtitle">Use your workspace email and password.</p>

        {expiredMessage ? (
          <div className="alert alert-warning" role="status">
            {expiredMessage}
          </div>
        ) : null}

        {error ? (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        ) : null}

        <form onSubmit={handleSubmit} className="auth-form" noValidate>
          <div className="field">
            <label htmlFor="login-email" className="field-label">
              Email address
            </label>
            <input
              id="login-email"
              name="email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              disabled={submitting}
              className="field-input"
              placeholder="operator@company.com"
            />
          </div>

          <div className="field">
            <label htmlFor="login-password" className="field-label">
              Password
            </label>
            <input
              id="login-password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={submitting}
              className="field-input"
              placeholder="••••••••••••"
            />
          </div>

          <button type="submit" disabled={submitting} className="btn btn-primary btn-full">
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>
        </form>

        <p className="auth-footnote">Need access? Contact your workspace administrator.</p>
      </main>
    </div>
  );
}
