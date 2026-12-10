'use client';

import React, { useState } from 'react';
import { ApiClientError } from '../lib/types';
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
      <main className="auth-card" aria-labelledby="login-heading">
        <div className="auth-brand">
          <span className="brand-mark" aria-hidden="true">
            SY
          </span>
          <div>
            <h1 id="login-heading" className="auth-title">
              Switchyard Control Plane
            </h1>
            <p className="auth-subtitle">Sign in to your organization workspace</p>
          </div>
        </div>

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

        <p className="auth-footnote">
          Sessions use HttpOnly same-origin cookies. Credentials are never stored in browser
          storage.
        </p>
      </main>
    </div>
  );
}
