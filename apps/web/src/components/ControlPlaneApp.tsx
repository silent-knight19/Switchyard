'use client';

import React, { useState } from 'react';
import { AppShell, type NavSection } from './AppShell';
import { AuthProvider, useAuth } from './AuthProvider';
import { DashboardOverview } from './DashboardOverview';
import { LoginForm } from './LoginForm';

function ControlPlaneContent() {
  const { status, principal, errorMessage, logout, retryBootstrap } = useAuth();
  const [activeSection, setActiveSection] = useState<NavSection>('overview');

  if (status === 'loading') {
    return (
      <div
        className="bootstrap-screen"
        role="status"
        aria-busy="true"
        aria-label="Restoring session"
      >
        <div className="skeleton skeleton-logo" />
        <p className="bootstrap-text">Verifying session…</p>
      </div>
    );
  }

  if (status === 'error') {
    return (
      <div className="auth-page">
        <main className="auth-card" role="alert">
          <h1 className="auth-title">Connection Error</h1>
          <p className="state-description">
            {errorMessage ?? 'Unable to reach the Switchyard control plane.'}
          </p>
          <button
            type="button"
            className="btn btn-primary btn-full"
            onClick={() => void retryBootstrap()}
          >
            Retry
          </button>
        </main>
      </div>
    );
  }

  if (status === 'unauthenticated' || status === 'expired' || !principal) {
    return <LoginForm expiredMessage={status === 'expired' ? errorMessage : null} />;
  }

  return (
    <AppShell
      principal={principal}
      activeSection={activeSection}
      onSelectSection={setActiveSection}
      onLogout={logout}
    >
      {activeSection === 'overview' ? (
        <DashboardOverview />
      ) : (
        <section className="state-card">
          <h1 className="page-title">
            {activeSection === 'traces'
              ? 'Request Traces'
              : activeSection === 'virtual-keys'
                ? 'Virtual Keys'
                : 'Provider Keys'}
          </h1>
          <p className="state-description">
            This section is scheduled for the next control-plane subphase. Use Overview to inspect
            canonical usage, budget, latency, and provider distribution.
          </p>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setActiveSection('overview')}
          >
            Back to Overview
          </button>
        </section>
      )}
    </AppShell>
  );
}

export function ControlPlaneApp() {
  return (
    <AuthProvider>
      <ControlPlaneContent />
    </AuthProvider>
  );
}
