'use client';

import React, { useEffect, useState } from 'react';
import { AppShell, Brand, getSection } from './AppShell';
import { AuthProvider, useAuth } from './AuthProvider';
import { DashboardOverview } from './DashboardOverview';
import { LoginForm } from './LoginForm';
import { OrgSettingsPanel } from './OrgSettingsPanel';
import { PlaygroundPanel } from './PlaygroundPanel';
import { ProviderKeysPanel } from './ProviderKeysPanel';
import { TracesExplorerPanel } from './TracesExplorerPanel';
import { WorkspaceSetup } from './WorkspaceSetup';
import { VirtualKeysPanel } from './VirtualKeysPanel';

function ControlPlaneContent() {
  const { status, principal, errorMessage, logout, retryBootstrap } = useAuth();
  const [hash, setHash] = useState('');
  useEffect(() => {
    const read = () => {
      if (window.location.hash !== '#main-content') setHash(window.location.hash);
    };
    read();
    window.addEventListener('hashchange', read);
    return () => window.removeEventListener('hashchange', read);
  }, []);

  if (status === 'loading') {
    return (
      <div
        className="bootstrap-screen"
        role="status"
        aria-busy="true"
        aria-label="Restoring session"
      >
        <Brand />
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

  const activeSection = getSection(hash, principal.role);

  return (
    <AppShell principal={principal} activeSection={activeSection} onLogout={logout}>
      {activeSection === 'overview' ? (
        <DashboardOverview />
      ) : activeSection === 'setup' ? (
        <WorkspaceSetup admin={principal.role === 'admin'} />
      ) : activeSection === 'playground' ? (
        <PlaygroundPanel />
      ) : activeSection === 'traces' ? (
        <TracesExplorerPanel requestId={new URLSearchParams(hash.split('?')[1]).get('request')} />
      ) : activeSection === 'virtual-keys' ? (
        <VirtualKeysPanel />
      ) : activeSection === 'provider-keys' ? (
        <ProviderKeysPanel />
      ) : (
        <OrgSettingsPanel />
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
