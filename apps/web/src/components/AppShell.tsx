'use client';

import React, { useEffect, useRef, useState } from 'react';
import { getOrgSettings } from '../lib/api-client';
import type { AuthPrincipal } from '../lib/types';

export const NAV_GROUPS = [
  {
    title: 'Operations',
    items: [
      { id: 'overview', label: 'Overview' },
      { id: 'traces', label: 'Request traces' },
      { id: 'playground', label: 'Playground' },
    ],
  },
  {
    title: 'Workspace',
    items: [
      { id: 'virtual-keys', label: 'Virtual keys', adminOnly: true },
      { id: 'provider-keys', label: 'Provider keys', adminOnly: true },
      { id: 'org-settings', label: 'Settings', adminOnly: true },
      { id: 'setup', label: 'Getting started' },
    ],
  },
] as const;

const sections = NAV_GROUPS.flatMap((group) => [...group.items]);
export type NavSection = (typeof sections)[number]['id'];

export function getSection(hash: string, role: AuthPrincipal['role']): NavSection {
  const section = sections.find((item) => hash.split('?')[0] === `#${item.id}`);
  if (!section || ('adminOnly' in section && role !== 'admin')) return 'overview';
  return section.id;
}

export function Brand() {
  return (
    <div className="wordmark">
      <span className="switch-mark" aria-hidden="true">
        <i />
      </span>
      Switchyard
    </div>
  );
}

export function AppShell({
  principal,
  activeSection,
  onLogout,
  children,
}: {
  principal: AuthPrincipal;
  activeSection: NavSection;
  onLogout: () => Promise<void>;
  children: React.ReactNode;
}) {
  const mobile = useRef<HTMLDialogElement>(null);
  const [loggingOut, setLoggingOut] = useState(false);
  const [logoutError, setLogoutError] = useState(false);
  const current = sections.find((item) => item.id === activeSection);
  const [orgName, setOrgName] = useState(principal.orgName);
  const org = orgName || 'Workspace';
  useEffect(() => {
    let active = true;
    setOrgName(principal.orgName);
    if (!principal.orgName) {
      void getOrgSettings()
        .then(({ name }) => {
          if (active) setOrgName(name);
        })
        .catch(() => {});
    }
    return () => {
      active = false;
    };
  }, [principal.orgId, principal.orgName]);
  const nav = (
    <nav className="sidebar-nav" aria-label="Workspace">
      {NAV_GROUPS.map((group) => (
        <div key={group.title} className="nav-group">
          <h2>{group.title}</h2>
          {group.items
            .filter((item) => !('adminOnly' in item) || principal.role === 'admin')
            .map((item) => (
              <a
                key={item.id}
                href={`#${item.id}`}
                aria-current={item.id === activeSection ? 'page' : undefined}
                onClick={() => mobile.current?.close()}
              >
                {item.label}
              </a>
            ))}
        </div>
      ))}
    </nav>
  );

  return (
    <div className="shell">
      <a
        href="#main-content"
        className="skip-link"
        onClick={(event) => {
          event.preventDefault();
          document.getElementById('main-content')?.focus();
        }}
      >
        Skip to content
      </a>
      <aside className="sidebar">
        <Brand />
        {nav}
        <div className="rail-footer">
          <span className="rail-signal" aria-hidden="true" />
          <span>
            {org}
            <small>{principal.role === 'admin' ? 'Administrator' : 'Member'}</small>
          </span>
        </div>
      </aside>
      <dialog
        ref={mobile}
        className="mobile-nav"
        aria-label="Workspace navigation"
        onClick={(event) => {
          if (event.target === event.currentTarget) mobile.current?.close();
        }}
      >
        <div className="drawer-head">
          <Brand />
          <button type="button" className="btn btn-ghost" onClick={() => mobile.current?.close()}>
            Close
          </button>
        </div>
        {nav}
      </dialog>
      <div className="shell-main">
        <header className="topbar">
          <div className="breadcrumb">
            <button
              type="button"
              className="btn btn-secondary mobile-menu"
              onClick={() => mobile.current?.showModal()}
            >
              Menu
            </button>
            <span className="breadcrumb-org" title={org}>
              {org}
            </span>
            <span aria-hidden="true">/</span>
            <strong>{current?.label}</strong>
          </div>
          <button
            type="button"
            className="btn btn-ghost"
            disabled={loggingOut}
            onClick={async () => {
              setLoggingOut(true);
              setLogoutError(false);
              try {
                await onLogout();
              } catch {
                setLogoutError(true);
              } finally {
                setLoggingOut(false);
              }
            }}
          >
            {loggingOut ? 'Signing out…' : 'Sign out'}
          </button>
        </header>
        <main id="main-content" className="content-area" tabIndex={-1}>
          {logoutError && (
            <p className="alert alert-error" role="alert">
              Could not sign out. Try again.
            </p>
          )}
          <div className="workspace-view" key={activeSection}>
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
