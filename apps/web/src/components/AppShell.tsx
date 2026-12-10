'use client';

import React, { useEffect, useState } from 'react';
import type { AuthPrincipal } from '../lib/types';

export type NavSection =
  'overview' | 'playground' | 'traces' | 'virtual-keys' | 'provider-keys' | 'org-settings';

interface NavItem {
  id: NavSection;
  label: string;
  adminOnly?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'playground', label: 'Playground' },
  { id: 'traces', label: 'Request Traces' },
  { id: 'virtual-keys', label: 'Virtual Keys', adminOnly: true },
  { id: 'provider-keys', label: 'Provider Keys', adminOnly: true },
  { id: 'org-settings', label: 'Org Settings', adminOnly: true },
];

export interface AppShellProps {
  principal: AuthPrincipal;
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  onLogout: () => Promise<void>;
  children: React.ReactNode;
}

export function AppShell({
  principal,
  activeSection,
  onSelectSection,
  onLogout,
  children,
}: AppShellProps) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);

  const visibleNavItems = NAV_ITEMS.filter((item) => !item.adminOnly || principal.role === 'admin');

  useEffect(() => {
    if (!mobileNavOpen) return;
    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        setMobileNavOpen(false);
      }
    }
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [mobileNavOpen]);

  async function handleLogoutClick() {
    setLoggingOut(true);
    try {
      await onLogout();
    } finally {
      setLoggingOut(false);
    }
  }

  return (
    <div className="shell">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <aside
        id="sidebar-nav"
        className={`sidebar ${mobileNavOpen ? 'sidebar-open' : ''}`}
        aria-label="Primary navigation"
      >
        <div className="sidebar-header">
          <span className="brand-mark" aria-hidden="true">
            SY
          </span>
          <span className="brand-name">Switchyard</span>
        </div>

        <nav className="sidebar-nav">
          <ul className="nav-list" role="list">
            {visibleNavItems.map((item) => {
              const isActive = activeSection === item.id;
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    className={`nav-item ${isActive ? 'nav-item-active' : ''}`}
                    aria-current={isActive ? 'page' : undefined}
                    onClick={() => {
                      onSelectSection(item.id);
                      setMobileNavOpen(false);
                    }}
                  >
                    {item.label}
                  </button>
                </li>
              );
            })}
          </ul>
        </nav>

        <div className="sidebar-footer">
          <div className="org-chip">
            <span className="org-chip-label">Organization</span>
            <span className="org-chip-value" title={principal.orgId}>
              {principal.orgName ?? principal.orgId}
            </span>
          </div>
        </div>
      </aside>

      {mobileNavOpen ? (
        <div
          className="sidebar-backdrop"
          aria-hidden="true"
          onClick={() => setMobileNavOpen(false)}
        />
      ) : null}

      <div className="shell-main">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="btn btn-ghost mobile-menu-btn"
              aria-label="Toggle navigation menu"
              aria-expanded={mobileNavOpen}
              aria-controls="sidebar-nav"
              onClick={() => setMobileNavOpen((prev) => !prev)}
            >
              Menu
            </button>
            <div className="topbar-org">
              <span className="topbar-org-name">{principal.orgName ?? principal.orgId}</span>
              <span className="role-badge">{principal.role}</span>
            </div>
          </div>

          <div className="topbar-right">
            <span className="account-email">{principal.email}</span>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={handleLogoutClick}
              disabled={loggingOut}
            >
              {loggingOut ? 'Signing out…' : 'Sign out'}
            </button>
          </div>
        </header>

        <main id="main-content" className="content-area" tabIndex={-1}>
          {children}
        </main>
      </div>
    </div>
  );
}
