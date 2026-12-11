'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { getOrgSettings, listOrgUsers, updateOrgBudget, updateUserRole } from '../lib/api-client';
import { formatMicrodollars } from '../lib/format';
import { ApiClientError, type OrgSettings, type OrgUserItem, type UserRole } from '../lib/types';
import { PageHeading, Status } from './WorkspaceUi';
import { useAuth } from './AuthProvider';

export function usdToMicrodollarsString(usdInput: string): string | null {
  const trimmed = usdInput.trim();
  if (!/^\d+(\.\d{1,6})?$/.test(trimmed)) {
    return null;
  }
  const [wholePart, fracPart = ''] = trimmed.split('.');
  const whole = BigInt(wholePart ?? '0') * 1_000_000n;
  const frac = BigInt(fracPart.padEnd(6, '0'));
  return (whole + frac).toString();
}

export function OrgSettingsPanel() {
  const { principal, markSessionExpired, retryBootstrap } = useAuth();
  const [settings, setSettings] = useState<OrgSettings | null>(null);
  const [users, setUsers] = useState<OrgUserItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [budgetUsd, setBudgetUsd] = useState('');
  const [savingBudget, setSavingBudget] = useState(false);
  const [updatingUserId, setUpdatingUserId] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [orgData, userList] = await Promise.all([getOrgSettings(), listOrgUsers()]);
      setSettings(orgData);
      setUsers(userList);
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to load organization settings.');
    } finally {
      setLoading(false);
    }
  }, [markSessionExpired]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const adminCount = users.filter((u) => u.role === 'admin').length;

  async function handleBudgetSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    const microdollars = usdToMicrodollarsString(budgetUsd);
    if (microdollars === null) {
      setError('Enter a valid non-negative USD amount (up to 6 decimal places).');
      return;
    }
    setSavingBudget(true);
    try {
      const updated = await updateOrgBudget(microdollars);
      setSettings(updated);
      setBudgetUsd('');
      setNotice('Monthly budget updated.');
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to update monthly budget.');
    } finally {
      setSavingBudget(false);
    }
  }

  async function handleRoleChange(user: OrgUserItem, nextRole: UserRole) {
    setError(null);
    setNotice(null);

    if (user.role === 'admin' && nextRole === 'member' && adminCount <= 1) {
      setError('Cannot demote the last remaining organization admin.');
      return;
    }

    setUpdatingUserId(user.id);
    try {
      await updateUserRole(user.id, nextRole);
      if (principal && user.id === principal.userId) {
        await retryBootstrap();
        return;
      }
      setNotice(
        `Updated ${user.email} to ${nextRole}. Existing sessions for this user have been invalidated.`,
      );
      await loadData();
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to update user role.');
    } finally {
      setUpdatingUserId(null);
    }
  }

  return (
    <section aria-label="Workspace settings">
      <PageHeading
        title="Workspace settings"
        description="Set a monthly spending limit and manage member access."
      />
      {error ? (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      ) : null}

      {notice ? (
        <div className="alert alert-success" role="status">
          {notice}
        </div>
      ) : null}

      <div className="settings-layout" style={{ marginBottom: '1rem' }}>
        <article className="card panel">
          <div className="panel-header">
            <h2 className="panel-title">Monthly budget</h2>
          </div>
          {settings ? (
            <p className="budget-value">{formatMicrodollars(settings.monthlyBudgetMicrodollars)}</p>
          ) : null}
          <form onSubmit={handleBudgetSubmit} className="auth-form">
            <div className="field">
              <label htmlFor="org-budget-usd" className="field-label">
                New monthly budget (USD)
              </label>
              <input
                id="org-budget-usd"
                className="field-input"
                inputMode="decimal"
                value={budgetUsd}
                onChange={(e) => setBudgetUsd(e.target.value)}
                placeholder="500.00"
                required
              />
            </div>
            <div>
              <button type="submit" className="btn btn-primary" disabled={savingBudget}>
                {savingBudget ? 'Updating…' : 'Update budget'}
              </button>
            </div>
          </form>
        </article>

        <article className="card panel">
          <div className="panel-header">
            <h2 className="panel-title">Workspace details</h2>
          </div>
          {settings ? (
            <dl className="metric-list">
              <div className="metric-row">
                <dt>Name</dt>
                <dd>{settings.name}</dd>
              </div>
              <div className="metric-row">
                <dt>Organization ID</dt>
                <dd className="mono">{settings.id}</dd>
              </div>
              <div className="metric-row">
                <dt>Administrators</dt>
                <dd>{adminCount}</dd>
              </div>
            </dl>
          ) : (
            <p className="empty-inline">Loading organization details…</p>
          )}
        </article>
      </div>

      <article className="card panel">
        <div className="panel-header">
          <h2 className="panel-title">Members</h2>
          <span className="panel-meta">{users.length} members</span>
        </div>
        {loading ? (
          <p className="empty-inline">Loading organization members…</p>
        ) : users.length === 0 ? (
          <p className="empty-inline">No users found.</p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Email</th>
                  <th scope="col">Role</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((user) => {
                  const isLastAdmin = user.role === 'admin' && adminCount <= 1;
                  const nextRole: UserRole = user.role === 'admin' ? 'member' : 'admin';
                  return (
                    <tr key={user.id}>
                      <td>{user.email}</td>
                      <td>
                        <Status value={user.role} />
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm btn-secondary"
                          disabled={updatingUserId === user.id || isLastAdmin}
                          title={
                            isLastAdmin
                              ? 'At least one admin is required'
                              : `Change role to ${nextRole}`
                          }
                          onClick={() => void handleRoleChange(user, nextRole)}
                        >
                          {updatingUserId === user.id
                            ? 'Updating…'
                            : user.role === 'admin'
                              ? 'Demote to Member'
                              : 'Promote to Admin'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </article>
    </section>
  );
}
