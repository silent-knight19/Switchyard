'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  createProviderCredential,
  deleteProviderCredential,
  listProviderCredentials,
  updateProviderCredential,
} from '../lib/api-client';
import { ApiClientError, type ProviderCredentialItem, type ProviderId } from '../lib/types';
import { useAuth } from './AuthProvider';

const PROVIDERS: Array<{ id: ProviderId; name: string }> = [
  { id: 'openai', name: 'OpenAI' },
  { id: 'anthropic', name: 'Anthropic' },
  { id: 'google', name: 'Google Gemini' },
  { id: 'azure_openai', name: 'Azure OpenAI' },
];

export function ProviderKeysPanel() {
  const { markSessionExpired } = useAuth();
  const [credentials, setCredentials] = useState<ProviderCredentialItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Create form
  const [provider, setProvider] = useState<ProviderId>('openai');
  const [label, setLabel] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [creating, setCreating] = useState(false);

  // Replace / edit state
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editLabel, setEditLabel] = useState('');
  const [editApiKey, setEditApiKey] = useState('');
  const [saving, setSaving] = useState(false);

  // Confirm delete
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const loadCredentials = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await listProviderCredentials();
      setCredentials(items);
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to load provider credentials.');
    } finally {
      setLoading(false);
    }
  }, [markSessionExpired]);

  useEffect(() => {
    void loadCredentials();
  }, [loadCredentials]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!label.trim() || !apiKey.trim()) {
      setError('Label and API key are required.');
      return;
    }
    setCreating(true);
    setError(null);
    try {
      await createProviderCredential({
        provider,
        label: label.trim(),
        apiKey: apiKey.trim(),
      });
      setLabel('');
      setApiKey('');
      await loadCredentials();
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to store provider credential.');
    } finally {
      setCreating(false);
    }
  }

  async function handleSaveEdit(e: React.FormEvent) {
    e.preventDefault();
    if (!editingId) return;
    setSaving(true);
    setError(null);
    try {
      await updateProviderCredential(editingId, {
        ...(editLabel.trim() ? { label: editLabel.trim() } : {}),
        ...(editApiKey.trim() ? { apiKey: editApiKey.trim() } : {}),
      });
      setEditingId(null);
      setEditLabel('');
      setEditApiKey('');
      await loadCredentials();
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to update credential.');
    } finally {
      setSaving(false);
    }
  }

  async function handleToggleStatus(item: ProviderCredentialItem) {
    setError(null);
    const nextStatus = item.status === 'disabled' ? 'configured' : 'disabled';
    try {
      await updateProviderCredential(item.id, { status: nextStatus });
      await loadCredentials();
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to update credential status.');
    }
  }

  async function handleDelete(id: string) {
    setError(null);
    try {
      await deleteProviderCredential(id);
      setConfirmDeleteId(null);
      await loadCredentials();
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to delete credential.');
    }
  }

  return (
    <section aria-labelledby="pkeys-heading">
      <div className="page-header">
        <div>
          <h1 id="pkeys-heading" className="page-title">
            Provider Credential Vault
          </h1>
          <p className="page-subtitle">
            Encrypted upstream provider credentials for allowlisted HTTPS endpoints
          </p>
        </div>
      </div>

      {error ? (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      ) : null}

      <article className="card panel" style={{ marginBottom: '1rem' }}>
        <div className="panel-header">
          <h2 className="panel-title">Add Provider Credential</h2>
        </div>
        <form onSubmit={handleCreate} className="auth-form">
          <div className="kpi-grid" style={{ marginBottom: 0 }}>
            <div className="field">
              <label htmlFor="pk-provider" className="field-label">
                Provider
              </label>
              <select
                id="pk-provider"
                className="field-input"
                value={provider}
                onChange={(e) => setProvider(e.target.value as ProviderId)}
              >
                {PROVIDERS.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="pk-label" className="field-label">
                Label
              </label>
              <input
                id="pk-label"
                className="field-input"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="primary-openai"
                required
              />
            </div>
            <div className="field">
              <label htmlFor="pk-secret" className="field-label">
                API Key
              </label>
              <input
                id="pk-secret"
                type="password"
                autoComplete="off"
                className="field-input"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="••••••••••••"
                required
              />
            </div>
          </div>
          <div>
            <button type="submit" className="btn btn-primary" disabled={creating}>
              {creating ? 'Encrypting & Saving…' : 'Save Credential'}
            </button>
          </div>
        </form>
      </article>

      {editingId ? (
        <article className="card panel" style={{ marginBottom: '1rem' }}>
          <div className="panel-header">
            <h2 className="panel-title">Replace / Rename Credential</h2>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={() => setEditingId(null)}
            >
              Cancel
            </button>
          </div>
          <form onSubmit={handleSaveEdit} className="auth-form">
            <div className="kpi-grid" style={{ marginBottom: 0 }}>
              <div className="field">
                <label htmlFor="edit-pk-label" className="field-label">
                  Label
                </label>
                <input
                  id="edit-pk-label"
                  className="field-input"
                  value={editLabel}
                  onChange={(e) => setEditLabel(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="edit-pk-secret" className="field-label">
                  New API Key (optional)
                </label>
                <input
                  id="edit-pk-secret"
                  type="password"
                  autoComplete="off"
                  className="field-input"
                  value={editApiKey}
                  onChange={(e) => setEditApiKey(e.target.value)}
                  placeholder="Leave blank to keep existing key"
                />
              </div>
            </div>
            <div>
              <button type="submit" className="btn btn-primary" disabled={saving}>
                {saving ? 'Updating…' : 'Update Credential'}
              </button>
            </div>
          </form>
        </article>
      ) : null}

      <article className="card panel">
        <div className="panel-header">
          <h2 className="panel-title">Configured Credentials</h2>
          <span className="panel-meta">{credentials.length} total</span>
        </div>
        {loading ? (
          <p className="empty-inline">Loading provider credentials…</p>
        ) : credentials.length === 0 ? (
          <p className="empty-inline">No provider credentials configured yet.</p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Provider</th>
                  <th scope="col">Label</th>
                  <th scope="col">Hint</th>
                  <th scope="col">Status</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {credentials.map((item) => (
                  <tr key={item.id}>
                    <td className="mono">{item.provider}</td>
                    <td>{item.label}</td>
                    <td className="mono">{item.maskedHint}</td>
                    <td>
                      <span className="role-badge">{item.status}</span>
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="btn btn-sm btn-secondary"
                          onClick={() => {
                            setEditingId(item.id);
                            setEditLabel(item.label);
                            setEditApiKey('');
                          }}
                        >
                          Edit / Replace
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost"
                          onClick={() => void handleToggleStatus(item)}
                        >
                          {item.status === 'disabled' ? 'Enable' : 'Disable'}
                        </button>
                        {confirmDeleteId === item.id ? (
                          <>
                            <button
                              type="button"
                              className="btn btn-sm btn-primary"
                              onClick={() => void handleDelete(item.id)}
                            >
                              Confirm Delete
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-ghost"
                              onClick={() => setConfirmDeleteId(null)}
                            >
                              Cancel
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-sm btn-ghost"
                            onClick={() => setConfirmDeleteId(item.id)}
                          >
                            Delete
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </article>
    </section>
  );
}
