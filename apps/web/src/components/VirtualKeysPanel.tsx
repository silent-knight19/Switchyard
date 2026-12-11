'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  createVirtualKey,
  listVirtualKeys,
  revokeVirtualKey,
  updateVirtualKeyPolicy,
} from '../lib/api-client';
import { ApiClientError, type PrivacyPolicyMode, type VirtualKeyItem } from '../lib/types';
import { useAuth } from './AuthProvider';

export function VirtualKeysPanel() {
  const { markSessionExpired } = useAuth();
  const [keys, setKeys] = useState<VirtualKeyItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Create form state
  const [label, setLabel] = useState('');
  const [modelsInput, setModelsInput] = useState('');
  const [rpmInput, setRpmInput] = useState('');
  const [tpmInput, setTpmInput] = useState('');
  const [streamsInput, setStreamsInput] = useState('');
  const [privacyPolicy, setPrivacyPolicy] = useState<PrivacyPolicyMode>('none');
  const [exactCacheEnabled, setExactCacheEnabled] = useState(false);
  const [semanticCacheEnabled, setSemanticCacheEnabled] = useState(false);
  const [creating, setCreating] = useState(false);

  // One-time plaintext key display (ephemeral in React state only)
  const [createdPlaintext, setCreatedPlaintext] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  // Destructive confirmation state
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  // Policy edit state
  const [editingKey, setEditingKey] = useState<VirtualKeyItem | null>(null);
  const [editModels, setEditModels] = useState('');
  const [editRpm, setEditRpm] = useState('');
  const [editTpm, setEditTpm] = useState('');
  const [editStreams, setEditStreams] = useState('');
  const [editPrivacy, setEditPrivacy] = useState<PrivacyPolicyMode>('none');
  const [editExactCache, setEditExactCache] = useState(false);
  const [editSemanticCache, setEditSemanticCache] = useState(false);
  const [savingPolicy, setSavingPolicy] = useState(false);

  const loadKeys = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await listVirtualKeys();
      setKeys(items);
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to load virtual keys.');
    } finally {
      setLoading(false);
    }
  }, [markSessionExpired]);

  useEffect(() => {
    void loadKeys();
    return () => {
      setCreatedPlaintext(null);
    };
  }, [loadKeys]);

  function parseOptionalInt(val: string): number | null {
    const trimmed = val.trim();
    if (!trimmed) return null;
    const parsed = Number.parseInt(trimmed, 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!label.trim()) {
      setError('Key label is required.');
      return;
    }
    setCreating(true);
    setError(null);
    try {
      const modelAllowlist = modelsInput
        .split(',')
        .map((m) => m.trim())
        .filter(Boolean);
      const res = await createVirtualKey({
        label: label.trim(),
        modelAllowlist,
        rpmLimit: parseOptionalInt(rpmInput),
        tpmLimit: parseOptionalInt(tpmInput),
        maxConcurrentStreams: parseOptionalInt(streamsInput),
        privacyPolicy,
        exactCacheEnabled,
        semanticCacheEnabled: privacyPolicy === 'zero_retention' ? false : semanticCacheEnabled,
      });
      setCreatedPlaintext(res.plaintextKey);
      setCopied(false);
      setLabel('');
      setModelsInput('');
      setRpmInput('');
      setTpmInput('');
      setStreamsInput('');
      setPrivacyPolicy('none');
      setExactCacheEnabled(false);
      setSemanticCacheEnabled(false);
      await loadKeys();
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to create virtual key.');
    } finally {
      setCreating(false);
    }
  }

  async function handleCopyPlaintext() {
    if (!createdPlaintext) return;
    try {
      await navigator.clipboard.writeText(createdPlaintext);
      setCopied(true);
    } catch {
      setError('Clipboard copy failed. Please copy the key manually before dismissing.');
    }
  }

  async function handleRevoke(id: string) {
    setRevokingId(id);
    setError(null);
    try {
      await revokeVirtualKey(id);
      setConfirmRevokeId(null);
      await loadKeys();
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to revoke virtual key.');
    } finally {
      setRevokingId(null);
    }
  }

  function startEditPolicy(item: VirtualKeyItem) {
    setEditingKey(item);
    setEditModels(item.policy.modelAllowlist.join(', '));
    setEditRpm(item.policy.rpmLimit ? String(item.policy.rpmLimit) : '');
    setEditTpm(item.policy.tpmLimit ? String(item.policy.tpmLimit) : '');
    setEditStreams(
      item.policy.maxConcurrentStreams ? String(item.policy.maxConcurrentStreams) : '',
    );
    setEditPrivacy(item.policy.privacyPolicy);
    setEditExactCache(Boolean(item.policy.exactCacheEnabled));
    setEditSemanticCache(Boolean(item.policy.semanticCacheEnabled));
  }

  async function handleSavePolicy(e: React.FormEvent) {
    e.preventDefault();
    if (!editingKey) return;
    setSavingPolicy(true);
    setError(null);
    try {
      await updateVirtualKeyPolicy(editingKey.id, {
        modelAllowlist: editModels
          .split(',')
          .map((m) => m.trim())
          .filter(Boolean),
        rpmLimit: parseOptionalInt(editRpm),
        tpmLimit: parseOptionalInt(editTpm),
        maxConcurrentStreams: parseOptionalInt(editStreams),
        privacyPolicy: editPrivacy,
        exactCacheEnabled: editExactCache,
        semanticCacheEnabled: editPrivacy === 'zero_retention' ? false : editSemanticCache,
      });
      setEditingKey(null);
      await loadKeys();
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to update key policy.');
    } finally {
      setSavingPolicy(false);
    }
  }

  return (
    <section aria-labelledby="vkeys-heading">
      <div className="page-header">
        <div>
          <h1 id="vkeys-heading" className="page-title">
            Virtual Keys
          </h1>
          <p className="page-subtitle">
            Issue scoped gateway keys with rate limits, model allowlists, and privacy policies
          </p>
        </div>
      </div>

      {error ? (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      ) : null}

      {createdPlaintext ? (
        <div className="card alert-warning" role="status" style={{ marginBottom: '1rem' }}>
          <div className="panel-header">
            <h2 className="panel-title">Save your new virtual key</h2>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={() => {
                setCreatedPlaintext(null);
                setCopied(false);
              }}
            >
              Dismiss
            </button>
          </div>
          <p className="page-subtitle" style={{ marginBottom: '0.75rem' }}>
            This plaintext key is shown once and cannot be retrieved again.
          </p>
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
            <code className="mono" style={{ wordBreak: 'break-all' }}>
              {createdPlaintext}
            </code>
            <button
              type="button"
              className="btn btn-sm btn-secondary"
              onClick={() => void handleCopyPlaintext()}
            >
              {copied ? 'Copied' : 'Copy key'}
            </button>
          </div>
        </div>
      ) : null}

      <div className="panel-grid" style={{ marginBottom: '1rem' }}>
        <article className="card panel panel-wide">
          <div className="panel-header">
            <h2 className="panel-title">Create Virtual Key</h2>
          </div>
          <form onSubmit={handleCreate} className="auth-form">
            <div className="kpi-grid" style={{ marginBottom: 0 }}>
              <div className="field">
                <label htmlFor="vk-label" className="field-label">
                  Label
                </label>
                <input
                  id="vk-label"
                  className="field-input"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder="production-backend"
                  required
                />
              </div>
              <div className="field">
                <label htmlFor="vk-models" className="field-label">
                  Model Allowlist (comma-separated)
                </label>
                <input
                  id="vk-models"
                  className="field-input"
                  value={modelsInput}
                  onChange={(e) => setModelsInput(e.target.value)}
                  placeholder="gpt-4o, claude-3-5-sonnet"
                />
              </div>
              <div className="field">
                <label htmlFor="vk-rpm" className="field-label">
                  RPM Limit
                </label>
                <input
                  id="vk-rpm"
                  type="number"
                  min={1}
                  className="field-input"
                  value={rpmInput}
                  onChange={(e) => setRpmInput(e.target.value)}
                  placeholder="60"
                />
              </div>
              <div className="field">
                <label htmlFor="vk-tpm" className="field-label">
                  TPM Limit
                </label>
                <input
                  id="vk-tpm"
                  type="number"
                  min={1}
                  className="field-input"
                  value={tpmInput}
                  onChange={(e) => setTpmInput(e.target.value)}
                  placeholder="100000"
                />
              </div>
              <div className="field">
                <label htmlFor="vk-streams" className="field-label">
                  Max Concurrent Streams
                </label>
                <input
                  id="vk-streams"
                  type="number"
                  min={1}
                  className="field-input"
                  value={streamsInput}
                  onChange={(e) => setStreamsInput(e.target.value)}
                  placeholder="10"
                />
              </div>
              <div className="field">
                <label htmlFor="vk-privacy" className="field-label">
                  Privacy Policy
                </label>
                <select
                  id="vk-privacy"
                  className="field-input"
                  value={privacyPolicy}
                  onChange={(e) => setPrivacyPolicy(e.target.value as PrivacyPolicyMode)}
                >
                  <option value="none">Standard</option>
                  <option value="redact_pii">Redact PII</option>
                  <option value="zero_retention">Zero Retention</option>
                </select>
              </div>
              <div className="field">
                <span className="field-label">Response Cache (Opt-In)</span>
                <div
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.35rem',
                    marginTop: '0.25rem',
                  }}
                >
                  <label
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      fontSize: '0.875rem',
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={exactCacheEnabled}
                      onChange={(e) => setExactCacheEnabled(e.target.checked)}
                    />
                    Exact Cache (Redis)
                  </label>
                  <label
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      fontSize: '0.875rem',
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={privacyPolicy === 'zero_retention' ? false : semanticCacheEnabled}
                      disabled={privacyPolicy === 'zero_retention'}
                      onChange={(e) => setSemanticCacheEnabled(e.target.checked)}
                    />
                    Semantic Cache (pgvector)
                  </label>
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-muted, #64748b)' }}>
                    Subject to global kill-switch; semantic cache requires store_payloads
                    (unavailable in Zero Retention).
                  </span>
                </div>
              </div>
            </div>
            <div>
              <button type="submit" className="btn btn-primary" disabled={creating}>
                {creating ? 'Creating…' : 'Create Virtual Key'}
              </button>
            </div>
          </form>
        </article>
      </div>

      {editingKey ? (
        <article className="card panel" style={{ marginBottom: '1rem' }}>
          <div className="panel-header">
            <h2 className="panel-title">Edit Policy: {editingKey.label}</h2>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={() => setEditingKey(null)}
            >
              Cancel
            </button>
          </div>
          <form onSubmit={handleSavePolicy} className="auth-form">
            <div className="kpi-grid" style={{ marginBottom: 0 }}>
              <div className="field">
                <label htmlFor="edit-vk-models" className="field-label">
                  Model Allowlist
                </label>
                <input
                  id="edit-vk-models"
                  className="field-input"
                  value={editModels}
                  onChange={(e) => setEditModels(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="edit-vk-rpm" className="field-label">
                  RPM Limit
                </label>
                <input
                  id="edit-vk-rpm"
                  type="number"
                  min={1}
                  className="field-input"
                  value={editRpm}
                  onChange={(e) => setEditRpm(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="edit-vk-tpm" className="field-label">
                  TPM Limit
                </label>
                <input
                  id="edit-vk-tpm"
                  type="number"
                  min={1}
                  className="field-input"
                  value={editTpm}
                  onChange={(e) => setEditTpm(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="edit-vk-streams" className="field-label">
                  Max Concurrent Streams
                </label>
                <input
                  id="edit-vk-streams"
                  type="number"
                  min={1}
                  className="field-input"
                  value={editStreams}
                  onChange={(e) => setEditStreams(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="edit-vk-privacy" className="field-label">
                  Privacy Policy
                </label>
                <select
                  id="edit-vk-privacy"
                  className="field-input"
                  value={editPrivacy}
                  onChange={(e) => setEditPrivacy(e.target.value as PrivacyPolicyMode)}
                >
                  <option value="none">Standard</option>
                  <option value="redact_pii">Redact PII</option>
                  <option value="zero_retention">Zero Retention</option>
                </select>
              </div>
              <div className="field">
                <span className="field-label">Response Cache (Opt-In)</span>
                <div
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.35rem',
                    marginTop: '0.25rem',
                  }}
                >
                  <label
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      fontSize: '0.875rem',
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={editExactCache}
                      onChange={(e) => setEditExactCache(e.target.checked)}
                    />
                    Exact Cache (Redis)
                  </label>
                  <label
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      fontSize: '0.875rem',
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={editPrivacy === 'zero_retention' ? false : editSemanticCache}
                      disabled={editPrivacy === 'zero_retention'}
                      onChange={(e) => setEditSemanticCache(e.target.checked)}
                    />
                    Semantic Cache (pgvector)
                  </label>
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-muted, #64748b)' }}>
                    Subject to global kill-switch; semantic cache requires store_payloads
                    (unavailable in Zero Retention).
                  </span>
                </div>
              </div>
            </div>
            <div>
              <button type="submit" className="btn btn-primary" disabled={savingPolicy}>
                {savingPolicy ? 'Saving…' : 'Save Policy'}
              </button>
            </div>
          </form>
        </article>
      ) : null}

      <article className="card panel">
        <div className="panel-header">
          <h2 className="panel-title">Issued Keys</h2>
          <span className="panel-meta">{keys.length} total</span>
        </div>
        {loading ? (
          <p className="empty-inline">Loading virtual keys…</p>
        ) : keys.length === 0 ? (
          <p className="empty-inline">No virtual keys issued yet.</p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Label</th>
                  <th scope="col">Hint</th>
                  <th scope="col">Status</th>
                  <th scope="col">Limits (RPM / TPM / Streams)</th>
                  <th scope="col">Privacy</th>
                  <th scope="col">Cache</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {keys.map((item) => (
                  <tr key={item.id}>
                    <td>{item.label}</td>
                    <td className="mono">{item.keyHint}</td>
                    <td>{item.status}</td>
                    <td>
                      {item.policy.rpmLimit ?? '∞'} / {item.policy.tpmLimit ?? '∞'} /{' '}
                      {item.policy.maxConcurrentStreams ?? '∞'}
                    </td>
                    <td>{item.policy.privacyPolicy}</td>
                    <td>
                      {[
                        item.policy.exactCacheEnabled ? 'Exact' : null,
                        item.policy.semanticCacheEnabled ? 'Semantic' : null,
                      ]
                        .filter(Boolean)
                        .join(' + ') || 'Off'}
                    </td>
                    <td>
                      {item.status === 'active' ? (
                        <div style={{ display: 'flex', gap: '0.5rem' }}>
                          <button
                            type="button"
                            className="btn btn-sm btn-secondary"
                            onClick={() => startEditPolicy(item)}
                          >
                            Edit Policy
                          </button>
                          {confirmRevokeId === item.id ? (
                            <>
                              <button
                                type="button"
                                className="btn btn-sm btn-primary"
                                disabled={revokingId === item.id}
                                onClick={() => void handleRevoke(item.id)}
                              >
                                {revokingId === item.id ? 'Revoking…' : 'Confirm Revoke'}
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm btn-ghost"
                                onClick={() => setConfirmRevokeId(null)}
                              >
                                Cancel
                              </button>
                            </>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-sm btn-ghost"
                              onClick={() => setConfirmRevokeId(item.id)}
                            >
                              Revoke
                            </button>
                          )}
                        </div>
                      ) : (
                        <span className="panel-meta">Revoked</span>
                      )}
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
