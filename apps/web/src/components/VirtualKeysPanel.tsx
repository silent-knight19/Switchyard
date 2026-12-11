'use client';

import React, { useState } from 'react';
import {
  createVirtualKey,
  listVirtualKeys,
  revokeVirtualKey,
  updateVirtualKeyPolicy,
} from '../lib/api-client';
import { formatNumber } from '../lib/format';
import { ApiClientError, type CreateVirtualKeyResponse, type VirtualKeyItem } from '../lib/types';
import { useAuth } from './AuthProvider';
import { Drawer, PageHeading, Status } from './WorkspaceUi';
import { useKeyPage } from './useKeyPage';

type KeyAction =
  | { kind: 'create' }
  | { kind: 'policy' | 'revoke'; item: VirtualKeyItem }
  | { kind: 'issued'; item: CreateVirtualKeyResponse };

const limits = [
  ['rpmLimit', 'Requests per minute'],
  ['tpmLimit', 'Tokens per minute'],
  ['concurrentStreamLimit', 'Concurrent streams'],
] as const;

export function VirtualKeysPanel() {
  const { markSessionExpired } = useAuth();
  const { items, loading, error, nextCursor, load } = useKeyPage(listVirtualKeys);
  const [action, setAction] = useState<KeyAction | null>(null);
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState('');
  const [notice, setNotice] = useState('');
  const [copied, setCopied] = useState(false);

  function open(next: KeyAction) {
    setFormError('');
    setNotice('');
    setCopied(false);
    setAction(next);
  }

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!action || action.kind === 'issued' || busy) return;
    const fields = new FormData(event.currentTarget);
    setBusy(true);
    setFormError('');
    try {
      if (action.kind === 'create') {
        const created = await createVirtualKey(String(fields.get('name') ?? '').trim());
        open({ kind: 'issued', item: created });
      } else if (action.kind === 'policy') {
        await updateVirtualKeyPolicy(action.item.id, {
          allowedModels: [
            ...new Set(
              String(fields.get('models') ?? '')
                .split(/[,\n]/)
                .map((model) => model.trim())
                .filter(Boolean),
            ),
          ],
          rpmLimit: Number(fields.get('rpmLimit')),
          tpmLimit: Number(fields.get('tpmLimit')),
          concurrentStreamLimit: Number(fields.get('concurrentStreamLimit')),
          exactCacheEnabled: action.item.exactCacheEnabled,
          semanticCacheEnabled: action.item.semanticCacheEnabled,
          piiRedactionEnabled: fields.has('redaction'),
          storePayloads: fields.has('payloads'),
        });
        setAction(null);
        setNotice('Key policy updated.');
      } else {
        await revokeVirtualKey(action.item.id);
        setAction(null);
        setNotice('Virtual key revoked.');
      }
      await load();
    } catch (cause) {
      if (cause instanceof ApiClientError && cause.code === 'UNAUTHORIZED') markSessionExpired();
      else setFormError(cause instanceof Error ? cause.message : 'Unable to save this change.');
    } finally {
      setBusy(false);
    }
  }

  async function copy(rawKey: string) {
    try {
      await navigator.clipboard.writeText(rawKey);
      setCopied(true);
    } catch {
      setFormError('Clipboard access failed. Select and copy the key before closing.');
    }
  }

  return (
    <section>
      <PageHeading
        title="Virtual keys"
        description="Give applications access to specific models and set their traffic limits."
      >
        <button type="button" className="btn btn-primary" onClick={() => open({ kind: 'create' })}>
          Issue virtual key
        </button>
      </PageHeading>
      {notice && (
        <p className="alert alert-success" role="status">
          {notice}
        </p>
      )}
      {error && (
        <div className="alert alert-error" role="alert">
          {error}{' '}
          <button type="button" className="btn btn-ghost" onClick={() => void load()}>
            Retry
          </button>
        </div>
      )}
      <article className="data-section" aria-busy={loading}>
        <div className="panel-header">
          <h2 className="panel-title">Application access</h2>
        </div>
        {items.length ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Application</th>
                  <th scope="col">Status</th>
                  <th scope="col">Models</th>
                  <th scope="col">Requests / min</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <th scope="row">
                      {item.name}
                      <small className="mono cell-note">{item.keyPrefix}</small>
                    </th>
                    <td>
                      <Status value={item.revokedAt ? 'revoked' : 'active'} />
                    </td>
                    <td>
                      {item.allowedModels.length
                        ? formatNumber(item.allowedModels.length)
                        : 'None allowed'}
                    </td>
                    <td className="mono">{formatNumber(item.rpmLimit)}</td>
                    <td>
                      {!item.revokedAt && (
                        <div className="toolbar">
                          <button
                            type="button"
                            className="btn btn-sm btn-secondary"
                            onClick={() => open({ kind: 'policy', item })}
                          >
                            Edit policy
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-ghost"
                            onClick={() => open({ kind: 'revoke', item })}
                          >
                            Revoke
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="empty-inline">
            {loading
              ? 'Loading virtual keys…'
              : error
                ? 'Virtual keys could not be loaded.'
                : 'Issue a key when you’re ready to connect an application.'}
          </p>
        )}
        {nextCursor && (
          <button
            type="button"
            className="btn btn-secondary table-next"
            onClick={() => void load(nextCursor)}
            disabled={loading}
          >
            Load more
          </button>
        )}
      </article>

      {action && (
        <Drawer
          key={action.kind}
          title={
            action.kind === 'create'
              ? 'Issue virtual key'
              : action.kind === 'issued'
                ? 'Save your virtual key'
                : action.kind === 'policy'
                  ? 'Edit key policy'
                  : 'Revoke virtual key'
          }
          busy={busy}
          onClose={() => setAction(null)}
        >
          {formError && (
            <p className="alert alert-error" role="alert">
              {formError}
            </p>
          )}
          {action.kind === 'issued' ? (
            <div className="auth-form">
              <p>
                Copy this key now. Switchyard shows it once. Your application can use it after you
                allow a model in its policy.
              </p>
              <code className="issued-key mono">{action.item.rawKey}</code>
              <div className="toolbar">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void copy(action.item.rawKey)}
                >
                  {copied ? 'Copied' : 'Copy key'}
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => {
                    const { rawKey: _secret, ...item } = action.item;
                    open({ kind: 'policy', item });
                    // Keep the plaintext out of the policy editor state.
                    void _secret;
                  }}
                >
                  Continue to policy
                </button>
              </div>
            </div>
          ) : (
            <form className="auth-form" onSubmit={submit}>
              {action.kind === 'create' ? (
                <div className="field">
                  <label className="field-label" htmlFor="key-name">
                    Application name
                  </label>
                  <input
                    id="key-name"
                    name="name"
                    className="field-input"
                    required
                    maxLength={255}
                  />
                </div>
              ) : action.kind === 'policy' ? (
                <>
                  <p>
                    Policy for <strong>{action.item.name}</strong>
                  </p>
                  <div className="field">
                    <label className="field-label" htmlFor="key-models">
                      Allowed model IDs
                    </label>
                    <textarea
                      id="key-models"
                      name="models"
                      className="field-input"
                      rows={3}
                      defaultValue={action.item.allowedModels.join('\n')}
                      aria-describedby="key-help"
                    />
                    <small id="key-help">
                      Enter one model ID per line. An empty list denies all models.
                    </small>
                  </div>
                  <div className="form-grid">
                    {limits.map(([id, label]) => (
                      <div className="field" key={id}>
                        <label htmlFor={id} className="field-label">
                          {label}
                        </label>
                        <input
                          id={id}
                          name={id}
                          type="number"
                          min={1}
                          max={2147483647}
                          required
                          defaultValue={action.item[id]}
                          className="field-input"
                        />
                      </div>
                    ))}
                  </div>
                  <fieldset className="policy-options">
                    <legend>Privacy</legend>
                    <label>
                      <input
                        type="checkbox"
                        name="redaction"
                        defaultChecked={action.item.piiRedactionEnabled}
                      />{' '}
                      Redact supported personal information
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        name="payloads"
                        defaultChecked={action.item.storePayloads}
                      />{' '}
                      Retain protected trace payloads
                    </label>
                  </fieldset>
                </>
              ) : (
                <p>
                  Revoke <strong>{action.item.name}</strong>? New requests using this key will be
                  denied.
                </p>
              )}
              <button
                className={`btn ${action.kind === 'revoke' ? 'btn-danger' : 'btn-primary'}`}
                disabled={busy}
                type="submit"
              >
                {busy
                  ? 'Saving…'
                  : action.kind === 'policy'
                    ? 'Save policy'
                    : action.kind === 'revoke'
                      ? 'Revoke key'
                      : 'Issue key'}
              </button>
            </form>
          )}
        </Drawer>
      )}
    </section>
  );
}
