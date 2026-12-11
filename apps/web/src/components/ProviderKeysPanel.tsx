'use client';

import React, { useState } from 'react';
import {
  createProviderCredential,
  deleteProviderCredential,
  listProviderCredentials,
  updateProviderCredential,
} from '../lib/api-client';
import { ApiClientError, type ProviderCredentialItem } from '../lib/types';
import { useAuth } from './AuthProvider';
import { Drawer, PageHeading, Status } from './WorkspaceUi';
import { useKeyPage } from './useKeyPage';

type ProviderAction =
  { kind: 'create' } | { kind: 'replace' | 'disable'; item: ProviderCredentialItem };

export function ProviderKeysPanel() {
  const { markSessionExpired } = useAuth();
  const { items, loading, error, nextCursor, load } = useKeyPage(listProviderCredentials);
  const [action, setAction] = useState<ProviderAction | null>(null);
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState('');
  const [notice, setNotice] = useState('');

  function open(next: ProviderAction) {
    setFormError('');
    setNotice('');
    setAction(next);
  }

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!action || busy) return;
    const fields = new FormData(event.currentTarget);
    const label = String(fields.get('label') ?? '').trim();
    const credential = String(fields.get('credential') ?? '').trim();
    if (action.kind !== 'disable' && (!label || !credential)) {
      setFormError('Enter a label and provider API key.');
      return;
    }
    setBusy(true);
    setFormError('');
    try {
      if (action.kind === 'create') {
        await createProviderCredential({ provider: 'openai', label, credential });
        setNotice('Provider key added.');
      } else if (action.kind === 'replace') {
        await updateProviderCredential(action.item.id, { label, credential });
        setNotice('Provider key replaced.');
      } else {
        await deleteProviderCredential(action.item.id);
        setNotice('Provider key disabled.');
      }
      setAction(null);
      await load();
    } catch (cause) {
      if (cause instanceof ApiClientError && cause.code === 'UNAUTHORIZED') markSessionExpired();
      else setFormError(cause instanceof Error ? cause.message : 'Unable to save this change.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <PageHeading
        title="Provider keys"
        description="Credentials Switchyard uses to call your model provider."
      >
        <button type="button" className="btn btn-primary" onClick={() => open({ kind: 'create' })}>
          Add provider key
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
          <h2 className="panel-title">Credential vault</h2>
        </div>
        {items.length ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Label</th>
                  <th scope="col">Provider</th>
                  <th scope="col">Key hint</th>
                  <th scope="col">Status</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <th scope="row">{item.label}</th>
                    <td>{item.provider === 'openai' ? 'OpenAI' : item.provider}</td>
                    <td className="mono">{item.keyHint}</td>
                    <td>
                      <Status value={item.isActive ? 'active' : 'disabled'} />
                    </td>
                    <td>
                      <div className="toolbar">
                        <button
                          type="button"
                          className="btn btn-sm btn-secondary"
                          onClick={() => open({ kind: 'replace', item })}
                        >
                          Replace
                        </button>
                        {item.isActive && (
                          <button
                            type="button"
                            className="btn btn-sm btn-ghost"
                            onClick={() => open({ kind: 'disable', item })}
                          >
                            Disable
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="empty-inline">
            {loading
              ? 'Loading provider keys…'
              : error
                ? 'The vault could not be loaded.'
                : 'Add an OpenAI key to connect your first provider.'}
          </p>
        )}
        {nextCursor && (
          <button
            className="btn btn-secondary table-next"
            type="button"
            disabled={loading}
            onClick={() => void load(nextCursor)}
          >
            Load more
          </button>
        )}
      </article>
      {action && (
        <Drawer
          title={
            action.kind === 'create'
              ? 'Add provider key'
              : action.kind === 'replace'
                ? 'Replace provider key'
                : 'Disable provider key'
          }
          busy={busy}
          onClose={() => setAction(null)}
        >
          <form className="auth-form" onSubmit={submit}>
            {formError && (
              <p className="alert alert-error" role="alert">
                {formError}
              </p>
            )}
            {action.kind === 'disable' ? (
              <p>
                Disable <strong>{action.item.label}</strong>? Switchyard will stop using this
                credential for new requests.
              </p>
            ) : (
              <>
                <div className="field">
                  <label className="field-label" htmlFor="pk-provider">
                    Provider
                  </label>
                  <input id="pk-provider" className="field-input" value="OpenAI" readOnly />
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="pk-label">
                    Label
                  </label>
                  <input
                    id="pk-label"
                    name="label"
                    className="field-input"
                    required
                    defaultValue={action.kind === 'replace' ? action.item.label : ''}
                  />
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="pk-secret">
                    Provider API key
                  </label>
                  <input
                    id="pk-secret"
                    name="credential"
                    type="password"
                    autoComplete="off"
                    className="field-input"
                    required
                  />
                </div>
              </>
            )}
            <button
              className={`btn ${action.kind === 'disable' ? 'btn-danger' : 'btn-primary'}`}
              disabled={busy}
              type="submit"
            >
              {busy ? 'Saving…' : action.kind === 'disable' ? 'Disable key' : 'Save provider key'}
            </button>
          </form>
        </Drawer>
      )}
    </section>
  );
}
