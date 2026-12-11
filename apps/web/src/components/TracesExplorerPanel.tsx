'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { getRequestDetail, getRequestPayload, listTraces } from '../lib/api-client';
import { formatLatencyMs, formatMicrodollars, formatNumber } from '../lib/format';
import {
  ApiClientError,
  type RequestDetail,
  type RequestPayloadResult,
  type TraceListQuery,
  type TraceMetadataItem,
} from '../lib/types';
import { useAuth } from './AuthProvider';

export function formatPayloadStatusLabel(payload: RequestPayloadResult): string {
  switch (payload.status) {
    case 'available':
      return 'Available';
    case 'truncated':
      return 'Truncated';
    case 'omitted_by_policy':
      return 'Omitted by policy';
    case 'expired':
      return 'Expired (retention)';
    case 'unavailable':
    default:
      return 'Unavailable';
  }
}

export function formatSafePayloadText(value: unknown): string {
  if (value === null || value === undefined) {
    return '';
  }
  if (typeof value === 'string') {
    return value;
  }
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function TracesExplorerPanel() {
  const { principal, markSessionExpired } = useAuth();
  const isAdmin = principal?.role === 'admin';

  // Filters
  const [statusFilter, setStatusFilter] = useState('');
  const [providerFilter, setProviderFilter] = useState('');
  const [modelFilter, setModelFilter] = useState('');
  const [virtualKeyFilter, setVirtualKeyFilter] = useState('');
  const [fromFilter, setFromFilter] = useState('');
  const [toFilter, setToFilter] = useState('');

  // List state
  const [items, setItems] = useState<TraceMetadataItem[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Detail & payload state
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<RequestDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const [payload, setPayload] = useState<RequestPayloadResult | null>(null);
  const [payloadLoading, setPayloadLoading] = useState(false);
  const [payloadError, setPayloadError] = useState<string | null>(null);

  const buildQuery = useCallback(
    (cursor?: string): TraceListQuery => ({
      ...(statusFilter ? { status: statusFilter } : {}),
      ...(providerFilter.trim() ? { provider: providerFilter.trim() } : {}),
      ...(modelFilter.trim() ? { model: modelFilter.trim() } : {}),
      ...(virtualKeyFilter.trim() ? { virtualKeyId: virtualKeyFilter.trim() } : {}),
      ...(fromFilter ? { from: new Date(fromFilter).toISOString() } : {}),
      ...(toFilter ? { to: new Date(toFilter).toISOString() } : {}),
      ...(cursor ? { cursor } : {}),
      limit: 25,
    }),
    [statusFilter, providerFilter, modelFilter, virtualKeyFilter, fromFilter, toFilter],
  );

  const loadTraces = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await listTraces(buildQuery());
      setItems(res.items);
      setNextCursor(res.nextCursor);
      setHasMore(res.hasMore);
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to load request traces.');
    } finally {
      setLoading(false);
    }
  }, [buildQuery, markSessionExpired]);

  useEffect(() => {
    void loadTraces();
  }, [loadTraces]);

  async function handleLoadMore() {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    setError(null);
    try {
      const res = await listTraces(buildQuery(nextCursor));
      setItems((prev) => [...prev, ...res.items]);
      setNextCursor(res.nextCursor);
      setHasMore(res.hasMore);
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to load more traces.');
    } finally {
      setLoadingMore(false);
    }
  }

  async function handleSelectRequest(requestId: string) {
    setSelectedId(requestId);
    setDetail(null);
    setDetailError(null);
    setDetailLoading(true);
    setPayload(null);
    setPayloadError(null);

    try {
      const reqDetail = await getRequestDetail(requestId);
      setDetail(reqDetail);
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setDetailError(err instanceof Error ? err.message : 'Failed to load request detail.');
    } finally {
      setDetailLoading(false);
    }
  }

  async function handleLoadPayload(requestId: string) {
    if (!isAdmin) return;
    setPayloadLoading(true);
    setPayloadError(null);
    try {
      const res = await getRequestPayload(requestId);
      setPayload(res);
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setPayloadError(err instanceof Error ? err.message : 'Failed to load trace payload.');
    } finally {
      setPayloadLoading(false);
    }
  }

  function handleResetFilters() {
    setStatusFilter('');
    setProviderFilter('');
    setModelFilter('');
    setVirtualKeyFilter('');
    setFromFilter('');
    setToFilter('');
  }

  return (
    <section aria-labelledby="traces-heading">
      <div className="page-header">
        <div>
          <h1 id="traces-heading" className="page-title">
            Request Traces
          </h1>
          <p className="page-subtitle">
            Keyset-paginated request ledger, attempt timeline, and protected payload inspection
          </p>
        </div>
      </div>

      {error ? (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      ) : null}

      <article className="card panel" style={{ marginBottom: '1rem' }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void loadTraces();
          }}
          className="auth-form"
        >
          <div className="kpi-grid" style={{ marginBottom: 0 }}>
            <div className="field">
              <label htmlFor="tr-status" className="field-label">
                Status
              </label>
              <select
                id="tr-status"
                className="field-input"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
              >
                <option value="">All</option>
                <option value="completed">Completed</option>
                <option value="failed">Failed</option>
                <option value="in_progress">In Progress</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="tr-provider" className="field-label">
                Provider
              </label>
              <input
                id="tr-provider"
                className="field-input"
                value={providerFilter}
                onChange={(e) => setProviderFilter(e.target.value)}
                placeholder="openai"
              />
            </div>
            <div className="field">
              <label htmlFor="tr-model" className="field-label">
                Model
              </label>
              <input
                id="tr-model"
                className="field-input"
                value={modelFilter}
                onChange={(e) => setModelFilter(e.target.value)}
                placeholder="gpt-4o"
              />
            </div>
            <div className="field">
              <label htmlFor="tr-vkey" className="field-label">
                Virtual Key ID
              </label>
              <input
                id="tr-vkey"
                className="field-input"
                value={virtualKeyFilter}
                onChange={(e) => setVirtualKeyFilter(e.target.value)}
                placeholder="vk_..."
              />
            </div>
            <div className="field">
              <label htmlFor="tr-from" className="field-label">
                From
              </label>
              <input
                id="tr-from"
                type="datetime-local"
                className="field-input"
                value={fromFilter}
                onChange={(e) => setFromFilter(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="tr-to" className="field-label">
                To
              </label>
              <input
                id="tr-to"
                type="datetime-local"
                className="field-input"
                value={toFilter}
                onChange={(e) => setToFilter(e.target.value)}
              />
            </div>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button type="submit" className="btn btn-sm btn-primary" disabled={loading}>
              Apply Filters
            </button>
            <button type="button" className="btn btn-sm btn-ghost" onClick={handleResetFilters}>
              Reset
            </button>
          </div>
        </form>
      </article>

      <article className="card panel" style={{ marginBottom: '1rem' }}>
        <div className="panel-header">
          <h2 className="panel-title">Requests</h2>
          <span className="panel-meta">{items.length} loaded</span>
        </div>

        {loading ? (
          <p className="empty-inline">Loading traces…</p>
        ) : items.length === 0 ? (
          <p className="empty-inline">No matching requests found.</p>
        ) : (
          <>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Request ID</th>
                    <th scope="col">Status</th>
                    <th scope="col">Cache</th>
                    <th scope="col">Provider / Model</th>
                    <th scope="col">Attempts</th>
                    <th scope="col">TTFT / Latency</th>
                    <th scope="col">HTTP</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => (
                    <tr key={item.requestId}>
                      <td className="mono">{item.requestId.slice(0, 12)}…</td>
                      <td>
                        <span className="role-badge">{item.status}</span>
                      </td>
                      <td>
                        <span className="role-badge">{item.cacheStatus}</span>
                      </td>
                      <td>
                        <span className="mono">
                          {item.finalProvider ?? '—'} / {item.finalModel ?? item.requestedModel}
                        </span>
                      </td>
                      <td>{item.attemptCount}</td>
                      <td>
                        {formatLatencyMs(item.ttftMs)} / {formatLatencyMs(item.totalLatencyMs)}
                      </td>
                      <td>{item.httpStatus ?? '—'}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm btn-secondary"
                          onClick={() => void handleSelectRequest(item.requestId)}
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {hasMore ? (
              <div style={{ marginTop: '1rem' }}>
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={loadingMore}
                  onClick={() => void handleLoadMore()}
                >
                  {loadingMore ? 'Loading…' : 'Load More'}
                </button>
              </div>
            ) : null}
          </>
        )}
      </article>

      {selectedId ? (
        <article className="card panel" aria-label="Request detail">
          <div className="panel-header">
            <h2 className="panel-title">Request Detail: {selectedId}</h2>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={() => {
                setSelectedId(null);
                setDetail(null);
                setPayload(null);
              }}
            >
              Close
            </button>
          </div>

          {detailLoading ? (
            <p className="empty-inline">Loading request detail…</p>
          ) : detailError ? (
            <div className="alert alert-error" role="alert">
              {detailError}
            </div>
          ) : detail ? (
            <>
              <dl className="metric-list" style={{ marginBottom: '1rem' }}>
                <div className="metric-row">
                  <dt>Status / HTTP</dt>
                  <dd>
                    {detail.status} ({detail.httpStatus ?? '—'})
                  </dd>
                </div>
                <div className="metric-row">
                  <dt>Cache Status</dt>
                  <dd>
                    <span className="role-badge">{detail.cacheStatus}</span>
                  </dd>
                </div>
                <div className="metric-row">
                  <dt>Canonical Final Cost</dt>
                  <dd>{formatMicrodollars(detail.canonicalFinalCostMicrodollars)}</dd>
                </div>
                <div className="metric-row">
                  <dt>Confirmed / Estimated Base</dt>
                  <dd>
                    {formatMicrodollars(detail.confirmedBaseCostMicrodollars)} /{' '}
                    {formatMicrodollars(detail.estimatedBaseCostMicrodollars)}
                  </dd>
                </div>
                <div className="metric-row">
                  <dt>Adjustments</dt>
                  <dd>{formatMicrodollars(detail.totalAdjustmentMicrodollars)}</dd>
                </div>
                <div className="metric-row">
                  <dt>TTFT / Total Latency</dt>
                  <dd>
                    {formatLatencyMs(detail.ttftMs)} / {formatLatencyMs(detail.totalLatencyMs)}
                  </dd>
                </div>
                {detail.errorCode ? (
                  <div className="metric-row">
                    <dt>Sanitized Error Code</dt>
                    <dd className="mono">{detail.errorCode}</dd>
                  </div>
                ) : null}
              </dl>

              <h3 className="panel-title" style={{ marginBottom: '0.5rem' }}>
                Attempt Timeline ({detail.attempts.length})
              </h3>
              <div className="table-wrap" style={{ marginBottom: '1rem' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">#</th>
                      <th scope="col">Role</th>
                      <th scope="col">Provider / Model</th>
                      <th scope="col">Outcome</th>
                      <th scope="col">Tokens (In / Out)</th>
                      <th scope="col">Duration</th>
                      <th scope="col">Effective Cost</th>
                    </tr>
                  </thead>
                  <tbody>
                    {detail.attempts.map((att) => (
                      <tr key={att.attemptId}>
                        <td>{att.attemptNumber}</td>
                        <td>{att.isPrimary ? 'Primary' : 'Fallback'}</td>
                        <td className="mono">
                          {att.provider} / {att.model}
                        </td>
                        <td>
                          {att.status} {att.outcome ? `(${att.outcome})` : ''}
                        </td>
                        <td>
                          {att.tokensIn !== null ? formatNumber(att.tokensIn) : '—'} /{' '}
                          {att.tokensOut !== null ? formatNumber(att.tokensOut) : '—'}
                        </td>
                        <td>{formatLatencyMs(att.durationMs)}</td>
                        <td>{formatMicrodollars(att.effectiveCostMicrodollars)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: '1rem' }}>
                <div className="panel-header">
                  <h3 className="panel-title">Protected Trace Payload</h3>
                  {isAdmin && !payload ? (
                    <button
                      type="button"
                      className="btn btn-sm btn-secondary"
                      disabled={payloadLoading}
                      onClick={() => void handleLoadPayload(detail.requestId)}
                    >
                      {payloadLoading ? 'Loading…' : 'Load Payload'}
                    </button>
                  ) : null}
                </div>

                {!isAdmin ? (
                  <p className="empty-inline">
                    Admin role required to inspect stored request/response payloads.
                  </p>
                ) : payloadError ? (
                  <div className="alert alert-error" role="alert">
                    {payloadError}
                  </div>
                ) : payload ? (
                  <div>
                    <div
                      style={{
                        display: 'flex',
                        gap: '0.5rem',
                        flexWrap: 'wrap',
                        marginBottom: '0.75rem',
                      }}
                    >
                      <span className="role-badge">{formatPayloadStatusLabel(payload)}</span>
                      {payload.piiRedactionApplied ? (
                        <span className="role-badge">
                          PII Redaction Applied ({payload.piiRedactedCount})
                        </span>
                      ) : null}
                      {payload.truncated ? <span className="role-badge">Truncated</span> : null}
                    </div>
                    {payload.requestBody !== null ? (
                      <div style={{ marginBottom: '0.75rem' }}>
                        <p className="field-label">Request Body</p>
                        <pre
                          className="card mono"
                          style={{ overflowX: 'auto', fontSize: '0.8125rem' }}
                        >
                          {formatSafePayloadText(payload.requestBody)}
                        </pre>
                      </div>
                    ) : null}
                    {payload.responseText !== null ? (
                      <div>
                        <p className="field-label">Response Text</p>
                        <pre
                          className="card mono"
                          style={{ overflowX: 'auto', fontSize: '0.8125rem' }}
                        >
                          {payload.responseText}
                        </pre>
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </div>
            </>
          ) : null}
        </article>
      ) : null}
    </section>
  );
}
