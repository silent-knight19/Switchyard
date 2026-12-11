'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { getObservabilityAggregates, getUsageSummary } from '../lib/api-client';
import {
  formatBucketLabel,
  formatLatencyMs,
  formatMicrodollars,
  formatNumber,
  formatPercent,
} from '../lib/format';
import {
  ApiClientError,
  type ObservabilityAggregates,
  type UsageBudgetSummary,
} from '../lib/types';
import { useAuth } from './AuthProvider';
import { PageHeading } from './WorkspaceUi';

interface DashboardData {
  usage: UsageBudgetSummary;
  aggregates: ObservabilityAggregates;
}

export function DashboardOverview() {
  const { markSessionExpired } = useAuth();
  const [bucket, setBucket] = useState<'hour' | 'day'>('day');
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [usage, aggregates] = await Promise.all([
        getUsageSummary(),
        getObservabilityAggregates({ bucket }),
      ]);
      setData({ usage, aggregates });
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'UNAUTHORIZED') {
        markSessionExpired();
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to load observability data.');
    } finally {
      setLoading(false);
    }
  }, [bucket, markSessionExpired]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const usage = data?.usage;
  const aggregates = data?.aggregates;
  const buckets = aggregates?.timeBuckets ?? [];
  const maxBucketTotal = Math.max(1, ...buckets.map((item) => item.totalRequests));

  return (
    <section aria-busy={loading}>
      <PageHeading
        title="Overview"
        description="Traffic, spend, and request outcomes across this workspace."
      >
        <a href="#playground" className="btn btn-primary">
          Open Playground <span aria-hidden="true">↗</span>
        </a>
      </PageHeading>
      {error && (
        <div className="alert alert-error" role="alert">
          {error}{' '}
          <button type="button" className="btn btn-ghost" onClick={() => void loadData()}>
            Retry
          </button>
        </div>
      )}
      {loading && !data ? (
        <p className="state-card" role="status">
          Loading workspace metrics…
        </p>
      ) : null}
      {usage && aggregates && (
        <>
          <dl className="ledger-strip">
            <div>
              <dt>Spend this month</dt>
              <dd>{formatMicrodollars(usage.canonicalSpendMicrodollars)}</dd>
              <small>{usage.billingPeriod} · USD</small>
            </div>
            <div>
              <dt>Budget remaining</dt>
              <dd>{formatMicrodollars(usage.remainingBudgetMicrodollars)}</dd>
              <small>of {formatMicrodollars(usage.monthlyBudgetMicrodollars)} monthly limit</small>
            </div>
            <div>
              <dt>Requests</dt>
              <dd>{formatNumber(aggregates.totalRequests)}</dd>
              <small>{formatNumber(aggregates.failedRequests)} failed in this window</small>
            </div>
            <div>
              <dt>First token · p95</dt>
              <dd>{formatLatencyMs(aggregates.p95TtftMs)}</dd>
              <small>Total latency · {formatLatencyMs(aggregates.p95TotalLatencyMs)} p95</small>
            </div>
          </dl>

          <div className="overview-grid">
            <article className="traffic-panel">
              <div className="panel-header">
                <div>
                  <h2 className="panel-title">Request traffic</h2>
                  <p className="panel-meta">
                    UTC · {aggregates.from.slice(0, 10)} to {aggregates.to.slice(0, 10)}
                  </p>
                </div>
                <div className="toolbar" aria-label="Traffic resolution" role="group">
                  <button
                    type="button"
                    className="btn btn-sm btn-secondary"
                    aria-pressed={bucket === 'hour'}
                    onClick={() => setBucket('hour')}
                  >
                    Hourly
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-secondary"
                    aria-pressed={bucket === 'day'}
                    onClick={() => setBucket('day')}
                  >
                    Daily
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    disabled={loading}
                    onClick={() => void loadData()}
                  >
                    Refresh
                  </button>
                </div>
              </div>
              {aggregates.totalRequests === 0 ? (
                <div className="traffic-empty">
                  <div>
                    <h3>No requests in this window</h3>
                    <p>Send a prompt in Playground to see your first request here.</p>
                    <a href="#setup">Follow the setup guide ↗</a>
                  </div>
                </div>
              ) : (
                <>
                  <figure className="traffic-figure">
                    <div className="traffic-axis" aria-hidden="true">
                      <div className="traffic-ticks">
                        <span>{formatNumber(maxBucketTotal)}</span>
                        <span>0</span>
                      </div>
                      <div className="traffic-chart">
                        {buckets.map((item) => (
                          <div
                            className="traffic-column"
                            key={item.bucketStart}
                            title={`${formatBucketLabel(item.bucketStart, bucket)} · ${item.totalRequests} requests · ${item.failedRequests} failed`}
                          >
                            <div
                              className="traffic-bar"
                              style={{ height: `${(item.totalRequests / maxBucketTotal) * 100}%` }}
                            >
                              {item.failedRequests > 0 && (
                                <i
                                  style={{
                                    height: `${(item.failedRequests / item.totalRequests) * 100}%`,
                                  }}
                                />
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                    <figcaption>
                      <span>
                        {buckets[0] ? formatBucketLabel(buckets[0].bucketStart, bucket) : ''}
                      </span>
                      <span>
                        {buckets.length
                          ? formatBucketLabel(buckets[buckets.length - 1]!.bucketStart, bucket)
                          : ''}
                      </span>
                    </figcaption>
                  </figure>
                  <div className="traffic-legend" aria-hidden="true">
                    <span>Other requests</span>
                    <span>Failed</span>
                  </div>
                  <details className="traffic-data">
                    <summary>View traffic data</summary>
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th scope="col">UTC</th>
                          <th scope="col">Requests</th>
                          <th scope="col">Failed</th>
                        </tr>
                      </thead>
                      <tbody>
                        {buckets.map((item) => (
                          <tr key={item.bucketStart}>
                            <th scope="row">{formatBucketLabel(item.bucketStart, bucket)}</th>
                            <td>{formatNumber(item.totalRequests)}</td>
                            <td>{formatNumber(item.failedRequests)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </details>
                </>
              )}
            </article>
            <article className="data-section summary-panel">
              <div className="panel-header">
                <h2 className="panel-title">Cost and latency</h2>
              </div>
              <dl className="metric-list">
                <div className="metric-row">
                  <dt>Confirmed cost</dt>
                  <dd>{formatMicrodollars(usage.confirmedBaseCostMicrodollars)}</dd>
                </div>
                <div className="metric-row">
                  <dt>Estimated cost</dt>
                  <dd>{formatMicrodollars(usage.estimatedBaseCostMicrodollars)}</dd>
                </div>
                <div className="metric-row">
                  <dt>Adjustments</dt>
                  <dd>{formatMicrodollars(usage.costAdjustmentsMicrodollars)}</dd>
                </div>
                <div className="metric-row">
                  <dt>Success rate</dt>
                  <dd>{formatPercent(aggregates.successRate)}</dd>
                </div>
                <div className="metric-row">
                  <dt>First token · p50</dt>
                  <dd>{formatLatencyMs(aggregates.p50TtftMs)}</dd>
                </div>
                <div className="metric-row">
                  <dt>Total latency · p50</dt>
                  <dd>{formatLatencyMs(aggregates.p50TotalLatencyMs)}</dd>
                </div>
              </dl>
            </article>
          </div>

          <article className="data-section">
            <div className="panel-header">
              <h2 className="panel-title">Traffic by provider</h2>
              <a className="text-link" href="#traces">
                Inspect requests ↗
              </a>
            </div>
            {aggregates.providerDistribution.length ? (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Provider</th>
                      <th scope="col">Requests</th>
                      <th scope="col">Completed</th>
                      <th scope="col">Failed</th>
                      <th scope="col">Share</th>
                    </tr>
                  </thead>
                  <tbody>
                    {aggregates.providerDistribution.map((provider) => (
                      <tr key={provider.provider}>
                        <th scope="row">{provider.provider}</th>
                        <td>{formatNumber(provider.requestCount)}</td>
                        <td>{formatNumber(provider.completedCount)}</td>
                        <td>{formatNumber(provider.failedCount)}</td>
                        <td>
                          {formatPercent(
                            aggregates.totalRequests
                              ? provider.requestCount / aggregates.totalRequests
                              : null,
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="empty-inline">Provider activity appears after a request runs.</p>
            )}
          </article>
        </>
      )}
    </section>
  );
}
