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

  if (loading && !data) {
    return (
      <section aria-label="Loading dashboard overview" aria-busy="true">
        <div className="page-header">
          <div className="skeleton skeleton-title" />
          <div className="skeleton skeleton-pill" />
        </div>
        <div className="kpi-grid">
          {Array.from({ length: 4 }).map((_, idx) => (
            <div key={idx} className="card skeleton-card">
              <div className="skeleton skeleton-label" />
              <div className="skeleton skeleton-value" />
              <div className="skeleton skeleton-meta" />
            </div>
          ))}
        </div>
        <div className="panel-grid">
          <div className="card skeleton-panel" />
          <div className="card skeleton-panel" />
        </div>
      </section>
    );
  }

  if (error) {
    return (
      <section className="state-card" role="alert">
        <h2 className="state-title">Unable to load dashboard metrics</h2>
        <p className="state-description">{error}</p>
        <button type="button" className="btn btn-primary" onClick={() => void loadData()}>
          Retry
        </button>
      </section>
    );
  }

  if (!data) {
    return null;
  }

  const { usage, aggregates } = data;
  const totalRequests = aggregates.totalRequests;
  const failureRate = totalRequests > 0 ? aggregates.failedRequests / totalRequests : null;
  const isEmptyOrg =
    totalRequests === 0 &&
    usage.logicalRequestCount === 0 &&
    usage.canonicalSpendMicrodollars === '0';

  const maxBucketTotal = Math.max(1, ...aggregates.timeBuckets.map((b) => b.totalRequests));

  return (
    <section aria-labelledby="overview-heading">
      <div className="page-header">
        <div>
          <h1 id="overview-heading" className="page-title">
            Overview
          </h1>
          <p className="page-subtitle">
            Billing period {usage.billingPeriod} · Canonical ledger &amp; gateway telemetry
          </p>
        </div>

        <div className="toolbar" role="group" aria-label="Time bucket granularity">
          <button
            type="button"
            className={`btn btn-sm ${bucket === 'hour' ? 'btn-primary' : 'btn-secondary'}`}
            aria-pressed={bucket === 'hour'}
            onClick={() => setBucket('hour')}
          >
            Hourly
          </button>
          <button
            type="button"
            className={`btn btn-sm ${bucket === 'day' ? 'btn-primary' : 'btn-secondary'}`}
            aria-pressed={bucket === 'day'}
            onClick={() => setBucket('day')}
          >
            Daily
          </button>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            onClick={() => void loadData()}
            disabled={loading}
          >
            {loading ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </div>

      <div className="kpi-grid">
        <article className="card kpi-card">
          <h2 className="kpi-label">Monthly Budget</h2>
          <p className="kpi-value">{formatMicrodollars(usage.monthlyBudgetMicrodollars)}</p>
          <p className="kpi-meta">Period {usage.billingPeriod}</p>
        </article>

        <article className="card kpi-card">
          <h2 className="kpi-label">Canonical Spend</h2>
          <p className="kpi-value">{formatMicrodollars(usage.canonicalSpendMicrodollars)}</p>
          <p className="kpi-meta">
            Confirmed {formatMicrodollars(usage.confirmedBaseCostMicrodollars)} · Est.{' '}
            {formatMicrodollars(usage.estimatedBaseCostMicrodollars)}
          </p>
        </article>

        <article className="card kpi-card">
          <h2 className="kpi-label">Remaining Budget</h2>
          <p className="kpi-value">{formatMicrodollars(usage.remainingBudgetMicrodollars)}</p>
          <p className="kpi-meta">
            Adjustments {formatMicrodollars(usage.costAdjustmentsMicrodollars)}
          </p>
        </article>

        <article className="card kpi-card">
          <h2 className="kpi-label">Request Volume</h2>
          <p className="kpi-value">{formatNumber(totalRequests)}</p>
          <p className="kpi-meta">
            Failure rate {formatPercent(failureRate)} ({formatNumber(aggregates.failedRequests)}{' '}
            failed)
          </p>
        </article>
      </div>

      {isEmptyOrg ? (
        <div className="state-card empty-state">
          <h2 className="state-title">No inference traffic recorded yet</h2>
          <p className="state-description">
            Once your organization sends requests through the Switchyard gateway, canonical spend,
            provider distribution, TTFT, and latency percentiles will appear here.
          </p>
        </div>
      ) : (
        <div className="panel-grid">
          <article className="card panel">
            <div className="panel-header">
              <h2 className="panel-title">Request Volume Over Time</h2>
              <span className="panel-meta">
                {aggregates.timeBuckets.length} {bucket === 'hour' ? 'hours' : 'days'}
              </span>
            </div>

            {aggregates.timeBuckets.length === 0 ? (
              <p className="empty-inline">No time-series buckets in this window.</p>
            ) : (
              <div className="timeseries" role="img" aria-label="Request volume time series">
                {aggregates.timeBuckets.map((item) => {
                  const totalPct = Math.round((item.totalRequests / maxBucketTotal) * 100);
                  const failedPct =
                    item.totalRequests > 0
                      ? Math.round((item.failedRequests / item.totalRequests) * 100)
                      : 0;
                  return (
                    <div key={item.bucketStart} className="ts-col">
                      <div
                        className="ts-bar-track"
                        title={`${formatBucketLabel(item.bucketStart, bucket)}: ${item.totalRequests} total, ${item.failedRequests} failed`}
                      >
                        <div className="ts-bar-fill" style={{ height: `${totalPct}%` }}>
                          {failedPct > 0 ? (
                            <div className="ts-bar-failed" style={{ height: `${failedPct}%` }} />
                          ) : null}
                        </div>
                      </div>
                      <span className="ts-label">
                        {formatBucketLabel(item.bucketStart, bucket)}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </article>

          <article className="card panel">
            <div className="panel-header">
              <h2 className="panel-title">Latency &amp; TTFT Summary</h2>
              <span className="panel-meta">Milliseconds / Seconds</span>
            </div>
            <dl className="metric-list">
              <div className="metric-row">
                <dt>p50 TTFT</dt>
                <dd>{formatLatencyMs(aggregates.p50TtftMs)}</dd>
              </div>
              <div className="metric-row">
                <dt>p95 TTFT</dt>
                <dd>{formatLatencyMs(aggregates.p95TtftMs)}</dd>
              </div>
              <div className="metric-row">
                <dt>p50 Total Latency</dt>
                <dd>{formatLatencyMs(aggregates.p50TotalLatencyMs)}</dd>
              </div>
              <div className="metric-row">
                <dt>p95 Total Latency</dt>
                <dd>{formatLatencyMs(aggregates.p95TotalLatencyMs)}</dd>
              </div>
              <div className="metric-row">
                <dt>Success Rate</dt>
                <dd>{formatPercent(aggregates.successRate)}</dd>
              </div>
            </dl>
          </article>

          <article className="card panel panel-wide">
            <div className="panel-header">
              <h2 className="panel-title">Provider Distribution</h2>
              <span className="panel-meta">{aggregates.providerDistribution.length} providers</span>
            </div>

            {aggregates.providerDistribution.length === 0 ? (
              <p className="empty-inline">No provider traffic in this window.</p>
            ) : (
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
                    {aggregates.providerDistribution.map((prov) => {
                      const share = totalRequests > 0 ? prov.requestCount / totalRequests : 0;
                      return (
                        <tr key={prov.provider}>
                          <td className="mono">{prov.provider}</td>
                          <td>{formatNumber(prov.requestCount)}</td>
                          <td>{formatNumber(prov.completedCount)}</td>
                          <td>{formatNumber(prov.failedCount)}</td>
                          <td>{formatPercent(share)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </article>
        </div>
      )}
    </section>
  );
}
