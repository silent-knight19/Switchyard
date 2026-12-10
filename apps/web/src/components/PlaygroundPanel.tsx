'use client';

import React, { useEffect, useRef, useState } from 'react';
import { formatLatencyMs, formatMicrodollars, formatNumber } from '../lib/format';
import {
  classifyPlaygroundError,
  PLAYGROUND_MODELS,
  type PlaygroundMetrics,
  streamPlaygroundCompletion,
} from '../lib/playground-stream';
import { ApiClientError } from '../lib/types';
import { useAuth } from './AuthProvider';

type StreamState = 'idle' | 'streaming' | 'completed' | 'cancelled' | 'error';

const INITIAL_METRICS: PlaygroundMetrics = {
  ttftMs: null,
  elapsedMs: 0,
  tokensIn: null,
  tokensOut: null,
  estimatedCostMicrodollars: null,
  confirmedCostMicrodollars: null,
  provider: null,
  fallbackUsed: false,
  requestId: null,
};

export function PlaygroundPanel() {
  const { markSessionExpired } = useAuth();
  const [modelId, setModelId] = useState(PLAYGROUND_MODELS[0]!.id);
  const [systemPrompt, setSystemPrompt] = useState('');
  const [prompt, setPrompt] = useState('');
  const [temperature, setTemperature] = useState('0.7');
  const [maxTokens, setMaxTokens] = useState('512');

  const [streamState, setStreamState] = useState<StreamState>('idle');
  const [output, setOutput] = useState('');
  const [metrics, setMetrics] = useState<PlaygroundMetrics>(INITIAL_METRICS);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  const selectedModel = PLAYGROUND_MODELS.find((m) => m.id === modelId) ?? PLAYGROUND_MODELS[0]!;

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  async function handleStart(e: React.FormEvent) {
    e.preventDefault();
    if (!prompt.trim() || streamState === 'streaming') return;

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setStreamState('streaming');
    setOutput('');
    setErrorMessage(null);
    setMetrics(INITIAL_METRICS);

    const parsedMaxTokens = Number.parseInt(maxTokens, 10);
    const parsedTemp = Number.parseFloat(temperature);

    try {
      await streamPlaygroundCompletion({
        model: selectedModel.id,
        prompt: prompt.trim(),
        systemPrompt,
        ...(selectedModel.supportsTemperature && Number.isFinite(parsedTemp)
          ? { temperature: parsedTemp }
          : {}),
        ...(Number.isFinite(parsedMaxTokens) && parsedMaxTokens > 0
          ? { maxTokens: Math.min(parsedMaxTokens, selectedModel.maxTokensLimit) }
          : {}),
        signal: controller.signal,
        onToken: (token) => {
          setOutput((prev) => prev + token);
        },
        onMetrics: (partial) => {
          setMetrics((prev) => ({ ...prev, ...partial }));
        },
      });
      setStreamState('completed');
    } catch (err) {
      if (controller.signal.aborted) {
        setStreamState('cancelled');
        setErrorMessage('Request cancelled. Any partial output above is incomplete.');
        return;
      }
      if (err instanceof ApiClientError) {
        const classified = classifyPlaygroundError(err.status, err.message);
        if (classified.kind === 'session_expired') {
          markSessionExpired();
          return;
        }
        setErrorMessage(classified.userMessage);
      } else {
        setErrorMessage('Playground request failed.');
      }
      setStreamState('error');
    }
  }

  function handleStop() {
    abortRef.current?.abort();
  }

  return (
    <section aria-labelledby="playground-heading">
      <div className="page-header">
        <div>
          <h1 id="playground-heading" className="page-title">
            Playground
          </h1>
          <p className="page-subtitle">
            Authenticated browser-session streaming inference through the Switchyard gateway
          </p>
        </div>
      </div>

      {errorMessage ? (
        <div
          className={`alert ${streamState === 'cancelled' ? 'alert-warning' : 'alert-error'}`}
          role="alert"
        >
          {errorMessage}
        </div>
      ) : null}

      <div className="panel-grid">
        <article className="card panel">
          <div className="panel-header">
            <h2 className="panel-title">Request Configuration</h2>
          </div>
          <form onSubmit={handleStart} className="auth-form">
            <div className="field">
              <label htmlFor="pg-model" className="field-label">
                Model
              </label>
              <select
                id="pg-model"
                className="field-input"
                value={modelId}
                disabled={streamState === 'streaming'}
                onChange={(e) => setModelId(e.target.value)}
              >
                {PLAYGROUND_MODELS.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="panel-grid" style={{ gap: '0.75rem' }}>
              <div className="field">
                <label htmlFor="pg-temp" className="field-label">
                  Temperature {!selectedModel.supportsTemperature ? '(Unsupported by model)' : ''}
                </label>
                <input
                  id="pg-temp"
                  type="number"
                  step="0.1"
                  min="0"
                  max="2"
                  className="field-input"
                  value={temperature}
                  disabled={!selectedModel.supportsTemperature || streamState === 'streaming'}
                  onChange={(e) => setTemperature(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="pg-max-tokens" className="field-label">
                  Max Tokens (max {selectedModel.maxTokensLimit})
                </label>
                <input
                  id="pg-max-tokens"
                  type="number"
                  min="1"
                  max={selectedModel.maxTokensLimit}
                  className="field-input"
                  value={maxTokens}
                  disabled={streamState === 'streaming'}
                  onChange={(e) => setMaxTokens(e.target.value)}
                />
              </div>
            </div>

            <div className="field">
              <label htmlFor="pg-system" className="field-label">
                System Prompt (optional)
              </label>
              <textarea
                id="pg-system"
                rows={2}
                className="field-input"
                value={systemPrompt}
                disabled={streamState === 'streaming'}
                onChange={(e) => setSystemPrompt(e.target.value)}
                placeholder="You are a helpful assistant."
              />
            </div>

            <div className="field">
              <label htmlFor="pg-prompt" className="field-label">
                Prompt
              </label>
              <textarea
                id="pg-prompt"
                rows={4}
                required
                className="field-input"
                value={prompt}
                disabled={streamState === 'streaming'}
                onChange={(e) => setPrompt(e.target.value)}
                placeholder="Enter your prompt..."
              />
            </div>

            <div style={{ display: 'flex', gap: '0.5rem' }}>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={streamState === 'streaming' || !prompt.trim()}
              >
                {streamState === 'streaming' ? 'Streaming…' : 'Send Request'}
              </button>
              {streamState === 'streaming' ? (
                <button type="button" className="btn btn-secondary" onClick={handleStop}>
                  Stop
                </button>
              ) : null}
            </div>
          </form>
        </article>

        <article className="card panel">
          <div className="panel-header">
            <h2 className="panel-title">Response</h2>
            <span className="role-badge">
              {streamState === 'idle'
                ? 'Ready'
                : streamState === 'streaming'
                  ? 'Streaming'
                  : streamState === 'completed'
                    ? 'Complete'
                    : streamState === 'cancelled'
                      ? 'Incomplete (Cancelled)'
                      : 'Incomplete (Error)'}
            </span>
          </div>

          <pre
            className="card mono"
            style={{
              minHeight: '180px',
              whiteSpace: 'pre-wrap',
              wordBreak: 'break-word',
              marginBottom: '1rem',
              fontSize: '0.875rem',
            }}
          >
            {output ||
              (streamState === 'streaming' ? 'Waiting for first token…' : 'No output yet.')}
          </pre>

          <dl className="metric-list">
            <div className="metric-row">
              <dt>TTFT / Elapsed</dt>
              <dd>
                {formatLatencyMs(metrics.ttftMs)} / {formatLatencyMs(metrics.elapsedMs)}
              </dd>
            </div>
            <div className="metric-row">
              <dt>Tokens (In / Out)</dt>
              <dd>
                {metrics.tokensIn !== null ? formatNumber(metrics.tokensIn) : '—'} /{' '}
                {metrics.tokensOut !== null ? formatNumber(metrics.tokensOut) : '—'}
              </dd>
            </div>
            <div className="metric-row">
              <dt>Provider / Fallback</dt>
              <dd>
                {metrics.provider ?? '—'} {metrics.fallbackUsed ? '(Fallback)' : ''}
              </dd>
            </div>
            <div className="metric-row">
              <dt>Cost</dt>
              <dd>
                {metrics.confirmedCostMicrodollars
                  ? formatMicrodollars(metrics.confirmedCostMicrodollars)
                  : metrics.estimatedCostMicrodollars
                    ? `Est. ${formatMicrodollars(metrics.estimatedCostMicrodollars)}`
                    : '—'}
              </dd>
            </div>
          </dl>
        </article>
      </div>
    </section>
  );
}
