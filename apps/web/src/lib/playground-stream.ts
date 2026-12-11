import { getCsrfToken } from './api-client';
import { ApiClientError } from './types';

export interface PlaygroundModelOption {
  id: string;
  label: string;
  provider: string;
  supportsTemperature: boolean;
  maxTokensLimit: number;
}

export const PLAYGROUND_MODELS: PlaygroundModelOption[] = [
  {
    id: 'mock-deterministic-v1',
    label: 'Mock Deterministic v1 (Mock)',
    provider: 'mock',
    supportsTemperature: true,
    maxTokensLimit: 4096,
  },
  {
    id: 'gpt-5.4-mini-2026-03-17',
    label: 'GPT-5.4 Mini (OpenAI)',
    provider: 'openai',
    supportsTemperature: true,
    maxTokensLimit: 128000,
  },
  {
    id: 'gemini-2.5-flash-lite',
    label: 'Gemini 2.5 Flash Lite (Google)',
    provider: 'gemini',
    supportsTemperature: true,
    maxTokensLimit: 65536,
  },
  {
    id: 'llama-3.3-70b-versatile',
    label: 'Llama 3.3 70B Versatile (Groq)',
    provider: 'groq',
    supportsTemperature: true,
    maxTokensLimit: 32768,
  },
];

export type PlaygroundFailureKind =
  | 'budget_denied'
  | 'rate_limited'
  | 'unsupported_model'
  | 'session_expired'
  | 'cancelled'
  | 'timeout'
  | 'provider_failure'
  | 'stream_error'
  | 'network_error'
  | 'unknown';

export interface PlaygroundMetrics {
  ttftMs: number | null;
  elapsedMs: number;
  tokensIn: number | null;
  tokensOut: number | null;
  estimatedCostMicrodollars: string | null;
  confirmedCostMicrodollars: string | null;
  provider: string | null;
  fallbackUsed: boolean;
  requestId: string | null;
}

export interface StreamPlaygroundOptions {
  model: string;
  prompt: string;
  systemPrompt?: string;
  temperature?: number;
  maxTokens?: number;
  signal: AbortSignal;
  onToken: (token: string) => void;
  onMetrics: (metrics: Partial<PlaygroundMetrics>) => void;
}

const MAX_SSE_BUFFER_BYTES = 256 * 1024;

export function classifyPlaygroundError(
  status: number,
  message: string,
): { kind: PlaygroundFailureKind; userMessage: string } {
  const lower = message.toLowerCase();
  if (status === 401) {
    return {
      kind: 'session_expired',
      userMessage: 'Your browser session has expired. Please sign in again.',
    };
  }
  if (status === 402 || lower.includes('budget')) {
    return {
      kind: 'budget_denied',
      userMessage: 'Organization monthly budget exceeded. Increase budget or contact an admin.',
    };
  }
  if (status === 429) {
    return {
      kind: 'rate_limited',
      userMessage: 'Rate limit exceeded. Wait a moment before retrying.',
    };
  }
  if (status === 400 && lower.includes('model')) {
    return {
      kind: 'unsupported_model',
      userMessage: `Model not supported or not allowlisted: ${message}`,
    };
  }
  if (status === 408 || status === 504 || lower.includes('timeout')) {
    return {
      kind: 'timeout',
      userMessage: 'Upstream request timed out. Partial output (if any) is incomplete.',
    };
  }
  if (status === 502 || status === 503) {
    return {
      kind: 'provider_failure',
      userMessage: 'Upstream provider unavailable. Accounting recovery will reconcile any hold.',
    };
  }
  if (status === 0) {
    return {
      kind: 'network_error',
      userMessage: 'Network connection interrupted. Partial output (if any) is incomplete.',
    };
  }
  return {
    kind: 'unknown',
    userMessage: message || 'Playground request failed.',
  };
}

export async function streamPlaygroundCompletion(options: StreamPlaygroundOptions): Promise<void> {
  const startedAt = performance.now();
  let firstTokenAt: number | null = null;

  const messages: Array<{ role: 'system' | 'user'; content: string }> = [];
  if (options.systemPrompt && options.systemPrompt.trim()) {
    messages.push({ role: 'system', content: options.systemPrompt.trim() });
  }
  messages.push({ role: 'user', content: options.prompt });

  const headers = new Headers({
    'Content-Type': 'application/json',
  });
  const csrf = getCsrfToken();
  if (csrf) {
    headers.set('X-CSRF-Token', csrf);
  }

  let response: Response;
  try {
    response = await fetch('/api/playground/chat/completions', {
      method: 'POST',
      headers,
      credentials: 'same-origin',
      signal: options.signal,
      body: JSON.stringify({
        model: options.model,
        messages,
        stream: true,
        ...(options.maxTokens !== undefined ? { max_tokens: options.maxTokens } : {}),
        ...(options.temperature !== undefined ? { temperature: options.temperature } : {}),
      }),
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new ApiClientError('Request cancelled by user.', 0, 'UNKNOWN');
    }
    throw new ApiClientError('Network connection interrupted.', 0, 'NETWORK_ERROR');
  }

  const requestId = response.headers.get('x-request-id');
  const provider = response.headers.get('x-switchyard-provider');
  const fallbackUsed = response.headers.get('x-switchyard-fallback') === 'true';
  if (requestId || provider || fallbackUsed) {
    options.onMetrics({ requestId, provider, fallbackUsed });
  }

  if (!response.ok) {
    let msg = `Request failed with status ${response.status}`;
    try {
      const body = (await response.json()) as { message?: string; error?: string };
      msg = body.message ?? body.error ?? msg;
    } catch {
      // ignore parse error
    }
    throw new ApiClientError(
      msg,
      response.status,
      response.status === 401 ? 'UNAUTHORIZED' : 'SERVER_ERROR',
    );
  }

  if (!response.body) {
    throw new ApiClientError('Empty response stream from gateway.', 502, 'SERVER_ERROR');
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;

    buffer += decoder.decode(value, { stream: true });
    if (buffer.length > MAX_SSE_BUFFER_BYTES) {
      throw new ApiClientError('SSE stream buffer limit exceeded.', 502, 'SERVER_ERROR');
    }

    const lines = buffer.split('\n');
    buffer = lines.pop() ?? '';

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || !line.startsWith('data:')) continue;
      const dataStr = line.slice(5).trim();
      if (dataStr === '[DONE]') {
        options.onMetrics({ elapsedMs: Math.round(performance.now() - startedAt) });
        return;
      }

      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(dataStr) as Record<string, unknown>;
      } catch {
        continue;
      }

      if (parsed.error && typeof parsed.error === 'object') {
        const errObj = parsed.error as { message?: string };
        throw new ApiClientError(
          errObj.message ?? 'Mid-stream SSE error occurred.',
          502,
          'SERVER_ERROR',
        );
      }

      const choices = parsed.choices as Array<{ delta?: { content?: string } }> | undefined;
      const deltaContent = choices?.[0]?.delta?.content;
      if (typeof deltaContent === 'string' && deltaContent.length > 0) {
        if (firstTokenAt === null) {
          firstTokenAt = performance.now();
          options.onMetrics({ ttftMs: Math.round(firstTokenAt - startedAt) });
        }
        options.onToken(deltaContent);
      }

      const usage = parsed.usage as
        { prompt_tokens?: number; completion_tokens?: number } | undefined;
      if (usage) {
        options.onMetrics({
          tokensIn: typeof usage.prompt_tokens === 'number' ? usage.prompt_tokens : null,
          tokensOut: typeof usage.completion_tokens === 'number' ? usage.completion_tokens : null,
        });
      }

      options.onMetrics({ elapsedMs: Math.round(performance.now() - startedAt) });
    }
  }
}
