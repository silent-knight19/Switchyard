/** Authoritative token counts. Omit usage when the provider did not report it. */
export interface ProviderUsage {
  readonly inputTokens: number;
  readonly outputTokens: number;
}

export const PROVIDER_REPLY_ERROR_CODES = [
  'UPSTREAM_ERROR',
  'UPSTREAM_TIMEOUT',
  'CLIENT_ABORTED',
  'INTERRUPTED',
] as const;

export type ProviderReplyError = (typeof PROVIDER_REPLY_ERROR_CODES)[number];

export type ProviderStreamEvent =
  | { readonly kind: 'content'; readonly text: string }
  | { readonly kind: 'usage'; readonly usage: ProviderUsage }
  | { readonly kind: 'finish'; readonly finishReason: string }
  | { readonly kind: 'error'; readonly code: ProviderReplyError };

export type NormalizedProviderReply =
  | {
      readonly kind: 'completed';
      readonly text: string;
      readonly finishReason?: string;
      readonly usage?: ProviderUsage;
    }
  | { readonly kind: 'error'; readonly code: ProviderReplyError };
