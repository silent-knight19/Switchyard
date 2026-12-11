import {
  ApiClientError,
  type ApiErrorCode,
  type AuthPrincipal,
  type CreateProviderCredentialRequest,
  type CreateVirtualKeyRequest,
  type CreateVirtualKeyResponse,
  type ObservabilityAggregates,
  type OrgSettings,
  type OrgUserItem,
  type ProviderCredentialItem,
  type RequestDetail,
  type RequestPayloadResult,
  type TraceListQuery,
  type TraceListResult,
  type UpdateProviderCredentialRequest,
  type UsageBudgetSummary,
  type UserRole,
  type VirtualKeyItem,
  type VirtualKeyPolicy,
} from './types';

let inMemoryCsrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  inMemoryCsrfToken = token;
}

export function getCsrfToken(): string | null {
  return inMemoryCsrfToken;
}

function mapStatusToErrorCode(status: number, bodyMessage?: string): ApiErrorCode {
  if (status === 401) {
    return 'UNAUTHORIZED';
  }
  if (status === 403) {
    if (bodyMessage && bodyMessage.toLowerCase().includes('csrf')) {
      return 'CSRF_ERROR';
    }
    return 'FORBIDDEN';
  }
  if (status === 429) {
    return 'RATE_LIMITED';
  }
  if (status >= 500) {
    return 'SERVER_ERROR';
  }
  return 'UNKNOWN';
}

async function parseErrorBody(response: Response): Promise<string> {
  try {
    const data = (await response.json()) as { message?: string; error?: string };
    return data.message ?? data.error ?? `Request failed with status ${response.status}`;
  } catch {
    return `Request failed with status ${response.status}`;
  }
}

export async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const method = (options.method ?? 'GET').toUpperCase();
  const isMutating =
    method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';

  const headers = new Headers(options.headers);
  if (options.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  if (isMutating && inMemoryCsrfToken && !headers.has('X-CSRF-Token')) {
    headers.set('X-CSRF-Token', inMemoryCsrfToken);
  }

  let response: Response;
  try {
    response = await fetch(path, {
      ...options,
      method,
      headers,
      credentials: 'same-origin',
    });
  } catch {
    throw new ApiClientError(
      'Unable to reach the control plane. Check your network connection and try again.',
      0,
      'NETWORK_ERROR',
    );
  }

  if (!response.ok) {
    const message = await parseErrorBody(response);
    const code = mapStatusToErrorCode(response.status, message);
    throw new ApiClientError(message, response.status, code);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

let sessionRestore: Promise<AuthPrincipal> | null = null;

export function fetchSession(): Promise<AuthPrincipal> {
  if (sessionRestore) return sessionRestore;

  sessionRestore = (async () => {
    const principal = await apiFetch<AuthPrincipal>('/api/auth/me', { method: 'GET' });
    if (principal.csrfToken) {
      setCsrfToken(principal.csrfToken);
    } else {
      await fetchCsrfToken();
    }
    return principal;
  })().finally(() => {
    sessionRestore = null;
  });

  return sessionRestore;
}

export async function fetchCsrfToken(): Promise<string> {
  const res = await apiFetch<{ csrfToken: string }>('/api/auth/csrf', {
    method: 'GET',
    headers: { 'X-Switchyard-CSRF-Request': '1' },
  });
  setCsrfToken(res.csrfToken);
  return res.csrfToken;
}

export async function loginWithCredentials(
  email: string,
  password: string,
): Promise<AuthPrincipal> {
  let principal: AuthPrincipal;
  try {
    principal = await apiFetch<AuthPrincipal>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
  } catch (err) {
    if (err instanceof ApiClientError && err.status === 401) {
      throw new ApiClientError('Invalid email or password.', 401, 'INVALID_CREDENTIALS');
    }
    throw err;
  }

  if (principal.csrfToken) {
    setCsrfToken(principal.csrfToken);
  } else {
    try {
      await fetchCsrfToken();
    } catch {
      // CSRF token may be issued on /api/auth/me
    }
  }

  return principal;
}

export async function logoutSession(): Promise<void> {
  if (!inMemoryCsrfToken) {
    try {
      await fetchCsrfToken();
    } catch {
      // Proceed with logout attempt even if CSRF pre-fetch fails
    }
  }

  try {
    await apiFetch<void>('/api/auth/logout', { method: 'POST' });
  } finally {
    setCsrfToken(null);
  }
}

export async function getUsageSummary(billingPeriod?: string): Promise<UsageBudgetSummary> {
  const params = new URLSearchParams();
  if (billingPeriod) {
    params.set('billingPeriod', billingPeriod);
  }
  const query = params.toString();
  return apiFetch<UsageBudgetSummary>(`/api/observability/usage${query ? `?${query}` : ''}`);
}

export async function getObservabilityAggregates(params?: {
  from?: string;
  to?: string;
  bucket?: 'hour' | 'day';
}): Promise<ObservabilityAggregates> {
  const search = new URLSearchParams();
  if (params?.from) search.set('from', params.from);
  if (params?.to) search.set('to', params.to);
  if (params?.bucket) search.set('bucket', params.bucket);
  const query = search.toString();
  return apiFetch<ObservabilityAggregates>(
    `/api/observability/aggregates${query ? `?${query}` : ''}`,
  );
}

// SW-4.3.1: Virtual key management
export async function listVirtualKeys(): Promise<VirtualKeyItem[]> {
  const res = await apiFetch<{ keys: VirtualKeyItem[] } | VirtualKeyItem[]>('/api/keys');
  return Array.isArray(res) ? res : res.keys;
}

export async function createVirtualKey(
  payload: CreateVirtualKeyRequest,
): Promise<CreateVirtualKeyResponse> {
  return apiFetch<CreateVirtualKeyResponse>('/api/keys', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function updateVirtualKeyPolicy(
  id: string,
  policy: VirtualKeyPolicy,
): Promise<VirtualKeyItem> {
  return apiFetch<VirtualKeyItem>(`/api/keys/${encodeURIComponent(id)}/policy`, {
    method: 'PUT',
    body: JSON.stringify(policy),
  });
}

export async function revokeVirtualKey(id: string): Promise<void> {
  await apiFetch<void>(`/api/keys/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

// SW-4.3.2: Provider credential vault
export async function listProviderCredentials(): Promise<ProviderCredentialItem[]> {
  const res = await apiFetch<{ credentials: ProviderCredentialItem[] } | ProviderCredentialItem[]>(
    '/api/provider-keys',
  );
  return Array.isArray(res) ? res : res.credentials;
}

export async function createProviderCredential(
  payload: CreateProviderCredentialRequest,
): Promise<ProviderCredentialItem> {
  return apiFetch<ProviderCredentialItem>('/api/provider-keys', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function updateProviderCredential(
  id: string,
  payload: UpdateProviderCredentialRequest,
): Promise<ProviderCredentialItem> {
  return apiFetch<ProviderCredentialItem>(`/api/provider-keys/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function deleteProviderCredential(id: string): Promise<void> {
  await apiFetch<void>(`/api/provider-keys/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

// SW-4.3.3: Organization settings and role management
export async function getOrgSettings(): Promise<OrgSettings> {
  return apiFetch<OrgSettings>('/api/org/settings');
}

export async function updateOrgBudget(monthlyBudgetMicrodollars: string): Promise<OrgSettings> {
  return apiFetch<OrgSettings>('/api/org/settings', {
    method: 'PATCH',
    body: JSON.stringify({ monthlyBudgetMicrodollars }),
  });
}

export async function listOrgUsers(): Promise<OrgUserItem[]> {
  const res = await apiFetch<{ users: OrgUserItem[] } | OrgUserItem[]>('/api/org/users');
  return Array.isArray(res) ? res : res.users;
}

export async function updateUserRole(userId: string, role: UserRole): Promise<OrgUserItem> {
  return apiFetch<OrgUserItem>(`/api/org/users/${encodeURIComponent(userId)}/role`, {
    method: 'PATCH',
    body: JSON.stringify({ role }),
  });
}

// SW-4.4.1 & SW-4.4.2: Trace explorer & protected payload access
export async function listTraces(query: TraceListQuery = {}): Promise<TraceListResult> {
  const params = new URLSearchParams();
  if (query.from) params.set('from', query.from);
  if (query.to) params.set('to', query.to);
  if (query.status) params.set('status', query.status);
  if (query.provider) params.set('provider', query.provider);
  if (query.model) params.set('model', query.model);
  if (query.virtualKeyId) params.set('virtualKeyId', query.virtualKeyId);
  if (query.cursor) params.set('cursor', query.cursor);
  if (query.limit !== undefined) params.set('limit', String(query.limit));
  const qs = params.toString();
  return apiFetch<TraceListResult>(`/api/observability/traces${qs ? `?${qs}` : ''}`);
}

export async function getRequestDetail(requestId: string): Promise<RequestDetail> {
  return apiFetch<RequestDetail>(`/api/observability/requests/${encodeURIComponent(requestId)}`);
}

export async function getRequestPayload(requestId: string): Promise<RequestPayloadResult> {
  return apiFetch<RequestPayloadResult>(
    `/api/observability/requests/${encodeURIComponent(requestId)}/payload`,
  );
}
