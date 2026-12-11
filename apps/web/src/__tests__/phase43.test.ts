import { afterEach, describe, expect, it, vi } from 'vitest';
import { usdToMicrodollarsString } from '../components/OrgSettingsPanel';
import {
  createProviderCredential,
  createVirtualKey,
  deleteProviderCredential,
  getOrgSettings,
  listOrgUsers,
  listProviderCredentials,
  listVirtualKeys,
  revokeVirtualKey,
  setCsrfToken,
  updateOrgBudget,
  updateProviderCredential,
  updateUserRole,
  updateVirtualKeyPolicy,
} from '../lib/api-client';

describe('Phase 4.3: Key Vault & Org Management', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    setCsrfToken(null);
    vi.restoreAllMocks();
  });

  it('converts USD strings to exact integer microdollars', () => {
    expect(usdToMicrodollarsString('500')).toBe('500000000');
    expect(usdToMicrodollarsString('12.34')).toBe('12340000');
    expect(usdToMicrodollarsString('0.000001')).toBe('1');
    expect(usdToMicrodollarsString('-5')).toBeNull();
    expect(usdToMicrodollarsString('1.1234567')).toBeNull();
    expect(usdToMicrodollarsString('abc')).toBeNull();
  });

  it('virtual key API client attaches CSRF token on mutating calls', async () => {
    setCsrfToken('csrf-43');
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ items: [], nextCursor: null }), { status: 200 }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            id: 'k-1',
            name: 'prod',
            keyPrefix: 'sy_1234',
            revokedAt: null,
            rawKey: 'fixture-only',
          }),
          { status: 201 },
        ),
      )
      .mockResolvedValueOnce(new Response(JSON.stringify({ id: 'k-1' }), { status: 200 }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));

    globalThis.fetch = fetchMock as unknown as typeof fetch;

    expect((await listVirtualKeys()).items).toEqual([]);
    const created = await createVirtualKey('prod');
    expect(created.rawKey).toBe('fixture-only');

    await updateVirtualKeyPolicy('k-1', {
      allowedModels: ['gpt-4o'],
      rpmLimit: 60,
      tpmLimit: 100000,
      concurrentStreamLimit: 5,
      piiRedactionEnabled: true,
      storePayloads: false,
      exactCacheEnabled: false,
      semanticCacheEnabled: false,
    });
    await revokeVirtualKey('k-1');
    expect(JSON.parse(fetchMock.mock.calls[1]![1].body)).toEqual({ name: 'prod' });
    expect(JSON.parse(fetchMock.mock.calls[2]![1].body)).toHaveProperty('allowedModels', [
      'gpt-4o',
    ]);

    for (const idx of [1, 2, 3]) {
      const [, init] = fetchMock.mock.calls[idx] as [string, RequestInit];
      expect((init.headers as Headers).get('X-CSRF-Token')).toBe('csrf-43');
    }
  });

  it('provider credential API client handles list, create, update, delete', async () => {
    setCsrfToken('csrf-43');
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ items: [], nextCursor: null }), { status: 200 }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ id: 'pk-1', provider: 'openai', isActive: true }), {
          status: 201,
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ id: 'pk-1', isActive: false }), { status: 200 }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }));

    globalThis.fetch = fetchMock as unknown as typeof fetch;

    expect((await listProviderCredentials()).items).toEqual([]);
    const cred = await createProviderCredential({
      provider: 'openai',
      label: 'primary',
      credential: 'test-key',
    });
    expect(cred.id).toBe('pk-1');
    const updated = await updateProviderCredential('pk-1', {
      label: 'primary',
      credential: 'replacement',
    });
    expect(updated.id).toBe('pk-1');
    expect(JSON.parse(fetchMock.mock.calls[1]![1].body)).toHaveProperty('credential', 'test-key');
    expect(JSON.parse(fetchMock.mock.calls[2]![1].body)).toEqual({
      label: 'primary',
      credential: 'replacement',
    });
    await deleteProviderCredential('pk-1');
  });

  it('org settings and user role API client handles budget and role updates', async () => {
    setCsrfToken('csrf-43');
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            id: 'o-1',
            name: 'Acme',
            monthlyBudgetMicrodollars: '100000000',
            createdAt: '2026-12-01T00:00:00Z',
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            id: 'o-1',
            name: 'Acme',
            monthlyBudgetMicrodollars: '200000000',
            createdAt: '2026-12-01T00:00:00Z',
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(new Response(JSON.stringify({ users: [] }), { status: 200 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ id: 'u-2', email: 'm@acme.com', role: 'admin' }), {
          status: 200,
        }),
      );

    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const org = await getOrgSettings();
    expect(org.name).toBe('Acme');
    const updatedOrg = await updateOrgBudget('200000000');
    expect(updatedOrg.monthlyBudgetMicrodollars).toBe('200000000');
    expect(await listOrgUsers()).toEqual([]);
    const updatedUser = await updateUserRole('u-2', 'admin');
    expect(updatedUser.role).toBe('admin');
  });
});
