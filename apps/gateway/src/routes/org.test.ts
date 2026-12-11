import Fastify from 'fastify';
import { describe, expect, it, vi } from 'vitest';
import { installAuthorizationBoundary } from '../auth/authorization.js';
import type { SessionService } from '../auth/session.js';
import { registerOrgRoutes } from './org.js';

vi.mock('../db/tenant.js', () => ({
  withTenant: async (
    pool: { query: (sql: string, params?: unknown[]) => Promise<{ rows: unknown[] }> },
    _orgId: string,
    fn: (client: {
      query: (sql: string, params?: unknown[]) => Promise<{ rows: unknown[] }>;
    }) => Promise<unknown>,
  ) => fn(pool),
}));

const TRUSTED_ORIGIN = 'http://localhost:3000';
const ORG_ID = '11111111-1111-4111-8111-111111111111';
const ADMIN_ID = '22222222-2222-4222-8222-222222222222';
const MEMBER_ID = '33333333-3333-4333-8333-333333333333';

function createMockSessionService(role: 'admin' | 'member' = 'admin') {
  return {
    extractSessionSecretFromCookieHeader: vi.fn().mockReturnValue('secret-token-value'),
    resolveAndValidateSession: vi.fn().mockResolvedValue({
      valid: true,
      session: {
        id: 'sess-1',
        orgId: ORG_ID,
        userId: role === 'admin' ? ADMIN_ID : MEMBER_ID,
      },
      user: {
        id: role === 'admin' ? ADMIN_ID : MEMBER_ID,
        orgId: ORG_ID,
        role,
        emailNormalized: role === 'admin' ? 'admin@example.com' : 'member@example.com',
      },
    }),
    resolveAndValidateSessionWithCsrf: vi.fn().mockResolvedValue({
      valid: true,
      session: {
        id: 'sess-1',
        orgId: ORG_ID,
        userId: role === 'admin' ? ADMIN_ID : MEMBER_ID,
      },
      user: {
        id: role === 'admin' ? ADMIN_ID : MEMBER_ID,
        orgId: ORG_ID,
        role,
        emailNormalized: role === 'admin' ? 'admin@example.com' : 'member@example.com',
      },
    }),
    revokeAllUserSessions: vi.fn().mockResolvedValue(1),
  } as unknown as SessionService;
}

function createMockPool(queryImpl: (sql: string, params?: unknown[]) => { rows: unknown[] }) {
  return {
    query: vi
      .fn()
      .mockImplementation(async (sql: string, params?: unknown[]) => queryImpl(sql, params)),
  };
}

describe('registerOrgRoutes', () => {
  it('GET /api/org/settings returns organization settings', async () => {
    const app = Fastify();
    const sessionService = createMockSessionService('member');
    const pool = createMockPool(() => ({
      rows: [
        {
          id: ORG_ID,
          name: 'Acme',
          monthly_budget_microdollars: '50000000',
          created_at: new Date('2026-01-01T00:00:00Z'),
        },
      ],
    }));

    installAuthorizationBoundary(app, { sessionService, trustedOrigin: TRUSTED_ORIGIN });
    await registerOrgRoutes(app, { pool: pool as never, sessionService });

    const res = await app.inject({
      method: 'GET',
      url: '/api/org/settings',
      headers: { cookie: 'sw_session=secret-token-value' },
    });

    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({
      id: ORG_ID,
      name: 'Acme',
      monthlyBudgetMicrodollars: '50000000',
      createdAt: '2026-01-01T00:00:00.000Z',
    });
  });

  it('PATCH /api/org/settings rejects invalid budget and updates valid budget for admin', async () => {
    const app = Fastify();
    const sessionService = createMockSessionService('admin');
    const pool = createMockPool(() => ({
      rows: [
        {
          id: ORG_ID,
          name: 'Acme',
          monthly_budget_microdollars: '75000000',
          created_at: new Date('2026-01-01T00:00:00Z'),
        },
      ],
    }));

    installAuthorizationBoundary(app, { sessionService, trustedOrigin: TRUSTED_ORIGIN });
    await registerOrgRoutes(app, { pool: pool as never, sessionService });

    const badRes = await app.inject({
      method: 'PATCH',
      url: '/api/org/settings',
      headers: {
        origin: TRUSTED_ORIGIN,
        cookie: 'sw_session=secret-token-value',
        'x-csrf-token': 'csrf-token-value',
      },
      payload: { monthlyBudgetMicrodollars: '-5' },
    });
    expect(badRes.statusCode).toBe(400);

    const okRes = await app.inject({
      method: 'PATCH',
      url: '/api/org/settings',
      headers: {
        origin: TRUSTED_ORIGIN,
        cookie: 'sw_session=secret-token-value',
        'x-csrf-token': 'csrf-token-value',
      },
      payload: { monthlyBudgetMicrodollars: '75000000' },
    });
    expect(okRes.statusCode).toBe(200);
    expect(okRes.json().monthlyBudgetMicrodollars).toBe('75000000');
  });

  it('PATCH /api/org/users/:userId/role enforces last-admin protection and invalidates sessions on success', async () => {
    const app = Fastify();
    const sessionService = createMockSessionService('admin');
    let adminCount = 1;
    const pool = createMockPool((sql) => {
      if (sql.includes('FOR UPDATE')) {
        return {
          rows: [
            {
              id: ADMIN_ID,
              org_id: ORG_ID,
              email_normalized: 'admin@example.com',
              role: 'admin',
              created_at: new Date('2026-01-01T00:00:00Z'),
            },
          ],
        };
      }
      if (sql.includes('COUNT(*)')) {
        return { rows: [{ admin_count: adminCount }] };
      }
      if (sql.includes('UPDATE users SET role')) {
        return {
          rows: [
            {
              id: ADMIN_ID,
              org_id: ORG_ID,
              email_normalized: 'admin@example.com',
              role: 'member',
              created_at: new Date('2026-01-01T00:00:00Z'),
            },
          ],
        };
      }
      return { rows: [] };
    });

    installAuthorizationBoundary(app, { sessionService, trustedOrigin: TRUSTED_ORIGIN });
    await registerOrgRoutes(app, { pool: pool as never, sessionService });

    const lastAdminRes = await app.inject({
      method: 'PATCH',
      url: `/api/org/users/${ADMIN_ID}/role`,
      headers: {
        origin: TRUSTED_ORIGIN,
        cookie: 'sw_session=secret-token-value',
        'x-csrf-token': 'csrf-token-value',
      },
      payload: { role: 'member' },
    });
    expect(lastAdminRes.statusCode).toBe(409);

    adminCount = 2;
    const okRes = await app.inject({
      method: 'PATCH',
      url: `/api/org/users/${ADMIN_ID}/role`,
      headers: {
        origin: TRUSTED_ORIGIN,
        cookie: 'sw_session=secret-token-value',
        'x-csrf-token': 'csrf-token-value',
      },
      payload: { role: 'member' },
    });
    expect(okRes.statusCode).toBe(200);
    expect(okRes.json().role).toBe('member');
    expect(sessionService.revokeAllUserSessions).toHaveBeenCalledWith(ORG_ID, ADMIN_ID);
  });
});
