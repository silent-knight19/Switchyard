import Fastify from 'fastify';
import { describe, expect, it, vi } from 'vitest';
import { installAuthorizationBoundary } from '../auth/authorization.js';
import type { SessionService } from '../auth/session.js';
import { AuthenticationError } from '../auth/types.js';
import { registerAuthRoutes } from './auth.js';

const TRUSTED_ORIGIN = 'http://localhost:3000';

function createMockSessionService() {
  return {
    createSession: vi.fn().mockResolvedValue({
      sessionId: 'sess-1',
      secret: 'secret-token-value',
      csrfToken: 'csrf-token-value',
      expiresAt: new Date(Date.now() + 3600_000),
    }),
    createSessionCookie: vi
      .fn()
      .mockReturnValue('sw_session=secret-token-value; HttpOnly; Path=/; SameSite=Lax'),
    createClearSessionCookie: vi
      .fn()
      .mockReturnValue('sw_session=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax'),
    extractSessionSecretFromCookieHeader: vi.fn().mockImplementation((cookie?: string) => {
      if (!cookie || !cookie.includes('sw_session=')) return null;
      return 'secret-token-value';
    }),
    resolveAndValidateSession: vi.fn().mockResolvedValue({
      valid: true,
      session: {
        id: 'sess-1',
        orgId: '11111111-1111-4111-8111-111111111111',
        userId: '22222222-2222-4222-8222-222222222222',
      },
      user: {
        id: '22222222-2222-4222-8222-222222222222',
        orgId: '11111111-1111-4111-8111-111111111111',
        role: 'admin',
        emailNormalized: 'admin@example.com',
      },
    }),
    resolveAndValidateSessionWithCsrf: vi.fn().mockResolvedValue({
      valid: true,
      session: {
        id: 'sess-1',
        orgId: '11111111-1111-4111-8111-111111111111',
        userId: '22222222-2222-4222-8222-222222222222',
      },
      user: {
        id: '22222222-2222-4222-8222-222222222222',
        orgId: '11111111-1111-4111-8111-111111111111',
        role: 'admin',
        emailNormalized: 'admin@example.com',
      },
    }),
    revokeSession: vi.fn().mockResolvedValue(true),
    reissueCsrfToken: vi.fn().mockResolvedValue({
      valid: true,
      csrfToken: 'new-csrf-token',
    }),
  } as unknown as SessionService;
}

describe('registerAuthRoutes', () => {
  it('POST /api/auth/login rejects missing or untrusted Origin with 403', async () => {
    const app = Fastify();
    const sessionService = createMockSessionService();
    installAuthorizationBoundary(app, { sessionService, trustedOrigin: TRUSTED_ORIGIN });
    await registerAuthRoutes(app, {
      pool: {} as never,
      redis: {} as never,
      sessionService,
      trustedOrigin: TRUSTED_ORIGIN,
      authService: { authenticate: vi.fn() } as never,
    });

    const res = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { origin: 'https://evil.example' },
      payload: { email: 'a@b.com', password: 'secret' },
    });

    expect(res.statusCode).toBe(403);
  });

  it('POST /api/auth/login returns generic 401 on invalid credentials', async () => {
    const app = Fastify();
    const sessionService = createMockSessionService();
    installAuthorizationBoundary(app, { sessionService, trustedOrigin: TRUSTED_ORIGIN });
    await registerAuthRoutes(app, {
      pool: {} as never,
      redis: {} as never,
      sessionService,
      trustedOrigin: TRUSTED_ORIGIN,
      authService: {
        authenticate: vi
          .fn()
          .mockRejectedValue(new AuthenticationError('INVALID_CREDENTIALS', 'bad')),
      } as never,
    });

    const res = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { origin: TRUSTED_ORIGIN },
      payload: { email: 'a@b.com', password: 'wrong' },
    });

    expect(res.statusCode).toBe(401);
    expect(res.json().message).toBe('Invalid email or password');
  });

  it('POST /api/auth/login returns 429 when rate limited', async () => {
    const app = Fastify();
    const sessionService = createMockSessionService();
    installAuthorizationBoundary(app, { sessionService, trustedOrigin: TRUSTED_ORIGIN });
    await registerAuthRoutes(app, {
      pool: {} as never,
      redis: {} as never,
      sessionService,
      trustedOrigin: TRUSTED_ORIGIN,
      authService: {
        authenticate: vi.fn().mockRejectedValue(new AuthenticationError('RATE_LIMITED', 'slow')),
      } as never,
    });

    const res = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { origin: TRUSTED_ORIGIN },
      payload: { email: 'a@b.com', password: 'wrong' },
    });

    expect(res.statusCode).toBe(429);
  });

  it('POST /api/auth/login sets HttpOnly cookie and returns principal + csrfToken', async () => {
    const app = Fastify();
    const sessionService = createMockSessionService();
    installAuthorizationBoundary(app, { sessionService, trustedOrigin: TRUSTED_ORIGIN });
    await registerAuthRoutes(app, {
      pool: {} as never,
      redis: {} as never,
      sessionService,
      trustedOrigin: TRUSTED_ORIGIN,
      authService: {
        authenticate: vi.fn().mockResolvedValue({
          id: '22222222-2222-4222-8222-222222222222',
          orgId: '11111111-1111-4111-8111-111111111111',
          role: 'admin',
          emailNormalized: 'admin@example.com',
        }),
      } as never,
    });

    const res = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { origin: TRUSTED_ORIGIN },
      payload: { email: 'admin@example.com', password: 'correct-password' },
    });

    expect(res.statusCode).toBe(200);
    expect(res.headers['set-cookie']).toContain('HttpOnly');
    expect(res.json()).toEqual({
      userId: '22222222-2222-4222-8222-222222222222',
      orgId: '11111111-1111-4111-8111-111111111111',
      role: 'admin',
      csrfToken: 'csrf-token-value',
    });
  });

  it('GET /api/auth/me and GET /api/auth/csrf require session and return principal / csrfToken', async () => {
    const app = Fastify();
    const sessionService = createMockSessionService();
    installAuthorizationBoundary(app, { sessionService, trustedOrigin: TRUSTED_ORIGIN });
    await registerAuthRoutes(app, {
      pool: {} as never,
      redis: {} as never,
      sessionService,
      trustedOrigin: TRUSTED_ORIGIN,
      authService: { authenticate: vi.fn() } as never,
    });

    const meRes = await app.inject({
      method: 'GET',
      url: '/api/auth/me',
      headers: { cookie: 'sw_session=secret-token-value' },
    });
    expect(meRes.statusCode).toBe(200);
    expect(meRes.json()).toEqual({
      userId: '22222222-2222-4222-8222-222222222222',
      orgId: '11111111-1111-4111-8111-111111111111',
      role: 'admin',
    });

    const cookie = 'sw_session=secret-token-value';
    const requestHeader = { 'x-switchyard-csrf-request': '1' };
    for (const headers of [
      { cookie },
      { cookie, ...requestHeader, 'sec-fetch-site': 'same-site' },
      { cookie, ...requestHeader, origin: 'https://untrusted.example' },
    ]) {
      const rejected = await app.inject({ method: 'GET', url: '/api/auth/csrf', headers });
      expect(rejected.statusCode).toBe(403);
    }
    const head = await app.inject({
      method: 'HEAD',
      url: '/api/auth/csrf',
      headers: { cookie, ...requestHeader },
    });
    expect(head.statusCode).toBe(404);
    expect(sessionService.reissueCsrfToken).not.toHaveBeenCalled();

    const csrfRes = await app.inject({
      method: 'GET',
      url: '/api/auth/csrf',
      headers: { cookie, ...requestHeader, 'sec-fetch-site': 'same-origin' },
    });
    expect(csrfRes.statusCode).toBe(200);
    expect(csrfRes.json()).toEqual({ csrfToken: 'new-csrf-token' });
  });

  it('POST /api/auth/logout revokes session and clears cookie', async () => {
    const app = Fastify();
    const sessionService = createMockSessionService();
    installAuthorizationBoundary(app, { sessionService, trustedOrigin: TRUSTED_ORIGIN });
    await registerAuthRoutes(app, {
      pool: {} as never,
      redis: {} as never,
      sessionService,
      trustedOrigin: TRUSTED_ORIGIN,
      authService: { authenticate: vi.fn() } as never,
    });

    const res = await app.inject({
      method: 'POST',
      url: '/api/auth/logout',
      headers: {
        origin: TRUSTED_ORIGIN,
        cookie: 'sw_session=secret-token-value',
        'x-csrf-token': 'csrf-token-value',
      },
    });
    expect(res.statusCode).toBe(204);
    expect(res.headers['set-cookie']).toContain('Max-Age=0');
  });
});
