import type { FastifyReply, FastifyRequest } from 'fastify';
import type pg from 'pg';
import type { Redis } from 'ioredis';
import type { AppInstance } from '../app.js';
import type { BrowserPrincipal } from '../auth/authorization.js';
import { assertCanonicalOrigin, validateOrigin } from '../auth/csrf.js';
import { LoginRateLimiter } from '../auth/rate-limiter.js';
import { AuthenticationService } from '../auth/service.js';
import type { SessionService } from '../auth/session.js';
import { AuthenticationError } from '../auth/types.js';

export interface AuthRoutesOptions {
  pool: pg.Pool;
  redis: Redis;
  sessionService: SessionService;
  trustedOrigin: string;
  authService?: AuthenticationService;
}

export async function registerAuthRoutes(
  app: AppInstance,
  options: AuthRoutesOptions,
): Promise<void> {
  const trustedOrigin = assertCanonicalOrigin(options.trustedOrigin);
  const authService =
    options.authService ??
    new AuthenticationService({
      pool: options.pool,
      rateLimiter: new LoginRateLimiter(options.redis),
    });

  // POST /api/auth/login — public endpoint with strict Origin check, rate limiting, and generic errors
  app.post(
    '/api/auth/login',
    {
      config: {
        authz: {
          principal: 'anonymous',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const originCheck = validateOrigin(req.headers.origin, trustedOrigin);
      if (!originCheck.valid) {
        return reply.status(403).send({
          statusCode: 403,
          error: 'Forbidden',
          message: 'Origin not allowed',
        });
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const email = body.email;
      const password = body.password;

      try {
        const user = await authService.authenticate(email, password, req.ip);
        const session = await options.sessionService.createSession(user.orgId, user.id);

        reply.header('Set-Cookie', options.sessionService.createSessionCookie(session.secret));
        return reply.status(200).send({
          userId: user.id,
          orgId: user.orgId,
          role: user.role,
          csrfToken: session.csrfToken,
        });
      } catch (err) {
        if (err instanceof AuthenticationError) {
          if (err.reason === 'RATE_LIMITED') {
            return reply.status(429).send({
              statusCode: 429,
              error: 'Too Many Requests',
              message: 'Too many login attempts. Please try again later.',
            });
          }
          if (err.reason === 'SERVICE_UNAVAILABLE') {
            return reply.status(503).send({
              statusCode: 503,
              error: 'Service Unavailable',
              message: 'Authentication service unavailable',
            });
          }
          return reply.status(401).send({
            statusCode: 401,
            error: 'Unauthorized',
            message: 'Invalid email or password',
          });
        }
        throw err;
      }
    },
  );

  // POST /api/auth/logout — browser-authenticated + CSRF-protected by authorization boundary
  app.post(
    '/api/auth/logout',
    {
      config: {
        authz: {
          principal: 'browser',
          minRole: 'member',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const secret = options.sessionService.extractSessionSecretFromCookieHeader(
        req.headers.cookie,
      );
      if (secret) {
        await options.sessionService.revokeSession(secret);
      }
      reply.header('Set-Cookie', options.sessionService.createClearSessionCookie());
      return reply.status(204).send();
    },
  );

  // GET /api/auth/me — returns current authenticated browser principal
  app.get(
    '/api/auth/me',
    {
      config: {
        authz: {
          principal: 'browser',
          minRole: 'member',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const principal = req.principal as BrowserPrincipal;
      return reply.status(200).send({
        userId: principal.userId,
        orgId: principal.orgId,
        role: principal.role,
      });
    },
  );

  // GET /api/auth/csrf — reissues a session-bound CSRF token
  app.get(
    '/api/auth/csrf',
    {
      exposeHeadRoute: false,
      config: {
        authz: {
          principal: 'browser',
          minRole: 'member',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      // Reissuing invalidates the current token. Require an explicit same-origin fetch
      // so a navigation carrying a SameSite=Lax cookie cannot rotate it.
      const fetchSite = req.headers['sec-fetch-site'];
      const origin = req.headers.origin;
      if (
        req.headers['x-switchyard-csrf-request'] !== '1' ||
        (fetchSite !== undefined && fetchSite !== 'same-origin') ||
        (origin !== undefined && !validateOrigin(origin, trustedOrigin).valid)
      ) {
        return reply.code(403).send({ message: 'Same-origin CSRF token request required' });
      }
      const secret = options.sessionService.extractSessionSecretFromCookieHeader(
        req.headers.cookie,
      );
      if (!secret) {
        return reply.status(401).send({
          statusCode: 401,
          error: 'Unauthorized',
          message: 'Authentication required',
        });
      }
      const result = await options.sessionService.reissueCsrfToken(secret);
      return reply.status(200).send({
        csrfToken: result.csrfToken,
      });
    },
  );
}
