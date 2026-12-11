import { privateChatEnabled } from './proxy/chat-transport.js';
import { VirtualKeyAuthenticatorService } from './auth/virtual-key-authenticator.js';
import { VirtualKeyRateLimiter } from './auth/virtual-key-rate-limiter.js';
import fastify from 'fastify';
import type pino from 'pino';
import type { GatewayConfig } from './config/index.js';
import type { PostgresClient } from './infrastructure/postgres.js';
import type { RedisClient } from './infrastructure/redis.js';
import type { LifecycleCoordinator } from './lifecycle/state.js';
import { registerHealthRoutes } from './routes/health.js';
import { registerVirtualKeyRoutes } from './routes/virtual-keys.js';
import { registerProviderKeyRoutes } from './routes/provider-keys.js';
import { registerObservabilityRoutes } from './routes/observability.js';
import { registerPlaygroundRoutes, type PlaygroundRoutesOptions } from './routes/playground.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerOrgRoutes } from './routes/org.js';
import { getSafeRouteIdentifier } from './logging/serializers.js';
import { SessionService } from './auth/session.js';
import { installAuthorizationBoundary } from './auth/authorization.js';
import { inspectKekEnvironment } from './vault/kek.js';
import { EnvelopeVault } from './vault/envelope.js';

export type AppInstance = ReturnType<typeof fastify>;

export interface BuildAppOptions {
  postgres: PostgresClient;
  redis: RedisClient;
  lifecycle: LifecycleCoordinator;
  logger: pino.Logger;
  config: GatewayConfig;
  vault?: EnvelopeVault | undefined;
  playground?: PlaygroundRoutesOptions;
}

export async function buildApp(options: BuildAppOptions): Promise<AppInstance> {
  const { postgres, redis, lifecycle, logger, config } = options;

  let vault = options.vault;
  if (!vault) {
    const kekInspection = inspectKekEnvironment(config);
    if (kekInspection.status === 'valid') {
      vault = new EnvelopeVault(kekInspection.keyring);
    }
  }

  const app = fastify({
    loggerInstance: logger,
    disableRequestLogging: true,
  });

  app.addHook('onRequest', async (request, reply) => {
    if (request.url.startsWith('/api/') || request.url.startsWith('/v1/')) {
      reply.header('Cache-Control', 'no-store');
    }
    if (lifecycle.isFenced()) {
      return reply.code(503).send({ error: 'Gateway unavailable' });
    }
  });

  // Construct application-scoped session service reusing Postgres pool
  const sessionService = new SessionService({
    pool: postgres.pool,
    config,
    environment: config.NODE_ENV,
    cookieOptions: {
      secure: config.COOKIE_SECURE,
      isProduction: config.NODE_ENV === 'production',
    },
  });

  // Install default-deny authorization boundary before any routes are registered (SW-1.5.4)
  installAuthorizationBoundary(app, {
    sessionService,
    trustedOrigin: config.BROWSER_ORIGIN,
    ...(privateChatEnabled(config) || config.OPENAI_PROVIDER_ENABLED
      ? {
          virtualKeyAuthenticator: new VirtualKeyAuthenticatorService({
            pool: postgres.pool,
            rateLimiter: new VirtualKeyRateLimiter(redis.redis),
          }),
        }
      : {}),
  });

  // Safe Request Lifecycle Logging (Finding 4): Log route templates or allowlisted identifiers only; never raw paths or query strings
  app.addHook('onRequest', async (req) => {
    const safeRoute = getSafeRouteIdentifier(req.url, req.routeOptions?.url);
    logger.info(
      {
        requestId: req.id,
        method: req.method,
        route: safeRoute,
      },
      'Incoming request',
    );
  });

  app.addHook('onResponse', async (req, reply) => {
    const safeRoute = getSafeRouteIdentifier(req.url, req.routeOptions?.url);
    logger.info(
      {
        requestId: req.id,
        method: req.method,
        route: safeRoute,
        statusCode: reply.statusCode,
        responseTimeMs: reply.elapsedTime,
      },
      'Request completed',
    );
  });

  await registerHealthRoutes(app, { postgres, redis, lifecycle });
  await registerAuthRoutes(app, {
    pool: postgres.pool,
    redis: redis.redis,
    sessionService,
    trustedOrigin: config.BROWSER_ORIGIN,
  });
  await registerOrgRoutes(app, { pool: postgres.pool, sessionService });
  await registerVirtualKeyRoutes(app, { pool: postgres.pool });
  await registerProviderKeyRoutes(app, { pool: postgres.pool, vault });
  await registerObservabilityRoutes(app, { pool: postgres.pool });
  await registerPlaygroundRoutes(app, options.playground, postgres.pool);

  return app;
}
