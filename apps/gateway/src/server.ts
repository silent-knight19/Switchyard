import { createRuntimeResponseSource } from './providers/runtime-dispatch.js';
import type { PlaygroundRoutesOptions } from './routes/playground.js';
import { inspectKekEnvironment } from './vault/kek.js';
import { EnvelopeVault } from './vault/envelope.js';
import { loopbackMockResponseSource } from './providers/loopback-mock.js';
import {
  mockResponseSource,
  privateChatEnabled,
  registerPrivateChatRoute,
} from './proxy/chat-transport.js';
import { GatewayRecovery } from './recovery/gateway-recovery.js';
import { randomUUID } from 'node:crypto';
import { AdmissionOrchestrator } from './services/admission-orchestrator.js';
import { ExactCacheRepository } from './cache/exact-cache-repo.js';
import { createPgExactCacheStore, ExactCacheService } from './cache/exact-cache-service.js';
import { SyntheticMockDispatcher } from './providers/synthetic-mock.js';
import { createAttemptPersistenceQueue } from './worker/persistence-worker.js';
import { loadConfig, type GatewayConfig } from './config/index.js';
import { createLogger } from './logging/index.js';
import { createPostgresClient, type PostgresClient } from './infrastructure/postgres.js';
import { createRedisClient, type RedisClient } from './infrastructure/redis.js';
import { LifecycleCoordinator } from './lifecycle/state.js';
import { GracefulShutdownManager } from './lifecycle/shutdown.js';
import {
  acquireSingletonAndIncrementEpoch,
  type GatewaySingletonSession,
  type SingletonStartupConfig,
} from './lifecycle/singleton-epoch.js';
import { HeartbeatFencingManager, type HeartbeatClient } from './lifecycle/heartbeat-fencing.js';
import { beginGlobalRecovery } from './redis/safety.js';
import { buildApp, type AppInstance } from './app.js';

export class StartupError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'StartupError';
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface GatewayServerContext {
  config: GatewayConfig;
  app: AppInstance;
  postgres: PostgresClient;
  redis: RedisClient;
  lifecycle: LifecycleCoordinator;
  shutdownManager: GracefulShutdownManager;
  playgroundOptions?: PlaygroundRoutesOptions;
  stop(): Promise<void>;
}

type StartupSession = Pick<GatewaySingletonSession, 'epoch' | 'verifyLock' | 'release'> & {
  client: HeartbeatClient;
};

export interface RunningGatewayServerContext extends GatewayServerContext {
  gatewayEpoch: bigint;
  redisGeneration: string;
  syntheticAdmission?: AdmissionOrchestrator;
  exactCache?: ExactCacheService;
  recovery: GatewayRecovery;
  fencing: HeartbeatFencingManager;
}

export interface ServerDependencies {
  acquireSingleton?: (config: SingletonStartupConfig) => Promise<StartupSession>;
  postgres?: PostgresClient;
  redis?: RedisClient;
}

export async function createServer(
  envOverride?: Record<string, string | undefined>,
  dependencies?: ServerDependencies,
): Promise<GatewayServerContext> {
  // Step 1: Validate configuration (Fails closed on missing/invalid settings)
  const config = loadConfig(envOverride);

  // Step 2: Initialize structured logger
  const logger = createLogger({
    level: config.NODE_ENV === 'production' ? 'info' : 'debug',
    environment: config.NODE_ENV,
  });

  logger.info({ env: config.NODE_ENV, port: config.PORT }, 'Initializing Gateway server');

  let postgres: PostgresClient | null = null;
  let redis: RedisClient | null = null;
  let app: AppInstance | null = null;
  const playgroundOptions: PlaygroundRoutesOptions = {};

  // Cleanup boundary (R4): Guarantee resource cleanup on any initialization failure
  const cleanup = async () => {
    if (app) {
      try {
        await app.close();
      } catch {
        /* ignore cleanup error to preserve root cause */
      }
    }
    if (redis) {
      try {
        await redis.close();
      } catch {
        /* ignore cleanup error to preserve root cause */
      }
    }
    if (postgres) {
      try {
        await postgres.close();
      } catch {
        /* ignore cleanup error to preserve root cause */
      }
    }
  };

  try {
    const lifecycle = new LifecycleCoordinator();

    // Step 3: Initialize database connectivity (R1, R5: bounded & secret-safe)
    logger.info('Connecting to PostgreSQL');
    postgres = dependencies?.postgres ?? createPostgresClient(config);
    const pgReady = await postgres.checkReadiness(2000);
    if (!pgReady.ok) {
      const code = pgReady.code ?? 'DATABASE_CONNECT_FAILED';
      logger.error({ code }, 'PostgreSQL readiness check failed during startup');
      throw new StartupError(code, 'PostgreSQL readiness check failed during startup');
    }

    // Step 4: Initialize Redis connectivity (R1, R5: bounded & secret-safe)
    logger.info('Connecting to Redis');
    redis = dependencies?.redis ?? createRedisClient(config);
    const redisReady = await redis.checkReadiness(2000);
    if (!redisReady.ok) {
      const code = redisReady.code ?? 'REDIS_CONNECT_FAILED';
      logger.error({ code }, 'Redis readiness check failed during startup');
      throw new StartupError(code, 'Redis readiness check failed during startup');
    }

    // Step 5: Verify mandatory Redis security policy (noeviction)
    if (redisReady.policy !== 'noeviction') {
      logger.error({ policy: redisReady.policy }, 'Unsafe Redis policy: expected "noeviction"');
      throw new StartupError(
        'UNSAFE_REDIS_POLICY',
        `Unsafe Redis policy "${redisReady.policy}": expected "noeviction"`,
      );
    }

    // Step 6: Verify mandatory Redis runtime ACL restrictions (R3)
    const aclVerification = await redis.verifyAclRestrictions(2000);
    if (!aclVerification.ok) {
      const code = aclVerification.code ?? 'UNSAFE_REDIS_ACL';
      logger.error({ code }, 'Redis ACL restriction verification failed');
      throw new StartupError(
        code,
        'Redis ACL verification failed: runtime identity is not properly restricted',
      );
    }

    // Step 7: Initialize Fastify and health routes
    app = await buildApp({
      postgres,
      redis,
      lifecycle,
      logger,
      config,
      playground: playgroundOptions,
    });

    const shutdownManager = new GracefulShutdownManager({
      server: app,
      postgres,
      redis,
      lifecycle,
      logger,
    });

    return {
      config,
      app,
      postgres,
      redis,
      lifecycle,
      shutdownManager,
      playgroundOptions,
      stop: () => shutdownManager.shutdown('MANUAL'),
    };
  } catch (err) {
    await cleanup();
    throw err;
  }
}

export async function startServer(
  envOverride?: Record<string, string | undefined>,
  dependencies?: ServerDependencies,
): Promise<RunningGatewayServerContext> {
  const context = await createServer(envOverride, dependencies);
  const { app, config, lifecycle, shutdownManager } = context;

  let session: StartupSession;
  let redisGeneration: string;
  let recovery: GatewayRecovery;
  let syntheticAdmission: AdmissionOrchestrator | undefined;
  let exactCache: ExactCacheService | undefined;
  let fencing: HeartbeatFencingManager;
  try {
    if (config.NODE_ENV === 'production' && config.GATEWAY_STARTUP_PASSWORD === undefined) {
      throw new StartupError(
        'MISSING_STARTUP_CREDENTIAL',
        'Gateway startup credential is required',
      );
    }
    const acquireSingleton = dependencies?.acquireSingleton ?? acquireSingletonAndIncrementEpoch;
    session = await acquireSingleton({
      host: config.POSTGRES_HOST,
      port: config.POSTGRES_PORT,
      database: config.POSTGRES_DB,
      user: 'gateway_startup',
      password: config.GATEWAY_STARTUP_PASSWORD ?? 'switchyard_startup_password',
    });
    const singleton = session;
    const heartbeat = new HeartbeatFencingManager({
      client: singleton.client,
      verifyLock: () => singleton.verifyLock(),
      onFenced: () => {
        lifecycle.fence();
        app.log.fatal('Gateway fenced after losing singleton authority');
        void shutdownManager.shutdown('FENCED').finally(() => process.exit(1));
      },
    });
    fencing = heartbeat;
    app.addHook('onClose', async () => {
      heartbeat.stop();
      await singleton.release();
    });
    heartbeat.start();
    if (!(await heartbeat.runHeartbeatTick())) {
      throw new StartupError('GATEWAY_FENCED', 'Gateway lost its singleton lock during startup');
    }
    redisGeneration = await beginGlobalRecovery(context.redis.redis, session.epoch);
    const recoveryMonitor = new GatewayRecovery(context.redis.redis, session.epoch);
    recovery = recoveryMonitor;
    app.addHook('preClose', async () => recoveryMonitor.stop());
    if (lifecycle.isFenced()) {
      throw new StartupError('GATEWAY_FENCED', 'Gateway lost its singleton lock during startup');
    }
    const inspection = inspectKekEnvironment(config);
    if (config.OPENAI_PROVIDER_ENABLED && inspection.status !== 'valid') {
      throw new StartupError(
        'MISSING_VAULT',
        'OpenAI dispatch requires a configured credential vault',
      );
    }
    const vault = inspection.status === 'valid' ? new EnvelopeVault(inspection.keyring) : undefined;
    const enabledProviders = new Set<string>();
    if (privateChatEnabled(config)) enabledProviders.add('mock');
    if (config.OPENAI_PROVIDER_ENABLED) enabledProviders.add('openai');
    if (vault) {
      enabledProviders.add('gemini');
      enabledProviders.add('groq');
    }

    if (config.MOCK_PROVIDER_ENABLED || config.OPENAI_PROVIDER_ENABLED) {
      if (!config.EXACT_CACHE_HMAC_SECRET) {
        throw new StartupError(
          'MISSING_EXACT_CACHE_SECRET',
          'Exact cache requires a configured EXACT_CACHE_HMAC_SECRET when inference providers are enabled',
        );
      }
      const gatewayInstanceId = randomUUID();
      const exactCacheRepo = new ExactCacheRepository(context.postgres.pool);
      const exactCacheStore = createPgExactCacheStore(exactCacheRepo, context.postgres.pool, {
        gatewayInstanceId,
        gatewayEpoch: session.epoch,
      });
      exactCache = new ExactCacheService(exactCacheStore, config.EXACT_CACHE_HMAC_SECRET, {
        isHealthy: () => !lifecycle.isFenced() && !fencing.isFenced(),
      });
      const persistenceQueue = createAttemptPersistenceQueue({
        host: config.REDIS_HOST,
        port: config.REDIS_PORT,
        username: config.REDIS_USER,
        password: config.REDIS_PASSWORD,
        ...(config.REDIS_TLS ? { tls: {} } : {}),
        connectTimeout: 2000,
        commandTimeout: 2000,
        maxRetriesPerRequest: 1,
      });
      persistenceQueue.on('error', () => app.log.warn('Attempt persistence queue unavailable'));
      app.addHook('onClose', () => persistenceQueue.disconnect());
      const dispatcher = new SyntheticMockDispatcher();
      syntheticAdmission = new AdmissionOrchestrator(
        context.postgres.pool,
        context.redis.redis,
        dispatcher,
        {
          gatewayInstanceId,
          gatewayEpoch: session.epoch,
          recovery,
          fencing,
          concurrencyLimits: { global: 64, org: 16, provider: 64 },
          persistenceQueue,
          enabledProviders,
          exactCache,
          ...(config.MOCK_FALLBACK_ENABLED && config.MOCK_PROVIDER_ENABLED
            ? { mockFallbackEnabled: true }
            : {}),
        },
      );
    }
    if (syntheticAdmission) {
      const mockSource = privateChatEnabled(config)
        ? config.MOCK_UPSTREAM_PORT === undefined
          ? mockResponseSource(new SyntheticMockDispatcher())
          : loopbackMockResponseSource(config.MOCK_UPSTREAM_PORT)
        : undefined;

      const runtimeSource = createRuntimeResponseSource({
        pool: context.postgres.pool,
        ...(vault ? { vault } : {}),
        openAiEnabled: Boolean(config.OPENAI_PROVIDER_ENABLED),
        geminiEnabled: Boolean(vault),
        groqEnabled: Boolean(vault),
        ...(mockSource ? { sources: { mock: mockSource } } : {}),
      });

      if (privateChatEnabled(config) || config.OPENAI_PROVIDER_ENABLED) {
        registerPrivateChatRoute(app, syntheticAdmission, runtimeSource, config.BROWSER_ORIGIN);
      }
      if (context.playgroundOptions) {
        context.playgroundOptions.admission = syntheticAdmission;
        context.playgroundOptions.open = runtimeSource;
      }
    }
    await app.listen({ port: config.PORT, host: config.HOST });
    lifecycle.setReady();
    app.log.info({ port: config.PORT, host: config.HOST }, 'Gateway server is listening and ready');
  } catch (err) {
    await shutdownManager.shutdown('STARTUP_FAILED').catch(() => {});
    throw err;
  }

  // Step 9: Register process shutdown hooks
  const handleSignal = (signal: string) => {
    app.log.info({ signal }, 'Process signal received; shutting down');
    shutdownManager.shutdown(signal).then(
      () => {
        process.exit(0);
      },
      (err) => {
        app.log.error({ err }, 'Fatal error during graceful shutdown');
        process.exit(1);
      },
    );
  };

  process.once('SIGTERM', () => handleSignal('SIGTERM'));
  process.once('SIGINT', () => handleSignal('SIGINT'));

  return {
    ...context,
    gatewayEpoch: session.epoch,
    redisGeneration,
    fencing,
    recovery,
    ...(syntheticAdmission ? { syntheticAdmission } : {}),
    ...(exactCache ? { exactCache } : {}),
  };
}
