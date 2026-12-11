import crypto from 'node:crypto';
import fastify from 'fastify';
import pg from 'pg';
import Redis from 'ioredis';
import { MOCK_DETERMINISTIC_MODEL } from '@switchyard/shared';
import { installAuthorizationBoundary } from '../apps/gateway/src/auth/authorization.js';
import { SessionService } from '../apps/gateway/src/auth/session.js';
import { generateKeyMaterial } from '../apps/gateway/src/auth/virtual-key.js';
import { VirtualKeyAuthenticatorService } from '../apps/gateway/src/auth/virtual-key-authenticator.js';
import { VirtualKeyRateLimiter } from '../apps/gateway/src/auth/virtual-key-rate-limiter.js';
import { loadConfig } from '../apps/gateway/src/config/index.js';
import { runMigrations } from '../apps/gateway/src/db/migrate.js';
import {
  bootstrapDatabase,
  createDisposableDatabase,
  createRolePasswords,
  roleConnectionString,
  startDisposableCluster,
} from '../apps/gateway/src/db/test/disposable-pg.js';
import { startDisposableRedis } from '../apps/gateway/src/auth/test/disposable-redis.js';
import { ProviderCircuitBreaker } from '../apps/gateway/src/providers/circuit-breaker.js';
import type { ResponseSource } from '../apps/gateway/src/providers/contracts.js';
import { loopbackMockResponseSource } from '../apps/gateway/src/providers/loopback-mock.js';
import { registerPrivateChatRoute } from '../apps/gateway/src/proxy/chat-transport.js';
import {
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
} from '../apps/gateway/src/redis/keys.js';
import { inspectRedisRunId } from '../apps/gateway/src/redis/safety.js';
import {
  AdmissionOrchestrator,
  GatewayAttemptFinalizer,
} from '../apps/gateway/src/services/admission-orchestrator.js';

export const BENCH_ORG_ID = '11111111-1111-4111-8111-111111111111';
export const BENCH_VK_ID = '66666666-6666-4666-8666-666666666667';
export const BENCH_GATEWAY_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

export function currentUtcBillingPeriod(): string {
  const now = new Date();
  return `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, '0')}`;
}

export interface BenchGateway {
  baseUrl: string;
  apiKey: string;
  pool: pg.Pool;
  redis: Redis;
  orgId: string;
  billingPeriod: string;
  cleanup: () => Promise<void>;
}

export async function startBenchGateway(options?: {
  initialBudgetMicrodollars?: number;
  responseSource?: ResponseSource;
}): Promise<BenchGateway> {
  const initialBudget = options?.initialBudgetMicrodollars ?? 100_000_000;
  const billingPeriod = currentUtcBillingPeriod();

  const cluster = await startDisposableCluster();
  const db = await createDisposableDatabase(cluster, 'switchyard_bench');
  const passwords = createRolePasswords();
  await bootstrapDatabase(db, passwords);

  const migrator = new pg.Pool({
    connectionString: roleConnectionString(db.url, 'gateway_migrator', passwords.gateway_migrator),
  });
  try {
    await runMigrations(migrator);
  } finally {
    await migrator.end();
  }

  const appUrl = roleConnectionString(db.url, 'gateway_app', passwords.gateway_app);
  const pool = new pg.Pool({ connectionString: appUrl });
  const ownerPool = new pg.Pool({ connectionString: db.url });

  const redisCluster = await startDisposableRedis();
  const redis = new Redis(redisCluster.url, { password: redisCluster.password });
  const globalGen = await inspectRedisRunId(redis);
  const orgGen = `gen-org-${crypto.randomUUID()}`;

  await redis.set(GLOBAL_ADMISSION_GATE_KEY, 'open');
  await redis.set(GLOBAL_ADMISSION_GENERATION_KEY, globalGen);

  const keyMaterial = generateKeyMaterial('live');
  await ownerPool.query(
    `INSERT INTO organizations (id, name, slug, budget_limit_microdollars, billing_period_utc)
     VALUES ($1, 'Bench Org', 'bench-org', $2, $3)
     ON CONFLICT (id) DO UPDATE SET budget_limit_microdollars = EXCLUDED.budget_limit_microdollars`,
    [BENCH_ORG_ID, initialBudget, billingPeriod],
  );
  await ownerPool.query(
    `INSERT INTO virtual_keys (id, organization_id, name, key_prefix, key_hash, status, rate_limit_rpm, rate_limit_tpm, max_concurrent_requests)
     VALUES ($1, $2, 'bench-key', $3, $4, 'active', 100000, 10000000, 1000)
     ON CONFLICT (id) DO UPDATE SET key_hash = EXCLUDED.key_hash, status = 'active'`,
    [BENCH_VK_ID, BENCH_ORG_ID, keyMaterial.prefix, keyMaterial.hash],
  );

  const orgKeys = orgPeriodControlKeys(BENCH_ORG_ID, billingPeriod);
  const genKeys = orgPeriodGenerationKeys(BENCH_ORG_ID, billingPeriod);
  await redis.set(orgKeys.budgetRemaining, String(initialBudget));
  await redis.set(orgKeys.budgetReserved, '0');
  await redis.set(orgKeys.budgetSpent, '0');
  await redis.set(genKeys.generation, orgGen);

  const config = loadConfig({
    NODE_ENV: 'test',
    DATABASE_URL: appUrl,
    REDIS_URL: redisCluster.url,
    BROWSER_ORIGIN: 'http://127.0.0.1:3000',
    SESSION_SECRET: 'bench-session-secret-0123456789abcdef',
    PRIVATE_CHAT_ENABLED: 'true',
  });

  const app = fastify({ logger: false });
  const sessionService = new SessionService({
    pool,
    config,
    environment: 'test',
    cookieOptions: { secure: false, isProduction: false },
  });

  installAuthorizationBoundary(app, {
    sessionService,
    trustedOrigin: config.BROWSER_ORIGIN,
    virtualKeyAuthenticator: new VirtualKeyAuthenticatorService({
      pool,
      rateLimiter: new VirtualKeyRateLimiter(redis),
    }),
  });

  const orchestrator = new AdmissionOrchestrator({
    pool,
    redis,
    gatewayInstanceId: BENCH_GATEWAY_ID,
    globalGeneration: globalGen,
    isFenced: () => false,
    circuitBreaker: new ProviderCircuitBreaker({
      failureThreshold: 5,
      cooldownMs: 30_000,
    }),
  });
  const finalizer = new GatewayAttemptFinalizer({ pool, redis });

  registerPrivateChatRoute(app, {
    admitAndDispatch: async (input) =>
      orchestrator.admitAndDispatch({
        ...input,
        orgGeneration: orgGen,
      }),
    open: options?.responseSource ?? loopbackMockResponseSource,
    finalizer,
    maxConcurrentStreams: 500,
    isFenced: () => false,
  });

  await app.listen({ port: 0, host: '127.0.0.1' });
  const addr = app.server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    apiKey: keyMaterial.plaintext,
    pool,
    redis,
    orgId: BENCH_ORG_ID,
    billingPeriod,
    cleanup: async () => {
      await app.close();
      await pool.end();
      await ownerPool.end();
      await redis.quit();
      await redisCluster.stop();
      await db.drop();
      await cluster.stop();
    },
  };
}

export { MOCK_DETERMINISTIC_MODEL };
