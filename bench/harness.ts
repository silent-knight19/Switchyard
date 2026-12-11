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
import { SyntheticMockDispatcher } from '../apps/gateway/src/providers/synthetic-mock.js';
import type { OpenSyntheticResponse } from '../apps/gateway/src/proxy/chat-transport.js';
import { registerPrivateChatRoute } from '../apps/gateway/src/proxy/chat-transport.js';
import {
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
} from '../apps/gateway/src/redis/keys.js';
import { inspectRedisRunId } from '../apps/gateway/src/redis/safety.js';
import { AdmissionOrchestrator } from '../apps/gateway/src/services/admission-orchestrator.js';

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
  responseSource?: OpenSyntheticResponse;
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
  const redis = new Redis({
    host: redisCluster.host,
    port: redisCluster.port,
    username: redisCluster.appUsername,
    password: redisCluster.appPassword,
    maxRetriesPerRequest: 1,
    enableReadyCheck: true,
    lazyConnect: true,
  });
  await redis.connect();
  const globalGen = `${await inspectRedisRunId(redis)}|1`;
  const orgGen = `gen-org-${crypto.randomUUID()}`;

  await redis.mset({
    [GLOBAL_ADMISSION_GATE_KEY]: 'ready',
    [GLOBAL_ADMISSION_GENERATION_KEY]: globalGen,
  });

  await ownerPool.query(
    `INSERT INTO public.gateway_control (id, gateway_epoch, updated_at)
     VALUES (1, 1, clock_timestamp())
     ON CONFLICT (id) DO UPDATE SET gateway_epoch = 1, updated_at = clock_timestamp()`,
  );

  const keyMaterial = generateKeyMaterial();
  await ownerPool.query(
    `INSERT INTO public.organizations (id, name, monthly_budget_microdollars, kek_version, wrapped_dek, dek_iv, dek_auth_tag)
     VALUES ($1, 'Bench Org', $2, 1, decode('deadbeef', 'hex'), decode('000000000000000000000000', 'hex'), decode('00000000000000000000000000000000', 'hex'))
     ON CONFLICT (id) DO UPDATE SET monthly_budget_microdollars = EXCLUDED.monthly_budget_microdollars`,
    [BENCH_ORG_ID, initialBudget],
  );
  await ownerPool.query(
    `INSERT INTO public.virtual_keys (id, org_id, name, key_prefix, key_hash, allowed_models, rpm_limit, tpm_limit, concurrent_stream_limit)
     VALUES ($1, $2, 'bench-key', $3, $4, $5, 100000, 10000000, 1000)
     ON CONFLICT (id) DO UPDATE SET key_hash = EXCLUDED.key_hash, revoked_at = NULL`,
    [
      BENCH_VK_ID,
      BENCH_ORG_ID,
      keyMaterial.keyPrefix,
      keyMaterial.keyHash,
      [MOCK_DETERMINISTIC_MODEL.modelId],
    ],
  );

  const orgKeys = orgPeriodControlKeys(BENCH_ORG_ID, billingPeriod);
  const genKeys = orgPeriodGenerationKeys(BENCH_ORG_ID, billingPeriod, orgGen);
  await redis.mset({
    [orgKeys.budgetGate]: 'ready',
    [orgKeys.activeGeneration]: orgGen,
    [genKeys.settledSpend]: '0',
    [genKeys.resTotal]: '0',
    [genKeys.expiredHoldTotal]: '0',
    [genKeys.pendingTotal]: '0',
  });

  const config = loadConfig({
    NODE_ENV: 'test',
    HOST: '127.0.0.1',
    PORT: '3000',
    POSTGRES_HOST: '127.0.0.1',
    POSTGRES_PORT: '5432',
    POSTGRES_DB: 'switchyard',
    POSTGRES_USER: 'gateway_app',
    POSTGRES_PASSWORD: passwords.gateway_app,
    REDIS_HOST: redisCluster.host,
    REDIS_PORT: String(redisCluster.port),
    REDIS_USER: redisCluster.appUsername,
    REDIS_PASSWORD: redisCluster.appPassword,
    BROWSER_ORIGIN: 'http://127.0.0.1:3000',
    MOCK_PROVIDER_ENABLED: 'true',
    COOKIE_SECURE: 'false',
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
      rateLimiter: new VirtualKeyRateLimiter(redis, { ipLimit: 100000, ipWindowSeconds: 900 }),
    }),
  });

  const dispatcher = new SyntheticMockDispatcher();
  const orchestrator = new AdmissionOrchestrator(pool, redis, dispatcher, {
    gatewayInstanceId: BENCH_GATEWAY_ID,
    gatewayEpoch: 1n,
    fencing: {
      isFenced: () => false,
      getFencedReason: () => null,
      registerActiveStream: () => () => {},
    },
    concurrencyLimits: { global: 500, org: 500, provider: 500 },
  });

  const openSource: OpenSyntheticResponse =
    options?.responseSource ??
    (async (req, stream) => {
      const attempt = await dispatcher.dispatch(req);
      const encoder = new TextEncoder();
      return {
        contentType: stream ? 'text/event-stream' : 'application/json',
        bytes: (async function* () {
          if (stream) {
            yield encoder.encode(
              `data: ${JSON.stringify({ kind: 'content', text: 'bench-ok' })}\n\n`,
            );
            yield encoder.encode('data: [DONE]\n\n');
          } else {
            yield encoder.encode(
              JSON.stringify({
                kind: 'completed',
                text: 'bench-ok',
                usage: {
                  inputTokens: attempt.tokensIn ?? 1,
                  outputTokens: attempt.tokensOut ?? 1,
                },
              }),
            );
          }
        })(),
        attempt,
      };
    });

  registerPrivateChatRoute(app, orchestrator, openSource, config.BROWSER_ORIGIN);

  await app.listen({ port: 0, host: '127.0.0.1' });
  const addr = app.server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    apiKey: keyMaterial.rawKey,
    pool,
    redis,
    orgId: BENCH_ORG_ID,
    billingPeriod,
    cleanup: async () => {
      await app.close();
      await pool.end();
      await ownerPool.end();
      redis.disconnect();
      await redisCluster.stop();
      await db.drop();
      await cluster.stop();
    },
  };
}

export { MOCK_DETERMINISTIC_MODEL };
