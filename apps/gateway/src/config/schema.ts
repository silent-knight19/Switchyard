import { z } from 'zod';
import type { ConfigIssue } from './errors.js';
import { isSensitiveKey } from '../logging/redaction.js';
import { formatSafeZodMessage } from '../logging/serializers.js';
import { assertCanonicalOrigin, isLoopbackOrUnspecifiedHost } from '../auth/csrf.js';
import { inspectKekEnvironment } from '../vault/kek.js';

const FORBIDDEN_SECURITY_FLAGS = [
  'FAIL_OPEN',
  'ALLOW_FAIL_OPEN',
  'BYPASS_AUTH',
  'ALLOW_INSECURE_AUTH',
  'BYPASS_RLS',
  'DISABLE_TENANT_ISOLATION',
  'DISABLE_AUTH',
  'INSECURE_MODE',
] as const;

const SENSITIVE_FIELD_NAMES = new Set([
  'POSTGRES_PASSWORD',
  'GATEWAY_STARTUP_PASSWORD',
  'REDIS_PASSWORD',
  'SESSION_SECRET',
  'COOKIE_SECRET',
  'CSRF_SECRET',
  'MASTER_KEY',
  'KEK',
  'MASTER_KEK_V1',
  'MASTER_KEK_V2',
  'DEK',
  'API_KEY',
  'EXACT_CACHE_HMAC_SECRET',
]);

const strictBoolean = z.string().transform((val, ctx) => {
  if (val === 'true') return true;
  if (val === 'false') return false;
  ctx.addIssue({
    code: z.ZodIssueCode.custom,
    message: 'Expected "true" or "false"',
  });
  return z.NEVER;
});

const portNumber = z.string().transform((val, ctx) => {
  const num = Number(val);
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: 'Expected integer between 1 and 65535',
    });
    return z.NEVER;
  }
  return num;
});

export const rawEnvSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']),
    PORT: portNumber.default(3000),
    HOST: z.string().min(1).default('127.0.0.1'),

    // PostgreSQL (runtime connects as restricted gateway_app role; review finding DB-12)
    POSTGRES_HOST: z.string().min(1).default('127.0.0.1'),
    POSTGRES_PORT: portNumber.default(5432),
    POSTGRES_DB: z.string().min(1).default('switchyard'),
    POSTGRES_USER: z.string().min(1).default('gateway_app'),
    POSTGRES_PASSWORD: z.string().min(1).default('switchyard_app_password'),

    GATEWAY_STARTUP_PASSWORD: z.string().min(1).optional(),

    // Redis
    REDIS_HOST: z.string().min(1).default('127.0.0.1'),
    REDIS_PORT: portNumber.default(6379),
    REDIS_USER: z.string().min(1).default('switchyard_app'),
    REDIS_PASSWORD: z.string().min(1).default('switchyard_app_password'),
    REDIS_MAXMEMORY_POLICY: z.string().default('noeviction'),
    REDIS_TLS: strictBoolean.default(false),

    // Security & Feature Flags
    COOKIE_SECURE: strictBoolean.default(false),
    TLS_VERIFY: strictBoolean.default(true),
    OPENAI_PROVIDER_ENABLED: strictBoolean.optional(),
    MOCK_PROVIDER_ENABLED: strictBoolean.default(false),
    MOCK_FALLBACK_ENABLED: strictBoolean.optional(),
    MOCK_UPSTREAM_PORT: portNumber.optional(),
    DEMO_SEEDING_ENABLED: strictBoolean.default(false),
    BROWSER_ORIGIN: z.string().min(1).default('http://127.0.0.1:3000'),

    // Versioned KEK configuration for provider credential envelope encryption
    // (SW-1.7.1/SW-1.7.2). Absent configuration leaves the vault uninitialised; partial or
    // malformed configuration is rejected below. SW-1.7.3 must require valid KEKs before exposing
    // provider-credential management routes.
    MASTER_KEK_V1: z.string().optional(),
    MASTER_KEK_V2: z.string().optional(),
    ACTIVE_KEK_VERSION: z.string().optional(),

    // Dedicated HMAC-SHA256 secret for canonical exact-cache request keys (P5-F01).
    // Must be at least 32 characters (256 bits) when supplied and is required when inference
    // providers are enabled at gateway startup.
    EXACT_CACHE_HMAC_SECRET: z.string().min(32).optional(),

    // Optional Upstream Endpoints
    UPSTREAM_ENDPOINT_URL: z
      .string()
      .refine(
        (val) => {
          try {
            const url = new URL(val);
            if (url.protocol !== 'http:' && url.protocol !== 'https:') {
              return false;
            }
            // Reject embedded credentials in URLs (e.g. http://user:pass@host)
            if (url.username || url.password) {
              return false;
            }
            return true;
          } catch {
            return false;
          }
        },
        {
          message:
            'Malformed endpoint URL: expected valid http:// or https:// URL without embedded credentials',
        },
      )
      .optional(),
  })
  .superRefine((data, ctx) => {
    // Invariant: Redis maxmemory-policy must be noeviction across all profiles
    if (data.REDIS_MAXMEMORY_POLICY !== 'noeviction') {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['REDIS_MAXMEMORY_POLICY'],
        message: 'Unsafe Redis policy: must be "noeviction" to prevent silent monetary eviction',
      });
    }

    // Invariant (SW-1.5.3, CSRF-02): Canonical browser origin validation
    let parsedOriginUrl: URL | null = null;
    try {
      assertCanonicalOrigin(data.BROWSER_ORIGIN);
      parsedOriginUrl = new URL(data.BROWSER_ORIGIN);
    } catch (err) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['BROWSER_ORIGIN'],
        message: err instanceof Error ? err.message : 'Invalid browser origin configuration',
      });
    }

    if (data.OPENAI_PROVIDER_ENABLED && data.MOCK_PROVIDER_ENABLED) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['OPENAI_PROVIDER_ENABLED'],
        message: 'Select one active provider profile',
      });
    }

    // Invariants for production profile
    if (data.NODE_ENV === 'production') {
      // Invariant (SW-1.5.3, CSRF-01): Production profile requires explicit HTTPS non-loopback browser origin
      if (
        data.BROWSER_ORIGIN === 'http://127.0.0.1:3000' ||
        !data.BROWSER_ORIGIN.startsWith('https://') ||
        (parsedOriginUrl !== null && isLoopbackOrUnspecifiedHost(parsedOriginUrl.hostname))
      ) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['BROWSER_ORIGIN'],
          message:
            'Production profile requires an explicit non-loopback HTTPS browser origin (BROWSER_ORIGIN)',
        });
      }
      // Invariant (R6): Production upstream origin restrictions
      if (data.UPSTREAM_ENDPOINT_URL !== undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['UPSTREAM_ENDPOINT_URL'],
          message:
            'Custom upstream endpoint URL overrides are prohibited in production profile pending provider allowlist specification',
        });
      }
      if (!data.COOKIE_SECURE) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['COOKIE_SECURE'],
          message: 'Production profile requires secure cookies (COOKIE_SECURE=true)',
        });
      }

      if (!data.TLS_VERIFY) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['TLS_VERIFY'],
          message: 'Production profile requires TLS verification (TLS_VERIFY=true)',
        });
      }

      if (data.MOCK_PROVIDER_ENABLED) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['MOCK_PROVIDER_ENABLED'],
          message: 'Mock provider is prohibited in production profile',
        });
      }

      if (data.DEMO_SEEDING_ENABLED) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['DEMO_SEEDING_ENABLED'],
          message: 'Demo seeding is prohibited in production profile',
        });
      }

      // Default development credentials must be rejected in production
      const insecureDevPasswords = [
        'switchyard_dev_password',
        'switchyard_app_password',
        'password',
        'postgres',
        'admin',
        'root',
      ];
      if (insecureDevPasswords.includes(data.POSTGRES_PASSWORD)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['POSTGRES_PASSWORD'],
          message: 'Default development credentials are prohibited in production profile',
        });
      }
      if (
        data.GATEWAY_STARTUP_PASSWORD !== undefined &&
        [...insecureDevPasswords, 'switchyard_startup_password'].includes(
          data.GATEWAY_STARTUP_PASSWORD,
        )
      ) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['GATEWAY_STARTUP_PASSWORD'],
          message: 'Default development credentials are prohibited in production profile',
        });
      }
      if (insecureDevPasswords.includes(data.REDIS_PASSWORD)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['REDIS_PASSWORD'],
          message: 'Default development credentials are prohibited in production profile',
        });
      }
      if (data.OPENAI_PROVIDER_ENABLED && !data.EXACT_CACHE_HMAC_SECRET) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['EXACT_CACHE_HMAC_SECRET'],
          message: 'Production inference requires a configured EXACT_CACHE_HMAC_SECRET',
        });
      }
      if (
        data.EXACT_CACHE_HMAC_SECRET !== undefined &&
        (new Set(data.EXACT_CACHE_HMAC_SECRET).size < 8 ||
          /^(test|dev|changeme|placeholder|switchyard)/i.test(data.EXACT_CACHE_HMAC_SECRET))
      ) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['EXACT_CACHE_HMAC_SECRET'],
          message: 'Weak or placeholder EXACT_CACHE_HMAC_SECRET is prohibited in production',
        });
      }
    }

    // KEK configuration (SW-1.7.1): absent is permitted so existing startup and non-vault tests
    // remain compatible. Any supplied KEK configuration must be complete, canonical, and
    // internally consistent. Validation messages never reproduce secret environment values.
    const kekInspection = inspectKekEnvironment(data);
    if (kekInspection.status === 'invalid') {
      for (const issue of kekInspection.issues) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: [issue.field],
          message: issue.message,
        });
      }
    }
  });

export type GatewayConfig = z.infer<typeof rawEnvSchema>;

export function parseConfig(envInput: Record<string, string | undefined>):
  | {
      success: true;
      data: GatewayConfig;
    }
  | {
      success: false;
      issues: ConfigIssue[];
    } {
  const issues: ConfigIssue[] = [];

  // Check 1: Forbidden fail-open or security bypass flags
  for (const flag of FORBIDDEN_SECURITY_FLAGS) {
    if (flag in envInput && envInput[flag] !== undefined && envInput[flag] !== '') {
      issues.push({
        field: flag,
        message: 'Forbidden security bypass flag detected. Switchyard is strictly fail-closed.',
      });
    }
  }

  // Check 2: Node.js global TLS rejection setting
  if (envInput['NODE_ENV'] === 'production' && envInput['NODE_TLS_REJECT_UNAUTHORIZED'] === '0') {
    issues.push({
      field: 'NODE_TLS_REJECT_UNAUTHORIZED',
      message: 'Disabling Node TLS verification is prohibited in production.',
    });
  }

  const result = rawEnvSchema.safeParse(envInput);

  if (!result.success) {
    for (const zodIssue of result.error.issues) {
      const field = zodIssue.path.join('.') || 'environment';
      // Ensure no sensitive values are echoed in error messages
      const isSensitive = SENSITIVE_FIELD_NAMES.has(field) || isSensitiveKey(field);
      const safeMessage = isSensitive
        ? 'Invalid value provided for sensitive credential'
        : formatSafeZodMessage(zodIssue);

      issues.push({
        field,
        message: safeMessage,
      });
    }
  }

  if (issues.length > 0) {
    return { success: false, issues };
  }

  return { success: true, data: result.data as GatewayConfig };
}
