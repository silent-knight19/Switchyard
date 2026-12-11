import type { FastifyReply, FastifyRequest } from 'fastify';
import type pg from 'pg';
import type { AppInstance } from '../app.js';
import type { BrowserPrincipal } from '../auth/authorization.js';
import { InvalidTenantIdError } from '../db/tenant.js';
import {
  ObservabilityError,
  ObservabilityService,
  type TimeBucket,
} from '../services/observability.js';

export interface ObservabilityRoutesOptions {
  pool: pg.Pool;
  service?: ObservabilityService;
}

function sendErrorReply(reply: FastifyReply, err: unknown): void {
  if (err instanceof ObservabilityError) {
    switch (err.reason) {
      case 'INVALID_INPUT':
        reply.status(400).send({
          statusCode: 400,
          error: 'Bad Request',
          message: err.message,
        });
        return;
      case 'NOT_FOUND':
        reply.status(404).send({
          statusCode: 404,
          error: 'Not Found',
          message: err.message,
        });
        return;
      case 'DATABASE_ERROR':
      default:
        reply.status(503).send({
          statusCode: 503,
          error: 'Service Unavailable',
          message: 'Database service unavailable',
        });
        return;
    }
  }

  if (err instanceof InvalidTenantIdError) {
    reply.status(400).send({
      statusCode: 400,
      error: 'Bad Request',
      message: err.message,
    });
    return;
  }

  reply.status(503).send({
    statusCode: 503,
    error: 'Service Unavailable',
    message: 'Database service unavailable',
  });
}

export async function registerObservabilityRoutes(
  app: AppInstance,
  options: ObservabilityRoutesOptions,
): Promise<void> {
  const service = options.service ?? new ObservabilityService({ pool: options.pool });

  // SW-4.1.1: Canonical usage & budget read model
  app.get(
    '/api/observability/usage',
    {
      config: {
        authz: {
          principal: 'browser',
          minRole: 'member',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      try {
        const principal = req.principal as BrowserPrincipal;
        const query = (req.query ?? {}) as Record<string, unknown>;
        const summary = await service.getUsageBudgetSummary(principal.orgId, query.billingPeriod);
        return reply.status(200).send(summary);
      } catch (err) {
        sendErrorReply(reply, err);
      }
    },
  );

  // SW-4.1.2: Observability aggregates
  app.get(
    '/api/observability/aggregates',
    {
      config: {
        authz: {
          principal: 'browser',
          minRole: 'member',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      try {
        const principal = req.principal as BrowserPrincipal;
        const query = (req.query ?? {}) as Record<string, unknown>;
        const aggregates = await service.getAggregates(principal.orgId, {
          ...(typeof query.from === 'string' ? { from: query.from } : {}),
          ...(typeof query.to === 'string' ? { to: query.to } : {}),
          ...(typeof query.bucket === 'string' ? { bucket: query.bucket as TimeBucket } : {}),
        });
        return reply.status(200).send(aggregates);
      } catch (err) {
        sendErrorReply(reply, err);
      }
    },
  );

  // SW-4.1.3: Trace metadata filtering & keyset pagination
  app.get(
    '/api/observability/traces',
    {
      config: {
        authz: {
          principal: 'browser',
          minRole: 'member',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      try {
        const principal = req.principal as BrowserPrincipal;
        const query = (req.query ?? {}) as Record<string, unknown>;
        const result = await service.listTraces(principal.orgId, {
          ...(typeof query.from === 'string' ? { from: query.from } : {}),
          ...(typeof query.to === 'string' ? { to: query.to } : {}),
          ...(typeof query.status === 'string' ? { status: query.status } : {}),
          ...(typeof query.provider === 'string' ? { provider: query.provider } : {}),
          ...(typeof query.model === 'string' ? { model: query.model } : {}),
          ...(typeof query.virtualKeyId === 'string' ? { virtualKeyId: query.virtualKeyId } : {}),
          ...(typeof query.cacheStatus === 'string' ? { cacheStatus: query.cacheStatus } : {}),
          ...(typeof query.cursor === 'string' ? { cursor: query.cursor } : {}),
          ...(query.limit !== undefined ? { limit: query.limit as string | number } : {}),
        });
        return reply.status(200).send(result);
      } catch (err) {
        sendErrorReply(reply, err);
      }
    },
  );

  // SW-4.1.4: Request and attempt detail
  app.get(
    '/api/observability/requests/:requestId',
    {
      config: {
        authz: {
          principal: 'browser',
          minRole: 'member',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      try {
        const principal = req.principal as BrowserPrincipal;
        const params = (req.params ?? {}) as Record<string, string>;
        const detail = await service.getRequestDetail(principal.orgId, params.requestId ?? '');
        return reply.status(200).send(detail);
      } catch (err) {
        sendErrorReply(reply, err);
      }
    },
  );

  // SW-4.4.2: Admin-only server-side trace payload access
  app.get(
    '/api/observability/requests/:requestId/payload',
    {
      config: {
        authz: {
          principal: 'browser',
          minRole: 'admin',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      try {
        const principal = req.principal as BrowserPrincipal;
        const params = (req.params ?? {}) as Record<string, string>;
        const payload = await service.getRequestPayload(principal.orgId, params.requestId ?? '');
        return reply.status(200).send(payload);
      } catch (err) {
        sendErrorReply(reply, err);
      }
    },
  );
}
