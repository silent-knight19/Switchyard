import type { FastifyReply, FastifyRequest } from 'fastify';
import type pg from 'pg';
import type { AppInstance } from '../app.js';
import type { BrowserPrincipal } from '../auth/authorization.js';
import type { SessionService } from '../auth/session.js';
import { isValidUuid } from '../auth/virtual-key-management.js';
import { withTenant } from '../db/tenant.js';

export interface OrgRoutesOptions {
  pool: pg.Pool;
  sessionService: SessionService;
}

const MAX_SAFE_MICRODOLLARS = BigInt(Number.MAX_SAFE_INTEGER);

function parseBudgetMicrodollars(raw: unknown): bigint | null {
  if (typeof raw === 'number') {
    if (!Number.isInteger(raw) || raw < 0 || !Number.isSafeInteger(raw)) {
      return null;
    }
    return BigInt(raw);
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) {
      return null;
    }
    const parsed = BigInt(trimmed);
    if (parsed < 0n || parsed > MAX_SAFE_MICRODOLLARS) {
      return null;
    }
    return parsed;
  }
  return null;
}

export async function registerOrgRoutes(
  app: AppInstance,
  options: OrgRoutesOptions,
): Promise<void> {
  // GET /api/org/settings — read organization settings
  app.get(
    '/api/org/settings',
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

      const row = await withTenant(options.pool, principal.orgId, async (client) => {
        const res = await client.query<{
          id: string;
          name: string;
          monthly_budget_microdollars: string;
          created_at: Date;
        }>(
          'SELECT id, name, monthly_budget_microdollars, created_at FROM organizations WHERE id = $1',
          [principal.orgId],
        );
        return res.rows[0] ?? null;
      });

      if (!row) {
        return reply.status(404).send({
          statusCode: 404,
          error: 'Not Found',
          message: 'Organization not found',
        });
      }

      return reply.status(200).send({
        id: row.id,
        name: row.name,
        monthlyBudgetMicrodollars: String(row.monthly_budget_microdollars),
        createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
      });
    },
  );

  // PATCH /api/org/settings — update organization budget (admin only)
  app.patch(
    '/api/org/settings',
    {
      config: {
        authz: {
          principal: 'browser',
          minRole: 'admin',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const principal = req.principal as BrowserPrincipal;
      const body = (req.body ?? {}) as Record<string, unknown>;
      const parsedBudget = parseBudgetMicrodollars(body.monthlyBudgetMicrodollars);

      if (parsedBudget === null) {
        return reply.status(400).send({
          statusCode: 400,
          error: 'Bad Request',
          message: 'monthlyBudgetMicrodollars must be a non-negative integer below 2^53',
        });
      }

      const row = await withTenant(options.pool, principal.orgId, async (client) => {
        const res = await client.query<{
          id: string;
          name: string;
          monthly_budget_microdollars: string;
          created_at: Date;
        }>(
          'UPDATE organizations SET monthly_budget_microdollars = $1 WHERE id = $2 RETURNING id, name, monthly_budget_microdollars, created_at',
          [parsedBudget.toString(), principal.orgId],
        );
        return res.rows[0] ?? null;
      });

      if (!row) {
        return reply.status(404).send({
          statusCode: 404,
          error: 'Not Found',
          message: 'Organization not found',
        });
      }

      return reply.status(200).send({
        id: row.id,
        name: row.name,
        monthlyBudgetMicrodollars: String(row.monthly_budget_microdollars),
        createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
      });
    },
  );

  // GET /api/org/users — list authorized organization users (admin only)
  app.get(
    '/api/org/users',
    {
      config: {
        authz: {
          principal: 'browser',
          minRole: 'admin',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const principal = req.principal as BrowserPrincipal;

      const rows = await withTenant(options.pool, principal.orgId, async (client) => {
        const res = await client.query<{
          id: string;
          org_id: string;
          email_normalized: string;
          role: 'admin' | 'member';
          created_at: Date;
        }>(
          'SELECT id, org_id, email_normalized, role, created_at FROM users WHERE org_id = $1 ORDER BY created_at ASC',
          [principal.orgId],
        );
        return res.rows;
      });

      return reply.status(200).send({
        users: rows.map((row) => ({
          id: row.id,
          orgId: row.org_id,
          email: row.email_normalized,
          role: row.role,
          createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
        })),
      });
    },
  );

  // PATCH /api/org/users/:userId/role — update user role with last-admin protection & session invalidation
  app.patch(
    '/api/org/users/:userId/role',
    {
      config: {
        authz: {
          principal: 'browser',
          minRole: 'admin',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const principal = req.principal as BrowserPrincipal;
      const { userId } = req.params as { userId: string };

      if (!isValidUuid(userId)) {
        return reply.status(400).send({
          statusCode: 400,
          error: 'Bad Request',
          message: 'Invalid user ID format',
        });
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const newRole = body.role;
      if (newRole !== 'admin' && newRole !== 'member') {
        return reply.status(400).send({
          statusCode: 400,
          error: 'Bad Request',
          message: 'role must be "admin" or "member"',
        });
      }

      const outcome = await withTenant(options.pool, principal.orgId, async (client) => {
        const targetRes = await client.query<{
          id: string;
          org_id: string;
          email_normalized: string;
          role: 'admin' | 'member';
          created_at: Date;
        }>(
          'SELECT id, org_id, email_normalized, role, created_at FROM users WHERE id = $1 AND org_id = $2 FOR UPDATE',
          [userId, principal.orgId],
        );

        const target = targetRes.rows[0];
        if (!target) {
          return { status: 'not_found' as const };
        }

        if (target.role === 'admin' && newRole === 'member') {
          const countRes = await client.query<{ admin_count: number }>(
            "SELECT COUNT(*)::int AS admin_count FROM users WHERE org_id = $1 AND role = 'admin'",
            [principal.orgId],
          );
          if ((countRes.rows[0]?.admin_count ?? 0) <= 1) {
            return { status: 'last_admin' as const };
          }
        }

        const updatedRes = await client.query<{
          id: string;
          org_id: string;
          email_normalized: string;
          role: 'admin' | 'member';
          created_at: Date;
        }>(
          'UPDATE users SET role = $1 WHERE id = $2 AND org_id = $3 RETURNING id, org_id, email_normalized, role, created_at',
          [newRole, userId, principal.orgId],
        );

        return { status: 'updated' as const, user: updatedRes.rows[0]! };
      });

      if (outcome.status === 'not_found') {
        return reply.status(404).send({
          statusCode: 404,
          error: 'Not Found',
          message: 'User not found',
        });
      }

      if (outcome.status === 'last_admin') {
        return reply.status(409).send({
          statusCode: 409,
          error: 'Conflict',
          message: 'Cannot demote the last admin in the organization',
        });
      }

      await options.sessionService.revokeAllUserSessions(principal.orgId, userId);

      const u = outcome.user;
      return reply.status(200).send({
        id: u.id,
        orgId: u.org_id,
        email: u.email_normalized,
        role: u.role,
        createdAt: u.created_at instanceof Date ? u.created_at.toISOString() : u.created_at,
      });
    },
  );
}
