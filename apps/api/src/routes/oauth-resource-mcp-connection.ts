// Connection status check for the hosted MCP server.
//
// POST /api/oauth/resource/mcp-connection. The token status check beside it answers for a token the caller holds; this
// one answers for a person and an OAuth client the caller names, when it has no token of theirs at hand. The answer is
// an opaque value for the consent row the person gave the client, and whether an MCP connection of the two stands.
//
// A caller may discard what it keeps for a connection once the value is null or a different one, so null means only that
// the database was read and holds no such app or no consent row. Everything else that prevents an answer is an error
// status. So is an app that may not ask for MCP access: that is settled from its registration alone, before anything
// about the person is read, so the answer tells nothing about who uses it.

import { createHash } from 'node:crypto';
import { Hono } from 'hono';
import type { PrismaClient } from '@openkey/db';
import { logError } from '../log';
import { NO_STORE, createResourceServerAuth, type ResourceServerCaller, type ResourceServerLimits } from '../middleware/resource-server-auth';
import { MCP_AUDIENCES, TINYCLOUD_MCP_SCOPE } from '../oauth-config';

export interface ResourceMcpConnectionOptions {
  prisma: Pick<PrismaClient, 'oauthClient' | '$queryRaw'>;
  limits?: Partial<ResourceServerLimits>;
  /** Clock, in milliseconds; tests only. */
  now?: () => number;
}

/**
 * Part of the wire contract: callers store the value and compare it later, so neither the label nor what is hashed may
 * ever change. The row's id is random and is replaced only with the row.
 */
const consentValue = (consentId: string) => createHash('sha256').update(`openkey-mcp-consent:${consentId}`, 'utf8').digest('base64url');

// The characters ids have. A garbled id would look like an unknown one, whose answer is null, so it is refused instead.
// User ids are letters and digits, older ones with dashes. Client ids are the same, `ok_` and hex, a name with dashes,
// or a URL. No id has a percent sign, so one encoded twice is refused as well.
const USER_ID = /^[\w-]+$/;
const CLIENT_ID = /^[\w.~:/?=&-]+$/;

/** The two ids of a well-formed request: a form with each exactly once. */
function requestedPair(contentType: string | undefined, { form, text }: ResourceServerCaller): { userId: string; clientId: string } | null {
  if (!form || contentType?.split(';')[0]!.trim().toLowerCase() !== 'application/x-www-form-urlencoded') return null;
  // The form parser keeps a broken percent-encoding as it stands.
  try { decodeURIComponent(text); } catch { return null; }
  const [userIds, clientIds] = [form.getAll('sub'), form.getAll('app_client_id')];
  if (userIds.length !== 1 || !USER_ID.test(userIds[0]!) || clientIds.length !== 1 || !CLIENT_ID.test(clientIds[0]!)) return null;
  return { userId: userIds[0]!, clientId: clientIds[0]! };
}

export function createResourceMcpConnectionRouter({ prisma, limits, now = Date.now }: ResourceMcpConnectionOptions): Hono {
  const authenticate = createResourceServerAuth({ prisma, realm: 'openkey-resource-mcp-connection', limits });

  /**
   * One statement, so consent, connection, account and client are read as they stood at one moment. App-review accounts
   * have no standing of this kind (mcp-token-status.ts).
   */
  async function connection(userId: string, clientId: string, at: Date) {
    const [row] = await prisma.$queryRaw<{ id: string; mcp: boolean; usable: boolean; connectedUntil: Date | null }[]>`
      SELECT c."id",
             coalesce(${TINYCLOUD_MCP_SCOPE} = ANY (c."scopes"), false) AS "mcp",
             u."lockedAt" IS NULL AND u."reviewerHoldAt" IS NULL
               AND NOT EXISTS (SELECT 1 FROM "reviewer_account" r WHERE r."userId" = u."id")
               AND EXISTS (SELECT 1 FROM "oauth_client" a WHERE a."clientId" = c."clientId" AND NOT a."disabled") AS "usable",
             (SELECT max(m."expiresAt") FROM "mcp_connection" m
               WHERE m."userId" = c."userId" AND m."clientId" = c."clientId") AS "connectedUntil"
        FROM "oauth_consent" c JOIN "user" u ON u."id" = c."userId"
       WHERE c."userId" = ${userId} AND c."clientId" = ${clientId}`;
    if (!row) return { consent: null, active: false };
    return {
      consent: consentValue(row.id),
      active: row.mcp && row.usable && row.connectedUntil !== null && row.connectedUntil > at,
    };
  }

  const router = new Hono();

  router.post('/', async (c) => {
    try {
      const at = now();
      const caller = await authenticate(c, at);
      if ('refusal' in caller) return caller.refusal;
      if (!caller.policy.allowedResources.some((resource) => (MCP_AUDIENCES as readonly string[]).includes(resource))) {
        return c.json({ error: 'access_denied' }, 403, NO_STORE);
      }
      const pair = requestedPair(c.req.header('content-type'), caller);
      if (!pair) return c.json({ error: 'invalid_request' }, 400, NO_STORE);
      const app = await prisma.oauthClient.findUnique({ where: { clientId: pair.clientId }, select: { scopes: true } });
      if (!app) return c.json({ consent: null, active: false }, 200, NO_STORE);
      // As the provider reads it at authorize: the stored list is all the app may ask for.
      if (!app.scopes.includes(TINYCLOUD_MCP_SCOPE)) return c.json({ error: 'not_an_mcp_app' }, 422, NO_STORE);
      return c.json(await connection(pair.userId, pair.clientId, new Date(at)), 200, NO_STORE);
    } catch (error) {
      logError('error', 'resource_introspect_failed', error);
      return c.json({ error: 'temporarily_unavailable' }, 503, NO_STORE);
    }
  });

  return router;
}
