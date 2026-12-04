import type { BetterAuthPlugin } from 'better-auth';
import type { PrismaClient } from '@openkey/db';
import { logError } from '../log';
import { WEB_SESSION_ABSOLUTE_CAP_SECONDS } from './session-cap';

/**
 * An MCP app's connection (scope `tinycloud:mcp`) outlives the web sign-in that approved it. Every token of the
 * connection carries that session's id (`sid`); the `mcp_connection` row says what the id stands for once the
 * session row is gone, so a plain sign-out ends the web session and nothing else. The row is written when the
 * authorization code is exchanged and never moved:
 *
 * - `approvedAt` is the approving session's `createdAt`;
 * - `expiresAt` is `approvedAt` plus `WEB_SESSION_ABSOLUTE_CAP_SECONDS`, so a connection ends 30 days after the
 *   sign-in that approved it however often it refreshes, exactly as that sign-in's web session would.
 *
 * `mcpTokenStatus` reads it. What ends a connection: Disconnect (the consent row goes), the 30 days, a locked or
 * deleted account, a disabled client, and the explicit revocations below (`endMcpConnections`). Refreshing never
 * extends it, and nothing writes `expiresAt` after creation.
 */

export type McpConnectionWriteDatabase = Pick<PrismaClient, 'session' | 'mcpConnection'>;
export type McpConnectionEndDatabase = Pick<PrismaClient, 'mcpConnection'>;

/**
 * Records the connection that `sessionId` approved for `clientId`, from the live session's own `createdAt`.
 * Idempotent: an existing row is left exactly as it is, so repeating it (a second code exchange for the same
 * sign-in and app) can never move `expiresAt`. Only the code exchange calls it. Returns whether a row now exists for the pair
 * as far as this call could tell: false when the session is missing, expired, past its 30 days, belongs to a
 * locked, held or app-review account, or is not the user's.
 */
export async function recordMcpConnection(
  database: McpConnectionWriteDatabase,
  subject: { userId: string; clientId: string; sessionId: string },
  now: Date = new Date(),
): Promise<boolean> {
  const { userId, clientId, sessionId } = subject;
  const session = await database.session.findFirst({
    where: { id: sessionId, userId, expiresAt: { gt: now }, reviewerEpoch: null, user: { lockedAt: null, reviewerHoldAt: null, reviewerBinding: null } },
    select: { createdAt: true },
  });
  if (!session) return false;
  const expiresAt = new Date(session.createdAt.getTime() + WEB_SESSION_ABSOLUTE_CAP_SECONDS * 1000);
  if (expiresAt <= now) return false;
  await database.mcpConnection.createMany({
    data: [{ userId, clientId, sessionId, approvedAt: session.createdAt, expiresAt }],
    skipDuplicates: true,
  });
  return true;
}

/**
 * Ends connections outright. `sessionIds` limits it to the connections those sessions approved (an explicit
 * revocation of those sessions); `exceptSessionId` keeps the connections the named session approved (every other
 * device was signed out, this one was not); neither ends all of the user's. The caller decides when a connection
 * ends this way; a plain sign-out, and the removal of an expired session row, never call it.
 */
export async function endMcpConnections(
  database: McpConnectionEndDatabase,
  userId: string,
  scope: { sessionIds?: readonly string[]; exceptSessionId?: string; clientId?: string } = {},
): Promise<number> {
  const { sessionIds, exceptSessionId, clientId } = scope;
  const { count } = await database.mcpConnection.deleteMany({
    where: {
      userId,
      ...(clientId === undefined ? {} : { clientId }),
      ...(sessionIds === undefined ? {} : { sessionId: { in: [...sessionIds] } }),
      ...(exceptSessionId === undefined ? {} : { NOT: { sessionId: exceptSessionId } }),
    },
  });
  return count;
}

/**
 * The session-ending requests that also end connections. `/revoke-session` ends the connections the revoked session
 * approved; `/revoke-sessions` ends all of the user's, including those whose approving session is already signed
 * out (a signed-out session has no row left to name). `/sign-out` is not one of them.
 */
const REVOKING_PATHS: Record<string, 'session' | 'all'> = { '/revoke-session': 'session', '/revoke-sessions': 'all' };

/**
 * Better Auth's own `/revoke-session` and `/revoke-sessions` delete sessions one by one through the database
 * hooks. They are the owner asking to end access, so connections end with them. Only these two paths do:
 * `/sign-out`, and Better Auth removing an expired session row on whatever request found it, do not.
 * (`/revoke-other-sessions` is OpenKey's own endpoint in `auth.ts` and calls `endMcpConnections` itself.)
 * The connections end in the `before` hook, ahead of the session row: if ending them fails the session is still
 * there, the request fails and can be repeated, and a revocation that left a connection standing never looks done.
 */
export function mcpConnectionRevocationPlugin(database: McpConnectionEndDatabase) {
  return {
    id: 'openkey-mcp-connection-revocation',
    init: () => ({
      options: {
        databaseHooks: {
          session: {
            delete: {
              before: async (session: { id: string; userId: string }, context: { path?: string } | null) => {
                if (!context?.path || !Object.hasOwn(REVOKING_PATHS, context.path)) return;
                try {
                  await endMcpConnections(database, session.userId, REVOKING_PATHS[context.path] === 'all' ? {} : { sessionIds: [session.id] });
                } catch (error) {
                  logError('error', 'mcp_connection_revoke_failed', error);
                  throw error;
                }
              },
            },
          },
        },
      },
    }),
  } satisfies BetterAuthPlugin;
}
