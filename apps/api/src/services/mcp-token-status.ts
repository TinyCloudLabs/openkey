import type { PrismaClient } from '@openkey/db';
import { REVIEWER_MAX_SECONDS } from './reviewer-accounts';

/**
 * Whether the user's connection that a token belongs to still stands. One
 * predicate for both sides of an MCP token's life: the token status check for
 * resource servers asks it about an access token, and the refresh guard asks it
 * about a refresh token before the provider rotates it, so a refresh that is
 * answered 200 always yields an access token the status check calls active.
 *
 * The connection's own standing is its `mcp_connection` row (`mcp-connection.ts`): the user, the client, the
 * approving session and the end of its 30 days, all fixed when the code was exchanged. The approving web session
 * does not have to be alive, so signing out of OpenKey does not end the connection. A token whose session has no
 * such row (a connection made before the row existed, not yet recorded) and every app-review account's token
 * still need the live session, as before.
 */

export type McpTokenStatusDatabase = Pick<PrismaClient, 'oauthClient' | 'oauthConsent' | 'session' | 'mcpConnection'>;

export interface McpTokenSubject {
  userId: string;
  clientId: string;
  /** The web session that approved the connection (`sid`); a token without one is inactive. */
  sessionId: string | null;
  /** The scopes the token carries (or, for a refresh, asks for). */
  scopes: readonly string[];
  /** When the token was issued, in whole seconds. */
  issuedAtSeconds: number;
}

export type McpTokenInactiveReason = 'client' | 'consent' | 'scope' | 'older_than_consent' | 'session';
export type McpTokenStatus = { active: true } | { active: false; reason: McpTokenInactiveReason };

export async function mcpTokenStatus(database: McpTokenStatusDatabase, subject: McpTokenSubject, now: Date): Promise<McpTokenStatus> {
  const { userId, clientId, sessionId, scopes, issuedAtSeconds } = subject;
  if (!sessionId) return { active: false, reason: 'session' };
  const [client, consent, connection] = await Promise.all([
    database.oauthClient.findUnique({ where: { clientId }, select: { disabled: true } }),
    database.oauthConsent.findUnique({ where: { userId_clientId: { userId, clientId } }, select: { scopes: true, createdAt: true, reviewerEpoch: true } }),
    // The connection's own row. Once there is one it is the only standing: a row past its end, or on a locked or held
    // account, ends the token even while the approving session is still alive. App-review accounts never have one.
    database.mcpConnection.findFirst({
      where: { sessionId, clientId, userId },
      select: { expiresAt: true, user: { select: { lockedAt: true, reviewerHoldAt: true, reviewerBinding: { select: { installEpoch: true } } } } },
    }),
  ]);
  if (!client || client.disabled) return { active: false, reason: 'client' };
  if (!consent) return { active: false, reason: 'consent' };
  if (connection && !connection.user?.reviewerBinding) {
    if (connection.expiresAt.getTime() <= now.getTime() || connection.user?.lockedAt || connection.user?.reviewerHoldAt) {
      return { active: false, reason: 'session' };
    }
  } else {
    // No standing of its own: the approving session must be live. A locked user's session no longer stands (R9, TC-1231).
    const session = await database.session.findFirst({
      where: { id: sessionId, userId, expiresAt: { gt: now }, user: { lockedAt: null, reviewerHoldAt: null } },
      select: { id: true, createdAt: true, reviewerEpoch: true, user: { select: { reviewerBinding: true } } },
    });
    if (!session) return { active: false, reason: 'session' };
    const binding = session.user?.reviewerBinding;
    if (binding && (session.reviewerEpoch !== binding.installEpoch || consent.reviewerEpoch !== binding.installEpoch
      || session.createdAt.getTime() + REVIEWER_MAX_SECONDS * 1000 <= now.getTime()
      || binding.clientId !== clientId || binding.store === 'apple')) return { active: false, reason: 'session' };
  }
  // Every scope must still be in the user's consent.
  const consented = new Set(consent.scopes);
  if (!scopes.every((granted) => consented.has(granted))) return { active: false, reason: 'scope' };
  // The consent must not be newer than the token: disconnecting deletes the row and
  // reconnecting creates a new one, and a token issued before that must not come back.
  // Consent times are whole seconds, so compare in whole seconds. A token issued in the
  // same second the consent row was created stays active (`>=` the consent's second),
  // which is the token of the very sign-in that created it. A consent time that cannot
  // be read ends the token.
  const consentSecond = Math.floor(new Date(consent.createdAt).getTime() / 1000);
  if (!Number.isFinite(consentSecond) || issuedAtSeconds < consentSecond) return { active: false, reason: 'older_than_consent' };
  return { active: true };
}
