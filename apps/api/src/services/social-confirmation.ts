import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { BetterAuthPlugin } from 'better-auth';
import { APIError, createAuthEndpoint, createAuthMiddleware } from 'better-auth/api';
import { setSessionCookie } from 'better-auth/cookies';
import { symmetricDecrypt, symmetricEncrypt } from 'better-auth/crypto';
import { parseUserOutput } from 'better-auth/db';
import type { PrismaClient } from '@openkey/db';
import { defineRequestState } from '@better-auth/core/context';
import {
  appleCallbackProfile, appleTokenClientId, googleCallbackProfile, configuredSocialProviderIds, generateAppleClientSecret,
  type AppleCallbackProfile, type GoogleCallbackProfile, type SocialProviderId,
} from '../social-providers';
import { sendSocialAccountNotice } from './social-mailbox-review';
import { log, withScheduledLogContext } from '../log';
import { withSweepLease, type SweepLeaseOptions } from './sweep-lease';

const COOKIE = '__Host-openkey_social_continuation';
const PREFIX: Record<SocialProviderId, string> = {
  google: 'openkey-google-confirm:',
  apple: 'openkey-apple-confirm:',
};
const TTL_MS = 5 * 60 * 1000;
export const confirmedSocialProvider = defineRequestState<SocialProviderId | undefined>(() => undefined);

type CallbackProfile = GoogleCallbackProfile | AppleCallbackProfile;
type StoredProfile = Omit<GoogleCallbackProfile, 'tokens'> & {
  clientId?: string;
  isPrivateEmail?: boolean;
};
type Continuation = {
  providerId: SocialProviderId;
  bindingHash: string;
  nativeQueryHash?: string;
  outcome: 'new_account' | 'account_exists';
  profile: StoredProfile;
  tokens?: CallbackProfile['tokens'];
};

function digest(value: string): string {
  return createHash('sha256').update(value).digest('base64url');
}
function invalid(): APIError {
  return new APIError('BAD_REQUEST', {
    code: 'INVALID_SOCIAL_CONFIRMATION',
    message: 'This confirmation has expired. Start social sign-in again.',
  });
}
async function revokeGoogleToken(accessToken: string | undefined, fetchImpl: typeof fetch = fetch): Promise<boolean> {
  if (!accessToken) return true;
  try {
    const response = await fetchImpl('https://oauth2.googleapis.com/revoke', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: accessToken }),
    });
    return response.ok;
  } catch {
    return false;
  }
}

export async function revokeAppleToken(
  token: string | undefined,
  clientId: string | undefined,
  fetchImpl: typeof fetch = fetch,
): Promise<boolean> {
  if (!token) return true;
  if (!clientId || !process.env.APPLE_TEAM_ID || !process.env.APPLE_KEY_ID || !process.env.APPLE_PRIVATE_KEY) return false;
  try {
    const response = await fetchImpl('https://appleid.apple.com/auth/revoke', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      // A stalled Apple call must not hold the caller (deletion awaits it).
      signal: AbortSignal.timeout(5_000),
      body: new URLSearchParams({
        token, token_type_hint: 'refresh_token', client_id: clientId,
        client_secret: await generateAppleClientSecret(
          clientId, process.env.APPLE_TEAM_ID, process.env.APPLE_KEY_ID, process.env.APPLE_PRIVATE_KEY,
        ),
      }),
    });
    return response.ok;
  } catch {
    return false;
  }
}

async function revokeAbandoned(stored: Continuation, fetchImpl: typeof fetch = fetch): Promise<boolean> {
  if (stored.providerId === 'apple') {
    return revokeAppleToken(stored.tokens?.refreshToken ?? stored.tokens?.accessToken, stored.profile.clientId, fetchImpl);
  }
  return revokeGoogleToken(stored.tokens?.accessToken, fetchImpl);
}

async function hasMatchingUser(database: PrismaClient, email: string): Promise<boolean> {
  const rows = await database.$queryRaw<{ id: string }[]>`
    SELECT id FROM "user" WHERE LOWER(email) = LOWER(${email}) LIMIT 1
  `;
  return rows.length > 0;
}

export type SocialContinuationSweepDatabase = Pick<
  PrismaClient,
  'verification' | 'appleSocialContinuation' | 'account' | '$queryRaw'
>;
export type SocialContinuationDecryptKey = Parameters<typeof symmetricDecrypt>[0]['key'];
export interface SocialContinuationSweepDeps {
  fetch?: typeof fetch;
}

async function sweepRows(
  database: SocialContinuationSweepDatabase,
  rows: { id: string; value: string }[],
  key: SocialContinuationDecryptKey,
  apple: boolean,
  isLost?: () => boolean,
  fetchImpl: typeof fetch = fetch,
) {
  for (const row of rows) {
    if (isLost?.()) break;
    try {
      const stored = JSON.parse(await symmetricDecrypt({ key, data: row.value })) as Continuation;
      if (stored.tokens && (stored.outcome === 'new_account' || stored.providerId === 'apple')) {
        const linked = await database.account.findFirst({
          where: { providerId: stored.providerId, accountId: stored.profile.id }, select: { id: true },
        });
        if (isLost?.()) break;
        if (!linked && !await revokeAbandoned(stored, fetchImpl)) continue;
      }
    } catch {
      withScheduledLogContext(() => log('warn', 'auth_social_continuation_cleanup_failed'));
      continue;
    }
    if (apple) await database.appleSocialContinuation.deleteMany({ where: { id: row.id } });
    else await database.verification.deleteMany({ where: { id: row.id } });
  }
}

/**
 * Runs one lease-coordinated cleanup pass for expired Google and Apple social continuations,
 * revoking abandoned provider tokens before deleting the stored continuation rows.
 */
export async function sweepExpiredSocialContinuationsOnce(
  database: SocialContinuationSweepDatabase,
  key: SocialContinuationDecryptKey,
  leaseOptions?: SweepLeaseOptions,
  deps: SocialContinuationSweepDeps = {},
): Promise<boolean> {
  const fetchImpl = deps.fetch ?? fetch;
  const leased = await withSweepLease(database, 'social_continuation_cleanup', async (lease) => {
    const now = new Date();
    const googleExpired = await database.verification.findMany({
      where: { identifier: { startsWith: PREFIX.google }, expiresAt: { lte: now } },
    });
    if (lease.lost) return;
    const appleDue = await database.appleSocialContinuation.findMany({
      where: { expiresAt: { lte: now } },
    });
    if (lease.lost) return;
    await sweepRows(database, googleExpired, key, false, () => lease.lost, fetchImpl);
    if (lease.lost) return;
    await sweepRows(database, appleDue, key, true, () => lease.lost, fetchImpl);
  }, leaseOptions);
  return leased.acquired;
}

export function socialConfirmation(database: PrismaClient) {
  async function findActiveContinuation(token: string) {
    const hash = digest(token);
    const now = new Date();
    return await database.verification.findFirst({
      where: { identifier: PREFIX.google + hash, expiresAt: { gt: now } },
    }) ?? await database.appleSocialContinuation.findFirst({
      where: { identifier: PREFIX.apple + hash, expiresAt: { gt: now } },
    });
  }
  let sweeping = false;
  let sweepStarted = false;
  function scheduleSweep(key: SocialContinuationDecryptKey) {
    if (sweepStarted) return;
    sweepStarted = true;
    const timer = setInterval(async () => {
      if (sweeping) return;
      sweeping = true;
      try { await sweepExpiredSocialContinuationsOnce(database, key); }
      catch { withScheduledLogContext(() => log('warn', 'auth_social_continuation_cleanup_failed')); }
      finally { sweeping = false; }
    }, 60_000);
    timer.unref();
  }

  return {
    id: 'openkey-social-confirmation',
    init: (ctx) => { scheduleSweep(ctx.secretConfig); },
    hooks: {
      after: [{
        matcher: (ctx) => ctx.path === '/callback/:id',
        handler: createAuthMiddleware(async (ctx) => {
          const providerId: unknown = ctx.params?.id;
          if (providerId !== 'google' && providerId !== 'apple') return;
          const location = ctx.context.responseHeaders?.get('location');
          if (!location) return;
          let target: URL;
          try { target = new URL(location); } catch { return; }
          if (target.origin !== new URL(process.env.WEBAUTHN_ORIGIN!).origin) return;
          const error = target.searchParams.get('error');
          if (providerId === 'apple' && error === 'email_not_found') {
            target.searchParams.set('error', 'apple_email_required');
            ctx.setHeader('location', target.href);
            return;
          }
          if (error !== 'signup_disabled' && error !== 'account_not_linked') return;
          const profile = providerId === 'google'
            ? await googleCallbackProfile.get() : await appleCallbackProfile.get();
          if (!profile) return; // No verified profile from the token exchange.
          scheduleSweep(ctx.context.secretConfig);
          const outcome = error === 'account_not_linked' || await hasMatchingUser(database, profile.email)
            ? 'account_exists' : 'new_account';
          let retainAppleTokens = false;
          if (outcome === 'account_exists') {
            const linkedApple = providerId === 'apple' && await database.account.findFirst({
              where: { providerId, accountId: profile.id }, select: { id: true },
            });
            if (!linkedApple && !await revokeAbandoned({
              providerId, bindingHash: '', outcome, profile, tokens: profile.tokens,
            })) {
              log('warn', 'auth_social_token_revoke_failed');
              retainAppleTokens = providerId === 'apple';
            }
          }
          const token = randomBytes(32).toString('base64url');
          const nativeQuery = new URLSearchParams(target.searchParams);
          nativeQuery.delete('error');
          nativeQuery.delete('native_social_error');
          const nativeQueryHash = nativeQuery.has('tinycloud_request') ? digest(nativeQuery.toString()) : undefined;
          const binding = randomBytes(32).toString('base64url');
          const { tokens, ...displayProfile } = profile;
          const stored: Continuation = {
            providerId, bindingHash: digest(binding), outcome, profile: displayProfile,
            ...(nativeQueryHash ? { nativeQueryHash } : {}),
            ...(outcome === 'new_account' || retainAppleTokens ? { tokens } : {}),
          };
          const data = {
            id: randomUUID(), identifier: PREFIX[providerId] + digest(token),
            value: await symmetricEncrypt({ key: ctx.context.secretConfig, data: JSON.stringify(stored) }),
            expiresAt: new Date(Date.now() + TTL_MS),
          };
          if (providerId === 'apple') await database.appleSocialContinuation.create({ data });
          else await database.verification.create({ data });
          ctx.setCookie(COOKIE, binding, {
            httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: TTL_MS / 1000,
          });
          target.searchParams.set('error', outcome);
          target.searchParams.set('continuation', token);
          ctx.setHeader('location', target.href);
          ctx.setHeader('Referrer-Policy', 'no-referrer');
        }),
      }],
    },
    endpoints: {
      socialContinuation: createAuthEndpoint('/social/continuation', { method: 'GET' }, async (ctx) => {
        ctx.setHeader('Referrer-Policy', 'no-referrer');
        const token = ctx.query?.continuation;
        const binding = ctx.getCookie(COOKIE);
        if (typeof token !== 'string' || !binding) throw invalid();
        const row = await findActiveContinuation(token);
        if (!row) throw invalid();
        const stored = JSON.parse(await symmetricDecrypt({ key: ctx.context.secretConfig, data: row.value })) as Continuation;
        if (stored.providerId === 'apple' && !configuredSocialProviderIds().includes('apple')) {
          scheduleSweep(ctx.context.secretConfig);
          throw invalid();
        }
        if (stored.bindingHash !== digest(binding)
          || (stored.nativeQueryHash && (typeof ctx.query?.oauthQuery !== 'string'
            || digest(ctx.query.oauthQuery) !== stored.nativeQueryHash))) throw invalid();
        return ctx.json({
          outcome: stored.outcome, providerId: stored.providerId,
          email: stored.profile.email, name: stored.profile.name,
          ...(stored.providerId === 'apple' ? { isPrivateEmail: stored.profile.isPrivateEmail } : {}),
        });
      }),
      socialConfirm: createAuthEndpoint('/social/confirm', { method: 'POST' }, async (ctx) => {
        ctx.setHeader('Referrer-Policy', 'no-referrer');
        const body = (ctx.body ?? {}) as { continuation?: unknown; oauthQuery?: unknown };
        const token = body.continuation;
        const binding = ctx.getCookie(COOKIE);
        if (typeof token !== 'string' || !binding) throw invalid();
        const row = await findActiveContinuation(token);
        if (!row) throw invalid();
        const stored = JSON.parse(await symmetricDecrypt({ key: ctx.context.secretConfig, data: row.value })) as Continuation;
        if (stored.providerId === 'apple' && !configuredSocialProviderIds().includes('apple')) {
          scheduleSweep(ctx.context.secretConfig);
          throw invalid();
        }
        if ((stored.providerId !== 'apple' && stored.providerId !== 'google')
          || !row.identifier.startsWith(PREFIX[stored.providerId])
          || typeof stored.profile?.id !== 'string' || typeof stored.profile.email !== 'string'
          || !stored.profile.email || (stored.providerId === 'apple' && !stored.profile.clientId)
          || stored.bindingHash !== digest(binding) || stored.outcome !== 'new_account' || !stored.tokens
          || (stored.nativeQueryHash && (typeof body.oauthQuery !== 'string'
            || digest(body.oauthQuery) !== stored.nativeQueryHash))) throw invalid();
        const isApple = stored.providerId === 'apple';
        // Retire Apple's spendable continuation atomically in OpenKey-owned
        // storage. Its encrypted token cannot be deleted by Better Auth's
        // unrelated Verification/OTP expiry cleanup before revocation succeeds.
        const consumed = isApple
          ? await database.appleSocialContinuation.updateMany({
            where: { id: row.id, value: row.value, identifier: row.identifier, expiresAt: { gt: new Date() } },
            data: { identifier: `${PREFIX.apple}revoke:${digest(token)}`, expiresAt: new Date(Date.now() + TTL_MS) },
          })
          : await database.verification.deleteMany({
            where: { id: row.id, value: row.value, expiresAt: { gt: new Date() } },
          });
        if (consumed.count !== 1) throw invalid();
        ctx.setCookie(COOKIE, '', { httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: 0 });
        const { profile, tokens } = stored;
        const abandon = async () => {
          const linkedApple = isApple && await database.account.findFirst({
            where: { providerId: 'apple', accountId: profile.id }, select: { id: true },
          });
          if (linkedApple || await revokeAbandoned(stored)) {
            if (isApple) await database.appleSocialContinuation.deleteMany({ where: { id: row.id } });
          } else {
            log('warn', 'auth_social_token_revoke_failed');
            if (isApple) await database.appleSocialContinuation.updateMany({
              where: { id: row.id }, data: { expiresAt: new Date() },
            });
          }
        };
        if (await hasMatchingUser(database, profile.email)) {
          await abandon();
          throw new APIError('BAD_REQUEST', { code: 'ACCOUNT_ALREADY_EXISTS', message: 'Sign in to your existing OpenKey account.' });
        }
        let created;
        try {
          if (isApple) {
            await confirmedSocialProvider.set('apple');
            await appleTokenClientId.set(profile.clientId!);
          }
          created = await ctx.context.internalAdapter.createOAuthUser({
            email: profile.email, emailVerified: true, name: profile.name, image: profile.image,
          }, {
            providerId: stored.providerId, accountId: profile.id,
            accessToken: tokens.accessToken && await symmetricEncrypt({ key: ctx.context.secretConfig, data: tokens.accessToken }),
            refreshToken: tokens.refreshToken && await symmetricEncrypt({ key: ctx.context.secretConfig, data: tokens.refreshToken }),
            idToken: tokens.idToken,
            accessTokenExpiresAt: tokens.accessTokenExpiresAt ? new Date(tokens.accessTokenExpiresAt) : undefined,
            refreshTokenExpiresAt: tokens.refreshTokenExpiresAt ? new Date(tokens.refreshTokenExpiresAt) : undefined,
            scope: tokens.scope,
          });
        } catch (error) {
          if (await hasMatchingUser(database, profile.email)) {
            await abandon();
            throw new APIError('BAD_REQUEST', { code: 'ACCOUNT_ALREADY_EXISTS', message: 'Sign in to your existing OpenKey account.' });
          }
          if (await database.account.findFirst({
            where: { providerId: stored.providerId, accountId: profile.id }, select: { id: true },
          })) {
            await abandon();
            throw new APIError('BAD_REQUEST', { code: 'ACCOUNT_ALREADY_LINKED', message: 'This social identity is already linked.' });
          }
          await abandon();
          throw error;
        }
        if (isApple) await database.appleSocialContinuation.deleteMany({ where: { id: row.id } });
        const session = await ctx.context.internalAdapter.createSession(created.user.id);
        await setSessionCookie(ctx, { session, user: created.user });
        if (isApple) await sendSocialAccountNotice(profile.email);
        log('info', 'auth_social_signup_confirmed');
        return ctx.json({ token: session.token, user: parseUserOutput(ctx.context.options, created.user) });
      }),
    },
  } satisfies BetterAuthPlugin;
}
