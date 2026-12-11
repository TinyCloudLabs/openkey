import { encodeBase58 } from 'ethers';
import type { PrismaClient } from '@openkey/db';
import { HTTPException } from 'hono/http-exception';
import { parsePreparedRecap, canonicalizeServiceName, type RecapEntry } from '../routes/delegate-session';
import { PUBLIC_JWK_FIELDS } from '../routes/delegation-codes';
import { parseStrictSiwe } from './signed-subset';
import type { ApprovalRequestRecord } from './approval-results';
import { REVIEWER_MAX_SECONDS, capturedReviewer, reviewerActive, reviewerForUser, type ReviewerBinding } from './reviewer-accounts';

/**
 * Verified hosted-MCP request-signing DIDs keyed by OAuth resource URL (matches
 * `TINYCLOUD_MCP_REQUESTER_DIDS` in `apps/web/src/lib/delegate-link-policy.ts`,
 * js-sdk `mcp-image.yml` `print_requester_dids` run 47121470565).
 *
 * Hosted MCP 0.12+ signs approval requests with its per-address requester key and
 * retires idle tenant session keys every 6 days. Verifying `record.issuer` and
 * `record.request.requesterDid` against the store's own verified requester DID
 * proves the target session key belongs to the hosted MCP even after idle rotation,
 * without weakening unsigned `/delegate` links (which still require `binding.sessionDid`).
 */
export const REVIEWER_VERIFIED_REQUESTER_BY_RESOURCE: Readonly<Record<string, string>> = {
  'https://mcp.tinycloud.xyz/mcp': 'did:key:z6Mknt1jSFc5eFRnLTVTABHwb4UDkSiZhjDXYGzebpgmx5mV',
  'https://mcp.tinycloud.xyz/chatgpt/mcp': 'did:key:z6Mkugd97WNmyY1cBzm3rdvCXof9a8c65aC6KSjjSmorDGyb',
  'https://mcp.tinycloud.xyz/claude/mcp': 'did:key:z6Mkrmakacx63nvWQYgAp3wxoiME93KTWJjsEU8nmLMQkmmi',
  'https://mcp.tinycloud.xyz/grok/mcp': 'did:key:z6MkiE75zVgH9u3da9qRZK6X8b6DF5BhRLF1HrdDiViUTL15',
  'https://mcp.tinycloud.xyz/muse/mcp': 'did:key:z6MkqGPswYuq3fT76vZDduXeHLF4Xxc8XFjFC9guA5mHjYY9',
};

export interface ReviewerApprovalTarget {
  readonly sessionDid: string;
  readonly hasRenewal: boolean;
}

/**
 * Validates that a loaded signed approval request belongs to this reviewer's
 * store and host, and returns the authorized target session DID.
 */
export function reviewerApprovedRequestTarget(
  binding: ReviewerBinding,
  record: ApprovalRequestRecord | null,
  jwk?: unknown,
): ReviewerApprovalTarget | null {
  if (!record || record.deniedAt || record.resultRef || !binding.nodeHost || record.request.nodeOrigin !== binding.nodeHost) {
    return null;
  }
  const targetSessionDid = reviewerSessionDid(record.request.targetPublicJwk);
  if (!targetSessionDid || targetSessionDid !== record.request.targetDid) return null;
  if (jwk !== undefined && reviewerSessionDid(jwk) !== targetSessionDid) return null;
  const verifiedRequester = binding.resource ? REVIEWER_VERIFIED_REQUESTER_BY_RESOURCE[binding.resource] : undefined;
  if (verifiedRequester) {
    if (record.issuer !== verifiedRequester || record.request.requesterDid !== verifiedRequester) return null;
  } else if (targetSessionDid !== binding.sessionDid) {
    return null;
  }
  return { sessionDid: targetSessionDid, hasRenewal: Boolean(record.request.renewal) };
}

function refuse(): never {
  throw new HTTPException(403, { message: 'Reviewer delegation refused' });
}

export function reviewerSessionDid(jwk: unknown): string | null {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) return null;
  const key = jwk as Record<string, unknown>;
  if (Object.keys(key).some((field) => !PUBLIC_JWK_FIELDS.has(field))
    || key.kty !== 'OKP' || key.crv !== 'Ed25519' || typeof key.x !== 'string'
    || (key.kid !== undefined && typeof key.kid !== 'string')) return null;
  const publicKey = Buffer.from(key.x, 'base64url');
  if (publicKey.length !== 32 || publicKey.toString('base64url') !== key.x) return null;
  return 'did:key:z' + encodeBase58(Buffer.concat([Buffer.from([0xed, 0x01]), publicKey]));
}

const APP_ID_PREFIX = 'xyz.tinycloud.tinyapps.';
const KV_READ = ['tinycloud.kv/get', 'tinycloud.kv/list', 'tinycloud.kv/metadata'];
const KV_RECORDS = [...KV_READ, 'tinycloud.kv/put', 'tinycloud.kv/del'];
const KV_ENTRY = [...KV_READ, 'tinycloud.kv/put'];
const SQL_COPY = ['tinycloud.sql/read', 'tinycloud.sql/write', 'tinycloud.sql/schema'];
const ACCOUNT_BOOTSTRAP = ['tinycloud.kv/get', 'tinycloud.kv/list'];

/** A new-layout personal app name, as the hosted MCP accepts it (js-sdk `tc-apps/layout.ts`). */
function reviewerApp(value: string): boolean {
  return /^[a-z][a-z0-9-]*$/.test(value) && !['catalog', 'index-stale', 'healthlog', 'recipes'].includes(value);
}

/**
 * The synthetic account may delegate only inside its own applications space, on personal-app
 * records, their discovery entries and their searchable copies, plus the two account-space
 * registry reads the hosted MCP asks for on first connect.
 */
export function reviewerPermissionAllowed(binding: ReviewerBinding, entry: RecapEntry): boolean {
  if (!binding.spaceId || !entry.actions.length) return false;
  const within = (allowed: string[]) => entry.actions.every((action) => allowed.includes(action));
  const service = canonicalizeServiceName(entry.service);
  if (entry.space === binding.spaceId.replace(/:applications$/, ':account')) {
    return service === 'tinycloud.kv' && ['spaces/', 'applications/'].includes(entry.path) && within(ACCOUNT_BOOTSTRAP);
  }
  if (entry.space !== binding.spaceId) return false;
  if (service === 'tinycloud.capabilities') return entry.path === '' && within(['tinycloud.capabilities/read']);
  if (!entry.path.startsWith(APP_ID_PREFIX)) return false;
  const [app, ...rest] = entry.path.slice(APP_ID_PREFIX.length).split('/') as [string, ...string[]];
  if (service === 'tinycloud.sql') return reviewerApp(app) && rest.join('/') === 'index' && within(SQL_COPY);
  if (service !== 'tinycloud.kv') return false;
  if (app === 'catalog') {
    if (rest.length === 1 && rest[0] === '') return within(KV_READ);
    return rest.length === 2 && reviewerApp(rest[0]!) && rest[1] === 'entry' && within(KV_ENTRY);
  }
  // An app's records are `<app>/` and below, as the MCP sends them (`appRoot(app)`). A path with no
  // slash after the name is refused: read as a raw prefix it would also cover longer app names.
  return rest.length > 0 && reviewerApp(app) && within(KV_RECORDS);
}

/** A `reviewerForUser` row the caller read moments ago in the same request (`null`: no reviewer); saves the re-read. */
export type LoadedReviewer = { binding: ReviewerBinding | null };

export async function currentReviewerDelegate(
  database: PrismaClient,
  userId: string,
  loaded?: LoadedReviewer,
): Promise<ReviewerBinding | null> {
  const binding = loaded ? loaded.binding : await reviewerForUser(database, userId);
  if (!binding) return null;
  const captured = capturedReviewer();
  if (binding.store === 'apple' || !captured?.sessionId || captured.userId !== userId || !reviewerActive(binding, captured.epoch)
    || !binding.sessionDid || binding.grantSessionId !== captured.sessionId) refuse();
  const [session, consent, client] = await Promise.all([
    database.session.findFirst({ where: {
      id: captured.sessionId, userId, reviewerEpoch: captured.epoch, expiresAt: { gt: new Date() },
      createdAt: { gt: new Date(Date.now() - REVIEWER_MAX_SECONDS * 1000) },
    } }),
    database.oauthConsent.findUnique({ where: { userId_clientId: { userId, clientId: binding.clientId! } } }),
    database.oauthClient.findUnique({
      where: { clientId: binding.clientId! }, select: { disabled: true, redirectUris: true, scopes: true },
    }),
  ]);
  if (!session || consent?.reviewerEpoch !== binding.installEpoch || !consent.scopes.includes('tinycloud:mcp')
    || !client || client.disabled || !client.redirectUris.includes(binding.redirectUri!)
    || !client.scopes?.includes('tinycloud:mcp')) refuse();
  return binding;
}

export async function assertReviewerSignedDelegation(
  database: PrismaClient,
  userId: string,
  message: string,
  allowedSessionDid?: string,
  loaded?: LoadedReviewer,
): Promise<void> {
  const binding = await currentReviewerDelegate(database, userId, loaded);
  if (!binding) return;
  const expectedSessionDid = allowedSessionDid ?? binding.sessionDid;
  if (!expectedSessionDid) refuse();
  const key = await database.ethereumKey.findFirst({ where: { custody: 'PERSONAL', id: binding.keyId!, userId, archivedAt: null } });
  const parsed = parseStrictSiwe(message);
  if (!key || !parsed.ok) refuse();
  const siwe = parsed.siwe;
  const now = Date.now();
  const expiresAt = Date.parse(siwe.expirationTime ?? '');
  const issuedAt = Date.parse(siwe.issuedAt);
  if (siwe.address.toLowerCase() !== key.address.toLowerCase() || siwe.chainId !== '1'
    || (siwe.uri !== expectedSessionDid && siwe.uri !== expectedSessionDid + '#' + expectedSessionDid.slice('did:key:'.length))
    || !Number.isFinite(expiresAt) || expiresAt <= now || expiresAt > now + 3600_000
    || !Number.isFinite(issuedAt) || issuedAt > now + 30_000 || issuedAt < now - 600_000
    || (siwe.notBefore && (Date.parse(siwe.notBefore) < now - 30_000 || Date.parse(siwe.notBefore) > now + 30_000))
    || !siwe.recap || siwe.recap.prf.length !== 0) refuse();
  const entries = parsePreparedRecap(message);
  if (!entries.length || !entries.every((entry) => reviewerPermissionAllowed(binding, entry))) refuse();
}
