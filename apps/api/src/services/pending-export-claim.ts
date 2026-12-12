// TC-1441: TinyCloud One shows its own banner while a key export is pending, so the owner sees it wherever they are
// signed in. OpenKey's `/oauth2/userinfo` carries a `pending_key_export` claim for that, and only for the OAuth
// clients named in `OPENKEY_TINYCLOUD_ONE_CLIENT_IDS` (TinyCloud One's own clients). No scope, `keys` included, ever
// adds it for any other client. The claim is public metadata, and its `cancel_url` is the owner's export page on
// OpenKey, which asks for their OpenKey session: it never carries a cancel token.
import type { PrismaClient } from '@openkey/db';
import { findActiveExport } from './key-export';
import { webOrigin } from './key-export-notifications';

export const PENDING_KEY_EXPORT_CLAIM = 'pending_key_export';

export type PendingKeyExportClaim = { unlock_at: string; key_address: string; cancel_url: string };

/** The allowlisted first-party client ids. Unset or empty: no client gets the claim. */
export function tinyCloudOneClientIds(env: NodeJS.ProcessEnv = process.env): ReadonlySet<string> {
  return new Set((env.OPENKEY_TINYCLOUD_ONE_CLIENT_IDS ?? '').split(',').map((id) => id.trim()).filter((id) => id.length > 0));
}

export function isTinyCloudOneClient(clientId: string | null | undefined, env: NodeJS.ProcessEnv = process.env): boolean {
  return typeof clientId === 'string' && clientId.length > 0 && tinyCloudOneClientIds(env).has(clientId);
}

/** `https://openkey.so/dashboard/keys/<keyId>/export`: the signed-in export page, with no query and no fragment. */
export function exportPageUrl(keyId: string, origin = webOrigin()): string {
  const url = new URL(`/dashboard/keys/${encodeURIComponent(keyId)}/export`, origin);
  return `${url.origin}${url.pathname}`;
}

/**
 * The claim for this client: undefined when the client is not allowlisted (the claim is left out entirely), null
 * when no export is pending, else the pending export.
 */
export async function pendingKeyExportClaim(
  db: Pick<PrismaClient, 'keyExportRequest' | 'ethereumKey'>,
  userId: string,
  clientId: string | null | undefined,
  env: NodeJS.ProcessEnv = process.env,
): Promise<PendingKeyExportClaim | null | undefined> {
  if (!isTinyCloudOneClient(clientId, env)) return undefined;
  const active = await findActiveExport(db, userId);
  if (!active) return null;
  return { unlock_at: active.unlockAt, key_address: active.keyAddress, cancel_url: exportPageUrl(active.keyId) };
}
