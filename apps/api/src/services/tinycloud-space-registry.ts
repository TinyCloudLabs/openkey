export interface BootstrapSpaceRef {
  name: string;
  spaceId: string;
  /** Base URL of the node serving the space, recorded as the record's `host` (TC-4649). */
  host?: string;
}

/**
 * The canonical form of a registry record's `host`: an `https` origin (or `http` on a loopback name, for local
 * development nodes), with no credentials, path, query or fragment. Anything else is not a host.
 */
export function normalizeSpaceHost(value: unknown): string | null {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048 || value.trim() !== value) return null;
  if (value.includes('?') || value.includes('#')) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.username || url.password || url.search || url.hash || url.pathname !== '/' || !url.hostname) return null;
  if (url.protocol === 'https:') return url.origin;
  if (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) return url.origin;
  return null;
}

export interface SpaceIndexRow {
  spaceId: string;
  name: string;
  ownerDid: string;
  type: string;
  permissionsJson: string;
  status: string;
  registeredAt: string | null;
  updatedAt: string;
  expiresAt: string | null;
}

/** `etag` is the record's version when the transport reports one; status updates send it back as `if-match`. */
export type RegistryRead = { found: true; body: string; etag?: string } | { found: false };

export interface SpaceRegistryStore {
  read(key: string): Promise<RegistryRead>;
  createOnly(key: string, body: string): Promise<void>;
  /**
   * Overwrites an existing record, only if it is still at version `ifMatch` (the etag of the read just before).
   * Only status transitions use it (`markSpaceDeleted`, reactivation); a store without it never changes an existing
   * record.
   */
  replace?(key: string, body: string, ifMatch: string): Promise<void>;
  writeIndex(rows: SpaceIndexRow[]): Promise<void>;
}

const SPACE_INDEX_COLUMNS = '(space_id, name, owner_did, type, permissions_json, status, registered_at, updated_at, expires_at)';

/** The `INSERT OR REPLACE` that refreshes `spaces` index rows in the account database. */
export function spaceIndexUpsert(rows: readonly SpaceIndexRow[]): { sql: string; params: Array<string | null> } {
  const values = rows.map(() => '(?, ?, ?, ?, ?, ?, ?, ?, ?)').join(', ');
  return {
    sql: `INSERT OR REPLACE INTO spaces ${SPACE_INDEX_COLUMNS} VALUES ${values}`,
    params: rows.flatMap((row) => [
      row.spaceId,
      row.name,
      row.ownerDid,
      row.type,
      row.permissionsJson,
      row.status,
      row.registeredAt,
      row.updatedAt,
      row.expiresAt,
    ]),
  };
}

export function kvSpaceRegistryStore(
  send: (req: { path: string; action: string; body?: string; headers?: Record<string, string> }) => Promise<Response>,
  writeIndex: (rows: SpaceIndexRow[]) => Promise<void>,
): SpaceRegistryStore {
  return {
    async read(key) {
      const response = await send({ path: key, action: KV.GET });
      if (response.ok) return { found: true, body: await response.text() };
      if (response.status === 404) return { found: false };
      throw new Error(`TinyCloud kv ${key} get failed: HTTP ${response.status}`);
    },
    async createOnly(key, body) {
      const response = await send({
        path: key,
        action: KV.PUT,
        body,
        headers: { 'if-none-match': '*' },
      });
      if (!response.ok) {
        throw new Error(`TinyCloud kv ${key} put failed: HTTP ${response.status} ${await response.text()}`);
      }
    },
    writeIndex,
  };
}

export async function registerMissingBootstrapSpaces(
  store: SpaceRegistryStore,
  spaces: readonly BootstrapSpaceRef[],
  ownerDid: string,
  now: string,
): Promise<{ created: number; preserved: number }> {
  const { created, preserved } = await registerMissingSpaces(store, spaces, ownerDid, now);
  return { created, preserved };
}

export interface RegisterSpacesOptions {
  /**
   * Turn an existing record whose status is `deleted` back to `active` (keeping every other field). Only for a
   * caller that has just re-created the space's content (re-enrolling biometrics after a purge); a record with any
   * other status, or one that is not a JSON object, is preserved byte for byte.
   */
  reactivateDeleted?: boolean;
  /**
   * With `reactivateDeleted`: an existing `active` record whose `host` is not the space's given host gets that host
   * (keeping every other field). Only for a caller that has just written the space's content to that host.
   */
  refreshHost?: boolean;
}

/**
 * Registers each space as an owned `spaces/<spaceId>` record, create-only: an existing record (renamed, archived,
 * customized, or written by a concurrent run) is kept, and a create that loses a race reads back the winner. The
 * account index rows are refreshed from the final records.
 */
export async function registerMissingSpaces(
  store: SpaceRegistryStore,
  spaces: readonly BootstrapSpaceRef[],
  ownerDid: string,
  now: string,
  options: RegisterSpacesOptions = {},
): Promise<{ created: number; preserved: number; reactivated: number }> {
  const keys = spaces.map(({ spaceId }) => `spaces/${spaceId}`);
  // Read all keys before the first mutation. A failed read leaves the registry untouched.
  const initialRecords = await Promise.all(keys.map((key) => store.read(key)));
  const finalBodies = new Array<string>(spaces.length);
  const missing: Array<{ index: number; key: string; body: string }> = [];
  const reactivate: Array<{ index: number; key: string; body: string; etag?: string }> = [];
  let preserved = 0;

  for (let index = 0; index < spaces.length; index += 1) {
    const existing = initialRecords[index]!;
    if (existing.found) {
      finalBodies[index] = existing.body;
      const record = options.reactivateDeleted && store.replace ? recordObject(existing.body) : null;
      const host = normalizeSpaceHost(spaces[index]!.host);
      const moved = options.refreshHost && host !== null && record?.status === 'active'
        && normalizeSpaceHost(record.host) !== host;
      if (record?.status === 'deleted' || moved) {
        reactivate.push({
          index,
          key: keys[index]!,
          // The space holds content again, on the node it was just written to.
          body: JSON.stringify({ ...record, status: 'active', ...(host ? { host } : {}), updated_at: now }),
          ...(existing.etag === undefined ? {} : { etag: existing.etag }),
        });
      } else {
        preserved += 1;
      }
      continue;
    }
    const { name, spaceId } = spaces[index]!;
    const host = normalizeSpaceHost(spaces[index]!.host);
    missing.push({
      index,
      key: keys[index]!,
      body: JSON.stringify({
        space_id: spaceId,
        name,
        owner_did: ownerDid,
        type: 'owned',
        permissions: ['*'],
        status: 'active',
        registered_at: now,
        updated_at: now,
        ...(host ? { host } : {}),
      }),
    });
  }

  const createResults = await Promise.all(missing.map(async ({ index, key, body }) => {
    try {
      await store.createOnly(key, body);
      finalBodies[index] = body;
      return { created: true as const };
    } catch (createError) {
      try {
        const raced = await store.read(key);
        if (raced.found) {
          finalBodies[index] = raced.body;
          return { created: false as const, preserved: true as const };
        }
      } catch {
        // Preserve the original create failure as the useful cause of this attempt.
      }
      return { created: false as const, error: createError };
    }
  }));

  const failed = createResults.find((result) => 'error' in result);
  if (failed && 'error' in failed) throw failed.error;

  // A failed conditional replace (the record changed since the read) throws: the caller retries on its next run.
  for (const { index, key, body, etag } of reactivate) {
    await store.replace!(key, body, requireEtag(key, etag));
    finalBodies[index] = body;
  }

  const rows = spaces.map(({ spaceId }, index) => spaceIndexRow(finalBodies[index]!, spaceId, now));
  await store.writeIndex(rows);
  return {
    created: createResults.filter((result) => result.created).length,
    preserved: preserved + createResults.filter((result) => 'preserved' in result).length,
    reactivated: reactivate.length,
  };
}

/**
 * Marks an existing `spaces/<spaceId>` record `deleted` (the record is kept, not removed, so its history stays) and
 * refreshes its index row. A missing record is left missing, a malformed one is left as it is, and one already
 * `deleted` only has its index row refreshed.
 */
export async function markSpaceDeleted(
  store: SpaceRegistryStore,
  spaceId: string,
  now: string,
): Promise<'deleted' | 'already_deleted' | 'absent' | 'malformed'> {
  if (!store.replace) throw new Error('space registry store cannot update records');
  const key = `spaces/${spaceId}`;
  const existing = await store.read(key);
  if (!existing.found) return 'absent';
  const record = recordObject(existing.body);
  if (!record) return 'malformed';
  if (record.status === 'deleted') {
    await store.writeIndex([spaceIndexRow(existing.body, spaceId, now)]);
    return 'already_deleted';
  }
  const body = JSON.stringify({ ...record, status: 'deleted', updated_at: now });
  await store.replace(key, body, requireEtag(key, existing.etag));
  await store.writeIndex([spaceIndexRow(body, spaceId, now)]);
  return 'deleted';
}

/**
 * A record is only ever changed conditionally on the version it was read at. When the node reports no version the
 * change is not made (the caller logs it and retries on its next run), so a concurrent change is never overwritten.
 */
function requireEtag(key: string, etag: string | undefined): string {
  if (!etag) throw new Error(`TinyCloud kv ${key} has no version to update against`);
  return etag;
}

function recordObject(body: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(body);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Not JSON: callers keep the bytes as they are.
  }
  return null;
}

/**
 * The index row of the record at `spaces/<spaceId>`. The row's space is always the one in the key; a record body
 * naming another space does not move its row.
 */
function spaceIndexRow(body: string, spaceId: string, now: string): SpaceIndexRow {
  // Keep malformed records intact in KV and use the SDK's normal fallbacks for the index.
  const record = recordObject(body) ?? {};

  const name = stringValue(record.name) ?? spaceId.split(':').at(-1) ?? spaceId;
  const permissions = Array.isArray(record.permissions) ? record.permissions : [];
  const expiresAt = toIsoDate(record.expires_at ?? record.expiresAt);
  return {
    spaceId,
    name,
    ownerDid: stringValue(record.owner_did ?? record.ownerDid ?? record.owner) ?? '',
    type: stringValue(record.type) ?? 'discovered',
    permissionsJson: JSON.stringify(permissions),
    status: stringValue(record.status) ?? 'active',
    registeredAt: stringValue(record.registered_at ?? record.registeredAt ?? record.updated_at) ?? null,
    updatedAt: stringValue(record.updated_at ?? record.updatedAt) ?? now,
    expiresAt,
  };
}

function stringValue(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

function toIsoDate(value: unknown): string | null {
  if (typeof value !== 'string' && typeof value !== 'number' && !(value instanceof Date)) return null;
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}
import { KV } from '@tinycloud/bootstrap';

