// Live biometric delegation status verification for `ptx#183` (`POST BIOMETRICS_DELEGATION_VERIFY_URL`).
//
// Reads directly from the append-only `biometric_consent_record` ledger (never cached): a delegation CID is
// `active` only if it was granted, has not expired, has no subsequent `delegation_revoked` event, and the owner's
// underlying biometric release is still active (no subsequent `consent_withdrawn`, `template_purged`, or release
// expiry). Unknown CIDs are omitted so `ptx`'s `httpDelegationVerifier` treats them as `unknown` (fail-closed).
import type { PrismaClient } from '@openkey/db';
import { deriveBiometricState, type BiometricConsentRecordRow } from './biometrics-consent';

export const MAX_VERIFY_DELEGATE_IDS = 30;
const DELEGATE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

export type VerifiedDelegationStatus = 'active' | 'revoked';

export interface VerifiedDelegationEntry {
  delegate_id: string;
  status: VerifiedDelegationStatus;
}

type VerifyDatabase = Pick<PrismaClient, 'biometricConsentRecord'>;

export function parseVerifyDelegationsBody(
  raw: unknown,
): { ok: true; projectId: string | null; delegateIds: string[] } | { ok: false; error: string } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'invalid_request' };
  }
  const body = raw as Record<string, unknown>;
  const projectId = body.project_id === undefined || body.project_id === null ? null : body.project_id;
  if (projectId !== null && (typeof projectId !== 'string' || projectId.length === 0 || projectId.length > 128)) {
    return { ok: false, error: 'invalid_request' };
  }
  const rawIds = body.delegate_ids;
  if (!Array.isArray(rawIds) || rawIds.length < 1 || rawIds.length > MAX_VERIFY_DELEGATE_IDS) {
    return { ok: false, error: 'invalid_request' };
  }
  const seen = new Set<string>();
  const delegateIds: string[] = [];
  for (const item of rawIds) {
    if (typeof item !== 'string' || !DELEGATE_ID_RE.test(item)) {
      return { ok: false, error: 'invalid_request' };
    }
    if (!seen.has(item)) {
      seen.add(item);
      delegateIds.push(item);
    }
  }
  return { ok: true, projectId, delegateIds };
}

/** Pure ledger evaluator for one owner's chronological `biometric_consent_record` rows. */
export function evaluateUserDelegations(
  records: readonly BiometricConsentRecordRow[],
  requestedIds: ReadonlySet<string>,
  now: Date,
): Map<string, VerifiedDelegationStatus> {
  const result = new Map<string, VerifiedDelegationStatus>();
  const activeRelease = deriveBiometricState(records, now).activeRelease;

  // Replay chronologically: track the latest grant/revocation state for every requested delegation CID.
  const grantedAt = new Map<string, BiometricConsentRecordRow>();
  const revokedAfterGrant = new Set<string>();

  for (const row of records) {
    const cid = row.delegationCid;
    if (!cid || !requestedIds.has(cid)) continue;
    if (row.eventType === 'delegation_granted') {
      grantedAt.set(cid, row);
      revokedAfterGrant.delete(cid);
    } else if (row.eventType === 'delegation_revoked' && grantedAt.has(cid)) {
      revokedAfterGrant.add(cid);
    }
  }

  for (const [cid, grant] of grantedAt) {
    const expired = !grant.expiresAt || grant.expiresAt.getTime() <= now.getTime();
    // A grant lives only under the release it was issued under: one from before the active release (an earlier
    // consent that expired, was withdrawn or was replaced) does not come back with a new one.
    const underActiveRelease = activeRelease !== null && grant.createdAt.getTime() >= activeRelease.createdAt.getTime();
    if (!underActiveRelease || revokedAfterGrant.has(cid) || expired) {
      result.set(cid, 'revoked');
    } else {
      result.set(cid, 'active');
    }
  }

  return result;
}

/**
 * Verifies live status for up to 30 biometric delegation CIDs against the append-only ledger.
 * Unknown CIDs (never granted) are omitted so callers fail closed.
 */
export async function verifyBiometricDelegations(
  database: VerifyDatabase,
  delegateIds: readonly string[],
  now = new Date(),
): Promise<VerifiedDelegationEntry[]> {
  if (delegateIds.length === 0) return [];
  const requestedSet = new Set(delegateIds);

  // Locate the distinct owners of any granted delegations matching the requested CIDs.
  const grantRows = await database.biometricConsentRecord.findMany({
    where: {
      eventType: 'delegation_granted',
      // Service-token verification has no authenticated OAuth account or family member.
      familyRequesterId: null,
      delegationCid: { in: [...requestedSet] },
    },
    select: { userId: true },
  });
  const userIds = [...new Set(grantRows.map((row) => row.userId))];
  if (userIds.length === 0) return [];

  // Read each affected owner's full chronological ledger so withdrawals, template purges, and revocations apply.
  const ledgerRows = await database.biometricConsentRecord.findMany({
    where: { userId: { in: userIds } },
    orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
  });

  const byUser = new Map<string, BiometricConsentRecordRow[]>();
  for (const row of ledgerRows) {
    const list = byUser.get(row.userId);
    // A batch can include a legacy grant and a family CID for the same owner.
    if (row.familyRequesterId != null || row.familyConsent != null) continue;
    if (list) list.push(row);
    else byUser.set(row.userId, [row]);
  }

  const statuses = new Map<string, VerifiedDelegationStatus>();
  for (const userRecords of byUser.values()) {
    const userStatuses = evaluateUserDelegations(userRecords, requestedSet, now);
    for (const [cid, status] of userStatuses) {
      // Fail closed if the same CID somehow appeared across records and any is revoked.
      if (statuses.get(cid) === 'revoked') continue;
      statuses.set(cid, status);
    }
  }

  const out: VerifiedDelegationEntry[] = [];
  for (const id of delegateIds) {
    const status = statuses.get(id);
    if (status) out.push({ delegate_id: id, status });
  }
  return out;
}
