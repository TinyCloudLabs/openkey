import { createHash } from 'node:crypto';
import type { PrismaClient } from '@openkey/db';
import type { BiometricConsentRecordRow } from './biometrics-consent';

// A closed product and version, not a general-purpose OAuth client grouping mechanism.
export const ONE_SCOPE = 'tinycloud-one/v1';
const PRODUCT = { scope: ONE_SCOPE, name: 'TinyCloud One', surfaces: ['Web', 'macOS', 'iOS', 'Android'] };
const WEB_ORIGIN = 'https://tinycloud.one';
const NATIVE_ORIGINS = ['tauri://localhost', 'capacitor://localhost', 'https://localhost'];
const REDIRECTS = {
  web: [`${WEB_ORIGIN}/voiceprint-connect/`],
  native: ['http://127.0.0.1:49173/oauth/voiceprints', 'xyz.tinycloud.exo://oauth/voiceprints'],
};

type Member = { id: string; clientId: string; kind: 'web' | 'native' };
export type FamilySnapshot = { scope: typeof ONE_SCOPE; digest: string; members: Member[] };
export type FamilyDisclosure = typeof PRODUCT & { digest: string };
type FamilyConsent = FamilySnapshot & { ownerDid: string; optionalDisplayName: string | null };
type FamilyDatabase = Pick<PrismaClient, 'biometricFamilyMember'>;

/** Membership is explicit. Registration checks can only disqualify a member, never confer membership. */
export async function verifiedMembers(database: FamilyDatabase): Promise<Member[]> {
  const rows = await database.biometricFamilyMember.findMany({
    select: {
      id: true, clientId: true, kind: true,
      client: { select: { disabled: true, public: true, requirePKCE: true, redirectUris: true } },
    },
    orderBy: { id: 'asc' },
  });
  const members: Member[] = [];
  for (const { id, clientId, kind, client } of rows) {
    if (client.disabled || !client.public || !client.requirePKCE || (kind !== 'web' && kind !== 'native')) continue;
    const expected = REDIRECTS[kind];
    if (client.redirectUris.length !== expected.length || !expected.every(uri => client.redirectUris.includes(uri))) continue;
    members.push({ id, clientId, kind });
  }
  return members;
}

export function callingMember(members: Member[], clientId: string | null, origin?: string): Member | undefined {
  if (!clientId || !origin) return undefined;
  return members.find(member => member.clientId === clientId &&
    (member.kind === 'web' ? origin === WEB_ORIGIN : NATIVE_ORIGINS.includes(origin)));
}

export function familySnapshot(members: Member[]): FamilySnapshot | null {
  if (!members.some(m => m.kind === 'web') || !members.some(m => m.kind === 'native')) return null;
  // Use tuples: JSONB does not preserve object key order. Include the disclosure as well as incarnation IDs.
  const bytes = JSON.stringify([PRODUCT, members.map(m => [m.id, m.clientId, m.kind])]);
  return { scope: ONE_SCOPE, digest: createHash('sha256').update(bytes).digest('hex'), members };
}

export function disclosure(snapshot: FamilySnapshot): FamilyDisclosure {
  return { ...PRODUCT, digest: snapshot.digest };
}

export function includesMember(snapshot: FamilySnapshot, member: Member | undefined): boolean {
  return !!member && snapshot.members.some(m => m.id === member.id && m.kind === member.kind && m.clientId === member.clientId);
}

/** Decode only grants this version can enforce. Never interpret an unknown family as a legacy grant. */
export function familyConsent(grant: BiometricConsentRecordRow): FamilyConsent | null {
  if (!grant.familyRequesterId || grant.requesterUserId != null || grant.requesterOrigin != null ||
      grant.eventType !== 'delegation_granted' || grant.purpose !== 'voiceprint_peer_match' ||
      grant.processingSurface !== 'attested_tee' || grant.biometricType !== 'voiceprint' ||
      grant.grantedActions?.length !== 1 || grant.grantedActions[0] !== 'match') return null;
  const data = grant.familyConsent as FamilyConsent | null;
  if (data?.scope !== ONE_SCOPE || typeof data.ownerDid !== 'string' ||
      !(data.optionalDisplayName === null || typeof data.optionalDisplayName === 'string') ||
      !Array.isArray(data.members) || !data.members.every(m => m && typeof m.id === 'string' &&
        typeof m.clientId === 'string' && (m.kind === 'web' || m.kind === 'native')) ||
      !data.members.some(m => m.clientId === grant.requesterClientId) ||
      typeof data.digest !== 'string' || familySnapshot(data.members)?.digest !== data.digest) return null;
  return data;
}

export function familyView(grant: BiometricConsentRecordRow) {
  const consent = familyConsent(grant);
  return consent ? { family: disclosure(consent) } : {};
}
