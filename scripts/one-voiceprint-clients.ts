#!/usr/bin/env bun
// Operator only. Never called by registration, migration or application startup.
import { createPrismaClient, type PrismaClient } from '../packages/db/src/index';
import { familySnapshot, verifiedMembers } from '../apps/api/src/services/biometrics-family';

// Public OAuth IDs from reviewed registration runs 49621751243 and 49324681872.
const clients = [
  { clientId: 'ok_b7f45f3f3a0cb66ebc361bd4badfe15d', kind: 'web', type: 'spa',
    redirects: ['https://tinycloud.one/voiceprint-connect/'] },
  { clientId: 'ok_8612b49215b1b22710ddb40f4a6d1828', kind: 'native', type: 'native',
    redirects: ['http://127.0.0.1:49173/oauth/voiceprints', 'xyz.tinycloud.exo://oauth/voiceprints'] },
] as const;
const ids = clients.map(c => c.clientId);

function exact(actual: string[], expected: readonly string[]) {
  return actual.length === expected.length && expected.every(item => actual.includes(item));
}

class Refusal extends Error {}

export async function manageOneClients(db: PrismaClient, mode: string, confirmation = '') {
  if (!['audit', 'prepare', 'enable', 'disable'].includes(mode) ||
      (mode !== 'audit' && confirmation !== `${mode}-one-voiceprints`)) {
    throw new Refusal('Invalid operation or confirmation.');
  }
  return db.$transaction(async tx => {
    // Same lock order as consent issuance. Serializes with other operators and
    // prevents either registration changing between inspection and enrollment.
    await tx.$executeRaw`LOCK TABLE biometric_family_member IN SHARE ROW EXCLUSIVE MODE`;
    if (mode === 'disable') {
      // Containment must work even when a client has drifted or disappeared.
      const removed = await tx.biometricFamilyMember.deleteMany({ where: { clientId: { in: ids } } });
      return { removed: removed.count, remaining: await tx.biometricFamilyMember.count() };
    }
    await tx.$queryRaw`SELECT id FROM oauth_client WHERE "clientId" IN (${ids[0]}, ${ids[1]}) ORDER BY id FOR UPDATE`;
    const members = await tx.biometricFamilyMember.findMany();
    if (members.length && (members.length !== clients.length || !clients.every(c =>
      members.some(m => m.clientId === c.clientId && m.kind === c.kind)))) {
      throw new Refusal('Unexpected membership. Review before changing the allowlist.');
    }
    const rows = await tx.oauthClient.findMany({
      where: { clientId: { in: ids }, disabled: false, public: true, clientSecret: null,
        skipConsent: false, tokenEndpointAuthMethod: 'none', uri: 'https://tinycloud.one' },
      select: { clientId: true, type: true, requirePKCE: true, redirectUris: true, scopes: true,
        grantTypes: true, responseTypes: true },
    });
    for (const client of clients) {
      const row = rows.find(r => r.clientId === client.clientId);
      if (!row || row.type !== client.type || row.requirePKCE === false || !exact(row.redirectUris, client.redirects) ||
          !exact(row.grantTypes, ['authorization_code', 'refresh_token']) || !exact(row.responseTypes, ['code']) ||
          !exact(row.scopes, ['openid', 'email', 'keys', 'offline_access'])) {
        throw new Refusal(`Unexpected ${client.kind} registration. No changes applied.`);
      }
    }
    let implicitPKCE = rows.filter(r => r.requirePKCE === null).length;
    if (implicitPKCE && members.length) throw new Refusal('Remove membership before repairing PKCE.');
    if (implicitPKCE && mode === 'prepare') {
      // Better Auth already requires PKCE for tokenEndpointAuthMethod=none.
      // Only pin that implicit default; never rewrite a deliberate false.
      const updated = await tx.oauthClient.updateMany({
        where: { clientId: { in: ids }, requirePKCE: null }, data: { requirePKCE: true },
      });
      if (updated.count !== implicitPKCE) throw new Refusal('PKCE update did not cover the expected clients.');
      implicitPKCE = 0;
    }
    if (mode === 'enable' && !members.length) {
      if (implicitPKCE) throw new Refusal('Prepare PKCE before enabling.');
      await tx.biometricFamilyMember.createMany({ data: clients.map(({ clientId, kind }) => ({ clientId, kind })) });
    }
    const verified = await verifiedMembers(tx);
    const active = familySnapshot(verified) !== null;
    if ((mode === 'enable' || members.length) && (!active || verified.length !== clients.length)) {
      throw new Refusal('The API verifier refused the pair.');
    }
    return { registrations: rows.length, implicitPKCE, verifiedMembers: verified.length, active };
  });
}

if (import.meta.main) {
  if (!process.env.DATABASE_URL?.match(/^postgres(?:ql)?:\/\//)) throw new Error('Postgres DATABASE_URL required');
  const db = createPrismaClient();
  try {
    console.log(await manageOneClients(db, process.env.ONE_MODE ?? 'audit', process.env.ONE_CONFIRM));
  } catch (error) {
    console.error(error instanceof Refusal ? error.message : 'Database operation failed. Re-audit before retrying.');
    process.exitCode = 1;
  } finally {
    await db.$disconnect();
  }
}
