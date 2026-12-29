import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { Hono, type MiddlewareHandler } from 'hono';
import { PGlite } from '@electric-sql/pglite';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import { createPrismaClient, type PrismaClient } from '@openkey/db';
import {
  generatePrivateKey,
  getAddressFromPrivateKey,
  seal,
  type TeeClient,
} from '@openkey/tee';
import { verifyMessage } from 'viem';
import { fakeTee } from './org-keys-fixtures';
import type { SessionContext } from '../middleware/session';
import { createOrgKeysRouter } from '../routes/org-keys';
import { deriveKeyForRecord, createSealingContext } from '../services/key-sealing';
import type { OrgKeyMail, OrgKeyMailer } from '../services/org-key-notifications';
import {
  controllerDidForAddress,
  ORG_KEY_ORIGIN,
  setOrgKeyTier,
} from '../services/org-keys';
import { canonicalJcs, ORG_ISSUER_AUTHORIZATION_TYPE } from '../services/org-key-signing';

const RP_ID = 'openkey.so';
const WEBAUTHN_ORIGIN = 'https://openkey.so';

const repoRoot = resolve(import.meta.dir, '../../../..');
const originalCustodyFlag = process.env.ORG_KEY_CUSTODY_ENABLED;

type PasskeyPair = {
  credentialID: string;
  privateKey: ReturnType<typeof generateKeyPairSync>['privateKey'];
  counter: number;
};

function makeAssertion(
  passkey: PasskeyPair,
  challenge: string,
  opts: { origin?: string; rpID?: string; userVerified?: boolean; counter?: number } = {},
): AuthenticationResponseJSON {
  const nextCounter = opts.counter ?? ++passkey.counter;
  const clientDataJSON = Buffer.from(
    JSON.stringify({
      type: 'webauthn.get',
      challenge,
      origin: opts.origin ?? WEBAUTHN_ORIGIN,
      crossOrigin: false,
    }),
  );
  const counterBuf = Buffer.alloc(4);
  counterBuf.writeUInt32BE(nextCounter);
  const flags = opts.userVerified === false ? 0x01 : 0x05;
  const authenticatorData = Buffer.concat([
    createHash('sha256').update(opts.rpID ?? RP_ID).digest(),
    Buffer.from([flags]),
    counterBuf,
  ]);
  const signature = sign(
    'sha256',
    Buffer.concat([authenticatorData, createHash('sha256').update(clientDataJSON).digest()]),
    passkey.privateKey,
  );
  return {
    id: passkey.credentialID,
    rawId: passkey.credentialID,
    type: 'public-key',
    response: {
      clientDataJSON: clientDataJSON.toString('base64url'),
      authenticatorData: authenticatorData.toString('base64url'),
      signature: signature.toString('base64url'),
    },
    clientExtensionResults: {},
  };
}

function createPasskeyMaterial() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  const cose = Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    x,
    Buffer.from([0x22, 0x58, 0x20]),
    y,
  ]);
  return {
    credentialID: randomBytes(16).toString('base64url'),
    publicKey: cose.toString('base64'),
    privateKey,
  };
}

function buildIssuerStatement(params: {
  action: 'authorize' | 'retire' | 'revoke';
  orgId: string;
  slug: string;
  controller: string;
  issuerDid: string;
  kid: string;
  publicKey?: string;
  vcts?: string[];
  profiles?: string[];
  notBefore?: string;
  retiredAt?: string;
  notAfter?: string;
  audience?: string;
  seq?: number;
  nonce?: string;
}) {
  const audience = params.audience ?? ORG_KEY_ORIGIN;
  const seq = params.seq ?? 1;
  const nonce = params.nonce ?? randomBytes(16).toString('hex');
  const obj: Record<string, unknown> = {
    type: ORG_ISSUER_AUTHORIZATION_TYPE,
    action: params.action,
    orgId: params.orgId,
    slug: params.slug,
    controller: params.controller,
    issuerDid: params.issuerDid,
    kid: params.kid,
    seq,
    audience,
    nonce,
  };
  if (params.action === 'authorize') {
    obj.alg = 'EdDSA';
    obj.publicKey = params.publicKey ?? randomBytes(32).toString('base64url');
    obj.vcts = params.vcts ?? ['opencredentials.org-membership/v1'];
    obj.profiles = params.profiles ?? ['tinycloud.org-membership-free/v1'];
    obj.notBefore = params.notBefore ?? '2026-12-01T00:00:00Z';
  } else if (params.action === 'retire') {
    obj.retiredAt = params.retiredAt ?? '2026-12-15T00:00:00Z';
  } else {
    obj.notAfter = params.notAfter ?? '2026-12-20T00:00:00Z';
  }
  const digest = createHash('sha256')
    .update(`${ORG_ISSUER_AUTHORIZATION_TYPE}\0`, 'utf8')
    .update(canonicalJcs(obj), 'utf8')
    .digest('base64url');

  const headline =
    params.action === 'authorize'
      ? 'credentials.org asks your org key to AUTHORISE an issuing key.'
      : params.action === 'retire'
        ? 'credentials.org asks your org key to RETIRE an issuing key (it stops issuing; existing credentials keep working).'
        : 'credentials.org asks your org key to REVOKE an issuing key (STOP issuing now; ask TinyCloud to invalidate its credentials).';

  const lines = [
    headline,
    '',
    `Action: ${params.action}`,
    `Org: ${params.slug} (${params.orgId})`,
    `Controller: ${params.controller}`,
    `Issuer: ${params.issuerDid}`,
    `Key id: ${params.kid}`,
  ];
  if (params.action === 'authorize') {
    lines.push(
      `Public key: ${obj.publicKey as string}`,
      `Credential types: ${(obj.vcts as string[]).join(', ')}`,
      `Profiles: ${(obj.profiles as string[]).join(', ')}`,
      `From: ${obj.notBefore as string}`,
    );
  } else if (params.action === 'retire') {
    lines.push(`Retire at: ${obj.retiredAt as string}`);
  } else {
    lines.push(`Invalidate at: ${obj.notAfter as string}`);
  }
  lines.push(
    `Audience: ${audience}`,
    `Sequence: ${seq}`,
    `Nonce: ${nonce}`,
    `Statement: ${ORG_ISSUER_AUTHORIZATION_TYPE} ${digest}`,
  );
  return { message: lines.join('\n'), digest };
}

function buildRecapSiwe(params: {
  address: string;
  domain?: string;
  uri?: string;
  chainId?: number;
  issuedAt?: string;
  expirationTime?: string;
  att: Record<string, Record<string, unknown[]>>;
  intro?: string;
  statementOverride?: string;
}) {
  const recapJson = JSON.stringify({ att: params.att, prf: [] });
  const recapB64 = Buffer.from(recapJson, 'utf8').toString('base64url');

  // EIP-5573 sorts resources ascending and groups abilities by (resourceUri, service) with sorted verbs.
  const clauses: string[] = [];
  const sortedResources = Object.keys(params.att).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const resourceUri of sortedResources) {
    const abilities = params.att[resourceUri]!;
    const byService = new Map<string, string[]>();
    for (const ability of Object.keys(abilities)) {
      const slash = ability.indexOf('/');
      const service = ability.slice(0, slash);
      const verb = ability.slice(slash + 1);
      const list = byService.get(service) ?? [];
      list.push(verb);
      byService.set(service, list);
    }
    const sortedServices = [...byService.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const service of sortedServices) {
      const verbs = byService.get(service)!.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const verbList = verbs.map((v) => `'${v}'`).join(', ');
      clauses.push(`'${service}': ${verbList} for '${resourceUri}'`);
    }
  }
  const formatted = clauses.map((text, idx) => `(${idx + 1}) ${text}.`).join(' ');
  const statement =
    params.statementOverride
    ?? `${params.intro ? `${params.intro} ` : ''}I further authorize the stated URI to perform the following actions on my behalf: ${formatted}`;

  return [
    `${params.domain ?? 'credentials.org'} wants you to sign in with your Ethereum account:`,
    params.address,
    '',
    statement,
    '',
    `URI: ${params.uri ?? 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'}`,
    'Version: 1',
    `Chain ID: ${params.chainId ?? 1}`,
    `Nonce: ${randomBytes(8).toString('hex')}`,
    `Issued At: ${params.issuedAt ?? '2026-12-11T00:00:00Z'}`,
    ...(params.expirationTime === '' ? [] : [`Expiration Time: ${params.expirationTime ?? '2027-01-09T00:00:00Z'}`]),
    'Resources:',
    `- urn:recap:${recapB64}`,
  ].join('\n');
}

describe('Org Key K2b: Admin Invites, Roles, Org Signing, Audits, and Mail Notifications (PGlite)', () => {
  let dir: string;
  let pglite: PGlite;
  let db: PrismaClient;
  let tee: TeeClient;
  let sentMails: OrgKeyMail[];
  let mailFailNext: boolean;
  let activeUserId: string;
  let activeUserEmail: string;
  let app: Hono;

  let orgCounter = 0;

  async function createUser(email: string, options: { emailVerified?: boolean; name?: string } = {}) {
    const id = `user_${randomBytes(6).toString('hex')}`;
    await db.user.create({
      data: {
        id,
        email,
        name: options.name ?? email.split('@')[0]!,
        emailVerified: options.emailVerified ?? true,
      },
    });
    const material = createPasskeyMaterial();
    await db.passkey.create({
      data: {
        id: `pk_${randomBytes(6).toString('hex')}`,
        name: 'Primary Passkey',
        publicKey: material.publicKey,
        userId: id,
        credentialID: material.credentialID,
        counter: 0,
        deviceType: 'singleDevice',
        backedUp: true,
        transports: 'internal',
        countsForStepUp: true,
      },
    });
    const passkey: PasskeyPair = { credentialID: material.credentialID, privateKey: material.privateKey, counter: 0 };
    return { id, email, passkey };
  }

  async function createOrg(ownerId: string, options: { handle?: string; tier?: 'free' | 'paid'; orgName?: string } = {}) {
    orgCounter += 1;
    const base32Char = 'abcdefghijkmnpqrstuvwxyz234567'[orgCounter % 28]!;
    const orgId = `o${base32Char.repeat(26)}`;
    const handle = options.handle ?? `org-${orgCounter}`;
    const orgName = options.orgName ?? `Org ${orgCounter}`;
    const privateKey = generatePrivateKey();
    const address = getAddressFromPrivateKey(privateKey);
    const controllerDid = controllerDidForAddress(address);
    const sealingContext = createSealingContext();
    const sealedBlob = await seal(privateKey, await deriveKeyForRecord(tee, { userId: null, sealingContext }));

    const key = await db.ethereumKey.create({
      data: {
        userId: null,
        custody: 'ORG',
        keyType: 'MANAGED',
        address,
        publicKey: address,
        sealedBlob,
        sealingContext,
        isCanonicalTinyCloud: false,
        label: orgName,
      },
    });
    await db.orgKey.create({
      data: {
        keyId: key.id,
        orgId,
        orgName,
        controllerDid,
        handle,
        tier: options.tier ?? 'free',
      },
    });
    const ownerGrant = await db.keyGrant.create({
      data: {
        keyId: key.id,
        role: 'OWNER',
        granteeUserId: ownerId,
        invitedByUserId: ownerId,
        acceptedAt: new Date(),
      },
    });
    return {
      keyId: key.id,
      grantId: ownerGrant.id,
      orgId,
      handle,
      orgName,
      address,
      controllerDid,
      issuerDid: `did:web:${orgId}.orgs.credentials.org`,
    };
  }

  function asUser(user: { id: string; email: string }) {
    activeUserId = user.id;
    activeUserEmail = user.email;
  }

  function extractInviteTokenFromMail(mail: OrgKeyMail): string {
    const match = /#token=([A-Za-z0-9_-]+)/.exec(mail.text);
    if (!match?.[1]) throw new Error('Invite token missing from delivered email');
    return decodeURIComponent(match[1]);
  }

  beforeAll(async () => {
    process.env.ORG_KEY_CUSTODY_ENABLED = 'true';
    dir = mkdtempSync(join(tmpdir(), 'openkey-k2b-pglite-'));
    pglite = new PGlite(dir);
    const migrationRoot = join(repoRoot, 'packages/db/prisma/migrations');
    const names = (await readdir(migrationRoot))
      .filter((entry) => /^\d+_/.test(entry))
      .sort();
    for (const name of names) {
      await pglite.exec(await readFile(join(migrationRoot, name, 'migration.sql'), 'utf8'));
    }
    db = createPrismaClient({ connectionString: `pglite:${dir}` });
    tee = fakeTee();
    sentMails = [];
    mailFailNext = false;

    const mailer: OrgKeyMailer = async (mail) => {
      if (mailFailNext) {
        mailFailNext = false;
        throw new Error('simulated SMTP outage');
      }
      sentMails.push(mail);
      return { id: `mail_${sentMails.length}` };
    };

    const sessionMiddleware: MiddlewareHandler<SessionContext> = async (c, next) => {
      c.set('user', { id: activeUserId, email: activeUserEmail, name: activeUserEmail } as never);
      c.set('session', { id: 'sess_k2b', lastPasskeyAt: new Date() } as never);
      await next();
    };

    const router = createOrgKeysRouter({
      prisma: db,
      tee,
      sessionMiddleware,
      webauthn: () => ({ rpID: RP_ID, origin: WEBAUTHN_ORIGIN }),
      mailer,
    });
    app = new Hono().route('/api/org-keys', router);
  });

  afterAll(async () => {
    if (originalCustodyFlag === undefined) delete process.env.ORG_KEY_CUSTODY_ENABLED;
    else process.env.ORG_KEY_CUSTODY_ENABLED = originalCustodyFlag;
    await db?.$disconnect().catch(() => undefined);
    await pglite?.close().catch(() => undefined);
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  test('flag off returns 404 for all K2b invite, grant, and signing routes', async () => {
    process.env.ORG_KEY_CUSTODY_ENABLED = 'false';
    try {
      expect((await app.request('/api/org-keys/k1/invites', { method: 'POST', body: '{}' })).status).toBe(404);
      expect((await app.request('/api/org-keys/k1/grants')).status).toBe(404);
      expect((await app.request('/api/org-keys/invites/accept', { method: 'POST', body: '{}' })).status).toBe(404);
      expect((await app.request('/api/org-keys/k1/grants/g1', { method: 'DELETE' })).status).toBe(404);
    } finally {
      process.env.ORG_KEY_CUSTODY_ENABLED = 'true';
    }
  });

  test('owner invites admin by email, invited verified user accepts with fresh passkey, zero seat limits (>10 admins), and owner removes immediately', async () => {
    const owner = await createUser('owner-main@example.com');
    const admin1 = await createUser('Admin.One@Example.com', { name: 'Admin One' });
    const admin2 = await createUser('admin2@example.com');
    const unverified = await createUser('unverified@example.com', { emailVerified: false });
    const outsider = await createUser('outsider@example.com');
    const org = await createOrg(owner.id, { handle: 'acme-corp', tier: 'free', orgName: 'Acme Corp' });

    // 1. Only OWNER can invite or list grants.
    asUser(outsider);
    const outsiderInvite = await app.request(`/api/org-keys/${org.keyId}/invites`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'new@example.com' }),
    });
    expect(outsiderInvite.status).toBe(403);
    expect((await outsiderInvite.json() as { code: string }).code).toBe('owner_required');

    // 2. Owner invites Admin One. Mailer delivers single-use fragment link.
    asUser(owner);
    const mailBefore = sentMails.length;
    const inviteRes = await app.request(`/api/org-keys/${org.keyId}/invites`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: '  admin.one@example.com  ' }),
    });
    expect(inviteRes.status).toBe(201);
    const inviteJson = await inviteRes.json() as {
      grant: { id: string; invitedEmail: string; acceptedAt: null };
      invite: { id: string; grantId: string; expiresAt: string };
    };
    expect(inviteJson.grant.invitedEmail).toBe('admin.one@example.com');
    expect((inviteJson.invite as Record<string, unknown>).token).toBeUndefined();
    expect(sentMails.length).toBe(mailBefore + 1);
    const rawToken = extractInviteTokenFromMail(sentMails[sentMails.length - 1]!);

    // Pending invitee does NOT see the org key yet.
    asUser(admin1);
    const pendingList = await (await app.request('/api/org-keys')).json() as { keys: unknown[] };
    expect(pendingList.keys).toHaveLength(0);

    // Wrong email verified user cannot accept.
    asUser(outsider);
    const wrongEmailRes = await app.request('/api/org-keys/invites/accept-challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: rawToken }),
    });
    expect(wrongEmailRes.status).toBe(403);
    expect((await wrongEmailRes.json() as { code: string }).code).toBe('invite_email_mismatch');

    // Unverified account with matching email cannot accept.
    asUser(owner);
    await app.request(`/api/org-keys/${org.keyId}/invites`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: unverified.email }),
    });
    const unverifiedToken = extractInviteTokenFromMail(sentMails[sentMails.length - 1]!);
    asUser(unverified);
    const unverifiedRes = await app.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: unverifiedToken }),
    });
    expect(unverifiedRes.status).toBe(403);
    expect((await unverifiedRes.json() as { code: string }).code).toBe('email_not_verified');

    // Admin One requests fresh passkey challenge.
    asUser(admin1);
    const challengeRes = await app.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: rawToken }),
    });
    expect(challengeRes.status).toBe(200);
    const challengeBody = await challengeRes.json() as {
      nonce: string;
      challenge: string;
      invite: { id: string; grantId: string; keyId: string; role: string };
    };
    expect(challengeBody.invite.role).toBe('ADMIN');

    // Invalid passkey assertion (UV=false) is refused without consuming invite.
    const badAssertion = makeAssertion(admin1.passkey, challengeBody.challenge, { userVerified: false });
    const badAccept = await app.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        token: rawToken,
        challengeNonce: challengeBody.nonce,
        assertion: badAssertion,
      }),
    });
    expect(badAccept.status).toBe(403);
    expect((await badAccept.json() as { code: string }).code).toBe('passkey_invalid');

    // Fresh passkey assertion bound to the invite challenge succeeds (with case-insensitive verified email match).
    const goodAssertion = makeAssertion(admin1.passkey, challengeBody.challenge);
    const acceptRes = await app.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        token: rawToken,
        challengeNonce: challengeBody.nonce,
        assertion: goodAssertion,
      }),
    });
    expect(acceptRes.status).toBe(200);
    const accepted = await acceptRes.json() as { grant: { id: string; role: string; granteeUserId: string } };
    expect(accepted.grant.role).toBe('ADMIN');
    expect(accepted.grant.granteeUserId).toBe(admin1.id);

    // Single-use invite link fails on second use.
    const replayRes = await app.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        token: rawToken,
        challengeNonce: challengeBody.nonce,
        assertion: makeAssertion(admin1.passkey, challengeBody.challenge),
      }),
    });
    expect(replayRes.status).toBe(403);
    expect((await replayRes.json() as { code: string }).code).toBe('invite_consumed');

    // Active ADMIN sees org key, but CANNOT invite or revoke admins.
    const adminKeys = await (await app.request('/api/org-keys')).json() as { keys: Array<{ keyId: string; role: string }> };
    expect(adminKeys.keys).toHaveLength(1);
    expect(adminKeys.keys[0]!.role).toBe('ADMIN');

    const adminInviteTry = await app.request(`/api/org-keys/${org.keyId}/invites`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: admin2.email }),
    });
    expect(adminInviteTry.status).toBe(403);
    expect((await adminInviteTry.json() as { code: string }).code).toBe('owner_required');

    // Zero seat limits: invite and accept 11 more admins on the FREE org (12 admins + 1 owner = 13 active grants).
    for (let i = 0; i < 11; i++) {
      const extraAdmin = await createUser(`free-admin-${i}@example.com`);
      asUser(owner);
      const res = await app.request(`/api/org-keys/${org.keyId}/invites`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: extraAdmin.email }),
      });
      expect(res.status).toBe(201);
      const tok = extractInviteTokenFromMail(sentMails[sentMails.length - 1]!);
      asUser(extraAdmin);
      const ch = await (await app.request('/api/org-keys/invites/accept-challenge', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: tok }),
      })).json() as { nonce: string; challenge: string };
      const ok = await app.request('/api/org-keys/invites/accept', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          token: tok,
          challengeNonce: ch.nonce,
          assertion: makeAssertion(extraAdmin.passkey, ch.challenge),
        }),
      });
      expect(ok.status).toBe(200);
    }

    // Owner lists all 13 active grants (plus pending unverified invite).
    asUser(owner);
    const listGrants = await (await app.request(`/api/org-keys/${org.keyId}/grants`)).json() as {
      grants: Array<{ id: string; role: string; status: string }>;
    };
    const activeAdmins = listGrants.grants.filter((g) => g.role === 'ADMIN' && g.status === 'active');
    expect(activeAdmins).toHaveLength(12);

    // Owner cannot remove OWNER grant via admin removal.
    const selfRemove = await app.request(`/api/org-keys/${org.keyId}/grants/${org.grantId}`, { method: 'DELETE' });
    expect(selfRemove.status).toBe(403);
    expect((await selfRemove.json() as { code: string }).code).toBe('owner_grant_protected');

    // Admin1 issues a signing challenge, THEN owner removes Admin1 BEFORE /sign: immediate refusal!
    asUser(admin1);
    const stmt = buildIssuerStatement({
      action: 'authorize',
      orgId: org.orgId,
      slug: org.handle,
      controller: org.controllerDid,
      issuerDid: org.issuerDid,
      kid: `${org.issuerDid}#issuing-1`,
      profiles: ['tinycloud.org-membership-free/v1'],
    });
    const signChallengeRes = await app.request(`/api/org-keys/${org.keyId}/sign-challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: ORG_KEY_ORIGIN },
      body: JSON.stringify({ message: stmt.message }),
    });
    expect(signChallengeRes.status).toBe(200);
    const signCh = await signChallengeRes.json() as { nonce: string; challenge: string };

    // Owner removes admin1.
    asUser(owner);
    const revokeRes = await app.request(`/api/org-keys/${org.keyId}/grants/${accepted.grant.id}`, {
      method: 'DELETE',
    });
    expect(revokeRes.status).toBe(200);

    // Admin1's immediate next sign call fails with 403 and writes zero audits.
    const auditsBefore = await db.orgKeySignatureAudit.count({ where: { keyId: org.keyId } });
    asUser(admin1);
    const afterRevokeSign = await app.request(`/api/org-keys/${org.keyId}/sign`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: ORG_KEY_ORIGIN },
      body: JSON.stringify({
        nonce: signCh.nonce,
        message: stmt.message,
        assertion: makeAssertion(admin1.passkey, signCh.challenge),
      }),
    });
    expect(afterRevokeSign.status).toBe(403);
    expect(await db.orgKeySignatureAudit.count({ where: { keyId: org.keyId } })).toBe(auditsBefore);

    // Mail delivery failure revokes the pending invite instead of leaving an undelivered active invite.
    asUser(owner);
    mailFailNext = true;
    const failedMailRes = await app.request(`/api/org-keys/${org.keyId}/invites`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'bounced@example.com' }),
    });
    expect(failedMailRes.status).toBe(503);
    expect((await failedMailRes.json() as { code: string }).code).toBe('invite_delivery_failed');
  });

  test('org signing route allows ONLY issuer authorization statements & org-space SIWE+ReCap, enforces origin/tier/consent/passkey, writes audit and emails all active holders', async () => {
    const owner = await createUser('sign-owner@example.com', { name: 'Sign Owner' });
    const admin = await createUser('sign-admin@example.com', { name: 'Sign Admin' });
    const removedAdmin = await createUser('sign-removed@example.com', { name: 'Removed Admin' });
    const org = await createOrg(owner.id, { handle: 'orbit-labs', tier: 'free', orgName: 'Orbit Labs' });

    // Add active admin and one revoked admin.
    asUser(owner);
    await app.request(`/api/org-keys/${org.keyId}/invites`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: admin.email }),
    });
    const adminToken = extractInviteTokenFromMail(sentMails[sentMails.length - 1]!);
    asUser(admin);
    const chA = await (await app.request('/api/org-keys/invites/accept-challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: adminToken }),
    })).json() as { nonce: string; challenge: string };
    await app.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: adminToken, challengeNonce: chA.nonce, assertion: makeAssertion(admin.passkey, chA.challenge) }),
    });

    asUser(owner);
    await app.request(`/api/org-keys/${org.keyId}/invites`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: removedAdmin.email }),
    });
    const removedToken = extractInviteTokenFromMail(sentMails[sentMails.length - 1]!);
    asUser(removedAdmin);
    const chR = await (await app.request('/api/org-keys/invites/accept-challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: removedToken }),
    })).json() as { nonce: string; challenge: string };
    const acceptedRemoved = await (await app.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: removedToken, challengeNonce: chR.nonce, assertion: makeAssertion(removedAdmin.passkey, chR.challenge) }),
    })).json() as { grant: { id: string } };
    asUser(owner);
    await app.request(`/api/org-keys/${org.keyId}/grants/${acceptedRemoved.grant.id}/revoke`, { method: 'POST' });

    // Helper for full challenge + sign flow.
    async function challengeAndSign(
      actor: { id: string; email: string; passkey: PasskeyPair },
      message: string,
      opts: { origin?: string; requestOrigin?: string; overrideConsentDigest?: string } = {},
    ) {
      asUser(actor);
      const origin = opts.origin ?? ORG_KEY_ORIGIN;
      const chRes = await app.request(`/api/org-keys/${org.keyId}/sign-challenge`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin },
        body: JSON.stringify({
          message,
          ...(opts.requestOrigin ? { requestOrigin: opts.requestOrigin } : {}),
        }),
      });
      if (chRes.status !== 200) return { stage: 'challenge' as const, status: chRes.status, body: await chRes.json() };
      const ch = await chRes.json() as {
        nonce: string;
        challenge: string;
        consent: Record<string, unknown>;
        consentDigest: string;
        messageKind: string;
        action: string;
      };
      const signRes = await app.request(`/api/org-keys/${org.keyId}/sign`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin },
        body: JSON.stringify({
          nonce: ch.nonce,
          message,
          assertion: makeAssertion(actor.passkey, ch.challenge),
          ...(opts.requestOrigin ? { requestOrigin: opts.requestOrigin } : {}),
          approvedConsentDigest: opts.overrideConsentDigest ?? ch.consentDigest,
        }),
      });
      return { stage: 'sign' as const, status: signRes.status, body: await signRes.json(), challengeData: ch };
    }

    // 1. Free org: vanity subdomain is refused.
    const freeAuth = buildIssuerStatement({
      action: 'authorize',
      orgId: org.orgId,
      slug: org.handle,
      controller: org.controllerDid,
      issuerDid: org.issuerDid,
      kid: `${org.issuerDid}#issuing-1`,
      audience: `https://${org.handle}.credentials.org`,
      profiles: ['tinycloud.org-membership-free/v1'],
    });
    const freeSubdomainTry = await challengeAndSign(owner, freeAuth.message, {
      origin: `https://${org.handle}.credentials.org`,
    });
    expect(freeSubdomainTry.status).toBe(403);
    expect((freeSubdomainTry.body as { code: string }).code).toBe('origin_not_allowed');

    // 2. Free org signs authorize, retire, and revoke statements from https://credentials.org; verifies real EIP-191 sig and notifications!
    const validFreeAuth = buildIssuerStatement({
      action: 'authorize',
      orgId: org.orgId,
      slug: org.handle,
      controller: org.controllerDid,
      issuerDid: org.issuerDid,
      kid: `${org.issuerDid}#issuing-1`,
      profiles: ['tinycloud.org-membership-free/v1'],
    });
    const mailCount0 = sentMails.length;
    const okAuth = await challengeAndSign(admin, validFreeAuth.message);
    expect(okAuth.status).toBe(200);
    if (okAuth.stage !== 'sign') throw new Error('expected sign stage');
    expect(okAuth.challengeData.consent.headline).toBe('AUTHORISE');
    const authSignBody = okAuth.body as { signature: `0x${string}`; address: string };
    expect(await verifyMessage({ address: org.address as `0x${string}`, message: validFreeAuth.message, signature: authSignBody.signature })).toBe(true);

    // Owner and active Admin each received 1 notification email; removedAdmin did NOT.
    const newMails = sentMails.slice(mailCount0);
    expect(newMails.map((m) => m.to).sort()).toEqual([admin.email, owner.email].sort());
    expect(newMails[0]!.subject).toContain('Sign Admin signed authorise issuing key for Orbit Labs');

    // Tampered consent digest on /sign is refused.
    const badConsent = await challengeAndSign(owner, validFreeAuth.message, { overrideConsentDigest: 'tampered' });
    expect(badConsent.status).toBe(403);
    expect((badConsent.body as { code: string }).code).toBe('consent_mismatch');

    // Retire & revoke statements succeed with ownerConfirmationRequired on revoke.
    const validRetire = buildIssuerStatement({
      action: 'retire',
      orgId: org.orgId,
      slug: org.handle,
      controller: org.controllerDid,
      issuerDid: org.issuerDid,
      kid: `${org.issuerDid}#issuing-1`,
      seq: 2,
    });
    const okRetire = await challengeAndSign(admin, validRetire.message);
    expect(okRetire.status).toBe(200);

    const validRevoke = buildIssuerStatement({
      action: 'revoke',
      orgId: org.orgId,
      slug: org.handle,
      controller: org.controllerDid,
      issuerDid: org.issuerDid,
      kid: `${org.issuerDid}#issuing-1`,
      seq: 3,
    });
    const okRevoke = await challengeAndSign(admin, validRevoke.message);
    expect(okRevoke.status).toBe(200);
    if (okRevoke.stage !== 'sign') throw new Error('expected sign stage');
    expect(okRevoke.challengeData.consent.headline).toBe('REVOKE');
    expect(okRevoke.challengeData.consent.ownerConfirmationRequired).toBe(true);

    // 3. Upgrade org to PAID -> paid subdomain origin AND OpenKey web origin with requestOrigin succeed, paid profile required.
    await setOrgKeyTier(db, { keyId: org.keyId, tier: 'paid' });
    const paidSubdomain = `https://${org.handle}.credentials.org`;
    const validPaidAuth = buildIssuerStatement({
      action: 'authorize',
      orgId: org.orgId,
      slug: org.handle,
      controller: org.controllerDid,
      issuerDid: org.issuerDid,
      kid: `${org.issuerDid}#issuing-2`,
      audience: paidSubdomain,
      profiles: ['tinycloud.org-membership/v1'],
      seq: 4,
    });
    const okPaidWeb = await challengeAndSign(owner, validPaidAuth.message, {
      origin: WEBAUTHN_ORIGIN,
      requestOrigin: paidSubdomain,
    });
    expect(okPaidWeb.status).toBe(200);

    // Issuer DID host and other org's handle are NEVER allowed origins.
    expect((await challengeAndSign(owner, validPaidAuth.message, { origin: `https://${org.orgId}.orgs.credentials.org` })).status).toBe(403);
    expect((await challengeAndSign(owner, validPaidAuth.message, { origin: 'https://other.credentials.org' })).status).toBe(403);

    // Issuer statement refusals: free profile on paid org, wrong orgId/controller/issuerDid, 1-byte mismatch, non-ASCII.
    const freeProfileOnPaid = buildIssuerStatement({
      action: 'authorize',
      orgId: org.orgId,
      slug: org.handle,
      controller: org.controllerDid,
      issuerDid: org.issuerDid,
      kid: `${org.issuerDid}#issuing-3`,
      profiles: ['tinycloud.org-membership-free/v1'],
    });
    expect((await challengeAndSign(owner, freeProfileOnPaid.message)).status).toBe(403);
    expect((await challengeAndSign(owner, validFreeAuth.message.replace('Action: authorize', 'Action:  authorize'))).status).toBe(403);
    expect((await challengeAndSign(owner, validFreeAuth.message.replace(org.issuerDid, `did:web:${org.handle}.credentials.org`))).status).toBe(403);
    expect((await challengeAndSign(owner, `${validFreeAuth.message} `)).status).toBe(403);

    // 4. Org-space SIWE + ReCap allowed cases:
    const orgSpace = `tinycloud:pkh:eip155:1:${org.address}:org`;
    const orgEnc = `urn:tinycloud:encryption:did:pkh:eip155:1:${org.address}:org`;
    const adminAccount = getAddressFromPrivateKey(generatePrivateKey());

    // (a) Host + one-time shared-index schema
    const hostSiwe = buildRecapSiwe({
      address: org.address,
      att: {
        [`${orgSpace}/space`]: { 'tinycloud.space/host': [{}] },
        [`${orgSpace}/sql/shared-index`]: { 'tinycloud.sql/schema': [{}] },
      },
    });
    expect((await challengeAndSign(owner, hostSiwe)).status).toBe(200);

    // (b) 30-day admin policy key delegation with full allowed team-space set & named SQL statements
    const adminDelegationSiwe = buildRecapSiwe({
      address: org.address,
      att: {
        [`${orgSpace}/kv/shared/`]: { 'tinycloud.kv/get': [{}], 'tinycloud.kv/list': [{}], 'tinycloud.kv/metadata': [{}], 'tinycloud.kv/del': [{}] },
        [`${orgSpace}/kv/shared/${adminAccount}/`]: { 'tinycloud.kv/put': [{}] },
        [`${orgSpace}/kv/config/`]: { 'tinycloud.kv/get': [{}], 'tinycloud.kv/put': [{}] },
        [`${orgSpace}/sql/shared-index`]: {
          'tinycloud.sql/execute': [{ statements: ['list_shares', 'get_share', 'insert_share', 'delete_any_share'] }],
        },
        [orgEnc]: { 'tinycloud.encryption/decrypt': [{}] },
        [`${orgSpace}/hooks/shared/`]: { 'tinycloud.hooks/register': [{}], 'tinycloud.hooks/subscribe': [{}] },
        [`${orgSpace}/policy`]: { 'tinycloud.policy/register': [{}] },
      },
    });
    const okAdminDel = await challengeAndSign(admin, adminDelegationSiwe);
    expect(okAdminDel.status).toBe(200);

    // (c) Renewal key delegation (up to 365 days) on orgSpace/policy/<digest>
    const renewalDigest = 'a'.repeat(43);
    const renewalSiwe = buildRecapSiwe({
      address: org.address,
      issuedAt: '2026-12-11T00:00:00Z',
      expirationTime: '2027-12-10T00:00:00Z', // 364 days
      att: {
        [`${orgSpace}/policy/${renewalDigest}`]: { 'tinycloud.policy/register': [{}] },
      },
    });
    expect((await challengeAndSign(owner, renewalSiwe)).status).toBe(200);

    // (d) Bounded ucan:<cid> revocation SIWE (TC-1436)
    const cid = 'bafyreib2rxk3rybk3aobmv5cjuql3bm2twh4jo5uxgf5kpqcsgzz7nazxe';
    const revokeIssued = new Date();
    const revokeExpires = new Date(revokeIssued.getTime() + 3_600_000);
    const revokeDelegationSiwe = [
      'credentials.org wants you to sign in with your Ethereum account:',
      org.address,
      '',
      'Revoke admin policy key delegation.',
      '',
      `URI: ucan:${cid}`,
      'Version: 1',
      'Chain ID: 1',
      `Nonce: ${randomBytes(8).toString('hex')}`,
      `Issued At: ${revokeIssued.toISOString()}`,
      `Expiration Time: ${revokeExpires.toISOString()}`,
    ].join('\n');
    expect((await challengeAndSign(owner, revokeDelegationSiwe)).status).toBe(200);

    // 5. Org-space SIWE + ReCap refusals (T4 & D6):
    // Credentials capabilities refused
    const credsSiwe = buildRecapSiwe({
      address: org.address,
      att: {
        [`${orgSpace}/credentials`]: { 'tinycloud.credentials/present': [{}] },
      },
    });
    const credsRes = await challengeAndSign(owner, credsSiwe);
    expect(credsRes.status).toBe(403);
    expect((credsRes.body as { code: string }).code).toBe('credentials_capability_refused');

    // Binding bytes refused
    expect((await challengeAndSign(owner, 'tinycloud.credentials/account-binding/v1 payload')).status).toBe(403);
    expect((await challengeAndSign(owner, 'tinycloud.credentials/org-binding/v1 payload')).status).toBe(403);

    // Free-form SQL execute refused (including caveats carrying unknown extra keys alongside statements)
    const freeformSqlSiwe = buildRecapSiwe({
      address: org.address,
      att: {
        [`${orgSpace}/sql/shared-index`]: { 'tinycloud.sql/execute': [{}] },
      },
    });
    const sqlRes = await challengeAndSign(owner, freeformSqlSiwe);
    expect(sqlRes.status).toBe(403);
    expect((sqlRes.body as { code: string }).code).toBe('sql_freeform_execute_refused');

    const extraKeySqlSiwe = buildRecapSiwe({
      address: org.address,
      att: {
        [`${orgSpace}/sql/shared-index`]: { 'tinycloud.sql/execute': [{ statements: ['list_shares'], extra: 'raw_sql' }] },
      },
    });
    expect((await challengeAndSign(owner, extraKeySqlSiwe)).status).toBe(403);

    const extraObjSqlSiwe = buildRecapSiwe({
      address: org.address,
      att: {
        [`${orgSpace}/sql/shared-index`]: { 'tinycloud.sql/execute': [{ statements: ['list_shares'] }, { extra: 'raw_sql' }] },
      },
    });
    expect((await challengeAndSign(owner, extraObjSqlSiwe)).status).toBe(403);

    // Outside org space (personal :default / :applications or another address) refused
    const otherSpaceSiwe = buildRecapSiwe({
      address: org.address,
      att: {
        [`tinycloud:pkh:eip155:1:${org.address}:default/kv/`]: { 'tinycloud.kv/get': [{}] },
      },
    });
    const otherRes = await challengeAndSign(owner, otherSpaceSiwe);
    expect(otherRes.status).toBe(403);
    expect((otherRes.body as { code: string }).code).toBe('org_space_outside_org_refused');

    // So is tinycloud.site/erase
    const siteEraseSiwe = buildRecapSiwe({
      address: org.address,
      att: { [`tinycloud:site:did:pkh:eip155:1:${org.address}/*`]: { 'tinycloud.site/erase': [{}] } },
    });
    const siteEraseRes = await challengeAndSign(owner, siteEraseSiwe);
    expect(siteEraseRes.status).toBe(403);
    expect((siteEraseRes.body as { code: string }).code).toBe('org_space_outside_org_refused');

    // Admin delegation > 30 days refused, renewal delegation > 365 days refused
    const over30dAdminSiwe = buildRecapSiwe({
      address: org.address,
      issuedAt: '2026-12-11T00:00:00Z',
      expirationTime: '2027-02-01T00:00:00Z',
      att: { [`${orgSpace}/kv/config/`]: { 'tinycloud.kv/get': [{}] } },
    });
    expect((await challengeAndSign(owner, over30dAdminSiwe)).status).toBe(403);

    const over365dRenewalSiwe = buildRecapSiwe({
      address: org.address,
      issuedAt: '2026-12-11T00:00:00Z',
      expirationTime: '2028-01-01T00:00:00Z',
      att: { [`${orgSpace}/policy/${renewalDigest}`]: { 'tinycloud.policy/register': [{}] } },
    });
    expect((await challengeAndSign(owner, over365dRenewalSiwe)).status).toBe(403);

    // Lowercase writer segment or dot-traversal refused
    const lowerWriterSiwe = buildRecapSiwe({
      address: org.address,
      att: { [`${orgSpace}/kv/shared/${adminAccount.toLowerCase()}/`]: { 'tinycloud.kv/put': [{}] } },
    });
    expect((await challengeAndSign(owner, lowerWriterSiwe)).status).toBe(403);

    const traversalSiwe = buildRecapSiwe({
      address: org.address,
      att: { [`${orgSpace}/kv/shared/../config/`]: { 'tinycloud.kv/del': [{}] } },
    });
    expect((await challengeAndSign(owner, traversalSiwe)).status).toBe(403);

    // SIWE domain mismatches (userinfo, explicit :443, another port, http scheme) refused
    for (const badDomain of ['user@credentials.org', 'credentials.org:443', 'credentials.org:8443', 'http://credentials.org']) {
      const badDomSiwe = buildRecapSiwe({
        address: org.address,
        domain: badDomain,
        att: { [`${orgSpace}/space`]: { 'tinycloud.space/host': [{}] } },
      });
      expect((await challengeAndSign(owner, badDomSiwe)).status).toBe(403);
    }

    // Check total audits written strictly equals valid signatures (auth, retire, revoke, paidAuth, host, adminDel, renewal, revokeDel = 8)
    const auditRows = await db.orgKeySignatureAudit.findMany({ where: { keyId: org.keyId } });
    expect(auditRows).toHaveLength(8);
  });

  test('edge cases: duplicate-key ReCap JSON, calendar date, CRLF, plain non-ReCap SIWE, re-invite superseding, expiry, and pre-accept revoke', async () => {
    const owner = await createUser('edge-owner@example.com');
    const invitee = await createUser('edge-invitee@example.com');
    const org = await createOrg(owner.id, { handle: 'edge-org', tier: 'free', orgName: 'Edge Org' });

    // Re-inviting supersedes prior token; pre-accept revoke blocks acceptance; expiry returns 410.
    asUser(owner);
    const inv1 = await app.request(`/api/org-keys/${org.keyId}/invites`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: invitee.email }),
    });
    expect(inv1.status).toBe(201);
    const tok1 = extractInviteTokenFromMail(sentMails[sentMails.length - 1]!);

    const inv2 = await app.request(`/api/org-keys/${org.keyId}/invites`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: invitee.email }),
    });
    expect(inv2.status).toBe(201);
    const inv2Body = await inv2.json() as { grant: { id: string }; invite: { id: string } };
    const tok2 = extractInviteTokenFromMail(sentMails[sentMails.length - 1]!);

    asUser(invitee);
    const oldTry = await app.request('/api/org-keys/invites/accept-challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: tok1 }),
    });
    expect(oldTry.status).toBe(403);
    expect((await oldTry.json() as { code: string }).code).toBe('invite_revoked');

    // Mark inv2 expired -> 410 invite_expired.
    await db.orgKeyInvite.update({
      where: { id: inv2Body.invite.id },
      data: { expiresAt: new Date(Date.now() - 1_000) },
    });
    const expTry = await app.request('/api/org-keys/invites/accept-challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: tok2 }),
    });
    expect(expTry.status).toBe(410);
    expect((await expTry.json() as { code: string }).code).toBe('invite_expired');

    // Fresh invite revoked by owner before acceptance -> 403 invite_revoked.
    asUser(owner);
    const inv3 = await app.request(`/api/org-keys/${org.keyId}/invites`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: invitee.email }),
    });
    const inv3Body = await inv3.json() as { grant: { id: string } };
    const tok3 = extractInviteTokenFromMail(sentMails[sentMails.length - 1]!);
    await app.request(`/api/org-keys/${org.keyId}/grants/${inv3Body.grant.id}`, { method: 'DELETE' });
    asUser(invitee);
    const revTry = await app.request('/api/org-keys/invites/accept-challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: tok3 }),
    });
    expect(revTry.status).toBe(403);
    expect((await revTry.json() as { code: string }).code).toBe('invite_revoked');

    // Issuer statement with invalid calendar date (Feb 30) or CRLF -> refused.
    asUser(owner);
    const feb30 = buildIssuerStatement({
      action: 'authorize',
      orgId: org.orgId,
      slug: org.handle,
      controller: org.controllerDid,
      issuerDid: org.issuerDid,
      kid: `${org.issuerDid}#issuing-1`,
      notBefore: '2026-02-30T00:00:00Z',
      profiles: ['tinycloud.org-membership-free/v1'],
    });
    expect((await app.request(`/api/org-keys/${org.keyId}/sign-challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: ORG_KEY_ORIGIN },
      body: JSON.stringify({ message: feb30.message }),
    })).status).toBe(403);

    const crlfStmt = buildIssuerStatement({
      action: 'authorize',
      orgId: org.orgId,
      slug: org.handle,
      controller: org.controllerDid,
      issuerDid: org.issuerDid,
      kid: `${org.issuerDid}#issuing-1`,
      profiles: ['tinycloud.org-membership-free/v1'],
    });
    expect((await app.request(`/api/org-keys/${org.keyId}/sign-challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: ORG_KEY_ORIGIN },
      body: JSON.stringify({ message: crlfStmt.message.replace(/\n/g, '\r\n') }),
    })).status).toBe(403);

    // Duplicate-key JSON inside urn:recap: -> refused.
    const orgSpace = `tinycloud:pkh:eip155:1:${org.address}:org`;
    const dupRecapB64 = Buffer.from(
      `{"att":{"${orgSpace}/space":{"tinycloud.space/host":[{}]}},"att":{"${orgSpace}/kv/config/":{"tinycloud.kv/get":[{}]}}}`,
      'utf8',
    ).toString('base64url');
    const dupSiwe = [
      'credentials.org wants you to sign in with your Ethereum account:',
      org.address,
      '',
      `I further authorize the stated URI to perform the following actions on my behalf: (1) 'tinycloud.kv': 'get' for '${orgSpace}/kv/config/'.`,
      '',
      'URI: https://credentials.org',
      'Version: 1',
      'Chain ID: 1',
      `Nonce: ${randomBytes(8).toString('hex')}`,
      'Issued At: 2026-12-11T00:00:00Z',
      'Expiration Time: 2027-01-01T00:00:00Z',
      'Resources:',
      `- urn:recap:${dupRecapB64}`,
    ].join('\n');
    expect((await app.request(`/api/org-keys/${org.keyId}/sign-challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: ORG_KEY_ORIGIN },
      body: JSON.stringify({ message: dupSiwe }),
    })).status).toBe(403);

    // Plain sign-in SIWE without ReCap or ucan: URI -> refused.
    const plainSiwe = [
      'credentials.org wants you to sign in with your Ethereum account:',
      org.address,
      '',
      'Sign in',
      '',
      'URI: https://credentials.org',
      'Version: 1',
      'Chain ID: 1',
      `Nonce: ${randomBytes(8).toString('hex')}`,
      'Issued At: 2026-12-11T00:00:00Z',
      'Expiration Time: 2027-01-01T00:00:00Z',
    ].join('\n');
    expect((await app.request(`/api/org-keys/${org.keyId}/sign-challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: ORG_KEY_ORIGIN },
      body: JSON.stringify({ message: plainSiwe }),
    })).status).toBe(403);
  });

  test('admin invite acceptance records active Terms atomically, stays idempotent on repeat, and rejects stale versions', async () => {
    const release = {
      version: '2026-12-22',
      requiredVersion: '2026-11-22',
      textSha256: '8c6ee6bf428ef282a0e30c922a0aaad5df1aad9dae8d8be5c53ce710cc81043e',
      whatChanged: 'Added acceptable-use rules for creating and administering a group.',
      privacyChanged: false,
    };
    const termsRouter = createOrgKeysRouter({
      prisma: db,
      tee,
      termsRelease: () => release,
      sessionMiddleware: async (c, next) => {
        c.set('user', { id: activeUserId, email: activeUserEmail, name: activeUserEmail } as never);
        c.set('session', { id: 'sess_k2b_terms', lastPasskeyAt: new Date() } as never);
        await next();
      },
      webauthn: () => ({ rpID: RP_ID, origin: WEBAUTHN_ORIGIN }),
      mailer: async (mail) => {
        sentMails.push(mail);
        return { id: `mail_${sentMails.length}` };
      },
    });
    const termsApp = new Hono().route('/api/org-keys', termsRouter);

    const owner = await createUser('terms-owner@example.com');
    const admin = await createUser('terms-admin@example.com');
    const org1 = await createOrg(owner.id, { handle: 'terms-org-1' });
    const org2 = await createOrg(owner.id, { handle: 'terms-org-2' });

    asUser(owner);
    expect((await termsApp.request(`/api/org-keys/${org1.keyId}/invites`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: admin.email }),
    })).status).toBe(201);
    const token1 = extractInviteTokenFromMail(sentMails[sentMails.length - 1]!);

    asUser(admin);
    const challengeRes = await termsApp.request('/api/org-keys/invites/accept-challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: token1 }),
    });
    expect(challengeRes.status).toBe(200);
    const challengeBody = await challengeRes.json() as {
      nonce: string;
      challenge: string;
      terms: { version: string; url: string };
    };
    expect(challengeBody.terms).toEqual({
      version: release.version,
      url: 'https://tinycloud.xyz/terms#running-a-group',
    });

    // Malformed acceptedTermsVersion returns 400 without consuming invite or challenge.
    const badTermsRes = await termsApp.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        token: token1,
        challengeNonce: challengeBody.nonce,
        assertion: makeAssertion(admin.passkey, challengeBody.challenge),
        acceptedTermsVersion: '   ',
      }),
    });
    expect(badTermsRes.status).toBe(400);

    // Omitted acceptedTermsVersion fails 409 without consuming invite or challenge.
    const omittedTermsRes = await termsApp.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        token: token1,
        challengeNonce: challengeBody.nonce,
        assertion: makeAssertion(admin.passkey, challengeBody.challenge),
      }),
    });
    expect(omittedTermsRes.status).toBe(409);
    expect(await omittedTermsRes.json()).toMatchObject({ code: 'terms_version_mismatch', version: release.version });
    const challengeAfterOmitted = await db.orgKeyInviteChallenge.findUniqueOrThrow({ where: { nonce: challengeBody.nonce } });
    expect(challengeAfterOmitted.consumedAt).toBeNull();

    // Stale version fails 409 without consuming invite or challenge.
    const staleRes = await termsApp.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        token: token1,
        challengeNonce: challengeBody.nonce,
        assertion: makeAssertion(admin.passkey, challengeBody.challenge),
        acceptedTermsVersion: '2026-11-22',
      }),
    });
    expect(staleRes.status).toBe(409);
    expect(await staleRes.json()).toMatchObject({ code: 'terms_version_mismatch', version: release.version });
    const storedChallenge = await db.orgKeyInviteChallenge.findUniqueOrThrow({ where: { nonce: challengeBody.nonce } });
    expect(storedChallenge.consumedAt).toBeNull();

    // Matching version succeeds and writes grant + terms_acceptance rows.
    const okRes = await termsApp.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        token: token1,
        challengeNonce: challengeBody.nonce,
        assertion: makeAssertion(admin.passkey, challengeBody.challenge),
        acceptedTermsVersion: release.version,
      }),
    });
    expect(okRes.status).toBe(200);
    const okBody = await okRes.json() as { grant: { id: string } };
    const storedGrant = await db.keyGrant.findUniqueOrThrow({ where: { id: okBody.grant.id } });
    expect(storedGrant.termsVersion).toBe(release.version);
    expect(storedGrant.termsTextSha256).toBe(release.textSha256);
    expect(storedGrant.termsAcceptedAt).toBeInstanceOf(Date);
    expect(await db.termsAcceptance.findMany({ where: { userId: admin.id, version: release.version } })).toMatchObject([
      { textSha256: release.textSha256, surface: 'org-admin-invite' },
    ]);

    // Accepting a second invite when 2026-12-22 is already accepted succeeds idempotently.
    asUser(owner);
    expect((await termsApp.request(`/api/org-keys/${org2.keyId}/invites`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: admin.email }),
    })).status).toBe(201);
    const token2 = extractInviteTokenFromMail(sentMails[sentMails.length - 1]!);

    asUser(admin);
    const challenge2 = await (await termsApp.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: token2 }),
    })).json() as { nonce: string; challenge: string };
    const okRes2 = await termsApp.request('/api/org-keys/invites/accept', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        token: token2,
        challengeNonce: challenge2.nonce,
        assertion: makeAssertion(admin.passkey, challenge2.challenge),
        acceptedTermsVersion: release.version,
      }),
    });
    expect(okRes2.status).toBe(200);
    expect(await db.termsAcceptance.count({ where: { userId: admin.id, version: release.version } })).toBe(1);
  });
});
