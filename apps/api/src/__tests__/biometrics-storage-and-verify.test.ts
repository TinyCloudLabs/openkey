import { describe, expect, test } from 'bun:test';
import { randomUUID } from 'node:crypto';
import { Hono } from 'hono';
import { Wallet } from 'ethers';
import { createBiometricsDelegationVerifyRouter } from '../routes/biometrics-delegation-verify';
import type { BiometricConsentRecordRow } from '../services/biometrics-consent';
import {
  BIOMETRICS_SPACE,
  BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
  UnavailableError,
  createBiometricsConsentLinkService,
  parseSealedVoiceprint,
  sanitizeCallback,
  unavailableSpaceWriter,
  validateClientTemplate,
  type ConsentLinkInvite,
  type ConsentLinkRequester,
  type ConsentLinkStore,
  type EnrolledTemplateMetadata,
  type SealedVoiceprintV1,
  type StoredConsentLinkResult,
  type VoiceprintTemplateV1,
} from '../services/biometrics-consent-link';
import {
  evaluateUserDelegations,
  MAX_VERIFY_DELEGATE_IDS,
  parseVerifyDelegationsBody,
} from '../services/biometrics-delegation-verify';
import {
  biometricsSpaceDeleteManifest,
  biometricsSpaceManifest,
  biometricsSpaceReadManifest,
  biometricsSpaceWriterFromEnv,
  createTinyCloudBiometricsSpaceWriter,
  parseBiometricsNodeUrl,
  type StoredVoiceprintRecordV1,
} from '../services/biometrics-space-writer';

const TEST_PK = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const TEST_WALLET = new Wallet(TEST_PK);
/** No registry node in these tests: the registry step fails fast, which never fails the write. */
const offlineRegistryNode = () => {
  throw new Error('registry offline in this test');
};

function sampleTemplate(): VoiceprintTemplateV1 {
  return {
    schema: 'tinycloud.biometrics.voiceprint/v1',
    embedding_fp32_b64: Buffer.alloc(192 * 4, 7).toString('base64'),
    dim: 192,
    model_id: 'nemo-en-titanet-small',
    model_version: '1',
    channel_type: 'close_talk',
    enrolled_speech_secs: 15.2,
    calibration_version: 'cosine-clip-v1',
    consent_record_id: 'consent-1',
  };
}

function ledgerRow(overrides: Partial<BiometricConsentRecordRow>): BiometricConsentRecordRow {
  return {
    id: randomUUID(),
    userId: 'user-1',
    eventType: 'release_granted',
    purpose: 'voiceprint_peer_match',
    biometricType: 'voiceprint',
    ageVerified18Plus: true,
    policyVersion: '2026-12-v1',
    copySha256: 'abc',
    signatureMethod: 'openkey_esign_checkbox',
    surface: 'web',
    appVersion: '1.0.0',
    requestOrigin: 'https://openkey.so',
    processingSurface: 'attested_tee',
    modelId: 'nemo-en-titanet-small',
    requesterDid: 'did:pkh:eip155:1:0x1111111111111111111111111111111111111111',
    requesterName: 'TinyChat',
    requesterLegalEntity: 'TinyCloud Inc.',
    delegationCid: null,
    requesterUserId: null,
    requesterClientId: null,
    familyRequesterId: null,
    familyConsent: null,
    storageHost: null,
    storageOutcome: null,
    requesterOrigin: null,
    grantedActions: [],
    requesterTerms: null,
    expiresAt: new Date('2027-12-01T00:00:00Z'),
    createdAt: new Date('2026-12-01T00:00:00Z'),
    ...overrides,
  };
}

describe('TinyCloudBiometricsSpaceWriter', () => {
  test('parseBiometricsNodeUrl requires HTTPS except dev loopback opt-in', () => {
    expect(parseBiometricsNodeUrl(undefined, {})).toBeNull();
    expect(parseBiometricsNodeUrl('https://tee.node.tinycloud.xyz/extra', {})).toBe('https://tee.node.tinycloud.xyz');
    expect(parseBiometricsNodeUrl('http://tee.node.tinycloud.xyz', {})).toBeNull();
    expect(parseBiometricsNodeUrl('http://127.0.0.1:8787', { NODE_ENV: 'production', BIOMETRICS_ALLOW_INSECURE_LOCALHOST: 'true' })).toBeNull();
    expect(parseBiometricsNodeUrl('http://127.0.0.1:8787', { NODE_ENV: 'development', BIOMETRICS_ALLOW_INSECURE_LOCALHOST: 'true' })).toBe('http://127.0.0.1:8787');
  });

  test('biometricsSpaceManifest is strictly write-only on the template (no get/list/decrypt)', () => {
    const manifest = biometricsSpaceManifest(TEST_WALLET.address);
    expect(manifest.space).toBe(BIOMETRICS_SPACE);
    expect(manifest.includePublicSpace).toBe(false);
    expect(manifest.defaults).toBe(false);
    const perms = manifest.permissions ?? [];
    const kvPerm = perms.find((p) => p.service === 'tinycloud.kv');
    expect(kvPerm).toEqual({
      service: 'tinycloud.kv',
      path: `vault/${BIOMETRICS_VOICEPRINT_TEMPLATE_PATH}`,
      actions: ['put'],
    });
    const network = `urn:tinycloud:encryption:did:pkh:eip155:1:${TEST_WALLET.address}:default`;
    expect(perms.filter((p) => p.service === 'tinycloud.encryption')).toEqual([
      { service: 'tinycloud.encryption', path: network, actions: ['network.create'] },
      { service: 'tinycloud.encryption', path: `${network}/biometrics/voiceprint/v1`, actions: ['key.create'] },
    ]);
  });

  test('a match reads the template under its own key only: no session can decrypt with the network key', () => {
    const network = `urn:tinycloud:encryption:did:pkh:eip155:1:${TEST_WALLET.address}:default`;
    expect(biometricsSpaceReadManifest(TEST_WALLET.address).permissions).toEqual([
      { service: 'tinycloud.kv', path: 'vault/biometrics/voiceprint/v1/template.json', actions: ['get'] },
      { service: 'tinycloud.encryption', path: `${network}/biometrics/voiceprint/v1`, actions: ['decrypt'] },
    ]);
    // The earlier path can be deleted, and nothing else.
    expect(biometricsSpaceDeleteManifest().permissions).toEqual([
      { service: 'tinycloud.kv', path: 'vault/biometrics/voiceprint/v1/template.json', actions: ['del', 'metadata'] },
      { service: 'tinycloud.kv', path: 'vault/biometrics/voiceprint/v1/active.json', actions: ['del'] },
    ]);
  });

  test('biometricsSpaceWriterFromEnv fails closed when TINYCLOUD_BIOMETRICS_NODE_URL is unset', () => {
    expect(biometricsSpaceWriterFromEnv({})).toBe(unavailableSpaceWriter);
    expect(biometricsSpaceWriterFromEnv({ TINYCLOUD_BIOMETRICS_NODE_URL: 'https://tee.node.tinycloud.xyz' })).not.toBe(unavailableSpaceWriter);
  });

  test('provisions :biometrics space, seals full v1 record via vault.put, and wipes plaintext embedding in finally', async () => {
    const steps: string[] = [];
    let storedKey = '';
    let storedRecordRef: StoredVoiceprintRecordV1 | null = null;
    let storedSnapshot: StoredVoiceprintRecordV1 | null = null;
    const fixedNow = new Date('2026-12-08T12:00:00.000Z');

    const writer = createTinyCloudBiometricsSpaceWriter({
      nodeUrl: 'https://tee.node.tinycloud.xyz',
      now: () => fixedNow,
      unsealKey: async () => TEST_PK,
      createRegistryNode: offlineRegistryNode,
      createNode: ({ host, privateKey, manifest }) => {
        expect(host).toBe('https://tee.node.tinycloud.xyz');
        expect(privateKey).toBe(TEST_PK.slice(2));
        expect(manifest.space).toBe(BIOMETRICS_SPACE);
        return {
          async signIn() { steps.push('signIn'); },
          async ensureEncryptionNetwork() { steps.push('ensureEncryptionNetwork'); },
          namedKeys: () => ({
            async describeKey(keyPath, { ability }) {
              steps.push(`describeKey ${keyPath} ${ability}`);
              return steps.includes('createKey') ? { state: 'active', keyVersion: 1 } : null;
            },
            async createKey() { steps.push('createKey'); return { state: 'active', keyVersion: 1 }; },
          }),
          vault: {
            async put(key, value, options) {
              steps.push('vault.put');
              expect(options).toEqual({ keyPath: 'biometrics/voiceprint/v1', ifNoneMatch: '*' });
              storedKey = key;
              storedRecordRef = value as StoredVoiceprintRecordV1;
              storedSnapshot = { ...(value as StoredVoiceprintRecordV1) };
              return { ok: true };
            },
          },
        };
      },
    });

    const template = sampleTemplate();
    await writer.provisionAndStoreTemplate({
      userId: 'user-1',
      ownerDid: `did:pkh:eip155:1:${TEST_WALLET.address}`,
      space: BIOMETRICS_SPACE,
      path: BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
      template,
      keyRecord: { id: 'k1', userId: 'user-1', address: TEST_WALLET.address, sealedBlob: 'sealed', sealingContext: null },
      storageHost: null,
    });

    const describe = 'describeKey biometrics/voiceprint/v1 tinycloud.encryption/key.create';
    expect(steps).toEqual(['signIn', 'ensureEncryptionNetwork', describe, 'createKey', 'vault.put', describe]);
    expect(storedKey).toBe(BIOMETRICS_VOICEPRINT_TEMPLATE_PATH);
    expect(storedSnapshot).toMatchObject({
      schema: 'tinycloud.biometrics.voiceprint/v1',
      dim: 192,
      model_id: 'nemo-en-titanet-small',
      model_version: '1',
      consent_record_id: 'consent-1',
      created_at: '2026-12-08T12:00:00.000Z',
      last_used_at: null,
      expires_at: '2027-12-08T12:00:00.000Z',
    });
    expect(storedSnapshot!.embedding_fp32_b64).toBe(template.embedding_fp32_b64);
    // Plaintext embedding copy inside the writer record is wiped in finally.
    expect(storedRecordRef!.embedding_fp32_b64).toBe('');
  });

  test('refuses missing sealedBlob with managed_key_required and wipes embedding if vault.put fails', async () => {
    let ref: StoredVoiceprintRecordV1 | null = null;
    const writer = createTinyCloudBiometricsSpaceWriter({
      nodeUrl: 'https://tee.node.tinycloud.xyz',
      unsealKey: async () => TEST_PK,
      createNode: () => ({
        async signIn() {},
        async ensureEncryptionNetwork() {},
        namedKeys: () => ({
          async describeKey() { return { state: 'active', keyVersion: 1 }; },
          async createKey() { throw new Error('not used'); },
        }),
        vault: {
          async put(_k, value) {
            ref = value as StoredVoiceprintRecordV1;
            return { ok: false, error: { message: 'node down' } };
          },
        },
      }),
    });

    await expect(writer.provisionAndStoreTemplate({
      userId: 'user-1',
      ownerDid: `did:pkh:eip155:1:${TEST_WALLET.address}`,
      space: BIOMETRICS_SPACE,
      path: BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
      template: sampleTemplate(),
      keyRecord: { id: 'k1', userId: 'user-1', address: TEST_WALLET.address, sealedBlob: null, sealingContext: null },
      storageHost: null,
    })).rejects.toThrow(UnavailableError);

    await expect(writer.provisionAndStoreTemplate({
      userId: 'user-1',
      ownerDid: `did:pkh:eip155:1:${TEST_WALLET.address}`,
      space: BIOMETRICS_SPACE,
      path: BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
      template: sampleTemplate(),
      keyRecord: { id: 'k1', userId: 'user-1', address: TEST_WALLET.address, sealedBlob: 'sealed', sealingContext: null },
      storageHost: null,
    })).rejects.toThrow('biometrics vault put failed');
    expect(ref!.embedding_fp32_b64).toBe('');
  });
});

describe('POST /api/biometrics/delegations/verify (live status for ptx#183)', () => {
  test('parseVerifyDelegationsBody validates bounds, deduplicates, and rejects malformed IDs', () => {
    expect(parseVerifyDelegationsBody(null)).toEqual({ ok: false, error: 'invalid_request' });
    expect(parseVerifyDelegationsBody({ delegate_ids: [] })).toEqual({ ok: false, error: 'invalid_request' });
    expect(parseVerifyDelegationsBody({ delegate_ids: Array.from({ length: MAX_VERIFY_DELEGATE_IDS + 1 }, (_, i) => `dlg-${i}`) }))
      .toEqual({ ok: false, error: 'invalid_request' });
    expect(parseVerifyDelegationsBody({ delegate_ids: ['bad id with spaces'] })).toEqual({ ok: false, error: 'invalid_request' });
    expect(parseVerifyDelegationsBody({ project_id: 'proj-1', delegate_ids: ['cid-1', 'cid-1', 'cid-2'] })).toEqual({
      ok: true,
      projectId: 'proj-1',
      delegateIds: ['cid-1', 'cid-2'],
    });
  });

  test('evaluateUserDelegations derives active, revoked, expired, withdrawn, and purged states strictly from ledger', () => {
    const now = new Date('2026-12-08T12:00:00Z');
    const records: BiometricConsentRecordRow[] = [
      ledgerRow({ eventType: 'release_granted', createdAt: new Date('2026-12-01T00:00:00Z'), expiresAt: new Date('2027-12-01T00:00:00Z') }),
      ledgerRow({ eventType: 'delegation_granted', delegationCid: 'cid-active', createdAt: new Date('2026-12-02T00:00:00Z'), expiresAt: new Date('2027-06-01T00:00:00Z') }),
      ledgerRow({ eventType: 'delegation_granted', delegationCid: 'cid-revoked', createdAt: new Date('2026-12-02T01:00:00Z'), expiresAt: new Date('2027-06-01T00:00:00Z') }),
      ledgerRow({ eventType: 'delegation_revoked', delegationCid: 'cid-revoked', createdAt: new Date('2026-12-03T00:00:00Z'), expiresAt: null }),
      ledgerRow({ eventType: 'delegation_granted', delegationCid: 'cid-expired', createdAt: new Date('2026-12-02T02:00:00Z'), expiresAt: new Date('2026-12-07T00:00:00Z') }),
    ];

    const statuses = evaluateUserDelegations(records, new Set(['cid-active', 'cid-revoked', 'cid-expired', 'cid-unknown']), now);
    expect(statuses.get('cid-active')).toBe('active');
    expect(statuses.get('cid-revoked')).toBe('revoked');
    expect(statuses.get('cid-expired')).toBe('revoked');
    expect(statuses.has('cid-unknown')).toBe(false);

    // Withdrawal invalidates even previously active delegations immediately.
    const afterWithdraw = evaluateUserDelegations(
      [...records, ledgerRow({ eventType: 'consent_withdrawn', createdAt: new Date('2026-12-05T00:00:00Z'), expiresAt: null })],
      new Set(['cid-active']),
      now,
    );
    expect(afterWithdraw.get('cid-active')).toBe('revoked');

    // Template purge also invalidates all delegations immediately.
    const afterPurge = evaluateUserDelegations(
      [...records, ledgerRow({ eventType: 'template_purged', createdAt: new Date('2026-12-06T00:00:00Z'), expiresAt: null })],
      new Set(['cid-active']),
      now,
    );
    expect(afterPurge.get('cid-active')).toBe('revoked');
  });

  test('route enforces BIOMETRICS_ENABLED, bearer auth, and returns ptx#183 wire format', async () => {
    const now = new Date('2026-12-08T12:00:00Z');
    const allRows: BiometricConsentRecordRow[] = [
      ledgerRow({ userId: 'u1', eventType: 'release_granted', createdAt: new Date('2026-12-01T00:00:00Z') }),
      ledgerRow({ userId: 'u1', eventType: 'delegation_granted', delegationCid: 'cid-live', createdAt: new Date('2026-12-02T00:00:00Z'), expiresAt: new Date('2027-06-01T00:00:00Z') }),
      ledgerRow({ userId: 'u2', eventType: 'release_granted', createdAt: new Date('2026-12-01T00:00:00Z') }),
      ledgerRow({ userId: 'u2', eventType: 'delegation_granted', delegationCid: 'cid-gone', createdAt: new Date('2026-12-02T00:00:00Z'), expiresAt: new Date('2027-06-01T00:00:00Z') }),
      ledgerRow({ userId: 'u2', eventType: 'delegation_revoked', delegationCid: 'cid-gone', createdAt: new Date('2026-12-04T00:00:00Z'), expiresAt: null }),
    ];

    const fakeDb = {
      biometricConsentRecord: {
        async findMany(args: { where?: { eventType?: string; delegationCid?: { in: string[] }; userId?: { in: string[] } } }) {
          if (args.where?.eventType === 'delegation_granted' && args.where.delegationCid) {
            const set = new Set(args.where.delegationCid.in);
            return allRows.filter((r) => r.eventType === 'delegation_granted' && r.delegationCid && set.has(r.delegationCid));
          }
          if (args.where?.userId) {
            const users = new Set(args.where.userId.in);
            return allRows.filter((r) => users.has(r.userId));
          }
          return [];
        },
      },
    } as never;

    let env: Record<string, string | undefined> = { BIOMETRICS_ENABLED: 'false' };
    const app = new Hono().route('/api/biometrics/delegations', createBiometricsDelegationVerifyRouter(fakeDb, { env: env, now: () => now }));

    const post = (body: unknown, auth?: string) =>
      app.request('/api/biometrics/delegations/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(auth ? { authorization: auth } : {}) },
        body: JSON.stringify(body),
      });

    // Flag off -> 404
    const disabled = await post({ project_id: 'p1', delegate_ids: ['cid-live'] });
    expect(disabled.status).toBe(404);
    expect(disabled.headers.get('cache-control')).toBe('no-store');

    // Flag on, token unset -> 503 fail closed
    env.BIOMETRICS_ENABLED = 'true';
    expect((await post({ project_id: 'p1', delegate_ids: ['cid-live'] })).status).toBe(503);

    // Wrong token -> 401
    env.BIOMETRICS_DELEGATION_VERIFY_TOKEN = 'secret-ptx-token';
    expect((await post({ project_id: 'p1', delegate_ids: ['cid-live'] }, 'Bearer wrong')).status).toBe(401);

    // Valid token -> exact ptx#183 response shape; unknown omitted
    const ok = await post({ project_id: 'p1', delegate_ids: ['cid-live', 'cid-gone', 'cid-unknown'] }, 'Bearer secret-ptx-token');
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({
      delegations: [
        { delegate_id: 'cid-live', status: 'active' },
        { delegate_id: 'cid-gone', status: 'revoked' },
      ],
    });
  });
});

describe('sealed voiceprint envelope propagation', () => {
  const validSealed: SealedVoiceprintV1 = {
    schema: 'tinycloud.biometrics.voiceprint.sealed/v1',
    alg: 'aes-256-gcm',
    dim: 192,
    model_id: 'nemo-en-titanet-small',
    model_version: '1',
    channel_type: 'close_talk',
    enrolled_speech_secs: 12.5,
    calibration_version: 'cosine-clip-v1',
    consent_record_id: 'bcr-1',
    iv_b64: Buffer.alloc(12, 1).toString('base64'),
    ciphertext_b64: Buffer.alloc(192 * 4, 2).toString('base64'),
    tag_b64: Buffer.alloc(16, 3).toString('base64'),
  };

  test('parseSealedVoiceprint validates exact envelope fields and strips extra/plaintext keys', () => {
    const parsed = parseSealedVoiceprint({ ...validSealed, embedding_fp32_b64: 'LEAK', extra: true });
    expect(parsed).toEqual(validSealed);
    expect(parseSealedVoiceprint({ ...validSealed, schema: 'tinycloud.biometrics.voiceprint/v1' })).toBeUndefined();
    expect(parseSealedVoiceprint({ ...validSealed, alg: 'none' })).toBeUndefined();
  });

  test('sanitizeCallback keeps only the match-only fields: no sealed or plaintext template material', () => {
    const base = {
      delegationCid: 'bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      delegation: 'abc',
      ownerDid: 'did:pkh:eip155:1:0x1111111111111111111111111111111111111111',
      optionalDisplayName: 'Hunter',
      purpose: 'voiceprint_peer_match' as const,
      expiresAt: '2027-01-01T00:00:00.000Z',
      biometricOnly: true as const,
      linkId: 'bcl_test123',
    };
    const withSealed = sanitizeCallback({ ...base, sealedVoiceprint: validSealed });
    expect(withSealed.sealedVoiceprint).toBeUndefined();
    expect(Object.keys(withSealed)).toEqual(Object.keys(base));

    const withPlain = sanitizeCallback({ ...base, sealedVoiceprint: { schema: 'tinycloud.biometrics.voiceprint/v1', embedding_fp32_b64: 'AAAA' } as unknown as SealedVoiceprintV1 });
    expect(withPlain.sealedVoiceprint).toBeUndefined();
  });
});

describe('cross-device consent-link result claim & webhook delivery', () => {
  const validSealed: SealedVoiceprintV1 = {
    schema: 'tinycloud.biometrics.voiceprint.sealed/v1',
    alg: 'aes-256-gcm',
    dim: 192,
    model_id: 'nemo-en-titanet-small',
    model_version: '1',
    channel_type: 'close_talk',
    enrolled_speech_secs: 12.5,
    calibration_version: 'cosine-clip-v1',
    consent_record_id: 'rel-1',
    iv_b64: Buffer.alloc(12, 1).toString('base64'),
    ciphertext_b64: Buffer.alloc(192 * 4, 2).toString('base64'),
    tag_b64: Buffer.alloc(16, 3).toString('base64'),
  };

  const ROMAN: ConsentLinkRequester = {
    kind: 'oauth', userId: 'user-roman', clientId: 'client-roman', appName: 'Roman App', appOrigins: ['https://requester.example'],
  };
  const ROMAN_PRINCIPAL = { userId: 'user-roman', clientId: 'client-roman' };

  function makeHarness() {
    const invites = new Map<string, ConsentLinkInvite>();
    const enrolled = new Map<string, EnrolledTemplateMetadata>();
    const results = new Map<string, StoredConsentLinkResult>();
    const ledger: BiometricConsentRecordRow[] = [];
    const webhooks: Array<{ url: string; secret: string; event: { event: string; linkId: string; status: string } }> = [];

    const store: ConsentLinkStore = {
      put: async (inv) => { invites.set(inv.linkId, inv); },
      get: async (id) => invites.get(id) ?? null,
      update: async (inv) => { invites.set(inv.linkId, inv); },
      putEnrolled: async (uid, meta) => { enrolled.set(uid, meta); },
      getEnrolled: async (uid) => enrolled.get(uid) ?? null,
      putResult: async (id, res) => { results.set(id, res); },
      getResult: async (id) => results.get(id) ?? null,
      deleteResult: async (id) => { results.delete(id); },
    };

    const db = {
      biometricConsentRecord: {
        findMany: async ({ where }: { where: { userId: string } }) => ledger.filter((r) => r.userId === where.userId),
        create: async ({ data }: { data: Record<string, unknown> }) => {
          const row = ledgerRow({
            id: String(data.id),
            userId: String(data.userId),
            eventType: String(data.eventType),
            delegationCid: (data.delegationCid as string | null) ?? null,
            expiresAt: (data.expiresAt as Date | null) ?? null,
            createdAt: new Date('2026-12-08T12:00:05Z'),
          });
          ledger.push(row);
          return row;
        },
      },
      verification: {},
      ethereumKey: {},
      $queryRawUnsafe: async () => [],
      $transaction: async <T>(fn: (tx: unknown) => Promise<T>) => fn(db),
    };

    const service = createBiometricsConsentLinkService(db as never, {
      store,
      now: () => new Date('2026-12-08T12:00:00Z'),
      ownerKey: async (userId) => ({ id: 'k1', userId, address: TEST_WALLET.address, sealedBlob: 'sealed', sealingContext: null }),
      signer: { sign: async ({ siwe }) => await TEST_WALLET.signMessage(siwe) },
      webhookDeliverer: async (w) => { webhooks.push(w); },
      approvalPasskey: async () => null,
      signingAllowed: async () => null,
    });

    return { service, ledger, enrolled, results, webhooks };
  }

  test('creator polls pending -> guest approves (webhook fires) -> creator claims sealed callback -> non-creator gets 404 -> consume scrubs row', async () => {
    const { service, ledger, enrolled, webhooks } = makeHarness();
    const created = await service.create({
      schema: 'tinycloud.biometrics.consent-link/request/v1',
      requesterDid: 'did:key:z6MkRoman',
      requesterName: 'Roman',
      requesterLegalEntity: 'TinyCloud Labs',
      purpose: 'voiceprint_peer_match',
      processingSurface: 'attested_tee',
      scopePreset: 'recurring_calls',
      webhookUrl: 'https://requester.example/webhook/bio',
      state: 'st-1',
    }, ROMAN);

    // Pending before guest answers; non-creator gets 404.
    expect(await service.readResult(created.linkId, ROMAN_PRINCIPAL)).toMatchObject({ status: 'pending', linkId: created.linkId });
    await expect(service.readResult(created.linkId, { userId: 'user-stranger', clientId: null })).rejects.toMatchObject({ failure: { status: 404 } });

    // Guest has active release + enrolled sealed template, then approves on their own device.
    ledger.push(ledgerRow({ id: 'rel-1', userId: 'user-hunter', eventType: 'release_granted', createdAt: new Date('2026-12-08T11:00:00Z') }));
    ledger.push(ledgerRow({ id: 'tpl-1', userId: 'user-hunter', eventType: 'template_stored', storageOutcome: 'own_key', createdAt: new Date('2026-12-08T11:05:00Z') }));
    enrolled.set('user-hunter', {
      modelId: 'nemo-en-titanet-small',
      modelVersion: '1',
      channelType: 'close_talk',
      processingSurface: 'attested_tee',
      enrolledSpeechSecs: 12.5,
      consentRecordId: 'rel-1',
      calibrationVersion: 'cosine-clip-v1',
      enrolledAt: '2026-12-08T11:05:00Z',
      sealedVoiceprint: validSealed,
    });

    await service.approve(created.linkId, 'user-hunter', {
      consentConfirmed: true,
      ageAndExplicitConfirmed: true,
      expiresInSeconds: 86_400,
      optionalDisplayName: 'Hunter Horsfall',
    }, { surface: 'web', requestOrigin: 'https://openkey.so' });

    // The webhook only says the link was answered; the creator claims the delegation itself.
    await Promise.resolve();
    expect(webhooks).toHaveLength(1);
    expect(webhooks[0]!.url).toBe('https://requester.example/webhook/bio');
    expect(webhooks[0]!.secret).toBe(created.webhookSecret!);
    expect(webhooks[0]!.event).toMatchObject({ event: 'biometric.consent_link.answered', linkId: created.linkId, status: 'approved', state: 'st-1' });
    expect(JSON.stringify(webhooks[0]!.event)).not.toContain('ciphertext');

    // Guest cannot read creator's result either; creator claims it cleanly.
    await expect(service.readResult(created.linkId, { userId: 'user-hunter', clientId: null })).rejects.toMatchObject({ failure: { status: 404 } });
    const claimed = await service.readResult(created.linkId, ROMAN_PRINCIPAL) as { status: string; callback?: { optionalDisplayName: string; sealedVoiceprint?: unknown } };
    expect(claimed.status).toBe('approved');
    expect(claimed.callback?.optionalDisplayName).toBe('Hunter Horsfall');
    expect(claimed.callback?.sealedVoiceprint).toBeUndefined();

    // Creator acknowledges -> row scrubbed -> subsequent read reports claimed.
    expect(await service.consumeResult(created.linkId, ROMAN_PRINCIPAL)).toEqual({ consumed: true, linkId: created.linkId });
    expect(await service.readResult(created.linkId, ROMAN_PRINCIPAL)).toEqual({ status: 'claimed', linkId: created.linkId });
  });

  test('readResult fails closed as revoked and deletes stored result if guest withdrew before creator claimed', async () => {
    const { service, ledger, enrolled, results } = makeHarness();
    const created = await service.create({
      schema: 'tinycloud.biometrics.consent-link/request/v1',
      requesterDid: 'did:key:z6MkRoman',
      requesterName: 'Roman',
      requesterLegalEntity: 'TinyCloud Labs',
      purpose: 'voiceprint_peer_match',
      processingSurface: 'attested_tee',
      scopePreset: 'recurring_calls',
    }, ROMAN);

    ledger.push(ledgerRow({ id: 'rel-1', userId: 'user-hunter', eventType: 'release_granted', createdAt: new Date('2026-12-08T11:00:00Z') }));
    ledger.push(ledgerRow({ id: 'tpl-1', userId: 'user-hunter', eventType: 'template_stored', storageOutcome: 'own_key', createdAt: new Date('2026-12-08T11:05:00Z') }));
    enrolled.set('user-hunter', {
      modelId: 'nemo-en-titanet-small', modelVersion: '1', channelType: 'close_talk',
      processingSurface: 'attested_tee', enrolledSpeechSecs: 12.5, consentRecordId: 'rel-1',
      calibrationVersion: 'cosine-clip-v1', enrolledAt: '2026-12-08T11:05:00Z', sealedVoiceprint: validSealed,
    });
    await service.approve(created.linkId, 'user-hunter', {
      consentConfirmed: true, ageAndExplicitConfirmed: true, expiresInSeconds: 86_400, optionalDisplayName: 'Hunter',
    }, { surface: 'web', requestOrigin: 'https://openkey.so' });

    // Guest withdraws before Roman claims.
    ledger.push(ledgerRow({ id: 'wd-1', userId: 'user-hunter', eventType: 'consent_withdrawn', createdAt: new Date('2026-12-08T12:00:10Z') }));
    expect(await service.readResult(created.linkId, ROMAN_PRINCIPAL)).toEqual({ status: 'revoked', linkId: created.linkId });
    expect(results.size).toBe(0);
  });
});

describe('client templates from current speaker models', () => {
  test('a 192-dimension TitaNet-Large template is accepted as sent', () => {
    const values = new Float32Array(192).map((_, i) => Math.sin(i + 1));
    const template = validateClientTemplate({
      schema: 'tinycloud.biometrics.voiceprint/v1',
      embedding_fp32_b64: Buffer.from(values.buffer).toString('base64'),
      dim: 192,
      model_id: 'nemo-titanet-large',
      model_version: '1',
      channel_type: 'close_talk',
      enrolled_speech_secs: 12,
    });
    expect(template.dim).toBe(192);
    expect(template.model_id).toBe('nemo-titanet-large');
  });
});

describe('ledger row ids', () => {
  test('ids written in the same clock tick sort in write order', async () => {
    const { biometricLedgerId } = await import('../services/biometrics-consent');
    const ids = Array.from({ length: 50 }, () => biometricLedgerId(1_700_000_000_000));
    expect([...ids].sort()).toEqual(ids);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(biometricLedgerId(1_700_000_000_001) > ids.at(-1)!).toBe(true);
  });
});
