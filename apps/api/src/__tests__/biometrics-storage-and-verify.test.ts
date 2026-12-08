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
  parseSealedVoiceprint,
  sanitizeCallback,
  unavailableSpaceWriter,
  type SealedVoiceprintV1,
  type VoiceprintTemplateV1,
} from '../services/biometrics-consent-link';
import {
  evaluateUserDelegations,
  MAX_VERIFY_DELEGATE_IDS,
  parseVerifyDelegationsBody,
} from '../services/biometrics-delegation-verify';
import {
  biometricsSpaceManifest,
  biometricsSpaceWriterFromEnv,
  createTinyCloudBiometricsSpaceWriter,
  parseBiometricsNodeUrl,
  type StoredVoiceprintRecordV1,
} from '../services/biometrics-space-writer';

const TEST_PK = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const TEST_WALLET = new Wallet(TEST_PK);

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

  test('biometricsSpaceManifest is strictly write-only on vault/biometrics/voiceprint/v1/active.json (no get/list/decrypt)', () => {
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
    const encPerm = perms.find((p) => p.service === 'tinycloud.encryption');
    expect(encPerm?.actions).toEqual(['network.create']);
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
      createNode: ({ host, privateKey, manifest }) => {
        expect(host).toBe('https://tee.node.tinycloud.xyz');
        expect(privateKey).toBe(TEST_PK.slice(2));
        expect(manifest.space).toBe(BIOMETRICS_SPACE);
        return {
          async signIn() { steps.push('signIn'); },
          async ensureEncryptionNetwork() { steps.push('ensureEncryptionNetwork'); },
          vault: {
            async unlock(signer) {
              expect(signer.address).toBe(TEST_WALLET.address);
              steps.push('vault.unlock');
            },
            async put(key, value) {
              steps.push('vault.put');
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
    });

    expect(steps).toEqual(['signIn', 'ensureEncryptionNetwork', 'vault.unlock', 'vault.put']);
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
        vault: {
          async unlock() {},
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
    })).rejects.toThrow(UnavailableError);

    await expect(writer.provisionAndStoreTemplate({
      userId: 'user-1',
      ownerDid: `did:pkh:eip155:1:${TEST_WALLET.address}`,
      space: BIOMETRICS_SPACE,
      path: BIOMETRICS_VOICEPRINT_TEMPLATE_PATH,
      template: sampleTemplate(),
      keyRecord: { id: 'k1', userId: 'user-1', address: TEST_WALLET.address, sealedBlob: 'sealed', sealingContext: null },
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

  test('sanitizeCallback preserves valid sealedVoiceprint and drops malformed or plaintext template fields', () => {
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
    expect(withSealed.sealedVoiceprint).toEqual(validSealed);

    const withPlain = sanitizeCallback({ ...base, sealedVoiceprint: { schema: 'tinycloud.biometrics.voiceprint/v1', embedding_fp32_b64: 'AAAA' } as unknown as SealedVoiceprintV1 });
    expect(withPlain.sealedVoiceprint).toBeUndefined();
  });
});
