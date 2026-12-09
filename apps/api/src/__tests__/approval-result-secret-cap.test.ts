import { describe, expect, test } from 'bun:test';
import { generateKeyPairSync } from 'node:crypto';
import { createRandomWallet } from '../lib/evm';
import { SiweMessage } from '../lib/siwe';
import { ApprovalResultService, type ApprovalRequestRecord, type ApprovalRequestStore } from '../services/approval-results';
import { strictSessionDid } from '../services/device-authorization';

// An approval request that decrypts secrets (a secret's own key, a prefix under `secrets/`, or a whole
// network) lasts 7 days at most, whatever its requester signed. The server refuses a longer one.

const DAY_MS = 86_400_000;
const NOW = new Date('2026-11-27T12:00:00Z');
const OWNER = '0xA8763f2b67aa9C807d2277a698cb071e3D86204A';
const NETWORK = `urn:tinycloud:encryption:did:pkh:eip155:1:${OWNER}:default`;
const HOST = 'https://node.tinycloud.test';
const DECRYPT = 'tinycloud.encryption/decrypt';
const CREATE = 'tinycloud.encryption/key.create';

function fixture(permissions: unknown[], grantLifetimeSeconds = 30 * 86_400) {
  const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
  const record = {
    id: 'abcdefghijklmnopqrstuvwxyz', bodyCid: 'sealed-body-cid', issuer: 'synthetic-requester',
    request: { targetDid: 'synthetic-requester', targetPublicJwk: jwk, nodeOrigin: HOST, permissions, grantLifetimeSeconds },
    expiresAt: new Date(NOW.getTime() + 600_000), createdAt: NOW,
  } as unknown as ApprovalRequestRecord;
  const unused = async () => { throw new Error('not used'); };
  const store: ApprovalRequestStore = {
    register: unused, findById: async (id) => (id === record.id ? record : null), findByResultRef: unused,
    admit: unused, release: unused, approve: unused, saveRenewal: unused, acknowledge: unused, deny: unused,
  };
  const service = new ApprovalResultService(store, { apiOrigin: 'http://localhost:3001', retentionSeconds: 600, now: () => NOW });
  const body = { jwk, host: HOST, permissions };
  const siwe = (lifetimeMs: number) => new SiweMessage({
    domain: 'app.example.test', address: createRandomWallet().address, uri: strictSessionDid(jwk as JsonWebKey),
    version: '1', chainId: 1, nonce: 'abcdef123456', issuedAt: NOW.toISOString(),
    expirationTime: new Date(NOW.getTime() + lifetimeMs).toISOString(),
  }).prepareMessage();
  return {
    window: (input: { expiryMs?: number; signedSiwe?: string }) => service.assertDelegationWindow(record.id, { ...body, ...input }),
    siwe,
  };
}

const secretKey = { service: 'tinycloud.encryption', space: 'encryption', path: `${NETWORK}/secrets/openai_api_key`, actions: [DECRYPT] };
const secretRead = { service: 'tinycloud.kv', space: `tinycloud:pkh:eip155:1:${OWNER}:secrets`, path: 'vault/secrets/OPENAI_API_KEY', actions: ['tinycloud.kv/get'] };

describe('approval request lifetime for secrets', () => {
  for (const [name, decrypt] of [
    ['a secret\'s own key', secretKey],
    ['every secret', { ...secretKey, path: `${NETWORK}/secrets/` }],
    ['a whole network', { ...secretKey, path: NETWORK }],
  ] as const) {
    test(`a request that signed 30 days and decrypts ${name} is refused past 7 days`, async () => {
      const f = fixture([secretRead, decrypt]);
      await expect(f.window({ expiryMs: 7 * DAY_MS })).resolves.toBeDefined();
      await expect(f.window({ signedSiwe: f.siwe(7 * DAY_MS) })).resolves.toBeDefined();
      await expect(f.window({ expiryMs: 7 * DAY_MS + 1000 })).rejects.toMatchObject({ code: 'request_binding' });
      await expect(f.window({ signedSiwe: f.siwe(8 * DAY_MS) })).rejects.toMatchObject({ code: 'request_binding' });
    });
  }

  // `key.create` on secrets is held to 7 days on every other path, so a signed approval request holds it too.
  for (const [name, create] of [
    ['every secret', { ...secretKey, path: `${NETWORK}/secrets/`, actions: [CREATE] }],
    ['a secret\'s own key', { ...secretKey, actions: [CREATE] }],
  ] as const) {
    test(`a request that signed 30 days and creates a key for ${name} is refused past 7 days`, async () => {
      const f = fixture([secretRead, create]);
      await expect(f.window({ expiryMs: 7 * DAY_MS })).resolves.toBeDefined();
      await expect(f.window({ signedSiwe: f.siwe(7 * DAY_MS) })).resolves.toBeDefined();
      await expect(f.window({ expiryMs: 7 * DAY_MS + 1000 })).rejects.toMatchObject({ code: 'request_binding' });
      await expect(f.window({ signedSiwe: f.siwe(8 * DAY_MS) })).rejects.toMatchObject({ code: 'request_binding' });
    });
  }

  for (const [name, read] of [
    ['a secret\'s sealed value', secretRead],
    ['the whole vault', { ...secretRead, path: 'vault/secrets/' }],
    ['a scoped secret', { ...secretRead, path: 'vault/secrets/scoped/work/API_KEY' }],
    ['the names in the vault', { ...secretRead, path: 'vault/secrets/', actions: ['tinycloud.kv/list'] }],
  ] as const) {
    test(`a request that signed 30 days and only reads ${name} in the KV store is refused past 7 days`, async () => {
      const f = fixture([read]);
      await expect(f.window({ expiryMs: 7 * DAY_MS })).resolves.toBeDefined();
      await expect(f.window({ signedSiwe: f.siwe(7 * DAY_MS) })).resolves.toBeDefined();
      await expect(f.window({ expiryMs: 7 * DAY_MS + 1000 })).rejects.toMatchObject({ code: 'request_binding' });
      await expect(f.window({ signedSiwe: f.siwe(8 * DAY_MS) })).rejects.toMatchObject({ code: 'request_binding' });
    });
  }

  test('a request that reads no secret keeps the lifetime it signed', async () => {
    const f = fixture([{ ...secretRead, path: 'notes/a' }]);
    await expect(f.window({ expiryMs: 30 * DAY_MS })).resolves.toBeDefined();
    await expect(f.window({ signedSiwe: f.siwe(30 * DAY_MS) })).resolves.toBeDefined();
    await expect(f.window({ expiryMs: 31 * DAY_MS })).rejects.toMatchObject({ code: 'request_binding' });
  });

  for (const action of ['tinycloud.secrets/get', 'tinycloud.secrets/read', 'tinycloud.secrets/list', 'tinycloud.secrets/rotate']) {
    test(`a request that signed 30 days and uses the secrets service (${action}) is refused past 7 days`, async () => {
      const f = fixture([{ service: 'tinycloud.secrets', space: secretRead.space, path: 'mailchimp-api-key', actions: [action] }]);
      await expect(f.window({ expiryMs: 7 * DAY_MS })).resolves.toBeDefined();
      await expect(f.window({ signedSiwe: f.siwe(7 * DAY_MS) })).resolves.toBeDefined();
      await expect(f.window({ expiryMs: 7 * DAY_MS + 1000 })).rejects.toMatchObject({ code: 'request_binding' });
      await expect(f.window({ signedSiwe: f.siwe(8 * DAY_MS) })).rejects.toMatchObject({ code: 'request_binding' });
    });
  }

  test('a shorter signed lifetime stays the limit', async () => {
    const f = fixture([secretRead, secretKey], 3_600);
    await expect(f.window({ expiryMs: 3_600_000 })).resolves.toBeDefined();
    await expect(f.window({ expiryMs: 2 * 3_600_000 })).rejects.toMatchObject({ code: 'request_binding' });
  });
});
