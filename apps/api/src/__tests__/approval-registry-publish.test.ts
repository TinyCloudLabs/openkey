import { describe, expect, test } from 'bun:test';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { Wallet } from 'ethers';
import { canonicalLocationPayloadV2 } from '@tinycloud/sdk-core';
import { generateRelayKey, openRelayResult, signerFromSeed } from '@tinycloud/share-envelope/links';
import { ApprovalResultService, type ApprovalRequestRecord, type ApprovalRequestStore } from '../services/approval-results';
import {
  inspectRegistryPublishPayload,
  isRegistryPublishApprovalRequest,
  parseApprovalOrRegistryPublishRequest,
} from '../services/registry-publish-approval';

const NODE_DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const NODE_URL = 'https://node.tinycloud.xyz';

function samplePayload(address: string) {
  return {
    version: 2 as const,
    subject: `did:pkh:eip155:1:${address}`,
    nodes: [{ did: NODE_DID, url: NODE_URL }],
    spaces: [
      {
        space: `tinycloud:pkh:eip155:1:${address.toLowerCase()}:default`,
        nodes: [{ did: NODE_DID, mode: 'read-write' as const }],
      },
      {
        space: `tinycloud:pkh:eip155:1:${address.toLowerCase()}:credentials`,
        nodes: [{ did: NODE_DID, mode: 'read-write' as const }],
      },
    ],
    encryptionNode: NODE_DID,
    updated_at: '2026-12-09T23:00:00.000Z',
    sequence: 1,
  };
}

function makeRawRequest(address: string) {
  const keyPair = generateKeyPairSync('ed25519');
  const pubJwk = keyPair.publicKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string };
  const privJwk = keyPair.privateKey.export({ format: 'jwk' }) as { d: string };
  const signer = signerFromSeed(new Uint8Array(Buffer.from(privJwk.d, 'base64url')));
  const relay = generateRelayKey();
  return {
    signer,
    relay,
    value: {
      issuer: signer.did,
      requestVersion: 1,
      targetDid: signer.did,
      targetPublicJwk: { kty: 'OKP' as const, crv: 'Ed25519' as const, x: pubJwk.x },
      nodeOrigin: NODE_URL,
      permissions: [],
      grantLifetimeSeconds: 600,
      suggestedLifetimeSeconds: 600,
      resultEncryptionPublicJwk: relay.publicJwk,
      context: {
        kind: 'registry-publish',
        version: 1,
        payload: samplePayload(address),
      },
    },
  };
}

describe('registry-publish approval parsing and encrypted result lifecycle (TC-4651)', () => {
  test('parses a valid registry-publish approval request and rejects permissions or unlisted nodes', () => {
    const wallet = Wallet.createRandom();
    const { signer, value } = makeRawRequest(wallet.address);

    const parsed = parseApprovalOrRegistryPublishRequest(value, { issuer: signer.did });
    expect(isRegistryPublishApprovalRequest(parsed)).toBe(true);
    expect(parsed.permissions).toEqual([]);

    expect(() =>
      parseApprovalOrRegistryPublishRequest(
        { ...value, permissions: [{ service: 'tinycloud.kv', space: 'default', path: '', actions: ['get'] }] },
        { issuer: signer.did },
      ),
    ).toThrow(/no permissions/);

    expect(() =>
      parseApprovalOrRegistryPublishRequest(
        {
          ...value,
          context: {
            kind: 'registry-publish',
            version: 1,
            payload: { ...samplePayload(wallet.address), encryptionNode: 'did:key:z6MkUnlistedNode' },
          },
        },
        { issuer: signer.did },
      ),
    ).toThrow();
  });

  test('verifies owner signature, encrypts to requester relay key, supports discover/fetch/ack, and rejects imposter signatures', async () => {
    const owner = Wallet.createRandom();
    const imposter = Wallet.createRandom();
    const keyPair = generateKeyPairSync('ed25519');
    const pubJwk = keyPair.publicKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string };
    const relay = generateRelayKey();
    const payload = samplePayload(owner.address);
    const { canonicalMessage } = inspectRegistryPublishPayload(payload);

    let clock = new Date('2026-12-09T23:05:00.000Z');
    const record: ApprovalRequestRecord = {
      id: 'abcdefghijklmnopqrstuvwxyz',
      bodyCid: 'bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku',
      issuer: 'did:key:z6MkRequester',
      request: {
        issuer: 'did:key:z6MkRequester',
        requestVersion: 1,
        targetDid: 'did:key:z6MkRequester',
        targetPublicJwk: { kty: 'OKP', crv: 'Ed25519', x: pubJwk.x },
        nodeOrigin: NODE_URL,
        permissions: [],
        grantLifetimeSeconds: 600,
        resultEncryptionPublicJwk: relay.publicJwk,
        context: { kind: 'registry-publish', version: 1, payload },
      } as unknown as ApprovalRequestRecord['request'],
      expiresAt: new Date(clock.getTime() + 600_000),
      createdAt: clock,
      resultRef: null,
      encryptedResult: null,
      resultExpiresAt: null,
      approvingAt: null,
    };

    const store: ApprovalRequestStore = {
      async register() { return record; },
      async findById(id) { return id === record.id ? record : null; },
      async findByResultRef(ref) { return ref === record.resultRef ? record : null; },
      async admit(id, now) {
        if (id !== record.id || record.resultRef || record.deniedAt || record.expiresAt <= now) return null;
        record.approvingAt = now;
        return now;
      },
      async release(id, marker) {
        if (id === record.id && record.approvingAt?.getTime() === marker.getTime()) record.approvingAt = null;
      },
      async approve(id, result, _now, marker) {
        if (id !== record.id || record.resultRef || record.approvingAt?.getTime() !== marker?.getTime()) return false;
        record.resultRef = result.resultRef;
        record.approvedByUserId = result.approvedByUserId;
        record.ownerDid = result.ownerDid;
        record.encryptedResult = result.encryptedResult;
        record.delegationExpiresAt = result.delegationExpiresAt;
        record.resultExpiresAt = result.resultExpiresAt;
        record.approvingAt = null;
        return true;
      },
      async saveRenewal() { return false; },
      async acknowledge(ref, ackId, now) {
        if (ref !== record.resultRef || !record.resultExpiresAt || record.resultExpiresAt <= now) return null;
        record.ackId = ackId;
        record.acknowledgedAt = now;
        record.encryptedResult = null;
        return record;
      },
      async deny() { return false; },
    };

    const apiOrigin = 'http://localhost:3001';
    const service = new ApprovalResultService(store, { apiOrigin, retentionSeconds: 600, now: () => clock });

    function makeProof(action: 'discover' | 'fetch' | 'ack', path: string, ref = '', ackId = '') {
      const jkt = createHash('sha256').update(JSON.stringify({ crv: 'Ed25519', kty: 'OKP', x: pubJwk.x })).digest('base64url');
      const head = Buffer.from(JSON.stringify({ alg: 'EdDSA', kid: jkt, typ: 'openkey-session-proof+jwt' })).toString('base64url');
      const credential = JSON.stringify([action, record.id, record.bodyCid, ref, ackId]);
      const claims = Buffer.from(JSON.stringify({
        client_id: 'openkey-approval-result-v1',
        cred_hash: createHash('sha256').update(credential).digest('base64url'),
        htm: 'POST',
        htu: apiOrigin + path,
        iat: Math.floor(clock.getTime() / 1000),
        jti: `isolated-synthetic-jti-${action}-${ref || 'none'}-${ackId || 'none'}`,
      })).toString('base64url');
      return `${head}.${claims}.${sign(null, Buffer.from(`${head}.${claims}`), keyPair.privateKey).toString('base64url')}`;
    }

    const marker = await service.admit(record.id);

    // Imposter signature must fail closed without storing a result.
    const badSig = await imposter.signMessage(canonicalMessage);
    await expect(
      service.approveRegistryPublish(record.id, 'user-1', {
        ownerDid: payload.subject,
        canonicalMessage,
        signature: badSig,
      }, marker),
    ).rejects.toMatchObject({ code: 'request_binding' });
    expect(record.resultRef).toBeNull();

    // Valid owner signature succeeds.
    const ownerSig = await owner.signMessage(canonicalLocationPayloadV2(payload));
    const approved = await service.approveRegistryPublish(record.id, 'user-1', {
      ownerDid: payload.subject,
      canonicalMessage,
      signature: ownerSig,
    }, marker);
    expect(approved).toEqual({ approved: true, ownerDid: payload.subject });

    const discovered = await service.discover(
      record.id,
      { bodyCid: record.bodyCid },
      makeProof('discover', `/api/approval-requests/${record.id}/result`),
    );
    expect(discovered.status).toBe('approved');
    if (discovered.status !== 'approved') throw new Error('expected approved');

    const fetched = await service.fetch(
      discovered.resultRef,
      { requestId: record.id, bodyCid: record.bodyCid },
      makeProof('fetch', `/api/approval-results/${discovered.resultRef}/fetch`, discovered.resultRef),
    );
    const decrypted = await openRelayResult(fetched.relay, record.id, relay.privateKey);
    expect(decrypted).toEqual({
      resultVersion: 1,
      kind: 'registry-publish',
      requestId: record.id,
      requestDigest: record.bodyCid,
      requesterDid: record.issuer,
      targetDid: record.request.targetDid,
      ownerDid: payload.subject,
      signature: ownerSig,
    });

    const ackId = 'durably-saved-registry-ack-0001';
    const ack = await service.acknowledge(
      discovered.resultRef,
      { requestId: record.id, bodyCid: record.bodyCid, ackId },
      makeProof('ack', `/api/approval-results/${discovered.resultRef}/ack`, discovered.resultRef, ackId),
    );
    expect(ack).toEqual({ ackId, status: 'acknowledged' });
    expect(record.encryptedResult).toBeNull();
  });
});
