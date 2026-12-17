import { describe, expect, test } from 'bun:test';
import { generateKeyPairSync } from 'node:crypto';
import { Wallet } from 'ethers';
import { SiweMessage } from 'siwe';
import { parseCapabilityReview, readSpaceHostFacts } from '@openkey/capability-review';
import {
  approvalSessionProof,
  generateRelayKey,
  openRelayResult,
  signerFromJwk,
  type Ed25519PrivateJwk,
} from '@tinycloud/share-envelope/links';
import { ApprovalResultService, type ApprovalRequestRecord, type ApprovalRequestStore } from '../services/approval-results';
import { buildSpaceHostMessage, inspectSpaceHostPayload, parseOpenKeyApprovalRequest } from '../services/space-host-approval';

const NODE_DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const NODE_ORIGIN = 'https://storage.example.test';
const API_ORIGIN = 'http://localhost:3001';

function cliKey(): { jwk: Ed25519PrivateJwk; did: string } {
  const { kty, crv, x, d } = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as Ed25519PrivateJwk;
  const jwk = { kty, crv, x, d };
  return { jwk, did: signerFromJwk(jwk).did };
}

function makeRequest(owner: string, space = 'photos') {
  const key = cliKey();
  const relay = generateRelayKey();
  return {
    key,
    relay,
    value: {
      issuer: key.did,
      requestVersion: 1,
      targetDid: key.did,
      targetPublicJwk: { kty: 'OKP', crv: 'Ed25519', x: key.jwk.x },
      nodeOrigin: NODE_ORIGIN,
      permissions: [] as unknown[],
      grantLifetimeSeconds: 600,
      resultEncryptionPublicJwk: relay.publicJwk,
      context: {
        kind: 'space-host',
        version: 1,
        payload: { spaceId: `tinycloud:pkh:eip155:1:${owner}:${space}`, nodeOrigin: NODE_ORIGIN, nodeDid: NODE_DID },
      },
    },
  };
}

function makeService(owner: string, space?: string) {
  const { key, relay, value } = makeRequest(owner, space);
  const record: ApprovalRequestRecord = {
    id: 'abcdefghijklmnopqrstuvwxyz',
    bodyCid: 'bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku',
    issuer: key.did,
    request: parseOpenKeyApprovalRequest(value, { issuer: key.did }),
    expiresAt: new Date(Date.now() + 600_000),
    createdAt: new Date('2026-12-14T12:00:00.000Z'),
    resultRef: null,
    encryptedResult: null,
    resultExpiresAt: null,
    approvingAt: null,
  };
  const store: ApprovalRequestStore = {
    async register() { return record; },
    async findById(id) { return id === record.id ? record : null; },
    async findByResultRef(ref) { return ref === record.resultRef ? record : null; },
    async admit(_id, now) { record.approvingAt = now; return now; },
    async release() { record.approvingAt = null; },
    async approve(_id, result, _now, marker) {
      if (record.resultRef || record.approvingAt?.getTime() !== marker?.getTime()) return false;
      Object.assign(record, result, { approvingAt: null });
      return true;
    },
    async saveRenewal() { return false; },
    async acknowledge(ref, ackId, now) {
      if (ref !== record.resultRef) return null;
      Object.assign(record, { ackId, acknowledgedAt: now, encryptedResult: null });
      return record;
    },
    async deny() { return false; },
  };
  const service = new ApprovalResultService(store, { apiOrigin: API_ORIGIN, retentionSeconds: 600, now: () => new Date() });
  const state = { requestId: record.id, bodyCid: record.bodyCid, apiOrigin: API_ORIGIN, signingKey: key.jwk };
  return { service, record, key, relay, state };
}

describe('space-host approval requests (TC-4651)', () => {
  const owner = Wallet.createRandom();
  const other = Wallet.createRandom();

  test('accepts the typed request and keeps exactly the space, the server and its key', () => {
    const { key, value } = makeRequest(owner.address);
    expect(parseOpenKeyApprovalRequest(value, { issuer: key.did }) as unknown).toEqual(value);
  });

  const withPayload = (changes: Record<string, unknown>) => (value: ReturnType<typeof makeRequest>['value']) => ({
    ...value, context: { ...value.context, payload: { ...value.context.payload, ...changes } },
  });
  test.each<[string, (value: ReturnType<typeof makeRequest>['value']) => unknown]>([
    ['permissions', (value) => ({ ...value, permissions: [{ service: 'tinycloud.kv', space: 'default', path: '', actions: ['tinycloud.kv/get'] }] })],
    ['a separate requester', (value) => ({ ...value, requesterDid: value.issuer })],
    ['a target key that is not the issuer', (value) => ({ ...value, targetDid: NODE_DID })],
    ['a reason', (value) => ({ ...value, reason: 'Please approve' })],
    ['a suggested lifetime', (value) => ({ ...value, suggestedLifetimeSeconds: 60 })],
    ['an unknown field', (value) => ({ ...value, extra: true })],
    ['another context version', (value) => ({ ...value, context: { ...value.context, version: 2 } })],
    ['an unknown context field', (value) => ({ ...value, context: { ...value.context, note: 'x' } })],
    ['an unknown payload field', withPayload({ siwe: 'x' })],
    ['another server address in the payload', withPayload({ nodeOrigin: 'https://other.example.test' })],
    ['a server key that is not an Ed25519 did:key', withPayload({ nodeDid: 'did:key:zNotAKey' })],
    ['a server key with a fragment', withPayload({ nodeDid: `${NODE_DID}#key-1` })],
    ['a lower-case owner address', withPayload({ spaceId: `tinycloud:pkh:eip155:1:${owner.address.toLowerCase()}:photos` })],
    ['a resource instead of a space', withPayload({ spaceId: `tinycloud:pkh:eip155:1:${owner.address}:photos/kv/a` })],
    ['an empty space name', withPayload({ spaceId: `tinycloud:pkh:eip155:1:${owner.address}:` })],
    ['a missing space', withPayload({ spaceId: undefined })],
  ])('refuses a request with %s', (_label, change) => {
    const { key, value } = makeRequest(owner.address);
    expect(() => parseOpenKeyApprovalRequest(change(value), { issuer: key.did })).toThrow();
  });

  test.each<[string, unknown]>([
    ['a number', 443],
    ['a URL object', new URL(NODE_ORIGIN)],
    ['a list', [NODE_ORIGIN]],
  ])('reads a server address only as text, not %s', (_label, nodeOrigin) => {
    const { value } = makeRequest(owner.address);
    expect(() => inspectSpaceHostPayload({ ...value.context.payload, nodeOrigin })).toThrow('Invalid storage server address');
  });

  test('refuses a request whose signed issuer is another key', () => {
    const { value } = makeRequest(owner.address);
    expect(() => parseOpenKeyApprovalRequest(value, { issuer: cliKey().did })).toThrow();
  });

  test.each(['photos', 'credentials', 'secrets'])('builds one unchanging host message for the %s space', (space) => {
    const { record } = makeService(owner.address, space);
    const { message, ownerDid } = buildSpaceHostMessage(record);
    expect(buildSpaceHostMessage(record).message).toBe(message);
    expect(ownerDid).toBe(`did:pkh:eip155:1:${owner.address}`);
    const siwe = new SiweMessage(message);
    expect(siwe).toMatchObject({
      address: owner.address, chainId: 1, uri: NODE_DID,
      issuedAt: '2026-12-14T12:00:00.000Z', expirationTime: '2027-12-14T12:00:00.000Z',
    });
    // The review screen reads it as a host message for exactly this space.
    const spaceId = `tinycloud:pkh:eip155:1:${owner.address}:${space}`;
    const model = parseCapabilityReview({
      message,
      signer: { label: 'OpenKey', address: owner.address, chainId: 1, provenance: 'managed' },
      editable: false,
      metadataTrust: { status: 'unsigned', reason: 'test' },
      reason: { text: '', source: 'none' },
      requester: {
        displayName: '', verifiedOrigin: null, appId: null, manifestName: null, manifestNameProvenance: 'none',
        manifestId: null, manifestIdProvenance: 'none', manifestDigest: null, domainWarning: false, originWarning: false,
      },
    });
    expect(readSpaceHostFacts(model)).toEqual({ spaces: [{ spaceId, spaceName: space }], peerDid: NODE_DID });
  });

  test('two requests for the same space get different messages', () => {
    const { record } = makeService(owner.address);
    const again = { ...record, id: 'bbcdefghijklmnopqrstuvwxyz' };
    expect(buildSpaceHostMessage(again).message).not.toBe(buildSpaceHostMessage(record).message);
  });

  test('the owner\'s signature is saved and the key that asked collects it', async () => {
    const { service, record, key, relay, state } = makeService(owner.address);
    const { message } = buildSpaceHostMessage(record);
    const body = { requestId: record.id, bodyCid: record.bodyCid };
    expect(await service.discover(record.id, body, approvalSessionProof(state, 'discover'))).toEqual({ status: 'pending' });

    const marker = await service.admit(record.id);
    const signature = await owner.signMessage(message);
    expect(await service.approveSpaceHost(record.id, 'user-1', signature, marker))
      .toEqual({ approved: true, ownerDid: `did:pkh:eip155:1:${owner.address}` });

    const stranger = { ...state, signingKey: cliKey().jwk };
    await expect(service.discover(record.id, body, approvalSessionProof(stranger, 'discover'))).rejects.toMatchObject({ code: 'invalid_proof' });

    const found = await service.discover(record.id, body, approvalSessionProof(state, 'discover'));
    if (found.status !== 'approved') throw new Error('expected approved');
    const fetched = await service.fetch(found.resultRef, body, approvalSessionProof(state, 'fetch', found.resultRef));
    expect(await openRelayResult(fetched.relay, record.id, relay.privateKey) as unknown).toEqual({
      resultVersion: 1,
      kind: 'space-host',
      requestId: record.id,
      requestDigest: record.bodyCid,
      requesterDid: key.did,
      targetDid: key.did,
      ownerDid: `did:pkh:eip155:1:${owner.address}`,
      siwe: message,
      signature,
    });
    const ackId = 'durably-saved-space-host-0001';
    expect(await service.acknowledge(found.resultRef, { ...body, ackId }, approvalSessionProof(state, 'ack', found.resultRef, ackId)))
      .toEqual({ ackId, status: 'acknowledged' });
  });

  test('a signature by another account, or over another message, saves nothing', async () => {
    const { service, record } = makeService(owner.address);
    const { message } = buildSpaceHostMessage(record);
    const marker = await service.admit(record.id);
    for (const signature of [await other.signMessage(message), await owner.signMessage(`${message} `)]) {
      await expect(service.approveSpaceHost(record.id, 'user-1', signature, marker)).rejects.toMatchObject({ code: 'request_binding' });
    }
    await expect(service.approveSpaceHost(record.id, 'user-1', '0x00', marker)).rejects.toMatchObject({ code: 'invalid_request' });
    expect(record.resultRef).toBeNull();
  });
});
