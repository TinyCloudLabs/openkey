import { describe, expect, test } from 'bun:test';
import { generateKeyPairSync } from 'node:crypto';
import { Hono } from 'hono';
import type { PrismaClient } from '@openkey/db';
import { mockModules } from './mock-module';
import type { ApprovalRequestRecord } from '../services/approval-results';
import { TINYCLOUD_MCP_REQUESTER_DIDS } from '../../../web/src/lib/delegate-link-policy';
import {
  REVIEWER_VERIFIED_REQUESTER_BY_RESOURCE,
  reviewerApprovedRequestTarget,
  reviewerSessionDid,
} from '../services/reviewer-delegation';
import type { ReviewerBinding } from '../services/reviewer-accounts';

function makePublicJwk() {
  return generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string };
}

function makeBinding(overrides: Partial<ReviewerBinding> = {}): ReviewerBinding {
  const pinned = makePublicJwk();
  return {
    store: 'openai',
    userId: 'reviewer-user',
    keyId: 'reviewer-key',
    spaceId: 'tinycloud:pkh:eip155:1:0x6Ec568473358dEA3eA7490E732A30ba7D6283ed6:applications',
    clientId: 'YNiBGmKLoXJHrslVxyRsDLFpnpFiyqdM',
    redirectUri: 'https://chatgpt.com/connector_platform_oauth_redirect',
    resource: 'https://mcp.tinycloud.xyz/chatgpt/mcp',
    callbackUri: 'https://mcp.tinycloud.xyz/chatgpt/connect/callback',
    nodeHost: 'https://tee.node.tinycloud.xyz',
    sessionDid: reviewerSessionDid(pinned)!,
    installEpoch: 1,
    grantSessionId: 'session-1',
    seededAt: new Date(),
    readyAt: null,
    user: { id: 'reviewer-user', email: 'openai-review@tinycloud.xyz', lockedAt: null, reviewerHoldAt: null },
    ...overrides,
  } as ReviewerBinding;
}

function makeRecord(overrides: {
  issuer?: string;
  requesterDid?: string;
  targetPublicJwk?: { kty: 'OKP'; crv: 'Ed25519'; x: string };
  targetDid?: string;
  nodeOrigin?: string;
  renewal?: { version: 1; leaseLifetimeSeconds: number };
  deniedAt?: Date | null;
  resultRef?: string | null;
} = {}): ApprovalRequestRecord {
  const targetPublicJwk = overrides.targetPublicJwk ?? makePublicJwk();
  const targetDid = overrides.targetDid ?? reviewerSessionDid(targetPublicJwk)!;
  const issuer = overrides.issuer ?? REVIEWER_VERIFIED_REQUESTER_BY_RESOURCE['https://mcp.tinycloud.xyz/chatgpt/mcp']!;
  const requesterDid = overrides.requesterDid ?? issuer;
  const relayJwk = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' }) as any;
  return {
    id: 'cna2lb4maoq3kem7ww7mbdenj7',
    bodyCid: 'bafy-test-cid',
    issuer,
    request: {
      issuer,
      requesterDid,
      requestVersion: 1,
      targetDid,
      targetPublicJwk,
      nodeOrigin: overrides.nodeOrigin ?? 'https://tee.node.tinycloud.xyz',
      permissions: [{ service: 'tinycloud.kv', space: 'account', path: 'spaces/', actions: ['tinycloud.kv/get', 'tinycloud.kv/list'] }],
      reason: 'Connect this TinyCloud account',
      grantLifetimeSeconds: 30 * 86_400,
      resultEncryptionPublicJwk: relayJwk,
      ...(overrides.renewal ? { renewal: overrides.renewal } : {}),
    },
    expiresAt: new Date(Date.now() + 600_000),
    createdAt: new Date(),
    resultRef: overrides.resultRef ?? null,
    encryptedResult: null,
    resultExpiresAt: null,
    deniedAt: overrides.deniedAt ?? null,
  };
}

describe('reviewerApprovedRequestTarget', () => {
  test('matches TINYCLOUD_MCP_REQUESTER_DIDS for every hosted MCP address', () => {
    expect(REVIEWER_VERIFIED_REQUESTER_BY_RESOURCE['https://mcp.tinycloud.xyz/mcp']).toBe(TINYCLOUD_MCP_REQUESTER_DIDS.hosted);
    expect(REVIEWER_VERIFIED_REQUESTER_BY_RESOURCE['https://mcp.tinycloud.xyz/chatgpt/mcp']).toBe(TINYCLOUD_MCP_REQUESTER_DIDS.chatgpt);
    expect(REVIEWER_VERIFIED_REQUESTER_BY_RESOURCE['https://mcp.tinycloud.xyz/claude/mcp']).toBe(TINYCLOUD_MCP_REQUESTER_DIDS.claude);
    expect(REVIEWER_VERIFIED_REQUESTER_BY_RESOURCE['https://mcp.tinycloud.xyz/grok/mcp']).toBe(TINYCLOUD_MCP_REQUESTER_DIDS.grok);
    expect(REVIEWER_VERIFIED_REQUESTER_BY_RESOURCE['https://mcp.tinycloud.xyz/muse/mcp']).toBe(TINYCLOUD_MCP_REQUESTER_DIDS.muse);
  });

  test('accepts a verified ChatGPT requester with a rotated sessionDid and reports hasRenewal', () => {
    const binding = makeBinding();
    const rotatedJwk = makePublicJwk();
    const rotatedDid = reviewerSessionDid(rotatedJwk)!;
    expect(rotatedDid).not.toBe(binding.sessionDid);
    const record = makeRecord({ targetPublicJwk: rotatedJwk, renewal: { version: 1, leaseLifetimeSeconds: 7776000 } });
    expect(reviewerApprovedRequestTarget(binding, record, rotatedJwk)).toEqual({
      sessionDid: rotatedDid,
      hasRenewal: true,
    });
  });

  test('refuses unverified or cross-assistant requester DIDs even when targetDid matches pinned sessionDid', () => {
    const pinnedJwk = makePublicJwk();
    const binding = makeBinding({ sessionDid: reviewerSessionDid(pinnedJwk)! });
    const claudeRecord = makeRecord({
      issuer: TINYCLOUD_MCP_REQUESTER_DIDS.claude,
      targetPublicJwk: pinnedJwk,
    });
    expect(reviewerApprovedRequestTarget(binding, claudeRecord, pinnedJwk)).toBeNull();
    const attackerRecord = makeRecord({
      issuer: reviewerSessionDid(makePublicJwk())!,
      targetPublicJwk: pinnedJwk,
    });
    expect(reviewerApprovedRequestTarget(binding, attackerRecord, pinnedJwk)).toBeNull();
  });

  test('refuses wrong nodeOrigin, mismatched jwk, denied, already approved, or missing records', () => {
    const binding = makeBinding();
    const jwk = makePublicJwk();
    const otherJwk = makePublicJwk();
    expect(reviewerApprovedRequestTarget(binding, null, jwk)).toBeNull();
    expect(reviewerApprovedRequestTarget(binding, makeRecord({ targetPublicJwk: jwk, nodeOrigin: 'https://node.tinycloud.xyz' }), jwk)).toBeNull();
    expect(reviewerApprovedRequestTarget(binding, makeRecord({ targetPublicJwk: jwk }), otherJwk)).toBeNull();
    expect(reviewerApprovedRequestTarget(binding, makeRecord({ targetPublicJwk: jwk, deniedAt: new Date() }), jwk)).toBeNull();
    expect(reviewerApprovedRequestTarget(binding, makeRecord({ targetPublicJwk: jwk, resultRef: 'already-done' }), jwk)).toBeNull();
  });

  test('for resources without a verified requester entry, falls back strictly to binding.sessionDid', () => {
    const pinnedJwk = makePublicJwk();
    const rotatedJwk = makePublicJwk();
    const binding = makeBinding({
      store: 'google',
      resource: 'https://mcp.tinycloud.xyz/gemini/mcp',
      sessionDid: reviewerSessionDid(pinnedJwk)!,
    });
    expect(reviewerApprovedRequestTarget(binding, makeRecord({ targetPublicJwk: pinnedJwk }), pinnedJwk)).toEqual({
      sessionDid: binding.sessionDid!,
      hasRenewal: false,
    });
    expect(reviewerApprovedRequestTarget(binding, makeRecord({ targetPublicJwk: rotatedJwk }), rotatedJwk)).toBeNull();
  });
});

let routeBinding: { store: string; userId: string; clientId: string; resource: string; installEpoch: number } = {
  store: 'openai', userId: 'reviewer', clientId: 'review-client', resource: 'https://mcp.tinycloud.xyz/chatgpt/mcp', installEpoch: 1,
};
await mockModules({
  '../services/reviewer-accounts': () => ({
    reviewerForUser: async () => routeBinding,
    reviewerActive: () => true,
    captureReviewer: () => {},
  }),
});
const { createReviewerRouteGuard } = await import('../middleware/reviewer?signed-approval-test' as string);

describe('reviewer route guard approval-request endpoints', () => {
  function buildApp() {
    const now = Date.now();
    const database = {
      session: {
        findUnique: async () => ({
          id: 'session', userId: routeBinding.userId, reviewerEpoch: 1,
          createdAt: new Date(now - 60_000), expiresAt: new Date(now + 3540_000),
        }),
      },
    } as unknown as PrismaClient;
    const app = new Hono();
    app.use('/api/*', createReviewerRouteGuard(database, async () => [{ userId: routeBinding.userId, sessionId: 'session' }]));
    app.post('/api/approval-requests/:id/deny', (c) => c.json({ ok: true }));
    app.post('/api/approval-requests/:id/load', (c) => c.json({ ok: true }));
    app.post('/api/approval-requests/:id/renewal-signature', (c) => c.json({ ok: true }));
    return app;
  }

  test('allows POST /load and /deny for openai reviewer but refuses renewal-signature and apple reviewer', async () => {
    const app = buildApp();
    routeBinding = { store: 'openai', userId: 'reviewer', clientId: 'review-client', resource: 'https://mcp.tinycloud.xyz/chatgpt/mcp', installEpoch: 1 };
    expect((await app.request('/api/approval-requests/cna2lb4maoq3kem7ww7mbdenj7/deny', { method: 'POST' })).status).toBe(200);
    expect((await app.request('/api/approval-requests/cna2lb4maoq3kem7ww7mbdenj7/load', { method: 'POST' })).status).toBe(200);
    expect((await app.request('/api/approval-requests/cna2lb4maoq3kem7ww7mbdenj7/renewal-signature', { method: 'POST' })).status).toBe(403);
    expect((await app.request('/api/approval-requests/bad-id/deny', { method: 'POST' })).status).toBe(403);

    routeBinding = { store: 'apple', userId: 'reviewer', clientId: 'review-client', resource: 'https://mcp.tinycloud.xyz/chatgpt/mcp', installEpoch: 1 };
    expect((await app.request('/api/approval-requests/cna2lb4maoq3kem7ww7mbdenj7/deny', { method: 'POST' })).status).toBe(403);
  });
});
