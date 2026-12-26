import { describe, expect, test } from 'bun:test';
import { createHmac, generateKeyPairSync, randomUUID } from 'node:crypto';
import { Hono } from 'hono';
import { exportJWK, generateKeyPair, SignJWT, type JSONWebKeySet } from 'jose';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { encodeBase58btc } from '@openkey/capability-review';
function signOAuthQueryParams(raw: URLSearchParams, secret: string, expSeconds: number): string {
  const params = new URLSearchParams(raw);
  params.set('exp', String(expSeconds));
  const names = [...new Set([...params.keys(), 'ba_param'])].sort();
  for (const name of names) params.append('ba_param', name);
  const canonical = new URLSearchParams();
  for (const [k, v] of [...params.entries()].sort(([ka, va], [kb, vb]) => ka < kb ? -1 : ka > kb ? 1 : va < vb ? -1 : va > vb ? 1 : 0)) {
    canonical.append(k, v);
  }
  const sig = createHmac('sha256', secret).update(canonical.toString()).digest('base64url');
  canonical.set('sig', sig);
  return canonical.toString();
}
import { createMcpOAuthDelegationRouter } from '../routes/mcp-oauth-delegation';
import { createResourceMcpGrantRouter } from '../routes/oauth-resource-mcp-grant';
import {
  describeMcpOAuthPermissions,
  fetchMcpTenantSessionKey,
  isAllowedMcpOAuthPermission,
  MCP_OAUTH_SESSION_KEY_JWT_TYP,
  validateMcpSessionKeyResponse,
  verifySignedMcpOAuthQuery,
} from '../services/mcp-oauth-delegation';
import { hashClientSecret, resourceServerMetadata } from '../services/resource-server';
import type { SessionContext } from '../middleware/session';

const ISSUER = 'https://api.openkey.test/api/auth';
const RESOURCE = 'https://mcp.tinycloud.xyz/chatgpt/mcp';
const OTHER_RESOURCE = 'https://mcp.tinycloud.xyz/mcp';
const AUTH_SECRET = 'test-auth-secret-mcp-single-approval-0123456789abcdef';
const NODE_HOST = 'https://node.tinycloud.xyz';

function makeEd25519Identity() {
  const { publicKey } = generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string };
  const raw = Buffer.from(jwk.x, 'base64url');
  const multicodec = Uint8Array.from([0xed, 0x01, ...raw]);
  const did = `did:key:z${encodeBase58btc(multicodec)}`;
  return { did, jwk: { kty: 'OKP' as const, crv: 'Ed25519' as const, x: jwk.x } };
}

const BOOTSTRAP_AND_CATALOG = [
  { service: 'tinycloud.kv', space: 'account', path: 'spaces/', actions: ['tinycloud.kv/get', 'tinycloud.kv/list'] },
  { service: 'tinycloud.kv', space: 'account', path: 'applications/', actions: ['tinycloud.kv/get', 'tinycloud.kv/list'] },
  { service: 'tinycloud.kv', space: 'applications', path: 'xyz.tinycloud.tinyapps.catalog/', actions: ['tinycloud.kv/get', 'tinycloud.kv/list'] },
] as const;

describe('mcp-oauth-delegation policy and validation', () => {
  test('accepts only the closed bootstrap + personal-records catalog allow-list', () => {
    for (const entry of BOOTSTRAP_AND_CATALOG) {
      expect(isAllowedMcpOAuthPermission(entry)).toBe(true);
    }
    expect(isAllowedMcpOAuthPermission({
      service: 'tinycloud.kv', space: 'secrets', path: 'software-factory/', actions: ['tinycloud.kv/get'],
    })).toBe(false);
    expect(isAllowedMcpOAuthPermission({
      service: 'tinycloud.kv', space: 'account', path: 'spaces/', actions: ['tinycloud.kv/put'],
    })).toBe(false);
    expect(isAllowedMcpOAuthPermission({
      service: 'tinycloud.sql', space: 'applications', path: 'xyz.tinycloud.tinychat/connectors', actions: ['tinycloud.sql/read'],
    })).toBe(false);
    expect(isAllowedMcpOAuthPermission({
      service: 'tinycloud.kv', space: 'applications', path: 'xyz.tinycloud.tinyapps.todos/', actions: ['tinycloud.kv/get'],
    })).toBe(false);
  });

  test('validates session-key response strictly and rejects private keys, mismatched DIDs, or bad hosts', () => {
    const id = makeEd25519Identity();
    const other = makeEd25519Identity();

    const valid = validateMcpSessionKeyResponse({
      sessionDid: id.did,
      sessionJwk: id.jwk,
      nodeHost: NODE_HOST,
      permissions: BOOTSTRAP_AND_CATALOG,
      grantLifetimeSeconds: 30 * 86_400,
      leaseLifetimeSeconds: 90 * 86_400,
    });
    expect(valid).not.toBeNull();
    expect(valid!.sessionDid).toBe(id.did);
    expect(valid!.grantLifetimeSeconds).toBe(30 * 86_400);
    expect(valid!.leaseLifetimeSeconds).toBe(90 * 86_400);
    expect(describeMcpOAuthPermissions(valid!.permissions)).toEqual([
      'See which TinyCloud spaces and apps you have',
      'See the list of your personal record apps',
    ]);

    // Rejects private key material ('d')
    expect(validateMcpSessionKeyResponse({
      sessionDid: id.did,
      sessionJwk: { ...id.jwk, d: 'secret-private-key' },
      nodeHost: NODE_HOST,
      permissions: BOOTSTRAP_AND_CATALOG,
      grantLifetimeSeconds: 30 * 86_400,
    })).toBeNull();

    // Rejects mismatched sessionDid vs sessionJwk
    expect(validateMcpSessionKeyResponse({
      sessionDid: other.did,
      sessionJwk: id.jwk,
      nodeHost: NODE_HOST,
      permissions: BOOTSTRAP_AND_CATALOG,
      grantLifetimeSeconds: 30 * 86_400,
    })).toBeNull();

    // Rejects untrusted node host
    expect(validateMcpSessionKeyResponse({
      sessionDid: id.did,
      sessionJwk: id.jwk,
      nodeHost: 'https://evil.example',
      permissions: BOOTSTRAP_AND_CATALOG,
      grantLifetimeSeconds: 30 * 86_400,
    })).toBeNull();

    // Rejects missing bootstrap permissions
    expect(validateMcpSessionKeyResponse({
      sessionDid: id.did,
      sessionJwk: id.jwk,
      nodeHost: NODE_HOST,
      permissions: [BOOTSTRAP_AND_CATALOG[2]],
      grantLifetimeSeconds: 30 * 86_400,
    })).toBeNull();
  });

  test('fetchMcpTenantSessionKey signs 60s JWT with exact typ and falls back cleanly on 404', async () => {
    const id = makeEd25519Identity();
    let capturedAuth = '';
    let capturedUrl = '';
    const res = await fetchMcpTenantSessionKey({
      resource: RESOURCE,
      userId: 'user-1',
      issuer: ISSUER,
      signJwt: async (payload) => {
        expect(payload.typ).toBe(MCP_OAUTH_SESSION_KEY_JWT_TYP);
        expect(payload.aud).toBe(RESOURCE);
        expect(payload.sub).toBe('user-1');
        expect(payload.iss).toBe(ISSUER);
        return 'signed-jwt-token';
      },
      fetchImpl: (async (url: string | URL | Request, init?: RequestInit) => {
        capturedUrl = String(url);
        capturedAuth = new Headers(init?.headers).get('authorization') ?? '';
        return Response.json({
          sessionDid: id.did,
          sessionJwk: id.jwk,
          nodeHost: NODE_HOST,
          permissions: BOOTSTRAP_AND_CATALOG,
          grantLifetimeSeconds: 30 * 86_400,
        });
      }) as typeof fetch,
    });
    expect(capturedUrl).toBe('https://mcp.tinycloud.xyz/chatgpt/oauth/session-key');
    expect(capturedAuth).toBe('Bearer signed-jwt-token');
    expect(res.supported).toBe(true);

    const fallback = await fetchMcpTenantSessionKey({
      resource: RESOURCE,
      userId: 'user-1',
      issuer: ISSUER,
      signJwt: async () => 'signed-jwt-token',
      fetchImpl: (async () => new Response('Not Found', { status: 404 })) as unknown as typeof fetch,
    });
    expect(fallback).toEqual({ supported: false, reason: 'unsupported' });
  });
});

describe('single-approval end-to-end: prepare -> approve -> /api/oauth/resource/mcp-grant', () => {
  test('signs a verifiable bootstrap delegation during OAuth consent and serves it to the registered MCP resource server', async () => {
    const tenantId = makeEd25519Identity();
    const ownerPrivateKey = generatePrivateKey();
    const ownerAccount = privateKeyToAccount(ownerPrivateKey);
    const { privateKey: jwksPrivate, publicKey: jwksPublic } = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
    const publicJwk = { ...(await exportJWK(jwksPublic)), kid: 'k1', alg: 'EdDSA', use: 'sig' };
    const jwks: JSONWebKeySet = { keys: [publicJwk] };

    const rsClientId = 'mcp-resource-server';
    const rsClientSecret = 'super-secret-resource-server-credential';
    const appClientId = 'chatgpt-dynamic-client';
    const userId = 'user-single-approval-1';
    const sessionId = 'sess-single-approval-1';
    const nowMs = Date.now();

    const grants = new Map<string, any>();
    const fakePrisma: any = {
      user: {
        findUnique: async ({ where }: any) => where.id === userId
          ? { id: userId, termsAcceptedVersion: '2026-11', lockedAt: null, reviewerHold: false }
          : null,
      },
      termsAcceptance: {
        findFirst: async () => ({ id: 'ta-1', version: '2026-11' }),
      },
      reviewerAccount: {
        findUnique: async () => null,
      },
      passkey: {
        count: async () => 0,
        findMany: async () => [],
      },
      ethereumKey: {
        findFirst: async () => ({
          id: 'key-1',
          userId,
          address: ownerAccount.address,
          sealedBlob: 'sealed-test-blob',
          sealingContext: null,
        }),
      },
      oauthClient: {
        findMany: async () => [{
          metadata: resourceServerMetadata([RESOURCE, OTHER_RESOURCE]),
        }],
        findUnique: async ({ where }: any) => {
          if (where.clientId === rsClientId) {
            return {
              clientId: rsClientId,
              clientSecret: hashClientSecret(rsClientSecret),
              disabled: false,
              public: false,
              metadata: resourceServerMetadata([RESOURCE, OTHER_RESOURCE]),
            };
          }
          if (where.clientId === appClientId) {
            return { clientId: appClientId, disabled: false };
          }
          return null;
        },
      },
      oauthConsent: {
        findUnique: async () => ({
          scopes: ['openid', 'email', 'offline_access', 'tinycloud:mcp'],
          createdAt: new Date(nowMs - 5_000),
          reviewerEpoch: null,
        }),
      },
      session: {
        findFirst: async ({ where }: any) => where.id === sessionId
          ? { id: sessionId, createdAt: new Date(nowMs - 10_000), reviewerEpoch: null, user: { reviewerBinding: null } }
          : null,
      },
      mcpConnection: {
        findFirst: async () => null,
      },
      revokedAccessToken: {
        findUnique: async () => null,
      },
      mcpOAuthGrant: {
        deleteMany: async () => ({ count: 0 }),
        upsert: async ({ where, create, update }: any) => {
          const k = `${where.userId_clientId_resource.userId}|${where.userId_clientId_resource.clientId}|${where.userId_clientId_resource.resource}`;
          const existing = grants.get(k);
          const row = existing ? { ...existing, ...update } : { id: randomUUID(), createdAt: new Date(nowMs), ...create };
          grants.set(k, row);
          return row;
        },
        findFirst: async ({ where }: any) => {
          for (const row of grants.values()) {
            if (
              row.userId === where.userId
              && row.sessionId === where.sessionId
              && row.clientId === where.clientId
              && where.resource.in.includes(row.resource)
              && row.sessionDid === where.sessionDid
              && row.expiresAt > where.expiresAt.gt
            ) {
              return row;
            }
          }
          return null;
        },
      },
    };

    const rawParams = new URLSearchParams({
      client_id: appClientId,
      redirect_uri: 'https://chatgpt.com/connector_platform_oauth_redirect',
      response_type: 'code',
      scope: 'openid email offline_access tinycloud:mcp',
      resource: RESOURCE,
      state: 'state-123',
      code_challenge: 'challenge-abc',
      code_challenge_method: 'S256',
    });
    const signedQuery = signOAuthQueryParams(rawParams, AUTH_SECRET, Math.floor(nowMs / 1000) + 300);
    expect(await verifySignedMcpOAuthQuery(signedQuery, AUTH_SECRET, nowMs)).not.toBeNull();

    // Tampered resource must fail verification
    const tampered = signedQuery.replace(encodeURIComponent(RESOURCE), encodeURIComponent('https://evil.example/mcp'));
    expect(await verifySignedMcpOAuthQuery(tampered, AUTH_SECRET, nowMs)).toBeNull();

    let activatedCount = 0;
    const delegationRouter = createMcpOAuthDelegationRouter({
      prisma: fakePrisma,
      issuer: ISSUER,
      authSecret: AUTH_SECRET,
      validAudiences: [RESOURCE, OTHER_RESOURCE],
      signJwt: async (payload) => new SignJWT(payload).setProtectedHeader({ alg: 'EdDSA', kid: 'k1' }).sign(jwksPrivate),
      fetchImpl: (async () => Response.json({
        sessionDid: tenantId.did,
        sessionJwk: tenantId.jwk,
        nodeHost: NODE_HOST,
        permissions: BOOTSTRAP_AND_CATALOG,
        grantLifetimeSeconds: 30 * 86_400,
      })) as unknown as typeof fetch,
      signSiwe: async (_key, message) => ownerAccount.signMessage({ message }),
      activateSession: async () => { activatedCount += 1; return { success: true }; },
      accountSetup: async () => 'complete',
      now: () => nowMs,
    });

    const app = new Hono<SessionContext>();
    app.use('/api/oauth/mcp-delegation/*', async (c, next) => {
      c.set('user', { id: userId, email: 'owner@example.test', name: 'Owner' } as any);
      c.set('session', { id: sessionId, userId } as any);
      await next();
    });
    app.route('/api/oauth/mcp-delegation', delegationRouter);
    app.route('/api/oauth/resource/mcp-grant', createResourceMcpGrantRouter({
      prisma: fakePrisma,
      issuer: ISSUER,
      validAudiences: [RESOURCE, OTHER_RESOURCE],
      getJwks: async () => jwks,
      now: () => nowMs,
    }));

    const browserHeaders = {
      'content-type': 'application/json',
      origin: 'http://localhost:5173',
    };

    // Foreign origin is rejected
    const foreignRes = await app.request('/api/oauth/mcp-delegation/prepare', {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://evil.example' },
      body: JSON.stringify({ oauth_query: signedQuery }),
    });
    expect(foreignRes.status).toBe(403);

    // 1. Prepare
    const prepRes = await app.request('/api/oauth/mcp-delegation/prepare', {
      method: 'POST',
      headers: browserHeaders,
      body: JSON.stringify({ oauth_query: signedQuery }),
    });
    expect(prepRes.status).toBe(200);
    const prep = await prepRes.json() as any;
    expect(prep.supported).toBe(true);
    expect(prep.sessionDid).toBe(tenantId.did);
    expect(prep.permissionLines).toEqual([
      'See which TinyCloud spaces and apps you have',
      'See the list of your personal record apps',
    ]);
    expect(typeof prep.contextToken).toBe('string');

    // 2. Approve
    const approveRes = await app.request('/api/oauth/mcp-delegation/approve', {
      method: 'POST',
      headers: browserHeaders,
      body: JSON.stringify({ contextToken: prep.contextToken, renew: false }),
    });
    expect(approveRes.status).toBe(200);
    const approved = await approveRes.json() as any;
    expect(approved.ok).toBe(true);
    expect(activatedCount).toBe(1);

    // Replay of the same contextToken is refused
    const replayRes = await app.request('/api/oauth/mcp-delegation/approve', {
      method: 'POST',
      headers: browserHeaders,
      body: JSON.stringify({ contextToken: prep.contextToken, renew: false }),
    });
    expect(replayRes.status).toBe(409);

    // 3. Resource server pulls the grant with an active access token
    const iat = Math.floor(nowMs / 1000);
    const accessToken = await new SignJWT({
      sub: userId,
      azp: appClientId,
      sid: sessionId,
      scope: 'openid email offline_access tinycloud:mcp',
    })
      .setProtectedHeader({ alg: 'EdDSA', kid: 'k1' })
      .setIssuer(ISSUER)
      .setAudience(RESOURCE)
      .setIssuedAt(iat)
      .setExpirationTime(iat + 3600)
      .sign(jwksPrivate);

    const basicHeader = `Basic ${Buffer.from(`${rsClientId}:${rsClientSecret}`).toString('base64')}`;

    const pullRes = await app.request('/api/oauth/resource/mcp-grant', {
      method: 'POST',
      headers: {
        authorization: basicHeader,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ token: accessToken, session_did: tenantId.did }),
    });
    expect(pullRes.status).toBe(200);
    expect(pullRes.headers.get('cache-control')).toBe('no-store');
    const pulled = await pullRes.json() as any;
    expect(pulled.granted).toBe(true);
    expect(pulled.ownerDid).toBe(`did:pkh:eip155:1:${ownerAccount.address}`);
    expect(typeof pulled.delegation.delegationHeader.Authorization).toBe('string');
    expect(typeof pulled.delegation.delegationCid).toBe('string');
    expect(typeof pulled.delegation.siwe).toBe('string');
    expect(typeof pulled.delegation.signature).toBe('string');

    // Wrong session_did gets { granted: false }
    const wrongDidRes = await app.request('/api/oauth/resource/mcp-grant', {
      method: 'POST',
      headers: { authorization: basicHeader, 'content-type': 'application/json' },
      body: JSON.stringify({ token: accessToken, session_did: makeEd25519Identity().did }),
    });
    expect(await wrongDidRes.json()).toEqual({ granted: false });

    // Unauthenticated resource server gets 401
    const unauthRes = await app.request('/api/oauth/resource/mcp-grant', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: accessToken, session_did: tenantId.did }),
    });
    expect(unauthRes.status).toBe(401);
  });
});
