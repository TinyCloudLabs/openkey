// POST /api/delegate (the approval route) and POST /api/delegate/complete start their read-only checks together
// (device window, approval request, biometric guards and, on approval, the space-host rule) and judge the outcomes in
// the route's original order. When several checks refuse at once, the reply is the first refusal in that order; a
// later check that throws never replaces an earlier refusal and never becomes an unhandled rejection. Every refusal
// leaves the single-use context usable and signs nothing. Real delegate route, real WASM, a loopback node; the
// database, the TEE, the session and the four checks are stand-ins.

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, mock, test } from 'bun:test';
import { createMiddleware } from 'hono/factory';
import { privateKeyToAccount } from 'viem/accounts';
import type { delegateRouter, setDelegateSignerAuthMiddlewareForTests } from '../routes/delegate';
import type { _resetAuthorizationContextStoreForTests } from '../services/authorization-signing';
import { startFakeTinyCloudNode, type FakeTinyCloudNode } from './fake-tinycloud-node';
import { mockModules, replaceModules } from './mock-module';

const privateKey = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const account = privateKeyToAccount(privateKey);
const owner = { id: 'user_check_order', email: 'owner@example.test' };
const jwk = { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };
const keyRecord = {
  id: 'key_check_order', userId: owner.id, address: account.address, keyType: 'MANAGED' as const,
  archivedAt: null, sealedBlob: 'sealed-blob', sealingContext: null,
};

type Check = 'device' | 'approval' | 'biometric' | 'spaceHost';
type Outcome = 'refuse' | 'throw';
/** What each stand-in check does on its next call; a check with no entry passes (or runs the real check). */
let failing: Partial<Record<Check, Outcome>> = {};
/** How many times each stand-in check ran while `failing` was set. */
let started: Record<Check, number> = { device: 0, approval: 0, biometric: 0, spaceHost: 0 };
let signed: string[] = [];
let saved = 0;

const REFUSAL: Record<Check, { status: number; code: string }> = {
  device: { status: 400, code: 'test_device_window_refused' },
  approval: { status: 409, code: 'test_approval_refused' },
  biometric: { status: 403, code: 'biometric_explicit_consent_required' },
  spaceHost: { status: 403, code: 'host_signing_first_party_only' },
};

function outcomeOf(check: Check): Outcome | undefined {
  const outcome = failing[check];
  if (outcome) started[check] += 1;
  if (outcome === 'throw') throw new Error(`${check} check is unavailable`);
  return outcome;
}

const prisma = {
  ethereumKey: {
    findFirst: mock(async () => keyRecord),
    findMany: mock(async () => [keyRecord]),
    findUnique: mock(async () => keyRecord),
  },
  user: { findUnique: mock(async () => ({ autoSignEnabled: true })) },
  tinyCloudBootstrapState: { findUnique: mock(async () => null) },
};

replaceModules({
  '../middleware/session': () => ({
    requireSession: createMiddleware(async (c, next) => {
      c.set('user', owner);
      c.set('session', { id: 'session_check_order', userId: owner.id, expiresAt: new Date(Date.now() + 60_000) });
      await next();
    }),
  }),
});
await mockModules({
  '@openkey/db': () => ({ createPrismaClient: () => prisma }),
  '@openkey/tee': () => ({
    createTeeClient: () => ({ deriveKey: mock(async () => new Uint8Array(32)), getQuote: mock(async () => 'quote'), isInTee: () => false }),
    unseal: mock(async () => privateKey),
    createWalletFromPrivateKey: (key: string) => {
      const wallet = privateKeyToAccount(key as `0x${string}`);
      return { address: wallet.address, signMessage: async (input: { message: string }) => { signed.push(input.message); return wallet.signMessage(input); } };
    },
    generatePrivateKey: () => privateKey,
    getAddressFromPrivateKey: () => account.address,
  }),
});
// Loaded after the database and TEE stand-ins: the route's onError matches this class.
const { ApprovalResultError } = await import('../services/approval-results');
await mockModules({
  '../routes/device-delegation-window': (actual) => ({
    deviceDelegationWindowError: async (...args: unknown[]) => {
      if (outcomeOf('device') === 'refuse') {
        return { body: { error: 'device window refused', code: REFUSAL.device.code }, status: REFUSAL.device.status };
      }
      return actual.deviceDelegationWindowError(...args);
    },
  }),
  '../routes/approval-requests': () => ({
    admitApprovalDelegation: async () => {},
    checkApprovalDelegation: async () => {
      if (outcomeOf('approval') === 'refuse') {
        throw new ApprovalResultError(REFUSAL.approval.code, 'approval request refused', 409);
      }
    },
    bindApprovalRenewal: async () => undefined,
    confirmBoundRenewal: () => {},
    releaseApprovalDelegation: async () => {},
    saveApprovalDelegation: async (_body: unknown, _userId: string, delegation: Record<string, unknown>) => { saved += 1; return delegation; },
  }),
  '../services/biometric-guards': (actual) => ({
    enforceBiometricGuards: async (...args: unknown[]) => {
      if (outcomeOf('biometric') === 'refuse') return { code: REFUSAL.biometric.code, message: 'biometric guard refused' };
      return actual.enforceBiometricGuards(...args);
    },
  }),
  '../services/space-host-signing': (actual) => ({
    refusesThirdPartySpaceHost: async (...args: unknown[]) => {
      if (outcomeOf('spaceHost') === 'refuse') return true;
      return actual.refusesThirdPartySpaceHost(...args);
    },
  }),
});

let router: typeof delegateRouter;
let resetContexts: typeof _resetAuthorizationContextStoreForTests;
let node: FakeTinyCloudNode;
const ENV = ['TINYCLOUD_BOOTSTRAP_HOST', 'TINYCLOUD_BOOTSTRAP_ON_SIGN'] as const;
const savedEnv = Object.fromEntries(ENV.map((name) => [name, process.env[name]]));
const unhandled: unknown[] = [];
const onUnhandled = (reason: unknown) => { unhandled.push(reason); };

beforeAll(async () => {
  let setSignerAuth: typeof setDelegateSignerAuthMiddlewareForTests;
  ({ delegateRouter: router, setDelegateSignerAuthMiddlewareForTests: setSignerAuth } = await import('../routes/delegate?approve-check-order' as string));
  ({ _resetAuthorizationContextStoreForTests: resetContexts } = await import('../services/authorization-signing?approve-check-order' as string));
  setSignerAuth(createMiddleware(async (c, next) => {
    c.set('user', owner);
    c.set('delegateSignerPrincipal', { kind: 'session', userId: owner.id });
    c.set('delegateSignerOauthContext', null);
    c.set('delegateSignerAuthFailure', null);
    await next();
  }));
  process.on('unhandledRejection', onUnhandled);
});
beforeEach(() => {
  node = startFakeTinyCloudNode();
  process.env.TINYCLOUD_BOOTSTRAP_HOST = node.url;
  process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN = 'off';
  failing = {};
  started = { device: 0, approval: 0, biometric: 0, spaceHost: 0 };
  signed = [];
  saved = 0;
  unhandled.length = 0;
  resetContexts?.();
});
afterEach(() => node?.stop());
afterAll(() => {
  process.off('unhandledRejection', onUnhandled);
  for (const name of ENV) {
    if (savedEnv[name] === undefined) delete process.env[name];
    else process.env[name] = savedEnv[name];
  }
});

type Reply = { status: number; body: { code?: string; delegationHeader?: { Authorization?: string } } & Record<string, unknown> };
async function post(path: string, body: Record<string, unknown>): Promise<Reply> {
  const response = await router.request(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return { status: response.status, body: (await response.json()) as Reply['body'] };
}

/** A rejection nobody handled surfaces after the reply: give it a few turns of the event loop. */
async function expectNoUnhandledRejection() {
  await new Promise((resolve) => setTimeout(resolve, 20));
  expect(unhandled).toEqual([]);
}

/** A refusal that signed nothing, saved nothing and activated nothing on the node. */
function expectRefusedBy(reply: Reply, check: Check) {
  expect({ status: reply.status, code: reply.body.code }).toEqual(REFUSAL[check]);
  expect(reply.body.delegationHeader).toBeUndefined();
  expect(signed).toEqual([]);
  expect(saved).toBe(0);
  expect(node.sessionPosts).toEqual([]);
  expect(node.hostPosts).toEqual([]);
}

/** The context survived every refusal: once nothing fails, the same request is approved and signed exactly once. */
async function expectContextStillUsable(send: () => Promise<Reply>, signatures: number) {
  failing = {};
  const approved = await send();
  expect(approved.status).toBe(200);
  expect(approved.body.delegationHeader?.Authorization).toBeTruthy();
  expect(signed.length).toBe(signatures);
  const replay = await send();
  expect(replay.status).toBe(400);
  expect(replay.body.delegationHeader).toBeUndefined();
}

/** Each step removes the first remaining refusal; the reply is always the next refusal in the original order. */
async function expectFirstRefusalWins(order: Check[], send: () => Promise<Reply>) {
  for (let first = 0; first < order.length; first += 1) {
    const remaining = order.slice(first);
    failing = Object.fromEntries(remaining.map((check) => [check, 'refuse' as const]));
    expectRefusedBy(await send(), remaining[0]!);
  }
}

describe('POST / (approve)', () => {
  const ORDER: Check[] = ['device', 'approval', 'biometric', 'spaceHost'];
  // A permission that hosts a space, so the space-host rule is consulted; a paste link is OpenKey's own page.
  const permissions = [{ service: 'tinycloud.space', space: 'default', path: '', actions: ['tinycloud.space/host'] }];

  async function prepareApproval(): Promise<() => Promise<Reply>> {
    const prepared = await post('/prepare', { keyId: keyRecord.id, jwk, host: node.url, prefix: 'default', permissions, linkDelivery: 'paste' });
    expect(prepared.status).toBe(200);
    const prep = prepared.body as { prepared: unknown; authorizationContext: { token: string }; selectedActionKeys: string[] };
    const body = {
      keyId: keyRecord.id, jwk, host: node.url, permissions, prepared: prep.prepared, linkDelivery: 'paste',
      authorizationContextToken: prep.authorizationContext.token, selectedActionIds: prep.selectedActionKeys, protocolVersion: 1,
    };
    return () => post('/', body);
  }

  test('with every check refusing, the device window wins; removing each refusal in turn reveals the next in order', async () => {
    const send = await prepareApproval();
    await expectFirstRefusalWins(ORDER, send);
    await expectContextStillUsable(send, 1);
  });

  for (const [refuses, throwing] of [
    ['device', ['approval', 'biometric', 'spaceHost']],
    ['approval', ['biometric', 'spaceHost']],
    ['biometric', ['spaceHost']],
  ] as Array<[Check, Check[]]>) {
    test(`a refusing ${refuses} check wins over later checks that throw (${throwing.join(', ')})`, async () => {
      const send = await prepareApproval();
      failing = { [refuses]: 'refuse', ...Object.fromEntries(throwing.map((check) => [check, 'throw' as const])) };
      expectRefusedBy(await send(), refuses);
      // The throwing checks did run alongside: their failures were held, not raised.
      for (const check of throwing) expect(started[check]).toBe(1);
      await expectNoUnhandledRejection();
      await expectContextStillUsable(send, 1);
    });
  }
});

describe('POST /complete', () => {
  const ORDER: Check[] = ['device', 'approval', 'biometric'];
  const permissions = [{ service: 'tinycloud.kv', space: 'default', path: '', actions: ['tinycloud.kv/get', 'tinycloud.kv/put'] }];

  async function prepareCompletion(): Promise<() => Promise<Reply>> {
    const prepared = await post('/prepare', { keyId: keyRecord.id, jwk, host: node.url, prefix: 'default', permissions, linkDelivery: 'paste' });
    expect(prepared.status).toBe(200);
    const prep = prepared.body as { prepared: { siwe: string }; authorizationContext: { token: string }; selectedActionKeys: string[] };
    // The wallet signs the prepared SIWE itself: the server signs nothing on this route.
    const body = {
      prepared: prep.prepared, signature: await account.signMessage({ message: prep.prepared.siwe }), host: node.url, jwk, permissions,
      edited: false, protocolVersion: 1, authorizationContextToken: prep.authorizationContext.token, selectedActionIds: prep.selectedActionKeys,
    };
    return () => post('/complete', body);
  }

  test('with every check refusing, the device window wins; removing each refusal in turn reveals the next in order', async () => {
    const send = await prepareCompletion();
    await expectFirstRefusalWins(ORDER, send);
    await expectContextStillUsable(send, 0);
  });

  for (const [refuses, throwing] of [
    ['device', ['approval', 'biometric']],
    ['approval', ['biometric']],
  ] as Array<[Check, Check[]]>) {
    test(`a refusing ${refuses} check wins over later checks that throw (${throwing.join(', ')})`, async () => {
      const send = await prepareCompletion();
      failing = { [refuses]: 'refuse', ...Object.fromEntries(throwing.map((check) => [check, 'throw' as const])) };
      expectRefusedBy(await send(), refuses);
      for (const check of throwing) expect(started[check]).toBe(1);
      await expectNoUnhandledRejection();
      await expectContextStillUsable(send, 0);
    });
  }
});
