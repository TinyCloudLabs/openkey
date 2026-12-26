// The requests an email verification sends to OpenCredentials, as the real client writes them: the presentCredential
// routes run with the live email functions, over a stand-in for the witness's network.
import './tc1777-test-env';
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { Hono } from 'hono';
import { createMiddleware } from 'hono/factory';
import { mockModules, replaceModules } from './mock-module';
import { EMAIL_DOMAIN_REQUIREMENT, EXACT_EMAIL_REQUIREMENT, harness } from './present-credential-fixtures';

const contextTokens: unknown[] = [];
replaceModules({
  '../auth': () => ({
    auth: {
      api: {
        signJWT: async (input: unknown) => {
          contextTokens.push(input);
          return { token: 'context-token' };
        },
      },
    },
  }),
  '../middleware/session': () => ({
    requireSession: createMiddleware(async (c, next) => {
      c.set('user', { id: 'user-1', email: 'owner@example.test' });
      c.set('session', { id: 'session-1', userId: 'user-1', expiresAt: new Date(Date.now() + 3_600_000) });
      await next();
    }),
  }),
});
await mockModules({
  '@openkey/db': () => ({ createPrismaClient: () => ({}) }),
  '@openkey/tee': () => ({ createTeeClient: () => ({}) }),
});

const { createPresentCredentialRouter, livePresentCredentialDeps } = await import('../routes/present-credential?acquisition-request' as string) as typeof import('../routes/present-credential');
const { createPresentCredentialService, pinnedWitnessFetch } = await import('../services/present-credential');

const OPENKEY = 'https://openkey.test';
const WITNESS = 'https://witness.credentials.org';
const HELD_DESCRIPTOR_DIGEST = 'dc3_DuvzipXwYkTfjKqTaK1c3VS0YSPnaBsYSQriC0w';

/** The witness's published descriptor for held email credentials. The client pins its digest. */
const HELD_DESCRIPTOR = {
  type: 'tinycloud.credentials/descriptor/v1',
  protocol: 'tinycloud.credentials/acquisition/v1',
  contractVersion: 1,
  profile: 'tinycloud.email-held/v1',
  profileVersion: 1,
  subjectRelationship: 'account_is_subject',
  issuer: { did: 'did:web:issuer.credentials.org', kid: 'did:web:issuer.credentials.org#controller', origin: WITNESS },
  format: { id: 'vc+sd-jwt', vct: 'opencredentials.email/v1' },
  claims: ['email', 'emailDomain'].map((name) => ({ matching: 'normalized_exact', name, selectiveDisclosure: true })),
  inputs: [{
    id: 'email', label: 'Email address', autocomplete: 'off', prefill: 'privacy_hint_only',
    schema: { format: 'email', maxLength: 320, minLength: 3, type: 'string' },
  }],
  steps: ['collect_input', 'mailbox_otp', 'holder_signature'].map((type) => ({ type, version: 1 })),
  holderBinding: { alg: 'EIP191', domain: 'tinycloud.credentials/account-binding/v1', required: true, version: 1 },
  endpoints: {
    request: 'request', state: 'state', challenge: 'challenge', proof: 'proof', holderBinding: 'holder_binding',
    holderSignature: 'holder_signature', issue: 'issue', result: 'result',
  },
  lifecycle: { challengeConsumption: 'atomic_once', challengeTtlSeconds: 300, maxProofAttempts: 5, requestTtlSeconds: 600, retry: 'bounded' },
  interaction: { origin: 'https://credentials.org', pathTemplate: '/credentials/acquire/{requestId}' },
  presentation: {
    stateVersion: 'tinycloud.credentials/ux-states/v1',
    states: ['collecting', 'challenging', 'proving', 'signing', 'issuing', 'verifying', 'saving', 'success', 'recovery'],
  },
  display: {
    title: 'Email address', description: 'Prove control of your mailbox', consent: 'Prove control of your mailbox', securityTextLocked: true,
  },
  accessibility: { errorLiveRegion: 'assertive', progressLabel: 'Credential acquisition progress' },
  theme: { allowed: ['accentColor', 'fontFamily', 'borderRadius'], tokenVersion: 'tinycloud.credentials/tokens/v1' },
  revocation: { supported: false },
  status: { freshnessSeconds: 300, type: 'none' },
};

const CATALOG = {
  type: 'tinycloud.credentials/catalog/v1',
  protocol: 'tinycloud.credentials/acquisition/v1',
  catalogVersion: 1,
  profiles: [{
    descriptor: HELD_DESCRIPTOR, descriptorDigest: HELD_DESCRIPTOR_DIGEST, enabled: true,
    profile: HELD_DESCRIPTOR.profile, profileVersion: 1, readiness: 'ready', supported: true,
  }],
};

type WitnessCall = { method: string; path: string; headers: Record<string, string>; body: Record<string, unknown> | null };

/** The witness up to the emailed code: it opens requests, sends codes and turns every code down as a wrong one. */
function witnessStandIn() {
  const calls: WitnessCall[] = [];
  const challenged = new Set<string>();
  let opened = 0;
  const fetcher = pinnedWitnessFetch(async (input, init) => {
    const request = new Request(input, init);
    const path = new URL(request.url).pathname;
    const text = await request.text();
    calls.push({ method: request.method, path, headers: Object.fromEntries(request.headers), body: text ? JSON.parse(text) : null });
    if (path === '/.well-known/opencredentials') return Response.json(CATALOG);
    if (path === '/v1/acquisitions' && request.method === 'POST') {
      opened += 1;
      return Response.json({
        type: 'tinycloud.credentials/acquisition-request/v1', protocol: CATALOG.protocol, requestId: `request-000000000${opened}`,
        next: 'challenge', endpoint: 'challenge', expiresAt: new Date(Date.now() + 600_000).toISOString(),
      });
    }
    const requestId = path.split('/')[3]!;
    if (request.method === 'GET') {
      return Response.json({
        type: 'tinycloud.credentials/acquisition-state/v1', requestId, profile: HELD_DESCRIPTOR.profile, profileVersion: 1,
        ...(challenged.has(requestId) ? { state: 'proof_required', challengeNonce: 'nonce-0000000001' } : { state: 'challenge_required' }),
      });
    }
    if (path.endsWith('/challenge')) {
      challenged.add(requestId);
      return Response.json({
        type: 'tinycloud.credentials/challenge/v1', step: 'mailbox_otp', stepVersion: 1, challengeNonce: 'nonce-0000000001',
      });
    }
    return Response.json({
      type: 'tinycloud.credentials/error/v1', code: 'PROOF_REJECTED', recoverable: true, state: 'proof_required', correlationId: requestId,
    }, { status: 400 });
  });
  return { calls, fetcher, acquisitions: () => calls.filter((call) => call.method === 'POST' && call.path === '/v1/acquisitions') };
}

function app() {
  const h = harness();
  h.clock.now = new Date();
  const witness = witnessStandIn();
  const live = livePresentCredentialDeps();
  const router = createPresentCredentialRouter(createPresentCredentialService({
    ...live,
    ...h.deps,
    requestEmailCode: live.requestEmailCode,
    completeEmailCode: live.completeEmailCode,
    witnessFetch: witness.fetcher,
  }));
  const root = new Hono();
  root.route('/api/present-credential', router);
  const post = async (path: string, body: unknown, headers: Record<string, string> = {}) => {
    const response = await root.request(`/api/present-credential${path}`, {
      method: 'POST',
      headers: { origin: OPENKEY, 'content-type': 'application/json', ...headers },
      body: JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() as Record<string, unknown> };
  };
  return { h, witness, post };
}

/** The whole acquisition request: the client's own headers and body, for this account and email. */
function expectAcquisition(call: WitnessCall | undefined, holderDid: string, email: string) {
  expect(call?.headers).toEqual({ accept: 'application/json', 'content-type': 'application/json' });
  expect(call?.body).toEqual({
    protocol: CATALOG.protocol,
    profile: 'tinycloud.email-held/v1',
    profileVersion: 1,
    descriptorDigest: HELD_DESCRIPTOR_DIGEST,
    requirementDigest: expect.any(String),
    holderDid,
    inputs: { email },
    audience: 'tinycloud://credentials',
    openerOrigin: expect.any(String),
    completionOrigin: expect.any(String),
    completionContext: 'sdk-acquisition',
    completionVerifierChallenge: expect.any(String),
  });
}

const withContext = (calls: WitnessCall[]) => calls.filter((call) => 'x-openkey-request-context' in call.headers);

const savedEnv = { WEBAUTHN_ORIGIN: process.env.WEBAUTHN_ORIGIN, CORS_ORIGIN: process.env.CORS_ORIGIN };
beforeAll(() => {
  process.env.WEBAUTHN_ORIGIN = OPENKEY;
  process.env.CORS_ORIGIN = OPENKEY;
});
beforeEach(() => {
  contextTokens.length = 0;
});
afterAll(() => {
  for (const [name, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

describe('presentCredential email acquisition request', () => {
  for (const [kind, requirement] of [['emailDomain', EMAIL_DOMAIN_REQUIREMENT], ['exactEmail', EXACT_EMAIL_REQUIREMENT]] as const) {
    test(`${kind}: is sent for the account and email, without a request context`, async () => {
      const { h, witness, post } = app();
      const ready = await post('/prepare', { audience: 'shop.example.com', requirement });
      expect(ready.status).toBe(200);
      const started = await post('/acquire-start', { intentId: ready.body.intentId, email: ' Alex@Acme.com ' });
      expect(started).toMatchObject({ status: 200, body: { savePlan: 'registered' } });

      expect(witness.calls.map((call) => `${call.method} ${call.path}`)).toEqual([
        'GET /.well-known/opencredentials',
        'POST /v1/acquisitions',
        'GET /v1/acquisitions/request-0000000001/state',
        'POST /v1/acquisitions/request-0000000001/challenge',
      ]);
      expectAcquisition(witness.acquisitions()[0], h.owner.did, 'alex@acme.com');
      expect(withContext(witness.calls)).toEqual([]);
      expect(contextTokens).toEqual([]);
    });
  }

  test('is the same when the audience is the host in the Origin and Referer headers', async () => {
    const { h, witness, post } = app();
    const headers = { origin: OPENKEY, referer: `${OPENKEY}/` };
    const ready = await post('/prepare', { audience: 'openkey.test', requirement: EMAIL_DOMAIN_REQUIREMENT }, headers);
    expect((await post('/acquire-start', { intentId: ready.body.intentId, email: 'alex@acme.com' }, headers)).status).toBe(200);
    expect(witness.acquisitions()).toHaveLength(1);
    expectAcquisition(witness.acquisitions()[0], h.owner.did, 'alex@acme.com');
    expect(contextTokens).toEqual([]);
  });

  test('is not made for a request whose Origin is another site', async () => {
    const { witness, post } = app();
    const ready = await post('/prepare', { audience: 'shop.example.com', requirement: EMAIL_DOMAIN_REQUIREMENT });
    const headers = { origin: 'https://shop.example.com', referer: 'https://shop.example.com/' };
    const started = await post('/acquire-start', { intentId: ready.body.intentId, email: 'alex@acme.com' }, headers);
    expect(started.status).toBe(403);
    expect(witness.calls).toEqual([]);
    expect(contextTokens).toEqual([]);
  });

  test('is the same when a stored request sends another code', async () => {
    const { h, witness, post } = app();
    const ready = await post('/prepare', { audience: 'shop.example.com', requirement: EMAIL_DOMAIN_REQUIREMENT });
    const { intentId } = ready.body;
    expect((await post('/acquire-start', { intentId, email: 'alex@acme.com' })).status).toBe(200);
    expect(await post('/acquire-complete', { intentId, code: '11111111' })).toMatchObject({ status: 400, body: { code: 'code_rejected' } });
    expect((await post('/acquire-start', { intentId, email: 'sam@acme.com' })).status).toBe(200);

    expect(witness.acquisitions()).toHaveLength(2);
    expectAcquisition(witness.acquisitions()[0], h.owner.did, 'alex@acme.com');
    expectAcquisition(witness.acquisitions()[1], h.owner.did, 'sam@acme.com');
    expect(witness.calls.some((call) => call.path.endsWith('/proof'))).toBe(true);
    expect(withContext(witness.calls)).toEqual([]);
    expect(contextTokens).toEqual([]);
  });
});
