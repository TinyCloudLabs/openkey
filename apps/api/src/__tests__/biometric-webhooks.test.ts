// TC-4608: signed biometric webhooks: HMAC-SHA256 signing and constant-time verification, URL checks for
// private and loopback targets, and bounded retries against a real local HTTP receiver.
// Details: TC-4608
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { createHmac } from 'node:crypto';
import {
  deliverBiometricWebhook,
  delegationRevokedEvent,
  generateWebhookSecret,
  signBiometricWebhook,
  templatePurgedEvent,
  validateWebhookUrl,
  verifyBiometricWebhookSignature,
  WEBHOOK_ID_HEADER,
  WEBHOOK_SIGNATURE_HEADER,
  WEBHOOK_TIMESTAMP_HEADER,
} from '../services/biometric-webhooks';

const secret = generateWebhookSecret();

describe('signing and verification', () => {
  const event = delegationRevokedEvent({
    userId: 'user-1', delegationCid: 'bafy-delegation-1', requesterDid: 'did:key:z6MkRequester', purpose: 'voiceprint_app_match',
  });
  const body = JSON.stringify(event);

  test('the signature is v1=HMAC-SHA256(secret, `${timestamp}.${eventId}.${body}`) in hex', () => {
    const headers = signBiometricWebhook(secret, event.eventId, body, '1700000000');
    expect(headers[WEBHOOK_ID_HEADER]).toBe(event.eventId);
    expect(headers[WEBHOOK_TIMESTAMP_HEADER]).toBe('1700000000');
    const expected = createHmac('sha256', secret).update(`1700000000.${event.eventId}.${body}`).digest('hex');
    expect(headers[WEBHOOK_SIGNATURE_HEADER]).toBe(`v1=${expected}`);
    expect(verifyBiometricWebhookSignature(secret, headers, body, 1700000000)).toBe(true);
    expect(verifyBiometricWebhookSignature(secret, new Headers(headers), body, 1700000100)).toBe(true);
  });

  test('the payloads carry exactly the documented fields', () => {
    expect(Object.keys(event).sort()).toEqual(['delegationCid', 'event', 'eventId', 'occurredAt', 'purpose', 'requesterDid', 'userId']);
    expect(event.event).toBe('biometric.delegation.revoked');
    const purged = templatePurgedEvent({ userId: 'user-1', reason: 'owner_deleted_voiceprint', revokedDelegationCids: ['a', 'b'] });
    expect(Object.keys(purged).sort()).toEqual(['event', 'eventId', 'occurredAt', 'reason', 'revokedDelegationCids', 'userId']);
    expect(purged.event).toBe('biometric.template.purged');
    expect(purged.eventId).not.toBe(event.eventId);
  });

  test('a changed body, id, timestamp, secret or signature is refused', () => {
    const headers = signBiometricWebhook(secret, event.eventId, body, '1700000000');
    const now = 1700000000;
    expect(verifyBiometricWebhookSignature(secret, headers, `${body} `, now)).toBe(false);
    expect(verifyBiometricWebhookSignature('whsec_other', headers, body, now)).toBe(false);
    expect(verifyBiometricWebhookSignature(secret, { ...headers, [WEBHOOK_ID_HEADER]: 'another-id' }, body, now)).toBe(false);
    expect(verifyBiometricWebhookSignature(secret, { ...headers, [WEBHOOK_TIMESTAMP_HEADER]: '1700000001' }, body, now)).toBe(false);
    const signature = headers[WEBHOOK_SIGNATURE_HEADER]!;
    const flipped = signature.slice(0, -1) + (signature.endsWith('0') ? '1' : '0');
    expect(verifyBiometricWebhookSignature(secret, { ...headers, [WEBHOOK_SIGNATURE_HEADER]: flipped }, body, now)).toBe(false);
    expect(verifyBiometricWebhookSignature(secret, { ...headers, [WEBHOOK_SIGNATURE_HEADER]: signature.slice(0, 10) }, body, now)).toBe(false);
    expect(verifyBiometricWebhookSignature(secret, { ...headers, [WEBHOOK_SIGNATURE_HEADER]: signature.replace('v1=', 'v0=') }, body, now)).toBe(false);
    const { [WEBHOOK_SIGNATURE_HEADER]: _omitted, ...unsigned } = headers;
    expect(verifyBiometricWebhookSignature(secret, unsigned, body, now)).toBe(false);
    expect(verifyBiometricWebhookSignature('', headers, body, now)).toBe(false);
  });

  test('a timestamp outside the tolerance window is refused', () => {
    const headers = signBiometricWebhook(secret, event.eventId, body, '1700000000');
    expect(verifyBiometricWebhookSignature(secret, headers, body, 1700000301)).toBe(false);
    expect(verifyBiometricWebhookSignature(secret, headers, body, 1699999699)).toBe(false);
    expect(verifyBiometricWebhookSignature(secret, headers, body, 1700000060, 30)).toBe(false);
    expect(verifyBiometricWebhookSignature(secret, { ...headers, [WEBHOOK_TIMESTAMP_HEADER]: 'soon' }, body, 1700000000)).toBe(false);
  });
});

describe('target URL checks', () => {
  const publicLookup = async () => ['93.184.216.34'];

  test('refuses anything but HTTPS without credentials or a fragment', async () => {
    for (const [url, reason] of [
      ['http://example.com/hook', 'https_required'],
      ['ftp://example.com/hook', 'https_required'],
      ['https://user:pass@example.com/hook', 'credentials_not_allowed'],
      ['https://user@example.com/hook', 'credentials_not_allowed'],
      ['https://example.com/hook#frag', 'fragment_not_allowed'],
      ['https://example.com/hook#', 'fragment_not_allowed'],
      ['not a url', 'invalid_url'],
      ['', 'invalid_url'],
      [`https://example.com/${'a'.repeat(2100)}`, 'invalid_url'],
    ] as const) {
      expect({ url, result: await validateWebhookUrl(url, { lookup: publicLookup }) }).toEqual({ url, result: { ok: false, reason } });
    }
    expect(await validateWebhookUrl(42)).toEqual({ ok: false, reason: 'invalid_url' });
  });

  test('refuses loopback, private, link-local and unspecified literals and names', async () => {
    for (const url of [
      'https://localhost/hook', 'https://api.localhost/hook', 'https://127.0.0.1/hook', 'https://127.8.9.10/hook',
      'https://10.1.2.3/hook', 'https://172.16.0.1/hook', 'https://172.31.255.255/hook', 'https://192.168.1.1/hook',
      'https://169.254.169.254/latest/meta-data', 'https://0.0.0.0/hook', 'https://[::1]/hook', 'https://[fc00::1]/hook',
      'https://[fd12:3456::1]/hook', 'https://[fe80::1]/hook', 'https://[::ffff:127.0.0.1]/hook', 'https://2130706433/hook',
    ]) {
      expect({ url, result: await validateWebhookUrl(url, { lookup: publicLookup }) }).toEqual({ url, result: { ok: false, reason: 'private_address' } });
    }
  });

  test('refuses a name when any of its addresses is private, and when it does not resolve', async () => {
    const resolvesTo = (...addresses: string[]) => async () => addresses;
    expect(await validateWebhookUrl('https://hooks.example.com/x', { lookup: resolvesTo('93.184.216.34', '10.0.0.5') }))
      .toEqual({ ok: false, reason: 'private_address' });
    expect(await validateWebhookUrl('https://hooks.example.com/x', { lookup: resolvesTo('::1') }))
      .toEqual({ ok: false, reason: 'private_address' });
    expect(await validateWebhookUrl('https://hooks.example.com/x', { lookup: resolvesTo() }))
      .toEqual({ ok: false, reason: 'dns_failed' });
    expect(await validateWebhookUrl('https://hooks.example.com/x', { lookup: async () => { throw new Error('ENOTFOUND'); } }))
      .toEqual({ ok: false, reason: 'dns_failed' });
    const ok = await validateWebhookUrl('https://hooks.example.com/x?y=1', { lookup: resolvesTo('93.184.216.34') });
    expect(ok.ok && ok.url.href).toBe('https://hooks.example.com/x?y=1');
    expect(ok.ok && ok.addresses).toEqual(['93.184.216.34']);
  });

  test('a delivery to a private target is never attempted', async () => {
    let calls = 0;
    const event = templatePurgedEvent({ userId: 'u', reason: 'owner_deleted_voiceprint', revokedDelegationCids: [] });
    const report = await deliverBiometricWebhook({ url: 'https://127.0.0.1/hook', secret }, event, {
      fetchImpl: async () => { calls++; return new Response(null, { status: 200 }); },
    });
    expect(report).toEqual({ eventId: event.eventId, attempted: false, delivered: false, statusCode: null, attempts: 0, error: 'private_address' });
    expect(calls).toBe(0);
  });
});

describe('delivery against a local receiver', () => {
  type Received = { headers: Headers; body: string };
  let server: ReturnType<typeof Bun.serve>;
  let plan: number[] = [];
  let received: Received[] = [];
  let base: string;

  beforeAll(() => {
    server = Bun.serve({
      port: 0,
      hostname: '127.0.0.1',
      async fetch(request) {
        const body = await request.text();
        received.push({ headers: request.headers, body });
        const next = plan.shift() ?? 200;
        return new Response(next === 200 ? 'ok' : 'no', { status: next });
      },
    });
    base = `http://127.0.0.1:${server.port}`;
  });
  afterAll(() => server.stop(true));

  const fresh = (steps: number[]) => { plan = [...steps]; received = []; };
  const sleeps: number[] = [];
  const options = { allowLocalhostForTests: true, sleepImpl: async (ms: number) => { sleeps.push(ms); }, baseDelayMs: 100 };

  test('retries 503s with exponential backoff, then delivers a verifiable signed request', async () => {
    fresh([503, 503, 200]);
    sleeps.length = 0;
    const event = delegationRevokedEvent({ userId: 'u', delegationCid: 'cid-1', requesterDid: null, purpose: 'voiceprint_peer_match' });
    const report = await deliverBiometricWebhook({ url: `${base}/hook`, secret }, event, options);
    expect(report).toEqual({ eventId: event.eventId, attempted: true, delivered: true, statusCode: 200, attempts: 3 });
    expect(sleeps).toEqual([100, 200]);
    expect(received).toHaveLength(3);
    for (const { headers, body } of received) {
      expect(body).toBe(JSON.stringify(event));
      expect(headers.get('content-type')).toBe('application/json');
      expect(headers.get(WEBHOOK_ID_HEADER)).toBe(event.eventId);
      expect(verifyBiometricWebhookSignature(secret, headers, body)).toBe(true);
      expect(verifyBiometricWebhookSignature('whsec_wrong', headers, body)).toBe(false);
    }
    expect(JSON.parse(received[2]!.body)).toEqual(event);
  });

  test('retries 408, 429 and 500, and gives up after maxAttempts with a structured report', async () => {
    fresh([408, 429, 500, 200]);
    const event = templatePurgedEvent({ userId: 'u', reason: 'owner_deleted_voiceprint', revokedDelegationCids: ['cid-1'] });
    const report = await deliverBiometricWebhook({ url: `${base}/hook`, secret }, event, { ...options, maxAttempts: 3 });
    expect(report).toEqual({
      eventId: event.eventId, attempted: true, delivered: false, statusCode: 500, attempts: 3, error: 'http_500',
    });
    expect(received).toHaveLength(3);
  });

  test('never retries a refusal: 400, 401, 403, 404, 410', async () => {
    for (const status of [400, 401, 403, 404, 410]) {
      fresh([status, 200]);
      const event = templatePurgedEvent({ userId: 'u', reason: 'owner_deleted_voiceprint', revokedDelegationCids: [] });
      const report = await deliverBiometricWebhook({ url: `${base}/hook`, secret }, event, options);
      expect(report).toEqual({
        eventId: event.eventId, attempted: true, delivered: false, statusCode: status, attempts: 1, error: `http_${status}`,
      });
      expect(received).toHaveLength(1);
    }
  });

  test('retries a network failure, then delivers', async () => {
    fresh([200]);
    let calls = 0;
    const event = templatePurgedEvent({ userId: 'u', reason: 'owner_deleted_voiceprint', revokedDelegationCids: [] });
    const report = await deliverBiometricWebhook({ url: `${base}/hook`, secret }, event, {
      ...options,
      fetchImpl: async (input, init) => {
        calls++;
        if (calls === 1) throw new TypeError('fetch failed');
        return await fetch(input, init);
      },
    });
    expect(report).toEqual({ eventId: event.eventId, attempted: true, delivered: true, statusCode: 200, attempts: 2 });
    expect(received).toHaveLength(1);
  });

  test('an unreachable receiver reports a network error after the bounded attempts', async () => {
    const closed = Bun.serve({ port: 0, hostname: '127.0.0.1', fetch: () => new Response('') });
    const port = closed.port;
    closed.stop(true);
    sleeps.length = 0;
    const event = templatePurgedEvent({ userId: 'u', reason: 'owner_deleted_voiceprint', revokedDelegationCids: [] });
    const report = await deliverBiometricWebhook({ url: `http://127.0.0.1:${port}/hook`, secret }, event, options);
    expect(report).toEqual({
      eventId: event.eventId, attempted: true, delivered: false, statusCode: null, attempts: 3, error: 'network_error',
    });
    expect(sleeps).toEqual([100, 200]);
  });

  test('a redirect is not followed', async () => {
    fresh([302]);
    const event = templatePurgedEvent({ userId: 'u', reason: 'owner_deleted_voiceprint', revokedDelegationCids: [] });
    const report = await deliverBiometricWebhook({ url: `${base}/hook`, secret }, event, options);
    expect(report).toMatchObject({ delivered: false, statusCode: 302, attempts: 1 });
  });
});
