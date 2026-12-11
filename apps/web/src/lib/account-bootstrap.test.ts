// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { beforeEach, describe, expect, test } from 'bun:test';
import { get } from 'svelte/store';
import {
  clearBootstrapKeys,
  consumeInitialBootstrapSession,
  parseAccountBootstrapPayload,
  parseBootstrapActiveExport,
  resetAccountBootstrapForTests,
  takeBootstrapActiveExport,
  takeBootstrapDashboard,
  takeBootstrapKeys,
} from './account-bootstrap';
import type { TermsStatus } from './terms';
import { createTermsGate } from './terms-gate';

const ACCEPTED_TERMS: TermsStatus = {
  version: '2026-11-22',
  effective: '2026-11-22',
  whatChanged: null,
  privacyChanged: false,
  requiresAcceptance: false,
  previouslyAccepted: true,
};

const REQUIRED_TERMS: TermsStatus = {
  ...ACCEPTED_TERMS,
  requiresAcceptance: true,
  previouslyAccepted: false,
};

const SESSION = {
  session: { id: 'sess_1', userId: 'user_1', expiresAt: '2027-01-01T00:00:00.000Z' },
  user: { id: 'user_1', email: 'sam@example.test', name: 'Sam' },
};

const KEY_0 = {
  id: 'key_0',
  address: '0x0000000000000000000000000000000000000001',
  publicKey: '0x0000000000000000000000000000000000000001',
  keyIndex: 0,
  label: 'Key 0',
  keyType: 'MANAGED' as const,
  archivedAt: null,
  createdAt: '2026-01-01T00:00:00.000Z',
  isPrimary: true,
};

beforeEach(() => {
  resetAccountBootstrapForTests();
});

describe('parseAccountBootstrapPayload', () => {
  test('accepts unauthenticated and authenticated payloads and rejects unrelated JSON', () => {
    expect(parseAccountBootstrapPayload({ authenticated: false, session: null, terms: null, keys: null })).toEqual({
      authenticated: false,
      session: null,
      terms: null,
      keys: null,
    });
    expect(
      parseAccountBootstrapPayload({ authenticated: true, session: SESSION, terms: REQUIRED_TERMS, keys: null }),
    ).toEqual({
      authenticated: true,
      session: SESSION,
      terms: REQUIRED_TERMS,
      keys: null,
    });
    expect(
      parseAccountBootstrapPayload({ authenticated: true, session: SESSION, terms: ACCEPTED_TERMS, keys: [KEY_0] }),
    ).toEqual({
      authenticated: true,
      session: SESSION,
      terms: ACCEPTED_TERMS,
      keys: [KEY_0],
    });
    expect(parseAccountBootstrapPayload({ keys: [], leases: [] })).toBeNull();
    expect(
      parseAccountBootstrapPayload({ authenticated: true, session: SESSION, terms: REQUIRED_TERMS, keys: [KEY_0] }),
    ).toBeNull();
    expect(
      parseAccountBootstrapPayload({ authenticated: true, session: SESSION, terms: ACCEPTED_TERMS, keys: null }),
    ).toBeNull();
  });
});

describe('consumeInitialBootstrapSession and termsGate.seedFromBootstrap', () => {
  test('seeds open termsGate and caches one-shot keys when Terms are satisfied', async () => {
    let checkCalls = 0;
    const gate = createTermsGate(
      async () => {
        checkCalls += 1;
        return { state: 'accepted' };
      },
      () => true,
    );

    (globalThis as { __openkeyBootstrap?: Promise<Response | null> }).__openkeyBootstrap = Promise.resolve(
      new Response(
        JSON.stringify({ authenticated: true, session: SESSION, terms: ACCEPTED_TERMS, keys: [KEY_0] }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const result = await consumeInitialBootstrapSession((subject, status) => gate.seedFromBootstrap(subject, status));
    expect(result).toEqual({ hit: true, session: SESSION });
    expect(get(gate)).toEqual({ phase: 'open', status: null });

    // Following the same subject afterwards does not trigger another Terms read.
    gate.follow('user_1');
    expect(checkCalls).toBe(0);
    expect(get(gate)).toEqual({ phase: 'open', status: null });

    // Preloaded keys are consumed once for the matching userId.
    expect(takeBootstrapKeys('other_user')).toBeNull();
    // Mismatched user clears cache so re-reading for user_1 returns null.
    expect(takeBootstrapKeys('user_1')).toBeNull();
  });

  test('hands preloaded keys once for the matching userId and consumes strictly one-shot', async () => {
    const gate = createTermsGate(async () => ({ state: 'accepted' }), () => true);
    (globalThis as { __openkeyBootstrap?: Promise<Response | null> }).__openkeyBootstrap = Promise.resolve(
      new Response(
        JSON.stringify({ authenticated: true, session: SESSION, terms: ACCEPTED_TERMS, keys: [KEY_0] }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    await consumeInitialBootstrapSession((subject, status) => gate.seedFromBootstrap(subject, status));
    expect(takeBootstrapKeys('user_1')).toEqual([KEY_0]);
    expect(takeBootstrapKeys('user_1')).toBeNull();

    // A second session read after consumption falls back to normal get-session.
    const second = await consumeInitialBootstrapSession(() => {});
    expect(second).toEqual({ hit: false });
  });

  test('hands each preloaded dashboard value once for the matching userId', async () => {
    const preload = (body: unknown) => {
      (globalThis as { __openkeyBootstrap?: Promise<Response | null> }).__openkeyBootstrap = Promise.resolve(
        new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      );
    };
    const dashboard = { consoleAdmin: true, renewing: false };
    preload({ authenticated: true, session: SESSION, terms: ACCEPTED_TERMS, keys: [KEY_0], dashboard });
    await consumeInitialBootstrapSession(() => {});
    expect(takeBootstrapDashboard('user_1', 'consoleAdmin')).toBe(true);
    expect(takeBootstrapDashboard('user_1', 'consoleAdmin')).toBeNull();
    expect(takeBootstrapDashboard('user_1', 'renewing')).toBe(false);
    expect(takeBootstrapDashboard('user_1', 'renewing')).toBeNull();

    // Another account never sees them; a malformed block is dropped; signing out clears them.
    resetAccountBootstrapForTests();
    preload({ authenticated: true, session: SESSION, terms: ACCEPTED_TERMS, keys: [KEY_0], dashboard });
    await consumeInitialBootstrapSession(() => {});
    expect(takeBootstrapDashboard('other_user', 'consoleAdmin')).toBeNull();
    expect(takeBootstrapDashboard('user_1', 'consoleAdmin')).toBeNull();
    resetAccountBootstrapForTests();
    preload({ authenticated: true, session: SESSION, terms: ACCEPTED_TERMS, keys: [KEY_0], dashboard: { consoleAdmin: 'yes' } });
    await consumeInitialBootstrapSession(() => {});
    expect(takeBootstrapDashboard('user_1', 'consoleAdmin')).toBeNull();
    resetAccountBootstrapForTests();
    preload({ authenticated: true, session: SESSION, terms: ACCEPTED_TERMS, keys: [KEY_0], dashboard });
    await consumeInitialBootstrapSession(() => {});
    clearBootstrapKeys();
    expect(takeBootstrapDashboard('user_1', 'renewing')).toBeNull();
  });

  test('seeds required termsGate without caching keys when Terms are unaccepted', async () => {
    let checkCalls = 0;
    const gate = createTermsGate(
      async () => {
        checkCalls += 1;
        return { state: 'required', status: REQUIRED_TERMS };
      },
      () => true,
    );

    (globalThis as { __openkeyBootstrap?: Promise<Response | null> }).__openkeyBootstrap = Promise.resolve(
      new Response(
        JSON.stringify({ authenticated: true, session: SESSION, terms: REQUIRED_TERMS, keys: null }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const result = await consumeInitialBootstrapSession((subject, status) => gate.seedFromBootstrap(subject, status));
    expect(result).toEqual({ hit: true, session: SESSION });
    expect(get(gate)).toEqual({ phase: 'required', status: REQUIRED_TERMS });
    gate.follow('user_1');
    expect(checkCalls).toBe(0);
    expect(takeBootstrapKeys('user_1')).toBeNull();
  });

  test('falls back cleanly on non-OK, non-JSON, or malformed responses', async () => {
    for (const response of [
      new Response('Not found', { status: 404 }),
      new Response('<html>oops</html>', { status: 200, headers: { 'Content-Type': 'text/html' } }),
      new Response(JSON.stringify({ keys: [], leases: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      null,
    ]) {
      resetAccountBootstrapForTests();
      const gate = createTermsGate(async () => ({ state: 'accepted' }), () => true);
      (globalThis as { __openkeyBootstrap?: Promise<Response | null> }).__openkeyBootstrap = Promise.resolve(response);
      const res = await consumeInitialBootstrapSession((subject, status) => gate.seedFromBootstrap(subject, status));
      expect(res).toEqual({ hit: false });
      expect(get(gate)).toEqual({ phase: 'idle', status: null });
      expect(takeBootstrapKeys('user_1')).toBeNull();
    }
    clearBootstrapKeys();
  });
});

describe('activeExport in the bootstrap (TC-1441)', () => {
  const EXPORT = {
    id: 'exp_1', keyId: 'key_0', keyLabel: null, keyAddress: '0x0000000000000000000000000000000000000001', status: 'PENDING_TIMELOCK',
    requestedAt: '2026-12-10T00:00:00.000Z', unlockAt: '2026-12-11T00:00:00.000Z', claimExpiresAt: '2026-12-12T00:00:00.000Z',
    serverNow: '2026-12-10T01:00:00.000Z',
  };

  test('keeps a well-formed export or null, and drops anything else', () => {
    expect(parseBootstrapActiveExport(EXPORT)).toEqual(EXPORT);
    expect(parseBootstrapActiveExport(null)).toBeNull();
    expect(parseBootstrapActiveExport(undefined)).toBeUndefined();
    expect(parseBootstrapActiveExport({ ...EXPORT, unlockAt: 5 })).toBeUndefined();
    expect(parseBootstrapActiveExport({ ...EXPORT, keyLabel: 7 })).toBeUndefined();
  });

  test('is read while the Terms are owed and handed to the banner once, for that account only', async () => {
    resetAccountBootstrapForTests();
    const payload = { authenticated: true, session: SESSION, terms: REQUIRED_TERMS, keys: null, activeExport: EXPORT };
    expect(parseAccountBootstrapPayload(payload)).toMatchObject({ keys: null, activeExport: EXPORT });
    (globalThis as { __openkeyBootstrap?: Promise<Response | null> }).__openkeyBootstrap = Promise.resolve(
      new Response(JSON.stringify(payload), { headers: { 'content-type': 'application/json' } }),
    );
    expect((await consumeInitialBootstrapSession(() => undefined)).hit).toBe(true);
    expect(takeBootstrapActiveExport('someone_else')).toBeUndefined();
    resetAccountBootstrapForTests();
    (globalThis as { __openkeyBootstrap?: Promise<Response | null> }).__openkeyBootstrap = Promise.resolve(
      new Response(JSON.stringify(payload), { headers: { 'content-type': 'application/json' } }),
    );
    await consumeInitialBootstrapSession(() => undefined);
    expect(takeBootstrapActiveExport('user_1')?.activeExport).toEqual(EXPORT);
    expect(takeBootstrapActiveExport('user_1')).toBeUndefined();
  });

  test('a payload without the field parses as before', () => {
    const parsed = parseAccountBootstrapPayload({ authenticated: true, session: SESSION, terms: ACCEPTED_TERMS, keys: [] });
    expect(parsed && 'activeExport' in parsed).toBe(false);
  });
});
