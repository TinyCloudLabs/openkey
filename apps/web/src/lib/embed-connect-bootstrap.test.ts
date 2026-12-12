// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { beforeEach, describe, expect, test } from 'bun:test';
import type { EthereumKey } from './api';
import type { TermsStatus } from './terms';
import { clearEmbedBootstrap, readEmbedBootstrap, takeEmbedBootstrapKeys } from './embed-connect-bootstrap';

const TERMS: TermsStatus = {
  version: '2026-11-22', effective: '2026-11-22', whatChanged: null, privacyChanged: false,
  requiresAcceptance: false, previouslyAccepted: true,
};
const OWED: TermsStatus = { ...TERMS, requiresAcceptance: true, previouslyAccepted: false };
const SESSION = { session: { id: 's1', userId: 'u1', expiresAt: '2027-01-01T00:00:00Z' }, user: { id: 'u1', email: 'a@example.test' } };
const KEYS = [{ id: 'key_0', address: '0x0', publicKey: '0x', keyIndex: 0, label: 'Key 0', keyType: 'MANAGED', isPrimary: true, createdAt: '2026-01-01T00:00:00Z' }] as unknown as EthereumKey[];

type Call = { url: string; init: RequestInit };
function replying(status: number, body: unknown) {
  const calls: Call[] = [];
  const impl = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  }) as unknown as typeof fetch;
  return { calls, impl };
}

beforeEach(() => clearEmbedBootstrap());

describe('the embedded connect bootstrap', () => {
  test('reads with the frame token as a bearer and no cookies, and holds the keys for that token only', async () => {
    const { calls, impl } = replying(200, { authenticated: true, session: SESSION, terms: TERMS, keys: KEYS });
    expect(await readEmbedBootstrap('token-1', impl)).toEqual({ state: 'accepted' });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toEndWith('/api/account/bootstrap');
    expect(calls[0]!.init.credentials).toBe('omit');
    // Default cache mode, so a repeat load reuses the browser's CORS preflight answer.
    expect(calls[0]!.init.cache).toBeUndefined();
    expect((calls[0]!.init.headers as Record<string, string>).Authorization).toBe('Bearer token-1');
    expect(takeEmbedBootstrapKeys('token-2')).toBeNull();
    // Another token cleared them: nothing is left for the first one either.
    expect(takeEmbedBootstrapKeys('token-1')).toBeNull();
  });

  test('the keys are taken once', async () => {
    const { impl } = replying(200, { authenticated: true, session: SESSION, terms: TERMS, keys: KEYS });
    await readEmbedBootstrap('token-1', impl);
    expect(takeEmbedBootstrapKeys('token-1')).toEqual(KEYS);
    expect(takeEmbedBootstrapKeys('token-1')).toBeNull();
  });

  test('an account owing the Terms is given the Terms and no keys are held', async () => {
    const { impl } = replying(200, { authenticated: true, session: SESSION, terms: OWED, keys: null });
    expect(await readEmbedBootstrap('token-1', impl)).toEqual({ state: 'required', status: OWED });
    expect(takeEmbedBootstrapKeys('token-1')).toBeNull();
  });

  test('a token that signs no one in is signed out', async () => {
    expect(await readEmbedBootstrap('token-1', replying(200, { authenticated: false, session: null, terms: null, keys: null }).impl))
      .toEqual({ state: 'signed-out' });
    expect(await readEmbedBootstrap('token-1', replying(401, { error: 'unauthorized' }).impl)).toEqual({ state: 'signed-out' });
  });

  test('an answer it cannot use leaves the Terms to their own read', async () => {
    expect(await readEmbedBootstrap('token-1', replying(403, { error: 'refused' }).impl)).toBeNull();
    expect(await readEmbedBootstrap('token-1', replying(500, {}).impl)).toBeNull();
    expect(await readEmbedBootstrap('token-1', replying(200, { authenticated: true, session: SESSION, terms: OWED, keys: KEYS }).impl)).toBeNull();
    expect(await readEmbedBootstrap('token-1', replying(200, { nope: true }).impl)).toBeNull();
    expect(takeEmbedBootstrapKeys('token-1')).toBeNull();
  });

  test('an answer that never comes is a failed check once the deadline passes', async () => {
    const hung = ((_url: string, init: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init.signal!.addEventListener('abort', () => reject(init.signal!.reason));
    })) as unknown as typeof fetch;
    expect(await readEmbedBootstrap('token-1', hung, 20)).toEqual({ state: 'failed' });
  });

  test('keys arriving after a sign-out or a newer read are dropped', async () => {
    let release!: () => void;
    const slow = (async () => {
      await new Promise<void>((resolve) => { release = resolve; });
      return new Response(JSON.stringify({ authenticated: true, session: SESSION, terms: TERMS, keys: KEYS }), { status: 200 });
    }) as unknown as typeof fetch;
    const pending = readEmbedBootstrap('token-1', slow);
    clearEmbedBootstrap();
    release();
    await pending;
    expect(takeEmbedBootstrapKeys('token-1')).toBeNull();

    const older = readEmbedBootstrap('token-1', slow);
    const releaseOlder = release;
    const newer = { authenticated: true, session: SESSION, terms: TERMS, keys: [] };
    await readEmbedBootstrap('token-2', replying(200, newer).impl);
    releaseOlder();
    await older;
    // The older read for token-1 finished last, but the newer read's keys are the ones held.
    expect(takeEmbedBootstrapKeys('token-2')).toEqual([]);
  });

  test('stale non-OK responses after a sign-out or a newer read fail without falling back', async () => {
    let release!: () => void;
    const deferredStatus = (status: number, body: unknown) =>
      (async () => {
        await new Promise<void>((resolve) => { release = resolve; });
        return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
      }) as unknown as typeof fetch;

    const pending = readEmbedBootstrap('token-1', deferredStatus(403, { error: 'refused' }));
    clearEmbedBootstrap();
    release();
    expect(await pending).toEqual({ state: 'failed' });
    expect(takeEmbedBootstrapKeys('token-1')).toBeNull();

    const older = readEmbedBootstrap('token-1', deferredStatus(500, {}));
    const releaseOlder = release;
    await readEmbedBootstrap('token-2', replying(200, { authenticated: true, session: SESSION, terms: TERMS, keys: KEYS }).impl);
    releaseOlder();
    expect(await older).toEqual({ state: 'failed' });
    expect(takeEmbedBootstrapKeys('token-2')).toEqual(KEYS);
  });

  test('stale malformed responses after a sign-out or a newer read fail without falling back', async () => {
    let releaseFetch!: () => void;
    const deferredFetch = (async () => {
      await new Promise<void>((resolve) => { releaseFetch = resolve; });
      return new Response(JSON.stringify({ nope: true }), { status: 200, headers: { 'content-type': 'application/json' } });
    }) as unknown as typeof fetch;

    const pendingFetch = readEmbedBootstrap('token-1', deferredFetch);
    clearEmbedBootstrap();
    releaseFetch();
    expect(await pendingFetch).toEqual({ state: 'failed' });

    const deferredJson = (body: unknown) => {
      let jsonStarted!: () => void;
      const started = new Promise<void>((resolve) => { jsonStarted = resolve; });
      let releaseJson!: () => void;
      const impl = (async () => ({
        ok: true,
        status: 200,
        json: () => {
          jsonStarted();
          return new Promise<unknown>((resolve) => { releaseJson = () => resolve(body); });
        },
      })) as unknown as typeof fetch;
      return { impl, started, releaseJson: () => releaseJson() };
    };

    const signOutBody = deferredJson({ nope: true });
    const pendingJson = readEmbedBootstrap('token-1', signOutBody.impl);
    await signOutBody.started;
    clearEmbedBootstrap();
    signOutBody.releaseJson();
    expect(await pendingJson).toEqual({ state: 'failed' });

    const olderBody = deferredJson({ authenticated: true, session: SESSION, terms: OWED, keys: KEYS });
    const olderJson = readEmbedBootstrap('token-1', olderBody.impl);
    await olderBody.started;
    await readEmbedBootstrap('token-2', replying(200, { authenticated: true, session: SESSION, terms: TERMS, keys: [] }).impl);
    olderBody.releaseJson();
    expect(await olderJson).toEqual({ state: 'failed' });
    expect(takeEmbedBootstrapKeys('token-2')).toEqual([]);
  });
});
