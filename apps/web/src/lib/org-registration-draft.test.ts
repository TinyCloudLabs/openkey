import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import vm from 'node:vm';

const APP_HTML = readFileSync(resolve(import.meta.dir, '../app.html'), 'utf8');
const SCRIPT_MATCH = APP_HTML.match(/<script>\s*(\/\/ Organization registration drafts[\s\S]*?)<\/script>/);
if (!SCRIPT_MATCH?.[1]) {
  throw new Error('Could not extract organization registration bootstrap script from app.html');
}
const BOOTSTRAP_SCRIPT = SCRIPT_MATCH[1];
const DRAFT_KEY = 'openkey.org-registration.draft.v2';

function runBootstrap(options: {
  url: string;
  initialStorage?: Record<string, string>;
  throwStorage?: boolean;
}) {
  const store = new Map<string, string>(Object.entries(options.initialStorage ?? {}));
  const parsed = new URL(options.url);
  const replaced: string[] = [];
  const dataset: Record<string, string> = {};
  const location = {
    pathname: parsed.pathname,
    search: parsed.search,
    hash: parsed.hash,
  };
  const sessionStorage = {
    getItem(k: string) {
      if (options.throwStorage) throw new Error('Storage disabled');
      return store.get(k) ?? null;
    },
    setItem(k: string, v: string) {
      if (options.throwStorage) throw new Error('Storage disabled');
      store.set(k, v);
    },
    removeItem(k: string) {
      if (options.throwStorage) throw new Error('Storage disabled');
      store.delete(k);
    },
  };
  const history = {
    state: null,
    replaceState(_state: unknown, _title: string, nextUrl: string) {
      replaced.push(nextUrl);
      const u = new URL(nextUrl, 'https://openkey.so');
      location.pathname = u.pathname;
      location.search = u.search;
      location.hash = u.hash;
    },
  };
  vm.runInNewContext(BOOTSTRAP_SCRIPT, {
    location,
    history,
    sessionStorage,
    document: { documentElement: { dataset } },
    URLSearchParams,
    TextEncoder,
    Date,
    setTimeout: () => 0,
  });
  return { state: dataset.orgRegistration, store, replaced, location };
}

describe('app.html organization registration draft.v2 capture & scrub', () => {
  test('captures valid #handle=&displayName=, scrubs URL, stores draft.v2 for 10m', () => {
    const res = runBootstrap({
      url: 'https://openkey.so/org-registration/consent#handle=acme&displayName=Acme%20Inc.',
    });
    expect(res.state).toBe('ready');
    expect(res.replaced).toEqual(['/org-registration/consent']);
    expect(res.location.hash).toBe('');
    const saved = JSON.parse(res.store.get(DRAFT_KEY)!);
    expect(saved.handle).toBe('acme');
    expect(saved.displayName).toBe('Acme Inc.');
    expect(saved.expiresAt - saved.capturedAt).toBe(600_000);
    expect(saved).not.toHaveProperty('intentJws');
  });

  test('rejects invalid fragments, duplicate/unknown keys, query, oversize >1024B and scrubs stale draft', () => {
    const stale = JSON.stringify({ handle: 'old', displayName: 'Old', capturedAt: Date.now(), expiresAt: Date.now() + 60_000 });
    for (const url of [
      'https://openkey.so/org-registration/consent#intent=legacy.jws.sig',
      'https://openkey.so/org-registration/consent#handle=acme',
      'https://openkey.so/org-registration/consent#handle=acme&handle=two&displayName=Acme',
      'https://openkey.so/org-registration/consent#handle=acme&displayName=Acme&extra=1',
      'https://openkey.so/org-registration/consent?q=1#handle=acme&displayName=Acme',
      'https://openkey.so/org-registration/consent#handle=acme&displayName=Acme?foo=bar',
      `https://openkey.so/org-registration/consent#handle=acme&displayName=${'a'.repeat(1020)}`,
      'https://openkey.so/org-registration/consent#handle=&displayName=Acme',
    ]) {
      const res = runBootstrap({ url, initialStorage: { [DRAFT_KEY]: stale } });
      expect(res.state, url).toBe('invalid');
      expect(res.store.has(DRAFT_KEY)).toBe(false);
      expect(res.replaced).toEqual(['/org-registration/consent']);
    }
  });

  test('reports missing, expired, valid resume, and storage-unavailable states', () => {
    expect(runBootstrap({ url: 'https://openkey.so/org-registration/consent' }).state).toBe('missing');

    const expired = runBootstrap({
      url: 'https://openkey.so/org-registration/consent',
      initialStorage: {
        [DRAFT_KEY]: JSON.stringify({ handle: 'acme', displayName: 'Acme', capturedAt: Date.now() - 610_000, expiresAt: Date.now() - 10_000 }),
      },
    });
    expect(expired.state).toBe('expired');
    expect(expired.store.has(DRAFT_KEY)).toBe(false);

    const live = runBootstrap({
      url: 'https://openkey.so/org-registration/consent',
      initialStorage: {
        [DRAFT_KEY]: JSON.stringify({ handle: 'acme', displayName: 'Acme', capturedAt: Date.now() - 5_000, expiresAt: Date.now() + 595_000 }),
      },
    });
    expect(live.state).toBe('ready');
    expect(live.store.has(DRAFT_KEY)).toBe(true);

    const unavail = runBootstrap({
      url: 'https://openkey.so/org-registration/consent#handle=acme&displayName=Acme',
      throwStorage: true,
    });
    expect(unavail.state).toBe('unavailable');
  });
});
