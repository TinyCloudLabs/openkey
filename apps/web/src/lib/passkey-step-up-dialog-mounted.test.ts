// Mounts the real PasskeyStepUpDialog component to verify stale settled/in-flight
// passkey offers (>= 4 min) are discarded and refetched, and focus returns to
// "Use an existing passkey" after a lost tap asks for one more tap.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import { APPROVAL_PASSKEY_OFFER_MAX_AGE_MS, passkeyPromptCopy } from './approval-passkey';
import type { PasskeyStepUpOptions } from './passkey-step-up';

const win = new Window({ url: 'https://openkey.test/dashboard/settings' });
Object.assign(globalThis, {
  window: win,
  document: win.document,
  HTMLElement: win.HTMLElement,
  HTMLButtonElement: win.HTMLButtonElement,
  HTMLInputElement: win.HTMLInputElement,
  HTMLFormElement: win.HTMLFormElement,
  Element: win.Element,
  Node: win.Node,
  Text: win.Text,
  Comment: win.Comment,
  navigator: win.navigator,
  CustomEvent: win.CustomEvent,
  Event: win.Event,
  KeyboardEvent: win.KeyboardEvent,
  MouseEvent: win.MouseEvent,
  MutationObserver: win.MutationObserver,
  getComputedStyle: win.getComputedStyle.bind(win),
  requestAnimationFrame: win.requestAnimationFrame.bind(win),
  cancelAnimationFrame: win.cancelAnimationFrame.bind(win),
  location: win.location,
});

const here = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = join(here, '..', '..');
mkdirSync(join(WEB_ROOT, '.svelte-kit'), { recursive: true });
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'step-up-dialog.'));
afterAll(() => rmSync(OUT_DIR, { recursive: true, force: true }));

const require = createRequire(import.meta.url);
interface SvelteClient {
  mount: (component: unknown, options: { target: HTMLElement; props: Record<string, unknown> }) => unknown;
  unmount: (app: unknown) => void;
  flushSync: () => void;
}
const SVELTE_CLIENT = pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/index-client.js')).href;
const { mount, unmount, flushSync } = (await import(SVELTE_CLIENT)) as SvelteClient;

interface HarnessState {
  fetchPasskeyStepUpOptions: () => Promise<PasskeyStepUpOptions>;
  verifyWithExistingPasskey: (prefetched?: PasskeyStepUpOptions | null) => Promise<void>;
  sendPasskeyStepUpCode: (purpose: string) => Promise<void>;
  verifyPasskeyStepUpCode: (purpose: string, code: string) => Promise<void>;
}

const g = globalThis as unknown as { __stepUpDialogHarness: HarnessState };

function resolveLibModule(spec: string): string {
  const rel = spec.slice('$lib/'.length);
  const direct = join(WEB_ROOT, 'src/lib', rel);
  for (const candidate of [direct, `${direct}.ts`, `${direct}.js`, join(direct, 'index.ts')]) {
    if (existsSync(candidate)) return pathToFileURL(candidate).href;
  }
  return pathToFileURL(direct).href;
}

const stepUpStubFile = join(OUT_DIR, 'passkey-step-up-stub.mjs');
writeFileSync(
  stepUpStubFile,
  `
  export const fetchPasskeyStepUpOptions = () => globalThis.__stepUpDialogHarness.fetchPasskeyStepUpOptions();
  export const verifyWithExistingPasskey = (prefetched) => globalThis.__stepUpDialogHarness.verifyWithExistingPasskey(prefetched);
  export const sendPasskeyStepUpCode = (purpose) => globalThis.__stepUpDialogHarness.sendPasskeyStepUpCode(purpose);
  export const verifyPasskeyStepUpCode = (purpose, code) => globalThis.__stepUpDialogHarness.verifyPasskeyStepUpCode(purpose, code);
  `,
);
const stepUpStubUrl = pathToFileURL(stepUpStubFile).href;

const compiledFiles = new Map<string, string>();
function compileComponent(file: string): string {
  const cached = compiledFiles.get(file);
  if (cached) return cached;
  const compiled = compile(readFileSync(file, 'utf8'), { generate: 'client', dev: false, name: 'Subject', filename: file });
  let code = '';
  let cursor = 0;
  for (const match of compiled.js.code.matchAll(/(?:from\s+|import\s+)['"]([^'"]+)['"]/g)) {
    code += compiled.js.code.slice(cursor, match.index);
    const spec = match[1]!;
    let target = spec;
    if (spec === '$lib/passkey-step-up') target = stepUpStubUrl;
    else if (spec === 'svelte') target = SVELTE_CLIENT;
    else if (spec.startsWith('$lib/') && spec.endsWith('.svelte')) target = compileComponent(join(WEB_ROOT, 'src/lib', spec.slice(5)));
    else if (spec.startsWith('$lib/')) target = resolveLibModule(spec);
    code += match[0].replace(spec, target);
    cursor = match.index! + match[0].length;
  }
  code += compiled.js.code.slice(cursor);
  const out = join(OUT_DIR, `${file.replace(/[^A-Za-z0-9]/g, '_')}.mjs`);
  writeFileSync(out, code);
  const url = pathToFileURL(out).href;
  compiledFiles.set(file, url);
  return url;
}

const PasskeyStepUpDialog = (
  await import(compileComponent(join(WEB_ROOT, 'src/lib/components/auth/passkey-step-up-dialog.svelte')))
).default;

const realDateNow = Date.now;
const nav = globalThis.navigator as Navigator & { userActivation?: unknown };
const hadUserActivation = Object.getOwnPropertyDescriptor(nav, 'userActivation');
const setActivation = (isActive: boolean) => {
  Object.defineProperty(nav, 'userActivation', { value: { isActive }, configurable: true });
};

function makeOptions(challengeToken: string, fetchedAt: number): PasskeyStepUpOptions {
  return {
    challengeToken,
    fetchedAt,
    options: {
      challenge: 'Y2hhbGxlbmdl',
      rpId: 'openkey.test',
      allowCredentials: [],
      userVerification: 'required',
      timeout: 60000,
    },
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function settle(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
    flushSync();
  }
}

let mounted: unknown = null;
let container: globalThis.HTMLElement | null = null;

beforeEach(() => {
  win.document.body.innerHTML = '';
  const el = win.document.createElement('div');
  win.document.body.appendChild(el);
  container = el as unknown as globalThis.HTMLElement;
  setActivation(true);
});

afterEach(() => {
  if (mounted) {
    unmount(mounted);
    mounted = null;
  }
  Date.now = realDateNow;
  if (hadUserActivation) Object.defineProperty(nav, 'userActivation', hadUserActivation);
  else delete (nav as { userActivation?: unknown }).userActivation;
  win.document.body.innerHTML = '';
});

describe('PasskeyStepUpDialog', () => {
  test('discards a settled prefetched offer once it is four minutes old and refetches fresh options', async () => {
    let now = 1_700_000_000_000;
    Date.now = () => now;
    const fetchedTokens: string[] = [];
    const verifiedWith: Array<PasskeyStepUpOptions | null | undefined> = [];
    let verifiedCount = 0;

    g.__stepUpDialogHarness = {
      fetchPasskeyStepUpOptions: async () => {
        const token = fetchedTokens.length === 0 ? 'token-stale' : 'token-fresh';
        fetchedTokens.push(token);
        return makeOptions(token, now);
      },
      verifyWithExistingPasskey: async (prefetched) => {
        verifiedWith.push(prefetched);
      },
      sendPasskeyStepUpCode: async () => {},
      verifyPasskeyStepUpCode: async () => {},
    };

    mounted = mount(PasskeyStepUpDialog, {
      target: container!,
      props: {
        purpose: 'passkey_remove',
        methods: ['passkey'],
        onverified: () => { verifiedCount += 1; },
        oncancel: () => {},
      },
    });
    await settle();
    expect(fetchedTokens).toEqual(['token-stale']);

    // Wait four minutes with the dialog open so the prefetched offer goes stale.
    now += APPROVAL_PASSKEY_OFFER_MAX_AGE_MS;
    const btn = container!.querySelector<HTMLButtonElement>('[data-testid="passkey-step-up-use-passkey"]')!;
    btn.click();
    await settle();

    expect(fetchedTokens).toEqual(['token-stale', 'token-fresh']);
    expect(verifiedWith).toHaveLength(1);
    expect(verifiedWith[0]?.challengeToken).toBe('token-fresh');
    expect(verifiedCount).toBe(1);
  });

  test('discards a stale in-flight prefetched offer and fetches fresh options before prompting', async () => {
    let now = 1_700_000_000_000;
    Date.now = () => now;
    const firstFetch = deferred<PasskeyStepUpOptions>();
    let fetchCount = 0;
    const verifiedWith: Array<PasskeyStepUpOptions | null | undefined> = [];
    let verifiedCount = 0;

    g.__stepUpDialogHarness = {
      fetchPasskeyStepUpOptions: async () => {
        fetchCount += 1;
        if (fetchCount === 1) return firstFetch.promise;
        return makeOptions('token-fresh', now);
      },
      verifyWithExistingPasskey: async (prefetched) => {
        verifiedWith.push(prefetched);
      },
      sendPasskeyStepUpCode: async () => {},
      verifyPasskeyStepUpCode: async () => {},
    };

    mounted = mount(PasskeyStepUpDialog, {
      target: container!,
      props: {
        purpose: 'passkey_remove',
        methods: ['passkey'],
        onverified: () => { verifiedCount += 1; },
        oncancel: () => {},
      },
    });
    flushSync();

    const btn = container!.querySelector<HTMLButtonElement>('[data-testid="passkey-step-up-use-passkey"]')!;
    btn.click();
    flushSync();

    firstFetch.resolve(makeOptions('token-pending-stale', now - APPROVAL_PASSKEY_OFFER_MAX_AGE_MS));
    await settle();

    expect(fetchCount).toBe(2);
    expect(verifiedWith).toHaveLength(1);
    expect(verifiedWith[0]?.challengeToken).toBe('token-fresh');
    expect(verifiedCount).toBe(1);
  });

  test('clears pending on rejection, restores focus after a lost tap, and confirms on the next tap without refetching', async () => {
    let now = 1_700_000_000_000;
    Date.now = () => now;
    const secondFetch = deferred<PasskeyStepUpOptions>();
    let fetchCount = 0;
    const verifiedWith: Array<PasskeyStepUpOptions | null | undefined> = [];
    let verifiedCount = 0;

    g.__stepUpDialogHarness = {
      fetchPasskeyStepUpOptions: async () => {
        fetchCount += 1;
        if (fetchCount === 1) throw new Error('temporary network issue');
        return secondFetch.promise;
      },
      verifyWithExistingPasskey: async (prefetched) => {
        verifiedWith.push(prefetched);
      },
      sendPasskeyStepUpCode: async () => {},
      verifyPasskeyStepUpCode: async () => {},
    };

    mounted = mount(PasskeyStepUpDialog, {
      target: container!,
      props: {
        purpose: 'passkey_remove',
        methods: ['passkey'],
        onverified: () => { verifiedCount += 1; },
        oncancel: () => {},
      },
    });
    await settle();
    expect(fetchCount).toBe(1);

    // Lost tap while fetching after the initial prefetch rejected.
    setActivation(false);
    const btn = container!.querySelector<HTMLButtonElement>('[data-testid="passkey-step-up-use-passkey"]')!;
    btn.focus();
    expect(document.activeElement).toBe(btn);
    btn.click();
    flushSync();
    // Simulating focus leaving the button when disabled={busy} turns on.
    expect(btn.disabled).toBe(true);
    container!.querySelector<HTMLElement>('[role="dialog"]')!.focus();
    expect(document.activeElement).not.toBe(btn);

    secondFetch.resolve(makeOptions('token-2', now));
    await settle();

    expect(fetchCount).toBe(2);
    expect(verifiedWith).toHaveLength(0);
    expect(container!.querySelector('[role="status"]')?.textContent).toBe(passkeyPromptCopy.tapAgain);
    expect(container!.querySelector('[role="alert"]')).toBeNull();
    expect(btn.disabled).toBe(false);
    expect(document.activeElement).toBe(btn);

    // Second tap has active user gesture and reuses the held fresh offer without refetching.
    setActivation(true);
    btn.click();
    await settle();

    expect(fetchCount).toBe(2);
    expect(verifiedWith).toHaveLength(1);
    expect(verifiedWith[0]?.challengeToken).toBe('token-2');
    expect(verifiedCount).toBe(1);
  });
});
