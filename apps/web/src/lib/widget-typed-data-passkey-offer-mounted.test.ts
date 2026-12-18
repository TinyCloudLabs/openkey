// Mounts the production typed-data popup page (widget/sign-typed-data) and embed page (widget/embed/sign-typed-data)
// and drives the desktop step-up fallback path (no PublicKeyCredential). When the step-up dialog closes because the
// offer's challenge expired, both pages clear the held offer, fetch a fresh one, keep Sign Data busy while it loads,
// and use the fresh challengeToken on retry. Cancelling leaves the held offer in place, and a stale request version's
// expiry does not replace the active request's offer or overwrite its message.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import {
  approvalStepUpCancelledMessage,
  approvalStepUpExpiredMessage,
  type ApprovalPasskeyNeed,
} from './approval-passkey';
import { approvalStepUpRequest, type ApprovalStepUpRequest } from './approval-step-up';
import { termsAcceptedStubs } from './terms-accepted-stubs';

const win = new Window({ url: 'http://openkey.test/' });
(win as unknown as { postMessage: () => void }).postMessage = () => {};
(win as unknown as { close: () => void }).close = () => {};
Object.defineProperty(win.navigator, 'credentials', { value: { get: async () => null }, configurable: true });
Object.assign(globalThis, {
  window: win,
  document: win.document,
  PublicKeyCredential: class {},
  HTMLElement: win.HTMLElement,
  HTMLMediaElement: win.HTMLMediaElement,
  HTMLInputElement: win.HTMLInputElement,
  HTMLSelectElement: win.HTMLSelectElement,
  HTMLTextAreaElement: win.HTMLTextAreaElement,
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
  MessageEvent: win.MessageEvent,
  MutationObserver: win.MutationObserver,
  getComputedStyle: win.getComputedStyle.bind(win),
  requestAnimationFrame: win.requestAnimationFrame.bind(win),
  cancelAnimationFrame: win.cancelAnimationFrame.bind(win),
  sessionStorage: win.sessionStorage,
  location: win.location,
  ResizeObserver: class { observe() {} unobserve() {} disconnect() {} },
});

const here = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = join(here, '..', '..');
mkdirSync(join(WEB_ROOT, '.svelte-kit'), { recursive: true });
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'typed-data-passkey-offer.'));
afterAll(() => rmSync(OUT_DIR, { recursive: true, force: true }));

const require = createRequire(import.meta.url);
interface SvelteClient {
  mount: (component: unknown, options: { target: HTMLElement; props: Record<string, unknown> }) => unknown;
  unmount: (app: unknown) => void;
  flushSync: () => void;
}
const SVELTE_CLIENT = pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/index-client.js')).href;
const { mount, unmount, flushSync } = (await import(SVELTE_CLIENT)) as SvelteClient;

// ---- shared test harness state --------------------------------------------

type Shared = {
  offer: () => Promise<ApprovalPasskeyNeed>;
  offerCalls: unknown[][];
  signCalls: unknown[][];
};
const store = globalThis as unknown as { __typedDataPasskeyOffer: Shared };
const shared = (): Shared => store.__typedDataPasskeyOffer;
const reset = (offer: () => Promise<ApprovalPasskeyNeed>) => {
  store.__typedDataPasskeyOffer = { offer, offerCalls: [], signCalls: [] };
};

const ORIGIN = 'https://cli.tinycloud.xyz';
const KEY = {
  id: 'key_1',
  address: '0x1111111111111111111111111111111111111111',
  keyIndex: 0,
  keyType: 'MANAGED',
  label: 'Key',
};
const TYPED_DATA = {
  domain: { name: 'Example', version: '1', chainId: 1 },
  types: { Mail: [{ name: 'contents', type: 'string' }] },
  primaryType: 'Mail',
  message: { contents: 'Hello' },
};
const stepUpOffer = (challengeToken: string): ApprovalPasskeyNeed => ({
  required: true,
  challengeToken,
  options: { challenge: 'abc' },
  stepUp: {
    methods: ['email', 'qr_passkey'],
    sessionSkipEligible: false,
    callerLabel: 'Example Desktop',
    managedSigning: true,
  },
} as unknown as ApprovalPasskeyNeed);

const EMPTY_SOURCE = '<div data-testid="sign-in"></div>';
function compileSource(source: string, name: string): string {
  const out = compile(source, { generate: 'client', dev: false, name: 'Stub', filename: `${name}.svelte` }).js.code;
  const file = join(OUT_DIR, `${name}.mjs`);
  writeFileSync(file, out);
  return pathToFileURL(file).href;
}

const REAL_PASSKEY_MODULE = pathToFileURL(join(WEB_ROOT, 'src/lib/approval-passkey.ts')).href;
const baseStubs = (pageUrl: string): Record<string, string> => ({
  '$app/stores': `export const page = { subscribe(run) { run({ url: new URL(${JSON.stringify(pageUrl)}) }); return () => {}; } };`,
  '$lib/auth-client': `export const authErrorMessage = (e, fallback) => fallback;
    export const authClient = { useSession: () => ({ subscribe(run) { run({ data: { user: { id: 'user_1' }, session: { id: 'sess_1' } }, isPending: false }); return () => {}; } }) };`,
  '$lib/api': `export const api = {
    getKey: async () => ({ key: ${JSON.stringify(KEY)} }),
    listKeys: async () => ({ keys: [${JSON.stringify(KEY)}] }),
    signTypedDataPasskey: (...args) => { globalThis.__typedDataPasskeyOffer.offerCalls.push(args); return globalThis.__typedDataPasskeyOffer.offer(); },
    signTypedData: async (...args) => {
      globalThis.__typedDataPasskeyOffer.signCalls.push(args);
      return { signature: '0x${'11'.repeat(65)}', address: ${JSON.stringify(KEY.address)} };
    },
    approvalStepUp: { stopTrust: async () => {} },
  };`,
  '$lib/approval-passkey': `export * from ${JSON.stringify(REAL_PASSKEY_MODULE)};`,
  '$lib/embed-passkey': `export const isEmbedContext = () => true; export const getSessionToken = () => 'session-token';
    export const clearSessionToken = () => {};`,
  '$lib/widget-transport': `export const resolveWidgetOrigin = (raw) => raw;
    export const isFromWidgetCounterparty = () => true;`,
});

const compiledFiles = new Map<string, string>();
function compileComponent(file: string, name: string, stubs: Record<string, string>): string {
  const cached = compiledFiles.get(`${name}:${file}`);
  if (cached) return cached;
  const compiled = compile(readFileSync(file, 'utf8'), { generate: 'client', dev: false, name: 'Subject', filename: file });
  let code = '';
  let cursor = 0;
  for (const match of compiled.js.code.matchAll(/from\s+['"]([^'"]+)['"]/g)) {
    code += compiled.js.code.slice(cursor, match.index);
    const spec = match[1]!;
    let target = spec;
    if (spec in stubs) {
      const stubFile = join(OUT_DIR, `${name}-${spec.replace(/[^A-Za-z0-9]/g, '_')}.mjs`);
      writeFileSync(stubFile, stubs[spec]!);
      target = pathToFileURL(stubFile).href;
    } else if (spec === 'svelte') target = SVELTE_CLIENT;
    else if (spec === '@openkey/capability-review') {
      target = pathToFileURL(join(WEB_ROOT, '..', '..', 'packages', 'capability-review', 'src', 'index.ts')).href;
    } else if (spec.startsWith('$lib/') && spec.endsWith('.svelte')) {
      target = compileComponent(join(WEB_ROOT, 'src/lib', spec.slice(5)), name, stubs);
    } else if (spec.startsWith('$lib/')) target = pathToFileURL(join(WEB_ROOT, 'src/lib', spec.slice(5))).href;
    code += `from '${target}'`;
    cursor = match.index! + match[0].length;
  }
  code += compiled.js.code.slice(cursor);
  const out = join(OUT_DIR, `${name}-${file.replace(/[^A-Za-z0-9]/g, '_')}.mjs`);
  writeFileSync(out, code);
  const url = pathToFileURL(out).href;
  compiledFiles.set(`${name}:${file}`, url);
  return url;
}

const PAGES = [
  {
    name: 'sign-typed-data',
    file: join(WEB_ROOT, 'src/routes/widget/sign-typed-data/+page.svelte'),
    url: `https://openkey.test/widget/sign-typed-data?origin=${encodeURIComponent(ORIGIN)}`,
  },
  {
    name: 'embed/sign-typed-data',
    file: join(WEB_ROOT, 'src/routes/widget/embed/sign-typed-data/+page.svelte'),
    url: `https://openkey.test/widget/embed/sign-typed-data?origin=${encodeURIComponent(ORIGIN)}`,
  },
] as const;

const emptyUrl = compileSource(EMPTY_SOURCE, 'empty');
const Pages: Record<string, unknown> = {};
for (const page of PAGES) {
  const safeName = page.name.replace(/[^A-Za-z0-9]/g, '_');
  const stubs: Record<string, string> = {
    ...baseStubs(page.url),
    '$lib/components/auth/embedded-sign-in.svelte': `export { default } from '${emptyUrl}';`,
    ...termsAcceptedStubs(emptyUrl),
  };
  Pages[page.name] = (await import(compileComponent(page.file, safeName, stubs))).default;
}

async function until(condition: () => boolean, what: string): Promise<void> {
  for (let i = 0; i < 2000; i++) {
    flushSync();
    if (condition()) return;
    await Promise.resolve();
  }
  throw new Error(`timed out waiting for ${what}: ${document.body.textContent?.slice(0, 300)}`);
}

const deferred = <T>() => Promise.withResolvers<T>();

function dispatchRequest(contents = 'Hello') {
  win.dispatchEvent(new win.MessageEvent('message', {
    origin: ORIGIN,
    data: {
      type: 'openkey:signTypedData:request',
      data: {
        ...TYPED_DATA,
        message: { contents },
        keyId: KEY.id,
      },
    },
  }));
}

async function withPage(
  pageName: 'sign-typed-data' | 'embed/sign-typed-data',
  offer: () => Promise<ApprovalPasskeyNeed>,
  body: (screen: {
    signButton: () => HTMLButtonElement;
    text: () => string;
    currentStepUp: () => ApprovalStepUpRequest | null;
  }) => Promise<void>,
) {
  reset(offer);
  const realPublicKeyCredential = (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential;
  delete (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential;

  // Neither typed-data page removes its message listener on unmount, so capture and detach per test.
  const messageListeners: Array<{ listener: Parameters<typeof win.addEventListener>[1] }> = [];
  const realAddEventListener = win.addEventListener.bind(win);
  win.addEventListener = ((type: string, listener: Parameters<typeof win.addEventListener>[1], options?: Parameters<typeof win.addEventListener>[2]) => {
    if (type === 'message') messageListeners.push({ listener });
    return realAddEventListener(type, listener, options);
  }) as typeof win.addEventListener;

  let open: ApprovalStepUpRequest | null = null;
  const stopWatching = approvalStepUpRequest.subscribe((request) => { open = request; });

  const realConsole = { error: console.error, log: console.log, warn: console.warn };
  console.error = () => {};
  console.log = () => {};
  console.warn = () => {};

  const target = document.createElement('div');
  document.body.appendChild(target);
  const app = mount(Pages[pageName], { target, props: {} });
  try {
    await until(() => messageListeners.length > 0, 'the message listener');
    dispatchRequest();
    const signButton = () => [...target.querySelectorAll('button')].find((button) => {
      const label = button.textContent?.trim();
      return label === 'Sign Data' || label === 'Signing...';
    }) as HTMLButtonElement;
    await until(() => signButton() !== undefined, 'the Sign Data button');
    await body({
      signButton,
      text: () => target.textContent ?? '',
      currentStepUp: () => open,
    });
  } finally {
    (open as ApprovalStepUpRequest | null)?.cancel();
    stopWatching();
    unmount(app);
    win.addEventListener = realAddEventListener;
    for (const { listener } of messageListeners) {
      win.removeEventListener('message', listener);
    }
    target.remove();
    (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential = realPublicKeyCredential;
    Object.assign(console, realConsole);
  }
}

for (const { name } of PAGES) {
  describe(`${name} step-up passkey offer refresh`, () => {
    test('expired step-up clears passkeyOffer, fetches a fresh offer, keeps Sign Data disabled while pending, and retries with the new challenge', async () => {
      const second = deferred<ApprovalPasskeyNeed>();
      let fetches = 0;
      await withPage(
        name,
        () => (++fetches === 1 ? Promise.resolve(stepUpOffer('challenge-1')) : second.promise),
        async ({ signButton, text, currentStepUp }) => {
          await until(() => shared().offerCalls.length === 1 && !signButton().disabled, 'first offer ready');

          signButton().click();
          await until(() => currentStepUp()?.challengeToken === 'challenge-1', 'first step-up dialog');
          currentStepUp()!.expire();

          await until(() => text().includes(approvalStepUpExpiredMessage), 'expired step-up message');
          await until(() => shared().offerCalls.length === 2, 'fresh offer request');
          flushSync();

          expect(shared().signCalls).toEqual([]);
          expect(signButton().disabled).toBe(true);

          second.resolve(stepUpOffer('challenge-2'));
          await until(() => !signButton().disabled, 'second offer ready');
          expect(shared().signCalls).toEqual([]);

          signButton().click();
          await until(() => currentStepUp()?.challengeToken === 'challenge-2', 'second step-up dialog');
          currentStepUp()!.resolve('step-up-2');

          await until(() => shared().signCalls.length === 1, 'sign request after retry');
          const [keyId, , assertion, , approvalStepUpId] = shared().signCalls[0]!;
          expect(keyId).toBe(KEY.id);
          expect(assertion).toBeUndefined();
          expect(approvalStepUpId).toBe('step-up-2');
        },
      );
    });

    test('cancelled step-up keeps the existing offer without refetching', async () => {
      await withPage(
        name,
        async () => stepUpOffer('challenge-1'),
        async ({ signButton, text, currentStepUp }) => {
          await until(() => shared().offerCalls.length === 1 && !signButton().disabled, 'first offer ready');

          signButton().click();
          await until(() => currentStepUp()?.challengeToken === 'challenge-1', 'first step-up dialog');
          currentStepUp()!.cancel();

          await until(() => text().includes(approvalStepUpCancelledMessage), 'cancelled step-up message');
          await until(() => !signButton().disabled, 'Sign Data re-enabled');
          expect(shared().offerCalls).toHaveLength(1);
          expect(shared().signCalls).toEqual([]);

          signButton().click();
          await until(() => currentStepUp()?.challengeToken === 'challenge-1', 'reused offer challenge');
        },
      );
    });

    test('expired step-up from an older request version does not clear or refetch the newer request offer', async () => {
      let fetches = 0;
      await withPage(
        name,
        async () => stepUpOffer(++fetches === 1 ? 'challenge-1' : 'challenge-v2'),
        async ({ signButton, text, currentStepUp }) => {
          await until(() => shared().offerCalls.length === 1 && !signButton().disabled, 'first offer ready');

          signButton().click();
          await until(() => currentStepUp()?.challengeToken === 'challenge-1', 'first step-up dialog');
          const firstStepUp = currentStepUp()!;

          dispatchRequest('Updated');
          await until(() => shared().offerCalls.length === 2 && !signButton().disabled, 'second request offer ready');

          firstStepUp.expire();
          for (let i = 0; i < 10; i++) {
            flushSync();
            await Promise.resolve();
          }

          expect(shared().offerCalls).toHaveLength(2);
          expect(signButton().disabled).toBe(false);
          expect(text()).not.toContain(approvalStepUpExpiredMessage);
          expect(shared().signCalls).toEqual([]);
        },
      );
    });
  });
}
