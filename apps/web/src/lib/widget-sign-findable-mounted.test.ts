// Mounts the production popup page (widget/sign) with its real signing adapter and approval screen on a plain sign
// request. When the passkey offer for those bytes carries the "Make your TinyCloud findable" choice, the row shows with
// its copy and ticked; the tap answers the challenge made for the current choice and sends `publishFindable` only while
// the row is ticked. Without the choice in the offer there is no row.
// approval screen are as built.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import { passkeyApprovalCopy, type ApprovalPasskeyNeed } from './approval-passkey';
import { termsAcceptedStubs } from './terms-accepted-stubs';

const win = new Window({ url: 'http://openkey.test/' });
(win as unknown as { postMessage: () => void }).postMessage = () => {};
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
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'page-passkey-offer.'));
afterAll(() => rmSync(OUT_DIR, { recursive: true, force: true }));

const require = createRequire(import.meta.url);
interface SvelteClient {
  mount: (component: unknown, options: { target: HTMLElement; props: Record<string, unknown> }) => unknown;
  unmount: (app: unknown) => void;
  flushSync: () => void;
}
const SVELTE_CLIENT = pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/index-client.js')).href;
const { mount, unmount, flushSync } = (await import(SVELTE_CLIENT)) as SvelteClient;

// ---- what the test and the pages share ------------------------------------

type Transport = { approveAndSign: () => Promise<void> };
type Shared = {
  options: { onRequest: (request: unknown) => void } | null;
  transport: (() => Transport) | null;
  offer: () => Promise<ApprovalPasskeyNeed>;
  offerCalls: unknown[][];
  signCalls: unknown[][];
  prompts: Array<ApprovalPasskeyNeed | null>;
  signErrors: unknown[];
};
const store = globalThis as unknown as { __passkeyOffer: Shared };
const shared = (): Shared => store.__passkeyOffer;
const reset = (offer: () => Promise<ApprovalPasskeyNeed>) => {
  store.__passkeyOffer = { options: null, transport: null, offer, offerCalls: [], signCalls: [], prompts: [], signErrors: [] };
};

const KEY = { id: 'key_1', address: '0x1111111111111111111111111111111111111111', keyIndex: 0, keyType: 'MANAGED', label: 'Key' };
const ASSERTION = { challengeToken: 'challenge-1', response: { id: 'credential-1' } };
const REQUIRED = { required: true, challengeToken: 'challenge-1', options: { challenge: 'abc' } } as unknown as ApprovalPasskeyNeed;
const NOT_REQUIRED: ApprovalPasskeyNeed = { required: false };

// Hands the page's transport to the test and passes everything else to the real adapter. The embed adapter holds
// Approve back until its frame has settled; the wrapper lifts only that hold.
const wrapperSource = (adapterUrl: string) => `<script>
  import Adapter from ${JSON.stringify(adapterUrl)};
  let { transport, ...rest } = $props();
  $effect(() => { globalThis.__passkeyOffer.transport = () => transport; });
</script>
<Adapter {transport} {...rest} layoutBlocked={false} />`;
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
    export const authClient = { useSession: () => ({ subscribe(run) { run({ data: { user: { id: 'user_1' } }, isPending: false }); return () => {}; } }) };`,
  '$lib/api': `export const api = {
    getKey: async () => ({ key: ${JSON.stringify(KEY)} }),
    listKeys: async () => ({ keys: [${JSON.stringify(KEY)}] }),
    signMessagePasskey: (...args) => { globalThis.__passkeyOffer.offerCalls.push(args); return globalThis.__passkeyOffer.offer(); },
    signMessage: async (...args) => {
      globalThis.__passkeyOffer.signCalls.push(args);
      const refusal = globalThis.__passkeyOffer.signErrors.shift();
      if (refusal) throw refusal;
      return { signature: '0x${'11'.repeat(65)}', address: ${JSON.stringify(KEY.address)} };
    },
  };`,
  '$lib/approval-passkey': `export * from ${JSON.stringify(REAL_PASSKEY_MODULE)};
    export const answerApprovalPasskey = async (need) => {
      globalThis.__passkeyOffer.prompts.push(need ?? null);
      return need?.required ? ${JSON.stringify(ASSERTION)} : undefined;
    };`,
  '$lib/embed-passkey': `export const isEmbedContext = () => true; export const getSessionToken = () => 'session-token';
    export const withSessionCredential = (init) => init; export const clearSessionToken = () => {};`,
  '$lib/widget-transport': `export const createWidgetTransport = (options) => {
      globalThis.__passkeyOffer.options = options;
      return { emitReady() {}, emitResize() {}, emitLayoutSignal() {}, destroy() {}, respond() {} };
    };
    export const createIframeLayoutGate = () => ({ measure() {}, changed() {}, applied() {}, isCurrent: () => false, destroy() {} });`,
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
    name: 'popup',
    file: join(WEB_ROOT, 'src/routes/widget/sign/+page.svelte'),
    url: 'https://openkey.test/widget/sign?origin=https%3A%2F%2Fcli.tinycloud.xyz',
    adapter: '$lib/components/signing/popup-signing-adapter.svelte',
    adapterFile: join(WEB_ROOT, 'src/lib/components/signing/popup-signing-adapter.svelte'),
  },
] as const;

const emptyUrl = compileSource(EMPTY_SOURCE, 'empty');
const Pages: Record<string, unknown> = {};
for (const page of PAGES) {
  const stubs: Record<string, string> = {
    ...baseStubs(page.url),
    '$lib/components/auth/embedded-sign-in.svelte': `export { default } from '${emptyUrl}';`,
    ...termsAcceptedStubs(emptyUrl),
  };
  const realAdapterUrl = compileComponent(page.adapterFile, page.name, stubs);
  stubs[page.adapter] = `export { default } from '${compileSource(wrapperSource(realAdapterUrl), `${page.name}-wrapper`)}';`;
  Pages[page.name] = (await import(compileComponent(page.file, page.name, stubs))).default;
}

// ---- the request ------------------------------------------------------------

// A plain sign-in message: no ReCap, so the page signs the exact bytes and needs the offer for them.
function plainSiwe(): string {
  const now = new Date();
  return [
    'cli.tinycloud.xyz wants you to sign in with your Ethereum account:',
    KEY.address,
    '',
    'Sign in to the demo.',
    '',
    'URI: https://cli.tinycloud.xyz',
    'Version: 1',
    'Chain ID: 1',
    'Nonce: abcdef123456',
    `Issued At: ${now.toISOString()}`,
    `Expiration Time: ${new Date(now.getTime() + 3_600_000).toISOString()}`,
  ].join('\n');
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

async function withPage(
  pageName: 'popup' | 'embed',
  offer: () => Promise<ApprovalPasskeyNeed>,
  body: (screen: {
    approve: () => HTMLButtonElement;
    alertText: () => string;
    tap: () => void;
    transport: () => Transport;
  }) => Promise<void>,
) {
  reset(offer);
  const realConsole = { error: console.error, log: console.log, warn: console.warn };
  console.error = () => {};
  console.log = () => {};
  console.warn = () => {};
  const target = document.createElement('div');
  document.body.appendChild(target);
  const app = mount(Pages[pageName], { target, props: {} });
  try {
    await until(() => shared().options !== null, 'the transport');
    shared().options!.onRequest({
      requestId: 'req-1',
      protocolVersion: 1,
      data: { message: plainSiwe(), keyId: KEY.id },
    });
    const approve = () => target.querySelector('button.approve') as HTMLButtonElement;
    await until(() => approve() !== null, 'the Approve button');
    await body({
      approve,
      alertText: () => [...target.querySelectorAll('[role="alert"]')].map((node) => node.textContent?.trim()).join(' '),
      tap: () => { approve().click(); },
      transport: () => shared().transport!(),
    });
  } finally {
    unmount(app);
    target.remove();
    Object.assign(console, realConsole);
  }
}

const FINDABLE_ASSERTION_NEED = { challengeToken: 'challenge-findable', options: { challenge: 'findable' } };
const WITH_CHOICE = { ...REQUIRED, findable: FINDABLE_ASSERTION_NEED } as unknown as ApprovalPasskeyNeed;
const COPY_TITLE = 'Make your TinyCloud findable';
const COPY_BODY = "Publishes, for anyone to see, that node.tinycloud.xyz holds your account, so apps can find it. Only if you have none yet. It can't name any other node.";

describe("the popup page's findable choice", () => {
  const row = () => document.querySelector('[data-testid="findable-row"]');
  const box = () => document.querySelector('[data-testid="findable-checkbox"]') as HTMLInputElement | null;

  test('is shown ticked with its exact copy, and a tap sends the choice with the assertion for the choice', async () => {
    await withPage('popup', async () => WITH_CHOICE, async ({ approve, tap }) => {
      await until(() => !approve().disabled, 'Approve to be ready');
      expect(row()).not.toBeNull();
      expect(row()!.textContent).toContain(COPY_TITLE);
      expect(row()!.textContent).toContain(COPY_BODY);
      expect(box()!.checked).toBe(true);

      tap();
      await until(() => shared().signCalls.length === 1, 'the sign request');

      expect(shared().prompts).toEqual([{ required: true, ...FINDABLE_ASSERTION_NEED }]);
      expect(shared().signCalls[0]!.at(-1)).toBe(true);
    });
  });

  test('unticked: the tap answers the plain challenge and sends no choice', async () => {
    await withPage('popup', async () => WITH_CHOICE, async ({ approve, tap }) => {
      await until(() => !approve().disabled, 'Approve to be ready');
      box()!.click();
      flushSync();
      expect(box()!.checked).toBe(false);

      tap();
      await until(() => shared().signCalls.length === 1, 'the sign request');

      expect(shared().prompts).toHaveLength(1);
      expect(shared().prompts[0]).toMatchObject({ required: true, challengeToken: 'challenge-1', options: { challenge: 'abc' } });
      expect(shared().signCalls[0]).not.toContain(true);
    });
  });

  test('an offer without the choice shows no row and sends no choice', async () => {
    await withPage('popup', async () => REQUIRED, async ({ approve, tap }) => {
      await until(() => !approve().disabled, 'Approve to be ready');
      expect(row()).toBeNull();

      tap();
      await until(() => shared().signCalls.length === 1, 'the sign request');

      expect(shared().signCalls[0]).not.toContain(true);
    });
  });

  const WITH_INTENT = { required: false, findable: { intent: 'intent-1' } } as unknown as ApprovalPasskeyNeed;

  test('no passkey needed: the row is shown ticked, and a tap signs with the one-use intent and no passkey prompt', async () => {
    await withPage('popup', async () => WITH_INTENT, async ({ approve, tap }) => {
      await until(() => !approve().disabled, 'Approve to be ready');
      expect(row()!.textContent).toContain(COPY_TITLE);
      expect(box()!.checked).toBe(true);

      tap();
      await until(() => shared().signCalls.length === 1, 'the sign request');

      expect(shared().prompts.filter((need) => (need as { required: boolean }).required)).toEqual([]);
      expect(shared().signCalls[0]!.at(-1)).toBe('intent-1');
      expect(shared().signCalls[0]).toContain(true);
    });
  });

  test('no passkey needed, unticked: signs as today, sending neither the choice nor the intent, with no prompt', async () => {
    await withPage('popup', async () => WITH_INTENT, async ({ approve, tap }) => {
      await until(() => !approve().disabled, 'Approve to be ready');
      box()!.click();
      flushSync();
      expect(box()!.checked).toBe(false);

      tap();
      await until(() => shared().signCalls.length === 1, 'the sign request');

      expect(shared().prompts.filter((need) => (need as { required: boolean }).required)).toEqual([]);
      expect(shared().signCalls[0]).not.toContain(true);
      expect(shared().signCalls[0]).not.toContain('intent-1');
    });
  });
});
