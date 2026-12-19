// Mounts the production sign widgets (widget/sign and widget/embed/sign) and standalone account setup page
// (widget/account-setup) with the real AccountSetupCard and AccountSetupFlow components. Verifies that:
// - Host-signing refusals with `accountSetup: 'required'` run one-screen account setup inline without spawning a
//   nested popup window (passkey confirmation, email code, `present` fast-path, and the window-without-passkeys notice).
// - An account OpenKey's default sets up (prepare answers `published`, Auto-Sign on) completes with no screen and no tap.
// - Neither sign widget ever opens a second window (no second OpenKey sign-in), even when WebAuthn needs a top-level
//   context in an iframe: the step stays in the same view with a notice, and Skip goes on (ACCOUNT_SETUP_SKIPPED once,
//   the card never comes back for the request).
// - The standalone page offers Skip signed in or not, and answers `skipped`.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import { makeRecapResource, siweWithResources } from '../../../../packages/capability-review/test/fixtures/index';
import type {
  AccountSetupApprovalProof,
  AccountSetupHandoffResult,
  AccountSetupPrepared,
  AccountSetupState,
  AccountSetupStepUp,
} from './account-setup';
import type { ApprovalPasskeyAssertion, ApprovalPasskeyOffer } from './approval-passkey';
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
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'page-account-setup.'));
afterAll(() => rmSync(OUT_DIR, { recursive: true, force: true }));

const require = createRequire(import.meta.url);
interface SvelteClient {
  mount: (component: unknown, options: { target: HTMLElement; props: Record<string, unknown> }) => unknown;
  unmount: (app: unknown) => void;
  flushSync: () => void;
}
const SVELTE_CLIENT = pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/index-client.js')).href;
const { mount, unmount, flushSync } = (await import(SVELTE_CLIENT)) as SvelteClient;

const APP_ORIGIN = 'https://app.example';
const KEY = {
  id: 'key_1',
  address: '0xd559CCd9EB87c530A9a349262669386dE93cf412',
  publicKey: '0x02',
  keyIndex: 0,
  keyType: 'MANAGED' as const,
  label: 'Primary',
  createdAt: '2026-01-01T00:00:00Z',
  isPrimary: true,
};
const ASSERTION: ApprovalPasskeyAssertion = {
  challengeToken: 'setup-challenge-1',
  response: { id: 'cred-1' } as unknown as ApprovalPasskeyAssertion['response'],
};
const READY_PREPARE: AccountSetupPrepared = {
  state: 'ready',
  id: 'setup-1',
  record: JSON.stringify({ version: 2, subject: `did:pkh:eip155:1:${KEY.address}` }),
  nodeUrl: 'https://node.tinycloud.xyz',
  placement: 'tinycloud',
  nodeDid: 'did:key:z6Mktest',
  expiresAt: new Date(Date.now() + 300_000).toISOString(),
  stepUp: 'passkey',
};
const PASSKEY_STEP_UP: AccountSetupStepUp = {
  stepUp: 'passkey',
  challengeToken: 'setup-challenge-1',
  options: { challenge: 'abc' } as unknown as ApprovalPasskeyOffer['options'],
};

type Shared = {
  options: { onRequest: (request: unknown) => void } | null;
  responses: Record<string, unknown>[];
  prepareCalls: unknown[][];
  stepUpCalls: string[];
  sendCodeCalls: string[];
  approveCalls: Array<{ id: string; proof: AccountSetupApprovalProof }>;
  finishCalls: string[];
  passkeyPrompts: ApprovalPasskeyOffer[];
  popupCalls: Array<{ keyId: string | null; requestOrigin: string }>;
  embedded: boolean;
  credentialsGetAllowed: boolean | null;
  onPrepare: (keyId: string, requestOrigin: string | null, nodeUrl: string | null) => Promise<AccountSetupPrepared>;
  onStepUp: (id: string) => Promise<AccountSetupStepUp>;
  onSendCode: (id: string) => Promise<{ sent: boolean; email: string }>;
  onApprove: (id: string, proof: AccountSetupApprovalProof) => Promise<AccountSetupState>;
  onFinish: (id: string) => Promise<AccountSetupState>;
  onPasskey: (offer: ApprovalPasskeyOffer) => Promise<ApprovalPasskeyAssertion>;
  onPopup: (input: { keyId: string | null; requestOrigin: string }) => Promise<AccountSetupHandoffResult>;
};

const store = globalThis as unknown as { __inlineAccountSetup: Shared };
const shared = (): Shared => store.__inlineAccountSetup;

function resetShared(overrides: Partial<Shared> = {}) {
  store.__inlineAccountSetup = {
    options: null,
    responses: [],
    prepareCalls: [],
    stepUpCalls: [],
    sendCodeCalls: [],
    approveCalls: [],
    finishCalls: [],
    passkeyPrompts: [],
    popupCalls: [],
    embedded: true,
    credentialsGetAllowed: true,
    onPrepare: async () => READY_PREPARE,
    onStepUp: async () => PASSKEY_STEP_UP,
    onSendCode: async () => ({ sent: true, email: 'n•••@mail.com' }),
    onApprove: async () => ({ state: 'published' }),
    onFinish: async () => ({ state: 'published' }),
    onPasskey: async () => ASSERTION,
    onPopup: async () => ({ success: true, outcome: 'published' }),
    ...overrides,
  };
}

const EMPTY_SOURCE = '<div data-testid="empty-stub"></div>';
function compileSource(source: string, name: string): string {
  const out = compile(source, { generate: 'client', dev: false, name: 'Stub', filename: `${name}.svelte` }).js.code;
  const file = join(OUT_DIR, `${name}.mjs`);
  writeFileSync(file, out);
  return pathToFileURL(file).href;
}

const REAL_PASSKEY_MODULE = pathToFileURL(join(WEB_ROOT, 'src/lib/approval-passkey.ts')).href;
const REAL_ACCOUNT_SETUP_MODULE = pathToFileURL(join(WEB_ROOT, 'src/lib/account-setup.ts')).href;
const REAL_PASSKEY_SUPPORT_MODULE = pathToFileURL(join(WEB_ROOT, 'src/lib/passkey-support.ts')).href;
const emptyUrl = compileSource(EMPTY_SOURCE, 'empty');

function baseStubs(pageUrl: string, embedded: boolean, signedIn = true, passkeys = true): Record<string, string> {
  const sessionData = signedIn ? `{ user: { id: 'user_1' }, session: { id: 'session_1' } }` : 'null';
  return {
    '$app/stores': `export const page = { subscribe(run) { run({ url: new URL(${JSON.stringify(pageUrl)}) }); return () => {}; } };`,
    '$lib/auth-client': `export const authErrorMessage = (e, fallback) => fallback;
      export const authClient = { useSession: () => ({ subscribe(run) { run({ data: ${sessionData}, isPending: false }); return () => {}; } }) };`,
    '$lib/api': `export const api = {
      getKey: async () => ({ key: ${JSON.stringify(KEY)} }),
      listKeys: async () => ({ keys: [${JSON.stringify(KEY)}] }),
      signMessagePasskey: async () => ({ required: false }),
      signMessage: async () => ({ signature: '0x${'11'.repeat(65)}', address: ${JSON.stringify(KEY.address)} }),
      accountSetup: {
        keys: async () => ({ keys: [${JSON.stringify(KEY)}] }),
        prepare: async (...args) => {
          globalThis.__inlineAccountSetup.prepareCalls.push(args);
          return globalThis.__inlineAccountSetup.onPrepare(...args);
        },
        stepUp: async (id) => {
          globalThis.__inlineAccountSetup.stepUpCalls.push(id);
          return globalThis.__inlineAccountSetup.onStepUp(id);
        },
        sendEmailCode: async (id) => {
          globalThis.__inlineAccountSetup.sendCodeCalls.push(id);
          return globalThis.__inlineAccountSetup.onSendCode(id);
        },
        approve: async (id, proof) => {
          globalThis.__inlineAccountSetup.approveCalls.push({ id, proof });
          return globalThis.__inlineAccountSetup.onApprove(id, proof);
        },
        finish: async (id) => {
          globalThis.__inlineAccountSetup.finishCalls.push(id);
          return globalThis.__inlineAccountSetup.onFinish(id);
        },
      },
    };`,
    '$lib/approval-passkey': `export * from ${JSON.stringify(REAL_PASSKEY_MODULE)};
      export const confirmWithPasskey = async (offer) => {
        globalThis.__inlineAccountSetup.passkeyPrompts.push(offer);
        return globalThis.__inlineAccountSetup.onPasskey(offer);
      };`,
    '$lib/account-setup': `export * from ${JSON.stringify(REAL_ACCOUNT_SETUP_MODULE)};
      export const openAccountSetupWindow = (input) => {
        globalThis.__inlineAccountSetup.popupCalls.push(input);
        return globalThis.__inlineAccountSetup.onPopup(input);
      };
      export const readPasskeyTopLevelContext = () => ({
        embedded: globalThis.__inlineAccountSetup.embedded,
        credentialsGetAllowed: globalThis.__inlineAccountSetup.credentialsGetAllowed,
      });`,
    '$lib/embed-passkey': `export const isEmbedContext = () => ${embedded ? 'true' : 'false'};
      export const getSessionToken = () => 'session-token';
      export const withSessionCredential = (init) => init;
      export const clearSessionToken = () => {};`,
    '$lib/widget-transport': `export const createWidgetTransport = (options) => {
        globalThis.__inlineAccountSetup.options = options;
        return {
          emitReady() {},
          emitResize() {},
          emitLayoutSignal() {},
          destroy() {},
          respond(response) { globalThis.__inlineAccountSetup.responses.push(response); },
        };
      };
      export const createIframeLayoutGate = () => ({ measure() {}, changed() {}, applied() {}, isCurrent: () => false, destroy() {} });
      export const resolveWidgetOrigin = (raw) => {
        if (!raw || raw === '*') return null;
        try { const u = new URL(raw); return u.origin === raw ? raw : null; } catch { return null; }
      };
      export const isFromWidgetCounterparty = (event, origin, counterparty) =>
        origin !== null && counterparty !== null && event.origin === origin && event.source === counterparty;`,
    '$lib/components/auth/embedded-sign-in.svelte': `export { default } from '${emptyUrl}';`,
    ...termsAcceptedStubs(emptyUrl),
    // A window without passkeys (for example a desktop app window).
    ...(passkeys ? {} : {
      '$lib/passkey-support': `export * from ${JSON.stringify(REAL_PASSKEY_SUPPORT_MODULE)};
        export const passkeysSupportedInRuntime = () => false;`,
    }),
  };
}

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
    } else if (spec.startsWith('$lib/')) {
      target = pathToFileURL(join(WEB_ROOT, 'src/lib', spec.slice(5))).href;
    }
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

const SIGN_PAGES = [
  {
    name: 'popup',
    file: join(WEB_ROOT, 'src/routes/widget/sign/+page.svelte'),
    url: `https://openkey.test/widget/sign?origin=${encodeURIComponent(APP_ORIGIN)}`,
    embedded: false,
  },
  {
    name: 'embed',
    file: join(WEB_ROOT, 'src/routes/widget/embed/sign/+page.svelte'),
    url: `https://openkey.test/widget/embed/sign?origin=${encodeURIComponent(APP_ORIGIN)}`,
    embedded: true,
  },
] as const;

const CompiledSignPages: Record<string, unknown> = {};
const CompiledUnsupportedSignPages: Record<string, unknown> = {};
for (const page of SIGN_PAGES) {
  CompiledSignPages[page.name] = (await import(
    compileComponent(page.file, page.name, baseStubs(page.url, page.embedded))
  )).default;
  CompiledUnsupportedSignPages[page.name] = (await import(
    compileComponent(page.file, `${page.name}-unsupported`, baseStubs(page.url, page.embedded, true, false))
  )).default;
}

const StandaloneSetupPage = (await import(
  compileComponent(
    join(WEB_ROOT, 'src/routes/widget/account-setup/+page.svelte'),
    'standalone-setup',
    baseStubs('https://openkey.test/widget/account-setup', false),
  )
)).default;

const SignedOutSetupPage = (await import(
  compileComponent(
    join(WEB_ROOT, 'src/routes/widget/account-setup/+page.svelte'),
    'standalone-setup-signed-out',
    baseStubs('https://openkey.test/widget/account-setup', false, false),
  )
)).default;

function hostSiwe(): string {
  return siweWithResources([makeRecapResource({
    [`tinycloud:pkh:eip155:1:${KEY.address}:default/space`]: { 'tinycloud.space/host': [{}] },
  })], { domain: new URL(APP_ORIGIN).host, uri: APP_ORIGIN });
}

async function until(condition: () => boolean, what: string): Promise<void> {
  for (let i = 0; i < 2000; i++) {
    flushSync();
    if (condition()) return;
    await Promise.resolve();
  }
  throw new Error(`timed out waiting for ${what}: ${document.body.textContent?.slice(0, 300)}`);
}

async function withSignPage(
  pageName: 'popup' | 'embed',
  options: { passkeysFalse?: boolean; overrides?: Partial<Shared> },
  body: (ctx: { target: HTMLElement; signPrepareCalls: () => number }) => Promise<void>,
) {
  const embedded = pageName === 'embed';
  resetShared({ embedded, ...(options.overrides ?? {}) });
  let signPrepareCount = 0;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.endsWith('/api/delegate/authorize-sign-prepare')) {
      signPrepareCount += 1;
      return new Response(JSON.stringify({
        error: 'Only TinyCloud can create your TinyCloud spaces.',
        code: 'host_signing_first_party_only',
        ...(signPrepareCount === 1 ? { accountSetup: 'required' } : {}),
      }), { status: 403, headers: { 'content-type': 'application/json' } });
    }
    return new Response(JSON.stringify({}), { status: 200, headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;

  const realConsole = { error: console.error, log: console.log, warn: console.warn };
  console.error = () => {};
  console.log = () => {};
  console.warn = () => {};
  const target = document.createElement('div');
  document.body.appendChild(target);
  const Component = options.passkeysFalse ? CompiledUnsupportedSignPages[pageName] : CompiledSignPages[pageName];
  const app = mount(Component, { target, props: {} });
  try {
    await until(() => shared().options !== null, 'the widget transport');
    shared().options!.onRequest({
      requestId: 'req-setup-1',
      protocolVersion: 1,
      data: {
        message: hostSiwe(),
        keyId: KEY.id,
        jwk: { kty: 'EC' },
        host: 'https://node.tinycloud.xyz',
      },
    });
    await body({ target, signPrepareCalls: () => signPrepareCount });
  } finally {
    unmount(app);
    target.remove();
    globalThis.fetch = realFetch;
    Object.assign(console, realConsole);
  }
}

for (const { name } of SIGN_PAGES) {
  describe(`inline account setup in ${name} sign widget`, () => {
    test('completes passkey setup inline without opening a popup, then re-prepares signing', async () => {
      await withSignPage(name, {}, async ({ target, signPrepareCalls }) => {
        const setUpButton = () => target.querySelector('[data-testid="account-setup-set-up"]') as HTMLButtonElement | null;
        await until(() => setUpButton() !== null && !setUpButton()!.disabled, 'inline passkey button');

        expect(target.querySelector('[data-testid="account-setup-card"]')?.getAttribute('data-phase')).toBe('confirm');
        expect(setUpButton()!.textContent?.trim()).toBe('Approve');
        expect(target.querySelector('h2')?.textContent?.trim()).toBe('Register where your TinyCloud lives');
        expect(target.querySelector('[data-testid="account-setup-body"]')?.textContent?.trim())
          .toBe('Continue using TinyCloud hosting so apps can find your account.');
        expect(target.querySelector('[data-testid="account-setup-skip"]')?.textContent?.trim()).toBe('Skip');
        expect([...target.querySelectorAll('button')].some((b) => b.textContent?.trim().startsWith('More options'))).toBe(true);
        expect(shared().prepareCalls).toEqual([[KEY.id, APP_ORIGIN, null]]);
        expect(shared().stepUpCalls).toEqual(['setup-1']);
        expect(shared().popupCalls).toEqual([]);

        setUpButton()!.click();
        await until(() => shared().responses.length === 1, 'ACCOUNT_SETUP_COMPLETED response after inline setup');

        expect(signPrepareCalls()).toBe(2);
        expect(shared().passkeyPrompts).toHaveLength(1);
        expect(shared().approveCalls).toEqual([{ id: 'setup-1', proof: { passkeyAssertion: ASSERTION } }]);
        expect(shared().popupCalls).toEqual([]);
        expect(shared().responses).toMatchObject([
          { type: 'openkey:sign:response', success: false, error: { code: 'UNKNOWN', message: 'ACCOUNT_SETUP_COMPLETED' } },
        ]);
      });
    });

    test('completes immediately with no tap and no popup when account is already present', async () => {
      await withSignPage(name, {
        overrides: { onPrepare: async () => ({ state: 'present' }) },
      }, async ({ signPrepareCalls }) => {
        await until(() => shared().responses.length === 1, 'ACCOUNT_SETUP_COMPLETED response after present');
        expect(signPrepareCalls()).toBe(2);
        expect(shared().prepareCalls).toEqual([[KEY.id, APP_ORIGIN, null]]);
        expect(shared().stepUpCalls).toEqual([]);
        expect(shared().approveCalls).toEqual([]);
        expect(shared().popupCalls).toEqual([]);
        expect(shared().responses).toMatchObject([
          { type: 'openkey:sign:response', success: false, error: { code: 'UNKNOWN', message: 'ACCOUNT_SETUP_COMPLETED' } },
        ]);
      });
    });

    test('an account OpenKey sets up by default (Auto-Sign on) completes with no screen, no tap and no popup', async () => {
      await withSignPage(name, {
        overrides: { onPrepare: async () => ({ state: 'published' }) },
      }, async ({ signPrepareCalls }) => {
        await until(() => shared().responses.length === 1, 'ACCOUNT_SETUP_COMPLETED response after published');
        expect(signPrepareCalls()).toBe(2);
        expect(shared().stepUpCalls).toEqual([]);
        expect(shared().approveCalls).toEqual([]);
        expect(shared().popupCalls).toEqual([]);
        expect(shared().responses).toMatchObject([
          { type: 'openkey:sign:response', success: false, error: { code: 'UNKNOWN', message: 'ACCOUNT_SETUP_COMPLETED' } },
        ]);
      });
    });

    test('Skip goes on without setup: the app hears ACCOUNT_SETUP_SKIPPED once and the card does not come back', async () => {
      await withSignPage(name, {}, async ({ target, signPrepareCalls }) => {
        const skipButton = () => target.querySelector('[data-testid="account-setup-skip"]') as HTMLButtonElement | null;
        await until(() => skipButton() !== null, 'inline Skip button');
        skipButton()!.click();
        await until(() => shared().responses.length === 1, 'ACCOUNT_SETUP_SKIPPED response');
        expect(shared().responses).toMatchObject([
          { type: 'openkey:sign:response', success: false, error: { code: 'UNKNOWN', message: 'ACCOUNT_SETUP_SKIPPED' } },
        ]);
        flushSync();
        expect(target.querySelector('[data-testid="account-setup-card"]')).toBeNull();
        expect(signPrepareCalls()).toBe(1);
        expect(shared().approveCalls).toEqual([]);
        expect(shared().popupCalls).toEqual([]);
      });
    });

    test('completes email-code setup inline without opening a popup', async () => {
      await withSignPage(name, {
        overrides: {
          onPrepare: async () => ({ ...READY_PREPARE, stepUp: 'email' }),
          onStepUp: async () => ({ stepUp: 'email', email: 'n•••@mail.com' }),
        },
      }, async ({ target, signPrepareCalls }) => {
        const sendButton = () => target.querySelector('[data-testid="account-setup-send-code"]') as HTMLButtonElement | null;
        await until(() => sendButton() !== null && !sendButton()!.disabled, 'email send-code button');
        expect(shared().sendCodeCalls).toEqual([]);

        sendButton()!.click();
        const codeInput = () => target.querySelector('#account-setup-code') as HTMLInputElement | null;
        await until(() => codeInput() !== null, 'email code input');
        expect(shared().sendCodeCalls).toEqual(['setup-1']);

        codeInput()!.value = '123456';
        codeInput()!.dispatchEvent(new Event('input', { bubbles: true }));
        flushSync();
        const form = target.querySelector('form') as HTMLFormElement;
        form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));

        await until(() => signPrepareCalls() === 2, 'second authorize-sign-prepare after email code setup');
        expect(shared().approveCalls).toEqual([{ id: 'setup-1', proof: { emailCode: '123456' } }]);
        expect(shared().popupCalls).toEqual([]);
      });
    });

    test('a window without passkeys says so up front, offers Skip instead of Approve, and sends nothing', async () => {
      await withSignPage(name, { passkeysFalse: true }, async ({ target }) => {
        const notice = () => target.querySelector('[data-testid="account-setup-passkeys-unavailable"]');
        await until(() => notice() !== null, 'passkeys unavailable notice');

        expect(notice()!.textContent?.trim()).toBe("Passkeys can't open in this window. Choose Skip to continue.");
        expect(target.querySelector('[data-testid="account-setup-set-up"]')).toBeNull();
        const skip = target.querySelector('[data-testid="account-setup-skip"]') as HTMLButtonElement;
        expect(skip.textContent?.trim()).toBe('Skip');
        expect(skip.disabled).toBe(false);
        expect(shared().stepUpCalls).toEqual([]);
        expect(shared().passkeyPrompts).toEqual([]);
        expect(shared().popupCalls).toEqual([]);
        expect(shared().approveCalls).toEqual([]);
      });
    });

    test('when the passkey prompt throws NotSupportedError, Approve gives way to the notice and Skip', async () => {
      await withSignPage(name, {
        overrides: {
          onPasskey: async () => {
            throw Object.assign(new Error('not supported'), { name: 'NotSupportedError' });
          },
        },
      }, async ({ target, signPrepareCalls }) => {
        const setUpButton = () => target.querySelector('[data-testid="account-setup-set-up"]') as HTMLButtonElement | null;
        await until(() => setUpButton() !== null && !setUpButton()!.disabled, 'inline passkey button');

        setUpButton()!.click();
        const notice = () => target.querySelector('[data-testid="account-setup-passkeys-unavailable"]');
        await until(() => notice() !== null, 'passkeys unavailable notice after NotSupportedError');

        expect(notice()!.textContent?.trim()).toBe("Passkeys can't open in this window. Choose Skip to continue.");
        expect(setUpButton()).toBeNull();
        expect(target.querySelector('[data-testid="account-setup-skip"]')).not.toBeNull();
        expect(signPrepareCalls()).toBe(1);
        expect(shared().popupCalls).toEqual([]);
        expect(shared().approveCalls).toEqual([]);
      });
    });

    test('keeps user passkey dismissal inline with a retry notice and opens no popup', async () => {
      await withSignPage(name, {
        overrides: {
          onPasskey: async () => {
            throw Object.assign(new Error('The user aborted a request.'), { name: 'NotAllowedError' });
          },
        },
      }, async ({ target }) => {
        const setUpButton = () => target.querySelector('[data-testid="account-setup-set-up"]') as HTMLButtonElement | null;
        await until(() => setUpButton() !== null && !setUpButton()!.disabled, 'inline passkey button');

        setUpButton()!.click();
        await until(
          () => (target.querySelector('[role="alert"]')?.textContent ?? '').includes('The passkey prompt closed.'),
          'passkey dismissed notice',
        );

        expect(shared().popupCalls).toEqual([]);
        expect(shared().approveCalls).toEqual([]);
        expect(setUpButton()).not.toBeNull();
      });
    });
  });
}

describe('no second window from the sign widgets, even when WebAuthn needs a top-level context', () => {
  for (const [label, overrides] of [
    ['a SecurityError', {
      onPasskey: async () => { throw Object.assign(new Error('cross-origin iframe blocked'), { name: 'SecurityError' }); },
    }],
    ['a permissions-policy NotAllowedError', {
      onPasskey: async () => {
        throw Object.assign(new Error("The 'publickey-credentials-get' feature is not enabled in this document."), { name: 'NotAllowedError' });
      },
    }],
    ['a Permissions Policy that disallows publickey-credentials-get', {
      credentialsGetAllowed: false,
      onPasskey: async () => { throw Object.assign(new Error('blocked'), { name: 'SecurityError' }); },
    }],
  ] as const) {
    test(`embed stays in the same view on ${label}, opens no window, and Skip goes on`, async () => {
      await withSignPage('embed', { overrides: overrides as Partial<Shared> }, async ({ target, signPrepareCalls }) => {
        const setUpButton = () => target.querySelector('[data-testid="account-setup-set-up"]') as HTMLButtonElement | null;
        await until(() => setUpButton() !== null && !setUpButton()!.disabled, 'inline Approve button');

        setUpButton()!.click();
        await until(
          () => (target.querySelector('[role="alert"]')?.textContent ?? '').includes("Your passkey can't open inside this app."),
          'inline notice',
        );
        expect(shared().popupCalls).toEqual([]);
        expect(target.querySelector('[data-testid="account-setup-open-window"]')).toBeNull();

        (target.querySelector('[data-testid="account-setup-skip"]') as HTMLButtonElement).click();
        await until(() => shared().responses.length === 1, 'ACCOUNT_SETUP_SKIPPED response');
        expect(shared().responses).toMatchObject([{ error: { code: 'UNKNOWN', message: 'ACCOUNT_SETUP_SKIPPED' } }]);
        expect(signPrepareCalls()).toBe(1);
        expect(shared().popupCalls).toEqual([]);
      });
    });
  }

  test('top-level popup sign widget never opens a nested popup even on SecurityError', async () => {
    await withSignPage('popup', {
      overrides: {
        onPasskey: async () => {
          throw Object.assign(new Error('blocked'), { name: 'SecurityError' });
        },
      },
    }, async ({ target }) => {
      const setUpButton = () => target.querySelector('[data-testid="account-setup-set-up"]') as HTMLButtonElement | null;
      await until(() => setUpButton() !== null && !setUpButton()!.disabled, 'inline passkey button');

      setUpButton()!.click();
      await until(
        () => (target.querySelector('[role="alert"]')?.textContent ?? '').includes('The passkey prompt closed.'),
        'inline retry notice in popup',
      );
      expect(shared().popupCalls).toEqual([]);
    });
  });
});

describe('standalone /widget/account-setup route with shared flow', () => {
  test('prepares automatically, renders the one-screen setup, and transitions to done on publish', async () => {
    resetShared({ embedded: false });
    const target = document.createElement('div');
    document.body.appendChild(target);
    const app = mount(StandaloneSetupPage, { target, props: {} });
    try {
      const setUpButton = () => target.querySelector('[data-testid="account-setup-set-up"]') as HTMLButtonElement | null;
      await until(() => setUpButton() !== null && !setUpButton()!.disabled, 'standalone set-up button');
      expect(target.querySelector('h1')?.textContent?.trim()).toBe('Register where your TinyCloud lives');
      expect(target.querySelector('[data-testid="account-setup-skip"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="account-setup-card"]')?.getAttribute('data-phase')).toBe('confirm');
      expect(shared().prepareCalls).toEqual([[KEY.id, null, null]]);

      setUpButton()!.click();
      await until(
        () => target.querySelector('[data-testid="account-setup-card"]')?.getAttribute('data-phase') === 'done',
        'standalone done phase',
      );
      expect(target.querySelector('h1')?.textContent?.trim()).toBe('Your TinyCloud account is set up');
      expect(shared().approveCalls).toEqual([{ id: 'setup-1', proof: { passkeyAssertion: ASSERTION } }]);
    } finally {
      unmount(app);
      target.remove();
    }
  });

  test('an account OpenKey sets up by default shows done with no tap', async () => {
    resetShared({ embedded: false, onPrepare: async () => ({ state: 'published' }) });
    const target = document.createElement('div');
    document.body.appendChild(target);
    const app = mount(StandaloneSetupPage, { target, props: {} });
    try {
      await until(
        () => target.querySelector('[data-testid="account-setup-card"]')?.getAttribute('data-phase') === 'done',
        'standalone done phase with no tap',
      );
      expect(shared().stepUpCalls).toEqual([]);
      expect(shared().approveCalls).toEqual([]);
    } finally {
      unmount(app);
      target.remove();
    }
  });

  test('Skip on the setup screen ends the page without setting anything up', async () => {
    resetShared({ embedded: false });
    const target = document.createElement('div');
    document.body.appendChild(target);
    const app = mount(StandaloneSetupPage, { target, props: {} });
    try {
      const skip = () => target.querySelector('[data-testid="account-setup-skip"]') as HTMLButtonElement | null;
      await until(() => skip() !== null, 'Skip button');
      skip()!.click();
      await until(() => target.querySelector('h1')?.textContent?.trim() === 'Skipped', 'skipped message');
      expect(shared().approveCalls).toEqual([]);
    } finally {
      unmount(app);
      target.remove();
    }
  });

  test('signed out: Sign in, Skip and Cancel; Skip never forces a sign-in', async () => {
    resetShared({ embedded: false });
    const target = document.createElement('div');
    document.body.appendChild(target);
    const app = mount(SignedOutSetupPage, { target, props: {} });
    try {
      const skip = () => target.querySelector('[data-testid="account-setup-skip"]') as HTMLButtonElement | null;
      await until(() => skip() !== null, 'signed-out Skip button');
      expect(target.textContent).toContain('Sign in');
      skip()!.click();
      await until(() => target.querySelector('h1')?.textContent?.trim() === 'Skipped', 'skipped message');
      expect(shared().prepareCalls).toEqual([]);
    } finally {
      unmount(app);
      target.remove();
    }
  });
});

// The flow on its own, in a window without passkeys: with no Skip from the caller, and on the own-node screen, there is
// no Approve or Confirm that can't work, only plain words, a direct link to finish in TinyCloud One, and the way back.
const UnsupportedFlow = (await import(
  compileComponent(
    join(WEB_ROOT, 'src/lib/components/signing/account-setup-flow.svelte'),
    'flow-unsupported',
    baseStubs('https://openkey.test/widget/account-setup', false, true, false),
  )
)).default;

describe('account setup flow in a window without passkeys', () => {
  async function withFlow(
    overrides: Partial<Shared>,
    body: (ctx: { target: HTMLElement; cancels: unknown[]; leaves: string[] }) => Promise<void>,
  ) {
    resetShared({ embedded: false, ...overrides });
    const cancels: unknown[] = [];
    const leaves: string[] = [];
    const target = document.createElement('div');
    document.body.appendChild(target);
    const app = mount(UnsupportedFlow, { target, props: {
      key: KEY, requestOrigin: APP_ORIGIN, passkeysSupported: false,
      ondone: () => {}, oncancel: (reason: unknown) => cancels.push(reason), onleaveForTinyCloudOne: (message: string) => leaves.push(message),
    } });
    try {
      await body({ target, cancels, leaves });
    } finally {
      unmount(app);
      target.remove();
    }
  }
  const notice = (target: HTMLElement) => target.querySelector('[data-testid="account-setup-passkeys-unavailable"]');
  const link = (target: HTMLElement) => target.querySelector('[data-testid="account-setup-open-tinycloud-one"]') as HTMLAnchorElement | null;

  test('with no Skip, the screen links to TinyCloud One and closes instead of offering Approve', async () => {
    await withFlow({}, async ({ target, cancels, leaves }) => {
      await until(() => notice(target) !== null, 'passkeys unavailable notice');
      expect(notice(target)!.textContent?.trim()).toBe("Passkeys can't open in this window. Finish setup in TinyCloud One in your browser.");
      expect(target.querySelector('[data-testid="account-setup-set-up"]')).toBeNull();
      expect(target.querySelector('[data-testid="account-setup-skip"]')).toBeNull();
      expect(link(target)!.getAttribute('href')).toBe('https://tinycloud.one/?finish-setup=registry');
      expect(link(target)!.textContent?.trim()).toBe('Open TinyCloud One');
      link(target)!.addEventListener('click', (event) => event.preventDefault());
      link(target)!.click();
      expect(leaves).toEqual(['Finish setup in TinyCloud One.']);
      const close = [...target.querySelectorAll('button')].find((button) => button.textContent?.trim() === 'Close') as HTMLButtonElement;
      close.click();
      expect(cancels).toHaveLength(1);
      expect(shared().stepUpCalls).toEqual([]);
      expect(shared().approveCalls).toEqual([]);
    });
  });

  test('the own-node screen links to TinyCloud One and keeps Back instead of offering Confirm', async () => {
    await withFlow({
      onPrepare: async () => ({ ...READY_PREPARE, placement: 'custom', nodeUrl: 'https://node.example.com' } as AccountSetupPrepared),
    }, async ({ target }) => {
      await until(() => notice(target) !== null, 'own-node passkeys unavailable notice');
      expect(target.querySelector('h1')?.textContent?.trim()).toBe('Set up your account on node.example.com');
      expect(notice(target)!.textContent?.trim()).toBe("Passkeys can't open in this window. Finish setup in TinyCloud One in your browser.");
      expect(target.querySelector('[data-testid="account-setup-confirm"]')).toBeNull();
      expect(link(target)!.getAttribute('href')).toBe('https://tinycloud.one/?finish-setup=registry');
      expect(target.querySelector('[data-testid="account-setup-back"]')).not.toBeNull();
      expect(shared().approveCalls).toEqual([]);
    });
  });
});
