// Mounts the production popup page (widget/sign) and embedded page (widget/embed/sign) and drives a sign-in whose app
// also asked for voiceprint access. Once the sign-in is signed the page shows the voiceprint screen; Agree records the
// grant and the app gets it with the sign-in, Decline (or closing) sends the sign-in with `declined`. Outside a popup,
// the popup page shows no screen.
//
// The signing adapters are replaced by a component that hands the page's own transport to the test; everything
// else is the page as built.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import { termsAcceptedStubs } from './terms-accepted-stubs';

const win = new Window({ url: 'http://openkey.test/' });
(win as unknown as { postMessage: () => void }).postMessage = () => {};
Object.assign(globalThis, {
  window: win,
  document: win.document,
  HTMLElement: win.HTMLElement,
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
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'page-biometrics.'));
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

type Sent = Record<string, unknown>;
type Adapter = {
  canUseAuthorizeSign: boolean;
  previewReady: boolean;
  approveAndSign: () => Promise<void>;
};
type Shared = {
  sent: Sent[];
  resizes: Array<{ height: number; layoutId?: number; step?: string }>;
  embed: boolean;
  adapter: Adapter | null;
  options: { onRequest: (request: unknown) => void } | null;
};
const store = globalThis as unknown as { __biometricPages: Shared };
const shared = (): Shared => store.__biometricPages;
const reset = (embed = false) => {
  store.__biometricPages = { sent: [], resizes: [], embed, adapter: null, options: null };
};
reset();

const KEY = { id: 'key_1', address: '0x1111111111111111111111111111111111111111', keyIndex: 0, keyType: 'MANAGED', label: 'Key' };

const ADAPTER_SOURCE = `<script>
  let { transport } = $props();
  $effect(() => { globalThis.__biometricPages.adapter = transport; });
</script>
<div data-testid="adapter"></div>`;
const EMPTY_SOURCE = '<div data-testid="sign-in"></div>';

function compileSource(source: string, name: string): string {
  const out = compile(source, { generate: 'client', dev: false, name: 'Stub', filename: `${name}.svelte` }).js.code;
  const file = join(OUT_DIR, `${name}.mjs`);
  writeFileSync(file, out);
  return pathToFileURL(file).href;
}

const baseStubs = (pageUrl: string): Record<string, string> => ({
  '$app/stores': `export const page = { subscribe(run) { run({ url: new URL(${JSON.stringify(pageUrl)}) }); return () => {}; } };`,
  '$lib/auth-client': `export const authErrorMessage = (e, fallback) => fallback;
    export const authClient = { useSession: () => ({ subscribe(run) { run({ data: { user: { id: 'user_1' } }, isPending: false }); return () => {}; } }) };`,
  '$lib/api': `export const api = { getKey: async () => ({ key: ${JSON.stringify(KEY)} }), listKeys: async () => ({ keys: [${JSON.stringify(KEY)}] }) };`,
  '$lib/embed-passkey': `export const isEmbedContext = () => globalThis.__biometricPages.embed; export const getSessionToken = () => 'session-token';
    export const withSessionCredential = (init) => ({ ...init, credentials: 'omit', headers: { ...(init?.headers ?? {}), Authorization: 'Bearer session-token' } });
    export const clearSessionToken = () => {};`,
  '$lib/widget-transport': `export const createWidgetTransport = (options) => {
      globalThis.__biometricPages.options = options;
      return {
        emitReady() {},
        emitResize(height, layoutId, step) { globalThis.__biometricPages.resizes.push({ height, layoutId, step }); },
        emitLayoutSignal() {},
        destroy() {},
        respond(message) { globalThis.__biometricPages.sent.push(message); },
      };
    };
    export const createIframeLayoutGate = (emitResize) => ({
      measure(height) { emitResize(height, 1); },
      changed() {},
      applied() {},
      canApprove: () => true,
      isCurrent: () => false,
      destroy() {},
    });`,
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

const SURFACES = [
  {
    name: 'popup',
    embed: false,
    file: join(WEB_ROOT, 'src/routes/widget/sign/+page.svelte'),
    url: 'https://openkey.test/widget/sign?origin=https%3A%2F%2Fvoiceprints.tinycloud.xyz',
    adapter: '$lib/components/signing/popup-signing-adapter.svelte',
  },
  {
    name: 'embed',
    embed: true,
    file: join(WEB_ROOT, 'src/routes/widget/embed/sign/+page.svelte'),
    url: `https://openkey.test/widget/embed/sign?origin=https%3A%2F%2Fvoiceprints.tinycloud.xyz&protocolVersion=2&requestId=req-1&keyId=${KEY.id}`,
    adapter: '$lib/components/signing/iframe-signing-adapter.svelte',
  },
] as const;
const adapterUrl = compileSource(ADAPTER_SOURCE, 'adapter');
const emptyUrl = compileSource(EMPTY_SOURCE, 'empty');
const Pages = Object.fromEntries(await Promise.all(SURFACES.map(async (surface) => [
  surface.name,
  (await import(compileComponent(surface.file, surface.name, {
    ...baseStubs(surface.url),
    [surface.adapter]: `export { default } from '${adapterUrl}';`,
    '$lib/components/auth/embedded-sign-in.svelte': `export { default } from '${emptyUrl}';`,
    ...termsAcceptedStubs(emptyUrl),
  }))).default,
]))) as Record<'popup' | 'embed', unknown>;

const ADDR = KEY.address;
const SPACE = `tinycloud:pkh:eip155:1:${ADDR}:default`;
const recap = (att: Record<string, Record<string, unknown[]>>) =>
  `urn:recap:${Buffer.from(JSON.stringify({ att, prf: [] })).toString('base64url')}`;

function siwe(): string {
  const now = new Date();
  return [
    'voiceprints.tinycloud.xyz wants you to sign in with your Ethereum account:',
    ADDR,
    '',
    'TinyCloud delegation',
    '',
    'URI: https://voiceprints.tinycloud.xyz',
    'Version: 1',
    'Chain ID: 1',
    'Nonce: abcdef123456',
    `Issued At: ${now.toISOString()}`,
    `Expiration Time: ${new Date(now.getTime() + 3_600_000).toISOString()}`,
    'Resources:',
    `- ${recap({ [`${SPACE}/notes/`]: { 'tinycloud.kv/get': [{}] } })}`,
  ].join('\n');
}

async function until(condition: () => boolean, what: string): Promise<void> {
  for (let i = 0; i < 500; i++) {
    flushSync();
    if (condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  throw new Error(`timed out waiting for ${what}: ${document.body.textContent?.slice(0, 300)}`);
}

const GRANT = { service: 'tinycloud.kv', space: SPACE, path: 'notes/', actions: ['tinycloud.kv/get'] };
const SIGNATURE = `0x${'11'.repeat(65)}`;
const COPY = { enabled: true, policyVersion: '2026-12-v1', copySha256: 'a'.repeat(64), policyUrl: '/legal/biometrics', text: 'Consent text.' };
const ASK = {
  modality: 'voiceprint', actions: ['match', 'enroll'], purpose: 'Sign in with your voice',
  retention: 'Until you revoke access', exported: false, audioStored: false,
};
const GRANTED = { status: 'granted', delegationCid: 'bafy', storageHost: 'node.tinycloud.xyz' };
const TINYCLOUD_ONLY = {
  defaultHost: 'https://node.tinycloud.xyz', hosts: [{ host: 'https://node.tinycloud.xyz', hostname: 'node.tinycloud.xyz', tinycloud: true }],
  choose: false, fixed: false,
};
const WITH_OWN_NODE = {
  ...TINYCLOUD_ONLY,
  hosts: [...TINYCLOUD_ONLY.hosts, { host: 'https://node.example.org', hostname: 'node.example.org', tinycloud: false }],
  choose: true,
};

type Call = { name: string; body: Record<string, unknown>; credentials?: RequestCredentials; headers?: Record<string, string> };

async function run(options: { surface?: 'popup' | 'embed'; popup: boolean; ask?: Record<string, unknown>; storage?: unknown; act?: (target: HTMLElement) => void }) {
  const surface = options.surface ?? 'popup';
  reset(surface === 'embed');
  const calls: Call[] = [];
  const realFetch = globalThis.fetch;
  const realConsole = { error: console.error, log: console.log, warn: console.warn };
  console.error = () => {};
  console.log = () => {};
  console.warn = () => {};
  const w = win as unknown as { close: () => void };
  const realClose = w.close;
  Object.defineProperty(win, 'opener', { configurable: true, writable: true, value: options.popup ? { postMessage() {} } : null });
  Object.defineProperty(win, 'top', { configurable: true, writable: true, value: surface === 'embed' ? {} : win });
  if (surface === 'embed') win.sessionStorage.setItem('openkey_session_token', 'session-token');
  else win.sessionStorage.clear();
  w.close = () => {};
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const name = String(input).split('/').pop() ?? '';
    const body = init?.body ? JSON.parse(String(init.body)) as Record<string, unknown> : {};
    calls.push({
      name,
      body,
      credentials: init?.credentials,
      headers: init?.headers as Record<string, string> | undefined,
    });
    let answer: unknown = { error: 'unexpected' };
    let status = 500;
    if (name === 'authorize-sign-prepare') {
      status = 200;
      answer = { authorizationContextToken: 'context-token', expiresAt: new Date(Date.now() + 300_000).toISOString() };
    }
    if (name === 'authorize-sign-preview') {
      const ids = body.selectedActionIds as string[];
      const permissions = ids.map((id) => {
        const [service, space, path, ability] = id.split('\0');
        return { service, space, path, actions: [ability] };
      });
      status = 200;
      answer = {
        signedMessage: 'signed', previewApprovalToken: 'approval', previewApprovalExpiresAt: new Date(Date.now() + 60_000).toISOString(),
        authorizationContextToken: 'context-token', selectedActionKeys: ids, permissions,
      };
    }
    if (name === 'authorize-sign') {
      status = 200;
      answer = { signature: SIGNATURE, address: ADDR, signedMessage: 'signed', selectedActionKeys: ['key-1'], permissions: [GRANT] };
    }
    if (name === 'copy') { status = 200; answer = COPY; }
    if (name === 'storage') { status = 200; answer = options.storage ?? TINYCLOUD_ONLY; }
    if (name === 'session-grants') { status = 201; answer = GRANTED; }
    return { ok: status < 300, status, headers: new Headers({ Date: new Date().toUTCString() }), json: async () => answer };
  }) as unknown as typeof fetch;
  const target = document.createElement('div');
  document.body.appendChild(target);
  const app = mount(Pages[surface], { target, props: {} });
  try {
    await until(() => shared().options !== null, 'the transport');
    shared().options!.onRequest({
      requestId: 'req-1',
      protocolVersion: surface === 'embed' ? 2 : 1,
      data: {
        message: siwe(), keyId: KEY.id, jwk: { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' },
        host: 'https://node.tinycloud.xyz',
        ...(surface === 'embed' ? { authorizationProtocolVersion: 1 } : {}),
        ...(options.ask ? { biometrics: options.ask } : {}),
      },
    });
    await until(() => shared().adapter?.canUseAuthorizeSign === true, 'the review');
    await until(() => shared().adapter?.previewReady === true, 'the preview');
    await shared().adapter!.approveAndSign();
    flushSync();
    const screen = target.querySelector('[data-testid="biometric-session-grant"]');
    const screenText = screen?.textContent ?? null;
    if (screen && surface === 'embed') {
      await until(() => shared().resizes.some((resize) => resize.step === 'biometrics'), 'the biometrics resize');
    }
    if (screen && options.act) {
      await until(() => calls.some((call) => call.name === 'copy'), 'the consent copy');
      await until(() => calls.some((call) => call.name === 'storage'), 'the storage choices');
      flushSync();
      await until(() => !(target.querySelector('[data-testid="biometric-session-grant-check"]') as HTMLInputElement).disabled, 'the checkbox');
      options.act(target);
      await until(() => shared().sent.length > 0, 'the reply');
    }
    return { calls, screenText, sent: shared().sent, resizes: shared().resizes };
  } finally {
    unmount(app);
    target.remove();
    globalThis.fetch = realFetch;
    Object.defineProperty(win, 'opener', { configurable: true, writable: true, value: null });
    Object.defineProperty(win, 'top', { configurable: true, writable: true, value: win });
    win.sessionStorage.clear();
    w.close = realClose;
    Object.assign(console, realConsole);
  }
}

const button = (target: HTMLElement, text: string) =>
  [...target.querySelectorAll('button')].find((b) => b.textContent?.trim() === text) as HTMLButtonElement;

describe.each([
  ['popup', true] as const,
  ['embed', false] as const,
])('the voiceprint screen on the %s sign page', (surface: 'popup' | 'embed', popup: boolean) => {
  test('holds the signed sign-in and shows what the site asks for', async () => {
    const result = await run({ surface, popup, ask: ASK });
    expect(result.sent).toHaveLength(0);
    expect(result.screenText).toContain('voiceprints.tinycloud.xyz');
    expect(result.screenText).toContain('Sign in with your voice');
    expect(result.screenText).toContain('voiceprints.tinycloud.xyz makes your voiceprint on your device. TinyCloud receives only a voiceprint, never audio.');
    expect(result.screenText).toContain('on the storage node shown on this screen');
    for (const phrase of ['No audio is stored', 'enclave', 'confidential', 'extracted']) expect(result.screenText).not.toContain(phrase);
    expect(result.screenText).toContain('only if you do not have one in use. Revoke or delete anytime');
    expect(result.screenText).not.toContain('operated by');
    if (surface === 'embed') {
      expect(result.resizes.some((resize) => resize.step === 'biometrics')).toBe(true);
    }
  });

  test('a stated operator is shown as what the site says, below the verified host', async () => {
    const result = await run({ surface, popup, ask: { ...ASK, legalEntity: 'Example Ltd' } });
    expect(result.screenText).toContain('voiceprints.tinycloud.xyz asks to');
    expect(result.screenText).toContain('The site says it is operated by Example Ltd. OpenKey has not checked this.');
  });

  test('Agree is off until the box is ticked; then the grant reaches the app with the sign-in', async () => {
    const result = await run({
      surface,
      popup,
      ask: ASK,
      act: (target) => {
        expect(button(target, 'Agree').disabled).toBe(true);
        (target.querySelector('[data-testid="biometric-session-grant-check"]') as HTMLInputElement).click();
        flushSync();
        button(target, 'Agree').click();
      },
    });
    const grantCall = result.calls.find((call) => call.name === 'session-grants')!;
    expect(grantCall.body).toEqual({
      siwe: 'signed', signature: SIGNATURE, requestOrigin: 'https://voiceprints.tinycloud.xyz', biometrics: ASK,
      consent: { accepted: true, ageVerified18Plus: true, policyVersion: COPY.policyVersion, copySha256: COPY.copySha256 },
    });
    if (surface === 'embed') {
      expect(grantCall.credentials).toBe('omit');
      expect(grantCall.headers?.Authorization).toBe('Bearer session-token');
    }
    expect(result.sent).toHaveLength(1);
    expect(result.sent[0]).toMatchObject({ success: true, data: { signature: SIGNATURE, signedMessage: 'signed', biometrics: GRANTED } });
  });

  test('an owner with their own node can keep the voiceprint there; the choice goes with the grant', async () => {
    const result = await run({
      surface,
      popup,
      ask: ASK,
      storage: WITH_OWN_NODE,
      act: (target) => {
        const chooser = target.querySelector('[data-testid="storage-host-chooser"]');
        expect(chooser?.textContent).toContain('node.example.org');
        (target.querySelector('input[value="https://node.example.org"]') as HTMLInputElement).click();
        (target.querySelector('[data-testid="biometric-session-grant-check"]') as HTMLInputElement).click();
        flushSync();
        button(target, 'Agree').click();
      },
    });
    const grantBody = result.calls.find((call) => call.name === 'session-grants')!.body;
    expect(grantBody.storageHost).toBe('https://node.example.org');
  });

  test('Decline sends the sign-in with declined and records nothing', async () => {
    const result = await run({ surface, popup, ask: ASK, act: (target) => button(target, 'Decline').click() });
    expect(result.calls.some((call) => call.name === 'session-grants')).toBe(false);
    expect(result.sent[0]).toMatchObject({ success: true, data: { signature: SIGNATURE, biometrics: { status: 'declined' } } });
  });

  test('a malformed ask, or none, leaves the sign-in as it was', async () => {
    for (const ask of [undefined, { ...ASK, template: [0.1] }]) {
      const result = await run({ surface, popup, ask });
      expect(result.screenText).toBeNull();
      expect(result.sent).toHaveLength(1);
      expect('biometrics' in (result.sent[0]!.data as Record<string, unknown>)).toBe(false);
    }
  });
});

test('popup page outside a popup shows no screen and tells the app a popup is needed', async () => {
  const result = await run({ surface: 'popup', popup: false, ask: ASK });
  expect(result.screenText).toBeNull();
  expect(result.sent[0]).toMatchObject({ success: true, data: { biometrics: { status: 'error', code: 'popup_required' } } });
});
