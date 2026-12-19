// Mounts the real login page (+page.svelte) to verify that tapping "Skip for now" on the
// post-login passkey offer remembers the dismissal per account on this device and skips the
// interstitial on subsequent email-code sign-ins for that account while leaving other accounts
// on the same device unaffected.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, beforeEach, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import { PASSKEY_ENROL_DISMISSED_KEY_PREFIX } from './passkey-sign-in';

const win = new Window({ url: 'https://openkey.test/auth/login' });
Object.defineProperty(win.navigator, 'credentials', { value: { get: async () => null }, configurable: true });
Object.assign(globalThis, {
  window: win,
  document: win.document,
  PublicKeyCredential: class {},
  HTMLElement: win.HTMLElement,
  HTMLInputElement: win.HTMLInputElement,
  HTMLFormElement: win.HTMLFormElement,
  HTMLMediaElement: win.HTMLMediaElement,
  SVGElement: win.SVGElement,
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
  localStorage: win.localStorage,
  sessionStorage: win.sessionStorage,
  location: win.location,
});

const here = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = join(here, '..', '..');
mkdirSync(join(WEB_ROOT, '.svelte-kit'), { recursive: true });
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'login-enrol.'));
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
  url: URL;
  userId: string;
  email: string;
  includeUserInSignInResponse: boolean;
  passkeys: unknown[];
  gotos: string[];
  listPasskeysCalls: number;
  getSessionCalls: number;
}

const g = globalThis as unknown as { __loginEnrol: HarnessState };

const emptyFile = join(OUT_DIR, 'empty.mjs');
writeFileSync(emptyFile, compile('<div></div>', { generate: 'client', dev: false, name: 'Empty', filename: 'empty.svelte' }).js.code);
const emptyUrl = pathToFileURL(emptyFile).href;

const STUBS: Record<string, string> = {
  '$app/navigation': `export const goto = async (path) => { globalThis.__loginEnrol.gotos.push(path); };`,
  '$app/stores': `export const page = { subscribe(fn) { fn({ url: globalThis.__loginEnrol.url }); return () => {}; } };`,
  '$lib/auth-client': `
    export const API_BASE = '';
    export const authErrorMessage = (e, fallback) => e?.message ?? fallback;
    export const confirmEmailSignUp = async () => ({ data: { user: { id: globalThis.__loginEnrol.userId } } });
    export const authClient = {
      $store: { notify() {} },
      $fetch: async () => ({}),
      getSession: async () => {
        globalThis.__loginEnrol.getSessionCalls++;
        return {
          data: {
            session: { id: 'sess-1', userId: globalThis.__loginEnrol.userId },
            user: { id: globalThis.__loginEnrol.userId, email: globalThis.__loginEnrol.email },
          },
        };
      },
      emailOtp: {
        sendVerificationOtp: async () => ({ data: { success: true } }),
      },
      signIn: {
        emailOtp: async () => ({
          data: globalThis.__loginEnrol.includeUserInSignInResponse
            ? { token: 't', user: { id: globalThis.__loginEnrol.userId, email: globalThis.__loginEnrol.email } }
            : { redirect: true, url: 'https://openkey.test/dashboard' },
        }),
        passkey: async () => ({ error: { code: 'ERROR_PASSTHROUGH_SEE_CAUSE_PROPERTY' } }),
      },
      passkey: {
        listUserPasskeys: async () => {
          globalThis.__loginEnrol.listPasskeysCalls++;
          return { data: globalThis.__loginEnrol.passkeys };
        },
        addPasskey: async () => ({ data: { id: 'pk-1' } }),
      },
    };
  `,
  '$lib/api': `export const api = { listKeys: async () => ({ keys: [{ id: 'k-1' }] }), generateKey: async () => ({}) };`,
  '$lib/social-auth': `
    export const loadConfiguredSocialProviders = async () => [];
    export const signInWithSocialPopup = async () => {};
    export const signInWithSocialRedirect = async () => {};
  `,
  '$lib/terms': `
    export const checkTerms = async () => ({ state: 'accepted' });
    export const oauthClientName = async () => null;
  `,
  '$lib/terms-release': `export const termsCheckedFirst = () => false;`,
  '$lib/console-host': `export const consoleOrigin = () => '';`,
  '$lib/components/auth/native-shell.svelte': `export { default } from '${emptyUrl}';`,
  '$lib/components/auth/social-buttons.svelte': `export { default } from '${emptyUrl}';`,
  '$lib/components/auth/new-account-confirmation.svelte': `export { default } from '${emptyUrl}';`,
  '$lib/components/auth/passkey-step-up-dialog.svelte': `export { default } from '${emptyUrl}';`,
  '$lib/components/auth/terms-check-failed.svelte': `export { default } from '${emptyUrl}';`,
  '$lib/components/auth/terms-step.svelte': `export { default } from '${emptyUrl}';`,
};

const compiledFiles = new Map<string, string>();
function compileComponent(file: string, stubs: Record<string, string>): string {
  const cached = compiledFiles.get(file);
  if (cached) return cached;
  const compiled = compile(readFileSync(file, 'utf8'), { generate: 'client', dev: false, name: 'Subject', filename: file });
  let code = '';
  let cursor = 0;
  for (const match of compiled.js.code.matchAll(/from\s+['"]([^'"]+)['"]/g)) {
    code += compiled.js.code.slice(cursor, match.index);
    const spec = match[1]!;
    let target = spec;
    if (spec in stubs) {
      const stubFile = join(OUT_DIR, `stub-${spec.replace(/[^A-Za-z0-9]/g, '_')}.mjs`);
      writeFileSync(stubFile, stubs[spec]!);
      target = pathToFileURL(stubFile).href;
    } else if (spec === 'svelte') target = SVELTE_CLIENT;
    else if (spec.startsWith('$lib/') && spec.endsWith('.svelte')) target = compileComponent(join(WEB_ROOT, 'src/lib', spec.slice(5)), stubs);
    else if (spec.startsWith('$lib/')) target = pathToFileURL(join(WEB_ROOT, 'src/lib', spec.slice(5))).href;
    code += `from '${target}'`;
    cursor = match.index! + match[0].length;
  }
  code += compiled.js.code.slice(cursor);
  const out = join(OUT_DIR, `${file.replace(/[^A-Za-z0-9]/g, '_')}.mjs`);
  writeFileSync(out, code);
  const url = pathToFileURL(out).href;
  compiledFiles.set(file, url);
  return url;
}

const LoginPage = (await import(compileComponent(join(WEB_ROOT, 'src/routes/auth/login/+page.svelte'), STUBS))).default;

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function until(condition: () => boolean, what: string): Promise<void> {
  for (let i = 0; i < 400; i++) {
    flushSync();
    if (condition()) return;
    await sleep(1);
  }
  throw new Error(`timed out waiting for ${what}: ${document.body.textContent?.slice(0, 300)}`);
}

function setInputValue(input: HTMLInputElement, value: string) {
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
}

function findButton(root: HTMLElement, label: string): HTMLButtonElement | undefined {
  return [...root.querySelectorAll('button')].find((b) => b.textContent?.trim() === label) as HTMLButtonElement | undefined;
}

async function signInByEmailCode(root: HTMLElement, email: string) {
  await until(() => Boolean(root.querySelector('#email')), 'email input');
  setInputValue(root.querySelector('#email') as HTMLInputElement, email);
  const emailForm = root.querySelector('form') as HTMLFormElement;
  emailForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));

  await until(() => Boolean(root.querySelector('#otp')), 'otp input');
  setInputValue(root.querySelector('#otp') as HTMLInputElement, '123456');
  const otpForm = root.querySelector('form') as HTMLFormElement;
  otpForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
}

async function mountLogin(options: Partial<HarnessState>, act: (root: HTMLElement) => Promise<void>) {
  g.__loginEnrol = {
    url: new URL('https://openkey.test/auth/login'),
    userId: 'user-a',
    email: 'alex@example.test',
    includeUserInSignInResponse: true,
    passkeys: [],
    gotos: [],
    listPasskeysCalls: 0,
    getSessionCalls: 0,
    ...options,
  };
  const target = document.createElement('div');
  document.body.appendChild(target);
  const app = mount(LoginPage, { target, props: {} });
  flushSync();
  try {
    await act(target);
  } finally {
    unmount(app);
    target.remove();
  }
}

describe('login page post-login passkey enrolment dismissal', () => {
  beforeEach(() => {
    win.localStorage.clear();
  });

  test('tapping Skip for now persists dismissal and skips the interstitial on next sign-in for that account', async () => {
    await mountLogin({ userId: 'user-a', email: 'alex@example.test' }, async (root) => {
      await signInByEmailCode(root, 'alex@example.test');
      await until(() => Boolean(findButton(root, 'Skip for now')), 'passkey enrolment prompt');
      expect(g.__loginEnrol.listPasskeysCalls).toBe(1);
      expect(g.__loginEnrol.gotos).toEqual([]);

      findButton(root, 'Skip for now')!.click();
      await until(() => g.__loginEnrol.gotos.includes('/dashboard'), 'post-sign-in navigation');
      expect(win.localStorage.getItem(`${PASSKEY_ENROL_DISMISSED_KEY_PREFIX}user-a`)).toBe('1');
    });

    // Next email-code sign-in for the same account goes straight to /dashboard without prompting.
    await mountLogin({ userId: 'user-a', email: 'alex@example.test' }, async (root) => {
      await signInByEmailCode(root, 'alex@example.test');
      await until(() => g.__loginEnrol.gotos.includes('/dashboard'), 'direct post-sign-in navigation');
      expect(findButton(root, 'Create a passkey')).toBeUndefined();
      expect(g.__loginEnrol.listPasskeysCalls).toBe(0);
    });

    // A different account on the same device still receives the passkey offer.
    await mountLogin({ userId: 'user-b', email: 'blair@example.test' }, async (root) => {
      await signInByEmailCode(root, 'blair@example.test');
      await until(() => Boolean(findButton(root, 'Create a passkey')), 'passkey offer for user-b');
      expect(g.__loginEnrol.listPasskeysCalls).toBe(1);
      expect(g.__loginEnrol.gotos).toEqual([]);
    });
  });

  test('resolves user id via getSession when the sign-in response omits user (OAuth redirect shape)', async () => {
    await mountLogin(
      { userId: 'oauth-user', email: 'oauth@example.test', includeUserInSignInResponse: false },
      async (root) => {
        await signInByEmailCode(root, 'oauth@example.test');
        await until(() => Boolean(findButton(root, 'Skip for now')), 'passkey prompt after getSession');
        expect(g.__loginEnrol.getSessionCalls).toBe(1);

        findButton(root, 'Skip for now')!.click();
        await until(() => g.__loginEnrol.gotos.includes('/dashboard'), 'post-sign-in navigation');
        expect(win.localStorage.getItem(`${PASSKEY_ENROL_DISMISSED_KEY_PREFIX}oauth-user`)).toBe('1');
      },
    );

    await mountLogin(
      { userId: 'oauth-user', email: 'oauth@example.test', includeUserInSignInResponse: false },
      async (root) => {
        await signInByEmailCode(root, 'oauth@example.test');
        await until(() => g.__loginEnrol.gotos.includes('/dashboard'), 'skipped prompt on repeat sign-in');
        expect(g.__loginEnrol.getSessionCalls).toBe(1);
        expect(g.__loginEnrol.listPasskeysCalls).toBe(0);
      },
    );
  });

  test('never prompts in a window without passkeys', async () => {
    const realPublicKeyCredential = (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential;
    delete (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential;
    try {
      await mountLogin(
        { userId: 'user-c', email: 'c@example.test' },
        async (root) => {
          await signInByEmailCode(root, 'c@example.test');
          await until(() => g.__loginEnrol.gotos.includes('/dashboard'), 'post-sign-in navigation without passkeys');
          expect(findButton(root, 'Create a passkey')).toBeUndefined();
          expect(g.__loginEnrol.listPasskeysCalls).toBe(0);
          expect(g.__loginEnrol.getSessionCalls).toBe(0);
        },
      );
    } finally {
      (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential = realPublicKeyCredential;
    }
  });
});
