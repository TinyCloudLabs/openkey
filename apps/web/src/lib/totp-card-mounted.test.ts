// TC-1441: mounts the Settings authenticator app card against a fake API and walks setup, cancel and removal.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Window } from 'happy-dom';

// happy-dom globals before the Svelte client runtime loads; another test file may have installed some already.
{
  const existing: unknown = Reflect.get(globalThis, 'window');
  const win = existing instanceof Window ? existing : new Window({ url: 'https://openkey.test/dashboard/settings' });
  for (const name of [
    'window', 'document', 'HTMLElement', 'HTMLInputElement', 'HTMLFormElement', 'HTMLMediaElement', 'SVGElement', 'Element', 'Node', 'Text',
    'Comment', 'navigator', 'CustomEvent', 'Event', 'SubmitEvent', 'KeyboardEvent', 'MouseEvent', 'MutationObserver',
    'getComputedStyle', 'requestAnimationFrame', 'cancelAnimationFrame',
  ]) {
    // A fresh window replaces Bun's own Event and navigator; a shared one only fills what is missing.
    if (win === existing && Reflect.get(globalThis, name) !== undefined) continue;
    const value: unknown = name === 'window' ? win : Reflect.get(win, name);
    Reflect.set(globalThis, name, typeof value === 'function' && /^[a-z]/.test(name) ? value.bind(win) : value);
  }
}

const { compile } = await import('svelte/compiler');
const require = createRequire(import.meta.url);
const SVELTE_CLIENT = pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/index-client.js')).href;
interface SvelteClient {
  mount: (component: unknown, options: { target: HTMLElement; props: Record<string, unknown> }) => unknown;
  unmount: (app: unknown) => void;
  flushSync: () => void;
}
const { mount, unmount, flushSync } = (await import(SVELTE_CLIENT)) as SvelteClient;

const here = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = join(here, '..', '..');
mkdirSync(join(WEB_ROOT, '.svelte-kit'), { recursive: true });
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'totp-card.'));
afterAll(() => rmSync(OUT_DIR, { recursive: true, force: true }));

interface Harness {
  status: { enrolled: boolean; pending: boolean; verifiedAt: string | null };
  calls: Array<{ method: string; path: string; body: unknown }>;
  passkeySteps: number;
  emailVerifies: Array<[string, string]>;
  confirmReply: { status: number; body: unknown };
}
const g = globalThis as unknown as { __totpCard: Harness };

const STUBS: Record<string, string> = {
  '$lib/passkey-step-up': `
    export const verifyWithExistingPasskey = async () => { globalThis.__totpCard.passkeySteps++; };
    export const verifyPasskeyStepUpCode = async (purpose, code) => { globalThis.__totpCard.emailVerifies.push([purpose, code]); };
  `,
};

const compiledFiles = new Map<string, string>();
function compileComponent(file: string): string {
  const cached = compiledFiles.get(file);
  if (cached) return cached;
  const compiled = compile(readFileSync(file, 'utf8'), { generate: 'client', dev: false, name: 'Subject', filename: file });
  let code = '';
  let cursor = 0;
  for (const match of compiled.js.code.matchAll(/from\s+['"]([^'"]+)['"]/g)) {
    code += compiled.js.code.slice(cursor, match.index);
    const spec = match[1]!;
    let target = spec;
    if (spec in STUBS) {
      const stubFile = join(OUT_DIR, `stub-${spec.replace(/[^A-Za-z0-9]/g, '_')}.mjs`);
      writeFileSync(stubFile, STUBS[spec]!);
      target = pathToFileURL(stubFile).href;
    } else if (spec === 'svelte') target = SVELTE_CLIENT;
    else if (spec.startsWith('$lib/') && spec.endsWith('.svelte')) target = compileComponent(join(WEB_ROOT, 'src/lib', spec.slice(5)));
    else if (spec.startsWith('$lib/')) target = pathToFileURL(join(WEB_ROOT, 'src/lib', `${spec.slice(5)}.ts`)).href;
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

const TotpCard = (await import(compileComponent(join(WEB_ROOT, 'src/lib/components/settings/TotpCard.svelte')))).default;

const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const URI = `otpauth://totp/OpenKey%3Aalex%40example.test?secret=${SECRET}&issuer=OpenKey&algorithm=SHA1&digits=6&period=30`;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const h = g.__totpCard;
  const path = new URL(String(input), 'https://openkey.test').pathname;
  const method = init?.method ?? 'GET';
  const body = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined;
  h.calls.push({ method, path, body });
  if (path === '/api/account/totp') return json(200, h.status);
  if (path === '/api/account/totp/begin') {
    h.status = { enrolled: false, pending: true, verifiedAt: null };
    return json(200, { status: 'started', secret: SECRET, otpauthUri: URI });
  }
  if (path === '/api/account/totp/confirm') {
    if (h.confirmReply.status === 200) h.status = { enrolled: true, pending: false, verifiedAt: new Date().toISOString() };
    return json(h.confirmReply.status, h.confirmReply.body);
  }
  if (path === '/api/account/totp/remove') {
    h.status = { enrolled: false, pending: false, verifiedAt: null };
    return json(200, { removed: true });
  }
  if (path === '/api/account/step-up/email-otp/send') return json(200, { status: true });
  return json(404, { error: 'not found' });
}) as typeof fetch;

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
async function until(condition: () => boolean, what: string): Promise<void> {
  for (let i = 0; i < 400; i++) {
    flushSync();
    if (condition()) return;
    await sleep(1);
  }
  throw new Error(`timed out waiting for ${what}: ${document.body.textContent?.replace(/\s+/g, ' ').slice(0, 400)}`);
}
const button = (root: HTMLElement, label: string) =>
  [...root.querySelectorAll('button')].find((b) => b.textContent?.trim() === label) as HTMLButtonElement | undefined;
function type(input: HTMLInputElement, value: string) {
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
}
function submit(root: HTMLElement) {
  root.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
}

async function withCard(state: Partial<Harness> & { stepUpPasskeys: number | null }, act: (root: HTMLElement) => Promise<void>) {
  const { stepUpPasskeys, ...rest } = state;
  g.__totpCard = {
    status: { enrolled: false, pending: false, verifiedAt: null },
    calls: [], passkeySteps: 0, emailVerifies: [], confirmReply: { status: 200, body: { status: 'enrolled' } },
    ...rest,
  };
  const target = document.createElement('div');
  document.body.appendChild(target);
  const app = mount(TotpCard, { target, props: { stepUpPasskeys } });
  flushSync();
  try {
    await act(target);
  } finally {
    unmount(app);
    target.remove();
  }
}

describe('Settings authenticator app card', () => {
  test('with a passkey: one tap confirms with it, shows the QR code, key, link and code field, then enrols', async () => {
    await withCard({ stepUpPasskeys: 1 }, async (root) => {
      await until(() => Boolean(button(root, 'Set up authenticator app')), 'set-up button');
      expect(root.textContent).toContain('second way to confirm sensitive actions');
      button(root, 'Set up authenticator app')!.click();
      await until(() => Boolean(root.querySelector('#totp-setup-code')), 'setup view');

      expect(g.__totpCard.passkeySteps).toBe(1);
      expect(g.__totpCard.calls.some((c) => c.path.endsWith('/email-otp/send'))).toBe(false);
      expect(root.querySelector('[role="img"] svg')).not.toBeNull();
      expect(root.textContent).toContain('JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP');
      const link = [...root.querySelectorAll('a')].find((a) => a.textContent?.trim() === 'Open in authenticator app');
      expect(link?.getAttribute('href')).toBe(URI);
      expect(root.textContent).toContain('Scan the code or enter the key in your authenticator app, then type the 6-digit code it shows.');
      const input = root.querySelector('#totp-setup-code') as HTMLInputElement;
      expect(input.getAttribute('inputmode')).toBe('numeric');
      expect(input.getAttribute('autocomplete')).toBe('one-time-code');
      expect(input.getAttribute('maxlength')).toBe('6');

      type(input, '123456');
      submit(root);
      await until(() => root.textContent!.includes('Authenticator app added.'), 'enrolled notice');
      await until(() => root.textContent!.includes('Can confirm key exports from'), 'maturity line');
      expect(g.__totpCard.calls.find((c) => c.path.endsWith('/confirm'))?.body).toEqual({ code: '123456' });
      expect(root.textContent).not.toContain('JBSW');
      expect(root.querySelector('svg')).toBeNull();
    });
  });

  test('a wrong code keeps the setup open with plain copy', async () => {
    await withCard({
      stepUpPasskeys: 1, confirmReply: { status: 400, body: { error: "That code didn't work.", code: 'totp_invalid' } },
    }, async (root) => {
      await until(() => Boolean(button(root, 'Set up authenticator app')), 'set-up button');
      button(root, 'Set up authenticator app')!.click();
      await until(() => Boolean(root.querySelector('#totp-setup-code')), 'setup view');
      type(root.querySelector('#totp-setup-code') as HTMLInputElement, '000000');
      submit(root);
      await until(() => Boolean(root.querySelector('[role="alert"]')), 'error');
      expect(root.querySelector('[role="alert"]')!.textContent).toContain('Enter the 6-digit code your authenticator app shows now');
      expect(root.querySelector('#totp-setup-code')).not.toBeNull();
    });
  });

  test('without a passkey: an inline email code confirms; cancel clears the key and offers a restart', async () => {
    await withCard({ stepUpPasskeys: 0 }, async (root) => {
      await until(() => Boolean(button(root, 'Set up authenticator app')), 'set-up button');
      button(root, 'Set up authenticator app')!.click();
      await until(() => Boolean(root.querySelector('#totp-email-code')), 'email code field');
      expect(g.__totpCard.calls.find((c) => c.path.endsWith('/email-otp/send'))?.body).toEqual({ purpose: 'totp_register' });
      expect(root.querySelector('#totp-remove-code')).toBeNull();

      type(root.querySelector('#totp-email-code') as HTMLInputElement, '654321');
      submit(root);
      await until(() => Boolean(root.querySelector('#totp-setup-code')), 'setup view');
      expect(g.__totpCard.emailVerifies).toEqual([['totp_register', '654321']]);
      expect(g.__totpCard.passkeySteps).toBe(0);

      button(root, 'Cancel')!.click();
      await until(() => Boolean(button(root, 'Restart setup')), 'restart offer');
      expect(root.textContent).not.toContain('JBSW');
    });
  });

  test('a mature app shows ready; removing without a passkey asks for both codes at once', async () => {
    const verifiedAt = new Date(Date.now() - 48 * 3600_000).toISOString();
    await withCard({ stepUpPasskeys: 0, status: { enrolled: true, pending: false, verifiedAt } }, async (root) => {
      await until(() => root.textContent!.includes('Ready to confirm key exports'), 'ready line');
      expect(root.textContent).toContain('Added ');
      button(root, 'Remove')!.click();
      flushSync();
      expect(g.__totpCard.calls.some((c) => c.path.endsWith('/email-otp/send'))).toBe(false);
      button(root, 'Remove')!.click();
      await until(() => Boolean(root.querySelector('#totp-remove-code')), 'remove code fields');
      expect(g.__totpCard.calls.find((c) => c.path.endsWith('/email-otp/send'))?.body).toEqual({ purpose: 'totp_remove' });

      type(root.querySelector('#totp-email-code') as HTMLInputElement, '111111');
      type(root.querySelector('#totp-remove-code') as HTMLInputElement, '222222');
      submit(root);
      await until(() => root.textContent!.includes('Authenticator app removed.'), 'removed notice');
      expect(g.__totpCard.emailVerifies).toEqual([['totp_remove', '111111']]);
      expect(g.__totpCard.calls.find((c) => c.path.endsWith('/remove'))?.body).toEqual({ code: '222222' });
      await until(() => Boolean(button(root, 'Set up authenticator app')), 'set-up button again');
    });
  });

  test('removing with a passkey sends no code', async () => {
    await withCard({ stepUpPasskeys: 2, status: { enrolled: true, pending: false, verifiedAt: new Date().toISOString() } }, async (root) => {
      await until(() => root.textContent!.includes('Can confirm key exports from'), 'maturity line');
      button(root, 'Remove')!.click();
      flushSync();
      button(root, 'Remove')!.click();
      await until(() => root.textContent!.includes('Authenticator app removed.'), 'removed notice');
      expect(g.__totpCard.passkeySteps).toBe(1);
      expect(g.__totpCard.calls.find((c) => c.path.endsWith('/remove'))?.body).toEqual({});
    });
  });
});
