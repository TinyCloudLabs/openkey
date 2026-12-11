// TC-1441: mounts the pending key export banner against a fake API: countdown, one-tap cancel, freeze with a
// confirmation, the bootstrap preload, and its place above the Terms gate in the root layout.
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
  const win = existing instanceof Window ? existing : new Window({ url: 'https://openkey.test/dashboard' });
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
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'pending-export-banner.'));
afterAll(() => rmSync(OUT_DIR, { recursive: true, force: true }));

const STUBS: Record<string, string> = {};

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


const Banner = (await import(compileComponent(join(WEB_ROOT, 'src/lib/components/export/PendingExportBanner.svelte')))).default;
const bootstrap = await import(pathToFileURL(join(WEB_ROOT, 'src/lib/account-bootstrap.ts')).href) as typeof import('./account-bootstrap');
const keyExport = await import(pathToFileURL(join(WEB_ROOT, 'src/lib/key-export.ts')).href) as typeof import('./key-export');

const HOUR = 3_600_000;
// Built at run time, like the artifact audit's fixtures: 0x1234…abcd.
const ADDRESS = `0x1234${'567890ab'.repeat(4)}abcd`;
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

function activeExport(overrides: Record<string, unknown> = {}) {
  const serverNow = new Date();
  return {
    id: 'exp_1', keyId: 'key_1', keyLabel: 'Main', keyAddress: ADDRESS, status: 'PENDING_TIMELOCK',
    requestedAt: new Date(serverNow.getTime() - HOUR).toISOString(),
    unlockAt: new Date(serverNow.getTime() + 23 * HOUR).toISOString(),
    claimExpiresAt: new Date(serverNow.getTime() + 47 * HOUR).toISOString(),
    serverNow: serverNow.toISOString(), ...overrides,
  };
}

type Call = { method: string; path: string; body: unknown; credentials?: RequestCredentials; authorization?: string | null };
const state: { active: unknown; calls: Call[]; cancelStatus: number } = { active: null, calls: [], cancelStatus: 200 };

globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const path = new URL(String(input), 'https://openkey.test').pathname;
  const method = init?.method ?? 'GET';
  const headers = new Headers(init?.headers);
  state.calls.push({ method, path, body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined, credentials: init?.credentials, authorization: headers.get('authorization') });
  if (path === '/api/account/exports/active') return json(200, { activeExport: state.active, eligibility: null });
  if (/^\/api\/keys\/exports\/[^/]+\/cancel$/.test(path)) {
    if (state.cancelStatus !== 200) return json(state.cancelStatus, { error: 'Nope', code: 'x' });
    const action = (JSON.parse(String(init?.body)) as { action: string }).action;
    state.active = null;
    return json(200, { cancelled: true, locked: action === 'cancel_and_lock_account', exportId: 'exp_1' });
  }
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

async function withBanner(props: Record<string, unknown>, act: (root: HTMLElement) => Promise<void>) {
  state.calls = [];
  const target = document.createElement('div');
  document.body.appendChild(target);
  const app = mount(Banner, { target, props });
  flushSync();
  try {
    await act(target);
  } finally {
    unmount(app);
    target.remove();
  }
}

describe('PendingExportBanner (TC-1441)', () => {
  test('shows the pending export with a live countdown, and cancels with one tap, no second factor', async () => {
    state.active = activeExport();
    state.cancelStatus = 200;
    await withBanner({ userId: 'user_cancel', pathname: '/dashboard' }, async (root) => {
      await until(() => Boolean(root.querySelector('[data-testid="pending-export-banner"]')), 'banner');
      expect(root.textContent).toContain('Key export pending:');
      expect(root.textContent).toContain('Main (0x1234…abcd)');
      expect(root.querySelector('[data-testid="pending-export-countdown"]')?.textContent).toMatch(/^2[23]:\d{2}:\d{2}$/);
      const details = [...root.querySelectorAll('a')].find((a) => a.textContent?.trim() === 'Details');
      expect(details?.getAttribute('href')).toBe('/dashboard/keys/key_1/export');
      // No dismiss control exists.
      expect(button(root, 'Dismiss')).toBeUndefined();

      button(root, 'Cancel export')!.click();
      await until(() => Boolean(root.querySelector('[data-testid="pending-export-cancelled"]')), 'cancelled notice');
      const cancel = state.calls.find((c) => c.method === 'POST');
      expect(cancel).toMatchObject({ path: '/api/keys/exports/exp_1/cancel', body: { action: 'cancel' }, credentials: 'include', authorization: null });
      expect(root.querySelector('[data-testid="pending-export-banner"]')).toBeNull();
    });
  });

  test('Freeze asks once more, then cancels, locks the account and tells the owner every session ended', async () => {
    state.active = activeExport();
    let frozen = 0;
    await withBanner({ userId: 'user_freeze', pathname: '/dashboard/settings', onfrozen: () => { frozen++; } }, async (root) => {
      await until(() => Boolean(button(root, "Wasn't me? Freeze account")), 'freeze button');
      button(root, "Wasn't me? Freeze account")!.click();
      flushSync();
      expect(state.calls.some((c) => c.method === 'POST')).toBe(false);
      expect(root.textContent).toContain('Cancel the export, sign out everywhere and lock the account?');
      button(root, 'Freeze account')!.click();
      await until(() => Boolean(root.querySelector('[data-testid="pending-export-frozen"]')), 'frozen notice');
      expect(state.calls.find((c) => c.method === 'POST')).toMatchObject({ body: { action: 'cancel_and_lock_account' } });
      expect(frozen).toBe(1);
      expect(root.textContent).toContain('your account is frozen');
    });
  });

  test('a ready export shows the claim deadline; nothing shows without an export or a signed-in account', async () => {
    state.active = activeExport({ status: 'READY_TO_CLAIM', unlockAt: new Date(Date.now() - HOUR).toISOString() });
    await withBanner({ userId: 'user_ready', pathname: '/dashboard' }, async (root) => {
      await until(() => Boolean(root.querySelector('[data-testid="pending-export-banner"]')), 'banner');
      expect(root.textContent).toContain('Key export ready to claim:');
    });
    state.active = null;
    await withBanner({ userId: 'user_none', pathname: '/dashboard' }, async (root) => {
      await until(() => state.calls.length > 0, 'status read');
      await sleep(5);
      flushSync();
      expect(root.querySelector('[data-testid="pending-export-banner"]')).toBeNull();
    });
    await withBanner({ userId: null, pathname: '/dashboard' }, async (root) => {
      await sleep(5);
      flushSync();
      expect(state.calls).toHaveLength(0);
      expect(root.textContent?.trim()).toBe('');
    });
  });

  test('the bootstrap preload paints it with no request, and the export page itself does not repeat it', async () => {
    bootstrap.resetAccountBootstrapForTests();
    (globalThis as { __openkeyBootstrap?: Promise<Response | null> }).__openkeyBootstrap = Promise.resolve(json(200, {
      authenticated: true,
      session: { session: { id: 's', userId: 'user_pre', expiresAt: 'x' }, user: { id: 'user_pre', email: 'p@example.test' } },
      terms: { version: 'v', effective: 'v', whatChanged: null, privacyChanged: false, requiresAcceptance: true, previouslyAccepted: false },
      keys: null,
      activeExport: activeExport(),
    }));
    expect((await bootstrap.consumeInitialBootstrapSession(() => undefined)).hit).toBe(true);
    await withBanner({ userId: 'user_pre', pathname: '/dashboard' }, async (root) => {
      await until(() => Boolean(root.querySelector('[data-testid="pending-export-banner"]')), 'banner');
      expect(state.calls).toHaveLength(0);
    });
    state.active = activeExport();
    await withBanner({ userId: 'user_page', pathname: '/dashboard/keys/key_1/export' }, async (root) => {
      await until(() => state.calls.length > 0, 'status read');
      await sleep(5);
      flushSync();
      expect(root.querySelector('[data-testid="pending-export-banner"]')).toBeNull();
    });
  });

  test('while the Terms status is still being read (ready=false) nothing is requested', async () => {
    state.active = activeExport();
    await withBanner({ userId: 'user_waiting', pathname: '/dashboard', ready: false }, async (root) => {
      await sleep(10);
      flushSync();
      expect(state.calls).toHaveLength(0);
      expect(root.querySelector('[data-testid="pending-export-banner"]')).toBeNull();
    });
  });

  test('another tab action (export-changed event) reads the state again', async () => {
    state.active = null;
    await withBanner({ userId: 'user_event', pathname: '/dashboard' }, async (root) => {
      await until(() => state.calls.length === 1, 'first read');
      state.active = activeExport();
      keyExport.notifyKeyExportChanged();
      await until(() => Boolean(root.querySelector('[data-testid="pending-export-banner"]')), 'banner after event');
    });
  });
});

describe('root layout', () => {
  test('renders the banner outside, and ahead of, the Terms gate', () => {
    const layout = readFileSync(join(WEB_ROOT, 'src/routes/+layout.svelte'), 'utf8');
    const banner = layout.indexOf('<PendingExportBanner');
    const gate = layout.indexOf('{#if gated}');
    expect(banner).toBeGreaterThan(-1);
    expect(banner).toBeLessThan(gate);
    expect(layout.slice(gate)).not.toContain('<PendingExportBanner');
  });
});
