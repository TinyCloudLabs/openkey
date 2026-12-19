// Mounts the step-up dialog (ApprovalStepUpDialog) as built, with the API replaced by a recorder, and opens it through
// `requestApprovalStepUp` the way an approval screen does. Verifies that:
// - while the email code is on its way the dialog says it is sending, and names where it went only once it was sent;
// - when the API no longer keeps the request's challenge, only Close is left, and closing hands the screen a typed
//   expiry so it fetches a fresh offer;
// - once the phone has confirmed, the skip choice and Escape can no longer change or close the dialog.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import type { ApprovalStepUpDescriptor, RequiredApprovalPasskeyNeed } from './approval-passkey';
import { ApprovalStepUpExpired, requestApprovalStepUp } from './approval-step-up';

const win = new Window({ url: 'http://openkey.test/' });
Object.assign(globalThis, {
  window: win,
  document: win.document,
  HTMLElement: win.HTMLElement,
  HTMLMediaElement: win.HTMLMediaElement,
  HTMLSelectElement: win.HTMLSelectElement,
  HTMLTextAreaElement: win.HTMLTextAreaElement,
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

type Api = {
  start: (...args: unknown[]) => Promise<unknown>;
  status: (...args: unknown[]) => Promise<unknown>;
  startCalls: unknown[][];
};
const store = globalThis as unknown as { __stepUpDialog: Api };
const STUBS: Record<string, string> = {
  '$lib/api': `export const api = { approvalStepUp: {
    start: (...args) => { globalThis.__stepUpDialog.startCalls.push(args); return globalThis.__stepUpDialog.start(...args); },
    status: (...args) => globalThis.__stepUpDialog.status(...args),
    verifyCode: async () => ({ status: 'verified' }),
  } };`,
};

function compileComponent(file: string): string {
  const compiled = compile(readFileSync(file, 'utf8'), { generate: 'client', dev: false, name: 'Subject', filename: file });
  let code = '';
  let cursor = 0;
  for (const match of compiled.js.code.matchAll(/from\s+['"]([^'"]+)['"]/g)) {
    code += compiled.js.code.slice(cursor, match.index);
    const spec = match[1]!;
    let target = spec;
    if (spec in STUBS) {
      const stubFile = join(OUT_DIR, `${spec.replace(/[^A-Za-z0-9]/g, '_')}.mjs`);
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
  return pathToFileURL(out).href;
}

const Dialog = (await import(compileComponent(join(WEB_ROOT, 'src/lib/components/approval/ApprovalStepUpDialog.svelte')))).default;

const need = (methods: ApprovalStepUpDescriptor['methods']) => ({
  required: true,
  challengeToken: 'tok-1',
  options: { challenge: 'abc' },
  stepUp: { methods, sessionSkipEligible: true, callerLabel: 'Example Desktop', managedSigning: false },
}) as unknown as RequiredApprovalPasskeyNeed & { stepUp: ApprovalStepUpDescriptor };

async function until(condition: () => boolean, what: string, ms = 4000): Promise<void> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    flushSync();
    if (condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`timed out waiting for ${what}: ${document.body.textContent?.slice(0, 300)}`);
}

async function withDialog(api: Partial<Api>, body: (target: HTMLElement) => Promise<void>) {
  store.__stepUpDialog = {
    start: async () => { throw new Error('unexpected start'); },
    status: async () => ({ status: 'pending', expiresAt: new Date(Date.now() + 300_000).toISOString() }),
    startCalls: [],
    ...api,
  };
  const target = document.createElement('div');
  document.body.appendChild(target);
  const app = mount(Dialog, { target, props: {} });
  try {
    await body(target);
  } finally {
    unmount(app);
    target.remove();
  }
}

const buttons = (target: HTMLElement) => [...target.querySelectorAll('button')].map((button) => button.textContent?.trim());
const description = (target: HTMLElement) => target.querySelector('#approval-step-up-description')?.textContent?.trim();

describe('the step-up dialog', () => {
  test('says it is sending the code until the code is sent, then names where it went', async () => {
    let send = (_value: unknown) => {};
    await withDialog({ start: () => new Promise((resolve) => { send = resolve; }) }, async (target) => {
      const pending = requestApprovalStepUp(need(['email']));
      await until(() => description(target) === 'Sending a 6-digit code...', 'the sending line');
      expect(target.textContent).not.toContain('We sent');
      send({ stepUpId: 'step-1', method: 'email', email: 'a•••@example.com', expiresAt: new Date(Date.now() + 300_000).toISOString() });
      await until(() => (description(target) ?? '').startsWith('We sent'), 'the sent line');
      expect(description(target)).toBe('We sent a 6-digit code to a•••@example.com to confirm this request for Example Desktop.');
      ([...target.querySelectorAll('button')].find((button) => button.textContent?.trim() === 'Cancel') as HTMLButtonElement).click();
      await pending.catch(() => {});
    });
  });

  test('an expired challenge leaves only Close, and closing hands back a typed expiry', async () => {
    await withDialog({
      start: async () => { throw Object.assign(new Error('expired'), { status: 410, code: 'step_up_challenge_expired' }); },
    }, async (target) => {
      const pending = requestApprovalStepUp(need(['email', 'qr_passkey']));
      const settled = pending.catch((cause: unknown) => cause);
      await until(() => buttons(target).includes('Email me a code'), 'the chooser');
      (target.querySelector('[data-testid="approval-step-up-email"]') as HTMLButtonElement).click();
      await until(() => target.querySelector('[data-testid="approval-step-up-close"]') !== null, 'the Close button');
      expect(buttons(target)).toEqual(['Close']);
      expect(target.querySelector('[data-testid="approval-step-up-code"]')).toBeNull();
      expect(target.querySelector('[data-testid="approval-step-up-skip"]')).toBeNull();
      expect(target.querySelector('[role="alert"]')?.textContent?.trim()).toBe('This request expired. Close this and tap Approve again.');
      (target.querySelector('[data-testid="approval-step-up-close"]') as HTMLButtonElement).click();
      const cause = await settled;
      expect(cause).toBeInstanceOf(ApprovalStepUpExpired);
      expect(target.querySelector('[data-testid="approval-step-up-dialog"]')).toBeNull();
    });
  });

  test('once the phone confirms, the skip choice and Escape no longer change or close the dialog', async () => {
    await withDialog({
      start: async () => ({
        stepUpId: 'step-2', method: 'qr_passkey', link: 'https://openkey.test/approve/x#AAAAAAAAAAAAAAAAAAAAAA.bbbb',
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
      }),
      status: async () => ({ status: 'verified', expiresAt: new Date(Date.now() + 300_000).toISOString() }),
    }, async (target) => {
      const pending = requestApprovalStepUp(need(['qr_passkey']));
      let outcome: unknown = 'pending';
      pending.then((id) => { outcome = id; }, (cause: unknown) => { outcome = cause; });
      const skip = () => target.querySelector('[data-testid="approval-step-up-skip"]') as HTMLInputElement | null;
      await until(() => skip() !== null && !skip()!.disabled, 'the skip choice');
      // The first status check runs two seconds after the QR code shows.
      await until(() => skip()!.disabled, 'the verified phone', 4000);
      const dialog = target.querySelector('[data-testid="approval-step-up-dialog"]') as HTMLElement;
      dialog.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      flushSync();
      expect(outcome).toBe('pending');
      expect(store.__stepUpDialog.startCalls).toHaveLength(1);
      await until(() => outcome !== 'pending', 'the approval going on');
      expect(outcome).toBe('step-2');
    });
  });
});
