// @ts-expect-error bun:test is supplied by the web test runner
import { afterAll, expect, test } from 'bun:test';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';

const out = mkdtempSync(join(tmpdir(), 'apps-and-access-'));
mkdirSync(join(out, 'compiled'));
afterAll(() => rmSync(out, { recursive: true, force: true }));

const win = new Window({ url: 'http://localhost:5173/dashboard/settings' });
Object.assign(globalThis, {
  window: win, document: win.document, HTMLElement: win.HTMLElement, Element: win.Element,
  Node: win.Node, Text: win.Text, Comment: win.Comment, navigator: win.navigator,
  CustomEvent: win.CustomEvent, Event: win.Event, MouseEvent: win.MouseEvent, KeyboardEvent: win.KeyboardEvent,
  getComputedStyle: win.getComputedStyle.bind(win), requestAnimationFrame: win.requestAnimationFrame.bind(win),
  cancelAnimationFrame: win.cancelAnimationFrame.bind(win), location: win.location,
});

const require = createRequire(import.meta.url);
const svelteClient = pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/index-client.js')).href;
const { mount, unmount, flushSync } = await import(svelteClient) as {
  mount: (subject: unknown, options: { target: HTMLElement; props: Record<string, unknown> }) => unknown;
  unmount: (subject: unknown) => void;
  flushSync: () => void;
};

type Hooks = {
  __disconnectTinyCloudApp?: (clientId: string) => Promise<void>;
  __disconnectMcpApp?: (consentId: string) => Promise<void>;
  __disconnectIdentityApp?: (consentId: string) => Promise<void>;
  __stopRenewalLease?: (leaseCid: string, signed?: { siwe: string; signature: string }) => Promise<{ stopped: true } | { walletMessage: string }>;
  __stopRenewalLeases?: (leaseCids: string[]) => Promise<{ stopped: string[]; notStopped: Array<{ leaseCid: string; reason: 'wallet_required' | 'node_unavailable' }> }>;
};
const hooks = globalThis as typeof globalThis & Hooks;

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const stubApi = join(out, 'api-stub.mjs');
writeFileSync(
  stubApi,
  `export const api = {
    disconnectTinyCloudApp: (id) => globalThis.__disconnectTinyCloudApp(id),
    disconnectMcpApp: (id) => globalThis.__disconnectMcpApp(id),
    disconnectIdentityApp: (id) => globalThis.__disconnectIdentityApp(id),
    stopRenewalLease: (cid, signed) => globalThis.__stopRenewalLease(cid, signed),
    stopRenewalLeases: (cids) => globalThis.__stopRenewalLeases(cids),
  };`,
);

const componentPath = join(root, 'src/routes/dashboard/settings/AppsAndAccess.svelte');
const compiled = compile(readFileSync(componentPath, 'utf8'), { generate: 'client', dev: false, filename: componentPath });
let source = '';
let cursor = 0;
for (const match of compiled.js.code.matchAll(/from\s+['"]([^'"]+)['"]/g)) {
  source += compiled.js.code.slice(cursor, match.index);
  const specifier = match[1]!;
  const target = specifier === '$lib/api' ? pathToFileURL(stubApi).href
    : specifier === 'svelte' ? svelteClient
    : specifier.startsWith('svelte/') ? pathToFileURL(require.resolve(specifier)).href
    : specifier.startsWith('$lib/') ? pathToFileURL(join(root, 'src/lib', `${specifier.slice('$lib/'.length)}.ts`)).href
    : specifier;
  source += `from '${target}'`;
  cursor = match.index! + match[0].length;
}
source += compiled.js.code.slice(cursor);
source = source.replace(
  "import 'svelte/internal/disclose-version';",
  `import '${pathToFileURL(require.resolve('svelte/internal/disclose-version')).href}';`,
);
const output = join(out, 'compiled', 'apps-and-access.mjs');
writeFileSync(output, source);
const Subject = (await import(pathToFileURL(output).href)).default;

async function until(check: () => boolean, step: string) {
  for (let i = 0; i < 200; i++) {
    flushSync();
    if (check()) return;
    await Promise.resolve();
  }
  throw new Error(`Timed out at ${step}: ${document.body.textContent}`);
}

const button = (target: HTMLElement, label: string) => [...target.querySelectorAll('button')].find(
  (item) => item.textContent?.trim() === label || item.getAttribute('aria-label') === label,
);

function render(props: Record<string, unknown>) {
  const target = document.createElement('div');
  document.body.append(target);
  const app = mount(Subject, {
    target,
    props: {
      tinyCloudApps: [],
      mcpApps: [],
      identityApps: [],
      renewalLeases: [],
      onToggleApp: () => {},
      onAppsChanged: () => {},
      onLeasesChanged: () => {},
      ...props,
    },
  });
  return { target, done: () => { unmount(app); target.remove(); } };
}

test('nests app leases under their matching app, puts unmatched leases under Other renewing permissions, and collapses older duplicates behind Show older', () => {
  const { target, done } = render({
    tinyCloudApps: [{
      clientId: 'courier',
      name: 'Courier',
      uri: 'https://courier.example.test',
      icon: null,
      disabled: false,
      enabled: true,
      nativeDelegation: true,
      activeNativeGrants: 1,
      status: 'ENABLED',
    }],
    renewalLeases: [
      {
        leaseCid: 'lease-new',
        originalCid: 'orig-new',
        nodeOrigin: 'https://node.tinycloud.xyz',
        approvedAt: '2026-11-20T12:00:00.000Z',
        leaseExpiresAt: '2027-02-20T12:00:00.000Z',
        grantExpiresAt: '2026-12-20T12:00:00.000Z',
        signer: 'openkey',
        reason: 'Courier inbox sync',
        grantSiwe: '',
      },
      {
        leaseCid: 'lease-old',
        originalCid: 'orig-old',
        nodeOrigin: 'https://node.tinycloud.xyz',
        approvedAt: '2026-11-10T12:00:00.000Z',
        leaseExpiresAt: '2027-02-10T12:00:00.000Z',
        grantExpiresAt: '2026-12-10T12:00:00.000Z',
        signer: 'openkey',
        reason: 'Courier inbox sync',
        grantSiwe: '',
      },
      {
        leaseCid: 'lease-cli',
        originalCid: 'orig-cli',
        nodeOrigin: 'https://node.tinycloud.xyz',
        approvedAt: '2026-11-15T12:00:00.000Z',
        leaseExpiresAt: '2027-02-15T12:00:00.000Z',
        grantExpiresAt: '2026-12-15T12:00:00.000Z',
        signer: 'openkey',
        reason: 'CLI sync',
        grantSiwe: '',
      },
    ],
  });

  try {
    flushSync();
    const appGroup = target.querySelector('[data-testid="app-access-group"]') as HTMLElement;
    expect(appGroup.textContent).toContain('Courier');
    expect(appGroup.querySelectorAll('[data-testid="renewal-lease"]')).toHaveLength(1);
    expect(appGroup.querySelector('[data-lease-cid="lease-new"]')).not.toBeNull();
    expect(appGroup.querySelector('[data-lease-cid="lease-old"]')).toBeNull();

    const showOlder = button(appGroup, 'Show older (1)');
    expect(showOlder).toBeDefined();
    expect(showOlder!.getAttribute('aria-expanded')).toBe('false');
    showOlder!.click();
    flushSync();
    expect(appGroup.querySelectorAll('[data-testid="renewal-lease"]')).toHaveLength(2);
    expect(appGroup.querySelector('[data-lease-cid="lease-old"]')).not.toBeNull();
    expect(button(appGroup, 'Hide older')).toBeDefined();

    const otherGroup = target.querySelector('[data-testid="other-renewing-permissions"]') as HTMLElement;
    expect(otherGroup.textContent).toContain('Other renewing permissions');
    expect(otherGroup.textContent).toContain('CLI sync');
    expect(otherGroup.querySelectorAll('[data-testid="renewal-lease"]')).toHaveLength(1);
  } finally {
    done();
  }
});

test('app switch toggles directly in one click and disconnect confirms with one click and no text input', async () => {
  const toggles: Array<[string, boolean]> = [];
  const disconnects: string[] = [];
  let changed = 0;
  hooks.__disconnectTinyCloudApp = async (clientId) => { disconnects.push(clientId); };

  const { target, done } = render({
    tinyCloudApps: [{
      clientId: 'courier',
      name: 'Courier',
      uri: 'https://courier.example.test',
      icon: null,
      disabled: false,
      enabled: true,
      nativeDelegation: true,
      activeNativeGrants: 1,
      status: 'ENABLED',
    }],
    onToggleApp: (app: { clientId: string }, enabled: boolean) => { toggles.push([app.clientId, enabled]); },
    onAppsChanged: () => { changed++; },
  });

  try {
    flushSync();
    const toggle = target.querySelector('[role="switch"]') as HTMLButtonElement;
    toggle.click();
    flushSync();
    expect(toggles).toEqual([['courier', false]]);
    expect(target.querySelector('[role="dialog"]')).toBeNull();

    button(target, 'Disconnect Courier')!.click();
    await until(() => !!target.querySelector('[role="dialog"]'), 'disconnect dialog');
    const dialog = target.querySelector('[role="dialog"]') as HTMLElement;
    expect(dialog.querySelector('input')).toBeNull();
    button(dialog, 'Disconnect app')!.click();
    await until(() => !!target.querySelector('[role="status"]'), 'disconnected notice');
    expect(disconnects).toEqual(['courier']);
    expect(changed).toBe(1);
  } finally {
    done();
  }
});

test('Settings page places low-frequency controls in a closed Advanced details fold with plain bootstrap copy', () => {
  const settingsSource = readFileSync(join(root, 'src/routes/dashboard/settings/+page.svelte'), 'utf8');
  expect(settingsSource).toContain('<details id="advanced-settings"');
  expect(settingsSource).not.toContain('<details id="advanced-settings" open');
  expect(settingsSource).toContain('Sign routine account setup automatically');
  expect(settingsSource).not.toContain('fixed bootstrap allowlist');
  const detailsStart = settingsSource.indexOf('<details id="advanced-settings"');
  const detailsEnd = settingsSource.indexOf('</details>', detailsStart);
  const detailsBlock = settingsSource.slice(detailsStart, detailsEnd);
  expect(detailsBlock).toContain('Account bootstrap auto-sign');
  expect(detailsBlock).toContain('TinyCloud signing');
  expect(detailsBlock).toContain('TinyCloud signing activity');
  expect(detailsBlock).toContain('Archived Keys');
  expect(detailsEnd).toBeLessThan(settingsSource.indexOf('<DeleteAccountEntry />'));
});

const OWNER = '0x1111111111111111111111111111111111111111';
const courierApp = {
  clientId: 'courier', name: 'Courier', uri: 'https://courier.example.test', icon: null, disabled: false,
  enabled: true, nativeDelegation: true, activeNativeGrants: 1, status: 'ENABLED',
};
/** One of three live leases Courier was approved for on the same node with the same reason: newest first. */
const courierLease = (leaseCid: string, day: number, signer: 'openkey' | 'wallet' = 'openkey') => ({
  leaseCid, originalCid: `orig-${leaseCid}`, nodeOrigin: 'https://node.tinycloud.xyz',
  approvedAt: `2026-11-${String(day).padStart(2, '0')}T12:00:00.000Z`, leaseExpiresAt: '2027-02-20T12:00:00.000Z',
  grantExpiresAt: '2026-12-20T12:00:00.000Z', signer, reason: 'Courier inbox sync', grantSiwe: '',
});
const rows = (target: HTMLElement) => [...target.querySelectorAll('[data-testid="renewal-lease"]')].map((row) => row.getAttribute('data-lease-cid'));
const stopButton = (target: HTMLElement, leaseCid: string) => target.querySelector(`[data-lease-cid="${leaseCid}"] button`) as HTMLButtonElement;

test('Stop on an app\'s newest renewal confirms the count and stops every live lease in its group', async () => {
  const groupStops: string[][] = [];
  const singleStops: string[] = [];
  let changed = 0;
  hooks.__stopRenewalLeases = async (leaseCids) => { groupStops.push(leaseCids); return { stopped: leaseCids, notStopped: [] }; };
  hooks.__stopRenewalLease = async (leaseCid) => { singleStops.push(leaseCid); return { stopped: true }; };
  const { target, done } = render({
    tinyCloudApps: [courierApp],
    renewalLeases: [courierLease('lease-3', 20), courierLease('lease-1', 10), courierLease('lease-2', 15)],
    onLeasesChanged: () => { changed++; },
  });
  try {
    flushSync();
    expect(rows(target)).toEqual(['lease-3']);
    stopButton(target, 'lease-3').click();
    await until(() => !!target.querySelector('[role="dialog"]'), 'stop-all dialog');
    const dialog = target.querySelector('[role="dialog"]') as HTMLElement;
    expect(dialog.textContent).toContain('Stop 3 renewing permissions for Courier?');
    expect(groupStops).toEqual([]);
    button(dialog, 'Stop 3')!.click();
    await until(() => !!target.querySelector('[role="status"]'), 'stopped notice');
    expect(groupStops).toEqual([['lease-3', 'lease-2', 'lease-1']]);
    expect(singleStops).toEqual([]);
    expect(target.querySelector('[role="status"]')!.textContent).toBe('Renewal stopped for all 3 permissions.');
    expect(target.querySelector('[role="alert"]')).toBeNull();
    expect(changed).toBe(1);
  } finally {
    done();
  }
});

test('a group stop that leaves some on says how many still renew and keeps every row in view; wallet leases sign one at a time', async () => {
  const walletCalls: Array<[string, boolean]> = [];
  const prompts: string[] = [];
  let signs = 0;
  hooks.__stopRenewalLeases = async () => ({
    stopped: ['lease-4'],
    notStopped: [
      { leaseCid: 'lease-3', reason: 'node_unavailable' },
      { leaseCid: 'lease-2', reason: 'wallet_required' },
      { leaseCid: 'lease-1', reason: 'wallet_required' },
    ],
  });
  hooks.__stopRenewalLease = async (leaseCid, signed) => {
    walletCalls.push([leaseCid, Boolean(signed)]);
    return signed ? { stopped: true } : { walletMessage: `node.tinycloud.xyz wants you to sign in with your Ethereum account:\n${OWNER}\n\nURI: ucan:${leaseCid}` };
  };
  // The owner signs the first wallet lease's stop and declines the second.
  (win as unknown as { ethereum?: unknown }).ethereum = {
    request: async ({ method }: { method: string }) => {
      if (method === 'eth_requestAccounts') return [OWNER];
      prompts.push(target.querySelector('[role="status"]')?.textContent ?? '');
      if (++signs === 1) return `0x${'ab'.repeat(65)}`;
      throw new Error('User rejected');
    },
  };
  const { target, done } = render({
    tinyCloudApps: [courierApp],
    renewalLeases: [courierLease('lease-4', 20), courierLease('lease-3', 15), courierLease('lease-2', 10, 'wallet'), courierLease('lease-1', 5, 'wallet')],
  });
  try {
    flushSync();
    stopButton(target, 'lease-4').click();
    await until(() => !!target.querySelector('[role="dialog"]'), 'stop-all dialog');
    button(target.querySelector('[role="dialog"]') as HTMLElement, 'Stop 4')!.click();
    await until(() => !!target.querySelector('[role="alert"]'), 'still-renewing alert');
    expect(prompts).toEqual(['Sign with your wallet to stop renewal (1 of 2).', 'Sign with your wallet to stop renewal (2 of 2).']);
    expect(walletCalls).toEqual([['lease-2', false], ['lease-2', true], ['lease-1', false]]);
    expect(target.querySelector('[role="alert"]')!.textContent).toBe("You didn't sign, so renewal is still on. 2 of 4 permissions are still renewing. Try again.");
    expect(target.querySelector('[role="status"]')).toBeNull();
    expect(rows(target)).toEqual(['lease-4', 'lease-3', 'lease-2', 'lease-1']);
  } finally {
    delete (win as unknown as { ethereum?: unknown }).ethereum;
    done();
  }
});

test('Stop on an older lease under Show older stops only that lease, without asking', async () => {
  const groupStops: string[][] = [];
  const singleStops: string[] = [];
  hooks.__stopRenewalLeases = async (leaseCids) => { groupStops.push(leaseCids); return { stopped: leaseCids, notStopped: [] }; };
  hooks.__stopRenewalLease = async (leaseCid) => { singleStops.push(leaseCid); return { stopped: true }; };
  const { target, done } = render({
    tinyCloudApps: [courierApp],
    renewalLeases: [courierLease('lease-3', 20), courierLease('lease-2', 15), courierLease('lease-1', 10)],
  });
  try {
    flushSync();
    button(target, 'Show older (2)')!.click();
    flushSync();
    stopButton(target, 'lease-2').click();
    await until(() => !!target.querySelector('[role="status"]'), 'stopped notice');
    expect(target.querySelector('[role="dialog"]')).toBeNull();
    expect(singleStops).toEqual(['lease-2']);
    expect(groupStops).toEqual([]);
  } finally {
    done();
  }
});
