// Extra permissions (TC-2927), mounted on the production approval component in happy-dom with the shared review
// model. The review screen is the only screen: Approve on it is the owner's allow for decrypt or key creation on the
// encryption network or outside the app's own keys, so it approves at once and names those permissions as Sensitive.
// The pages send the allow with every preview from `elevatedAllowedIds`; the sentences are pinned in capability-review.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { tick } from 'svelte';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import { parseCapabilityReview } from '../../../../packages/capability-review/src/index';
import type { CapabilityReviewModel } from '../../../../packages/capability-review/src/index';
import { elevatedAllowedIds } from './widget-selection';
import {
  FIXTURE_META,
  REAL_RECAP_WITH_PATH,
  makeRecapResource,
  siweWithResources,
} from '../../../../packages/capability-review/test/fixtures/index';

const win = new Window({ url: 'http://openkey.test/' });
const browserGlobals: Record<string, unknown> = {
  window: win,
  document: win.document,
  HTMLElement: win.HTMLElement,
  Element: win.Element,
  Node: win.Node,
  HTMLMediaElement: win.HTMLMediaElement,
  HTMLInputElement: win.HTMLInputElement,
  HTMLSelectElement: win.HTMLSelectElement,
  HTMLTextAreaElement: win.HTMLTextAreaElement,
  HTMLFormElement: win.HTMLFormElement,
  Text: win.Text,
  Comment: win.Comment,
  navigator: win.navigator,
  CustomEvent: win.CustomEvent,
  Event: win.Event,
  KeyboardEvent: win.KeyboardEvent,
  MouseEvent: win.MouseEvent,
  getComputedStyle: win.getComputedStyle.bind(win),
  requestAnimationFrame: win.requestAnimationFrame.bind(win),
  cancelAnimationFrame: win.cancelAnimationFrame.bind(win),
};
Object.assign(globalThis, browserGlobals);

// HOME and the tool homes point at a temp dir for this file.
const TEST_HOME = mkdtempSync('/var/tmp/tc2272.');
const savedHomes = ['HOME', 'COURIER_HOME', 'BUN_INSTALL_CACHE_DIR', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'TINYCLOUD_HOME']
  .map((name) => [name, process.env[name]] as const);
for (const [name] of savedHomes) process.env[name] = TEST_HOME;
if (process.env.HOME !== TEST_HOME) throw new Error('HOME is not the test home');

const here = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = join(here, '..', '..');
// Compiled components go under .svelte-kit so their `svelte` imports resolve.
mkdirSync(join(WEB_ROOT, '.svelte-kit'), { recursive: true });
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'tc2272.'));
afterAll(() => {
  rmSync(OUT_DIR, { recursive: true, force: true });
  rmSync(TEST_HOME, { recursive: true, force: true });
  for (const [name, value] of savedHomes) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

const require = createRequire(import.meta.url);
interface SvelteClient {
  mount: (component: unknown, options: { target: HTMLElement; props: Record<string, unknown> }) => unknown;
  unmount: (app: unknown) => void;
  flushSync: () => void;
}
const { mount, unmount, flushSync } = (await import(
  pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/index-client.js')).href
)) as SvelteClient;
// A parent's choices are shared state the component reads reactively.
const { SvelteMap } = (await import(
  pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/reactivity/index-client.js')).href
)) as { SvelteMap: new <K, V>() => Map<K, V> };

// Compile a $lib svelte file, pointing its imports at on-disk sources.
const compiled = new Map<string, string>();
async function compileSvelte(libRel: string): Promise<string> {
  const cached = compiled.get(libRel);
  if (cached) return cached;
  const result = compile(readFileSync(join(WEB_ROOT, 'src/lib', libRel), 'utf8'), {
    generate: 'client',
    dev: false,
    name: 'Subject',
    filename: `src/lib/${libRel}`,
  });
  let code = '';
  let cursor = 0;
  const importRe = /from\s+['"]([^'"]+)['"]/g;
  for (let match = importRe.exec(result.js.code); match; match = importRe.exec(result.js.code)) {
    code += result.js.code.slice(cursor, match.index);
    const spec = match[1]!;
    let target = spec;
    if (spec === '@openkey/capability-review') {
      target = pathToFileURL(join(WEB_ROOT, '..', '..', 'packages', 'capability-review', 'src', 'index.ts')).href;
    } else if (spec.startsWith('$lib/')) {
      const rel = spec.slice('$lib/'.length);
      target = rel.endsWith('.svelte')
        ? await compileSvelte(rel)
        : pathToFileURL(join(WEB_ROOT, 'src/lib', rel)).href;
    } else if (spec.startsWith('.')) {
      target = pathToFileURL(join(dirname(join(WEB_ROOT, 'src/lib', libRel)), spec)).href;
    }
    code += `from '${target}'`;
    cursor = match.index + match[0].length;
  }
  code += result.js.code.slice(cursor);
  const out = join(OUT_DIR, `${libRel.replace(/[^A-Za-z0-9]/g, '_')}.mjs`);
  writeFileSync(out, code);
  const url = pathToFileURL(out).href;
  compiled.set(libRel, url);
  return url;
}

const Approval = (await import(await compileSvelte('components/signing/signing-approval.svelte'))).default;

const OWNER = `did:pkh:eip155:${FIXTURE_META.chainId}:${FIXTURE_META.address}`;
const urn = (rest: string) => `urn:tinycloud:encryption:${OWNER}:default${rest}`;
const E = 'tinycloud.encryption/';

function modelOf(
  resources: Array<Record<string, Record<string, unknown[]>>>,
  verifiedOrigin: string | null = 'https://gk.gbafa.com',
): CapabilityReviewModel {
  return parseCapabilityReview({
    message: siweWithResources(resources.map(makeRecapResource), { domain: 'gk.gbafa.com', uri: 'https://gk.gbafa.com' }),
    signer: { label: 'Key', address: FIXTURE_META.address, chainId: FIXTURE_META.chainId, provenance: 'managed' },
    editable: true,
    metadataTrust: { status: 'unsigned', reason: 'no manifest' },
    reason: { text: '', source: 'none' },
    requester: {
      displayName: 'gk.gbafa.com', verifiedOrigin, appId: null,
      manifestName: null, manifestNameProvenance: 'none', manifestId: null, manifestIdProvenance: 'none',
      manifestDigest: null, domainWarning: false, originWarning: false,
    },
    requesterAddress: null,
    requesterVerified: false,
  });
}
const kvGet = { [FIXTURE_META.ownSpace]: { 'tinycloud.kv/get': [{}] } };
const network = { [urn('')]: { [`${E}decrypt`]: [{}], [`${E}network.create`]: [{}] } };
const sharePrefix = { [urn('/share/')]: { [`${E}decrypt`]: [{}] } };
const ownKeys = { [urn('/apps/xyz.tinycloud.listen/')]: { [`${E}decrypt`]: [{}], [`${E}key.create`]: [{}] } };

const allIds = (m: CapabilityReviewModel) =>
  new Set(m.permissions.flatMap((grant) => grant.actions.filter((action) => action.selected).map((action) => action.id)));
const isElevatedId = (id: string) => /encryption\/(decrypt|key\.create)$/.test(id) && !id.includes('/apps/');

function mounted(m: CapabilityReviewModel, options: { previewPending?: boolean } = {}) {
  const state = new SvelteMap<string, unknown>();
  state.set('selection', allIds(m));
  state.set('previewPending', options.previewPending ?? false);
  const events = { approved: 0, cancelled: 0, selections: [] as string[][] };
  const target = document.createElement('div');
  document.body.appendChild(target);
  const app = mount(Approval, {
    target,
    props: {
      model: m,
      get selection() { return state.get('selection') as Set<string>; },
      get previewPending() { return state.get('previewPending') as boolean; },
      editing: false,
      onApprove() { events.approved += 1; },
      onCancel() { events.cancelled += 1; },
      onSelectionChange(next: Set<string>) { events.selections.push([...next]); state.set('selection', next); },
      onEditingChange() {},
    },
  });
  flushSync();
  return { target, events, state, cleanup: () => { unmount(app); target.remove(); } };
}

const text = (el: Element | null | undefined) => el?.textContent?.replace(/\s+/g, ' ').trim() ?? null;
const approve = (t: HTMLElement) => t.querySelector<HTMLButtonElement>('button.approve')!;
async function click(el: HTMLElement) {
  el.click();
  flushSync();
  await tick();
  flushSync();
}

describe('Approve with an extra permission in the request', () => {
  test('one tap approves the whole request and no second screen opens', async () => {
    const { target, events, cleanup } = mounted(modelOf([network, sharePrefix, kvGet]));
    await click(approve(target));
    expect(target.querySelector('.elevated')).toBeNull();
    expect(events.approved).toBe(1);
    expect(events.cancelled).toBe(0);
    expect(events.selections).toEqual([]);
    cleanup();
  });

  test('the master-key row is marked Sensitive on the review screen, with the line that it can open all encrypted data', () => {
    const { target, cleanup } = mounted(modelOf([network]));
    const rows = [...target.querySelectorAll('.summary-statement')].map((row) => text(row) ?? '');
    expect(rows.some((row) => row.includes('Sensitive'))).toBe(true);
    expect(text(target.querySelector('.all-secrets-heading'))).toBe('Use your master key to decrypt?');
    expect(text(target.querySelector('.all-secrets-body'))).toBe(
      "gk.gbafa.com is asking to use your master key, which can open all your encrypted data. Some apps do this because they don't have app-specific keys.",
    );
    cleanup();
  });

  test('with no verified site the card says so', () => {
    const { target, cleanup } = mounted(modelOf([network], null));
    expect(text(target.querySelector('.all-secrets'))).toContain("OpenKey can't confirm the site.");
    cleanup();
  });

  test('the allow for the request lists every extra action id and keeps the whole selection', () => {
    const m = modelOf([network, sharePrefix, kvGet]);
    const allowed = elevatedAllowedIds(m, allIds(m));
    expect(allowed.length).toBeGreaterThan(0);
    expect(allowed.every(isElevatedId)).toBe(true);
    expect(allowed.filter((id) => id.includes('/share/'))).toHaveLength(1);
    expect(allowed.some((id) => id.includes('tinycloud.kv'))).toBe(false);
  });

  test('a permission the owner unticked in Advanced details is not in the allow', () => {
    const m = modelOf([network, sharePrefix, kvGet]);
    const withoutShare = new Set([...allIds(m)].filter((id) => !id.includes('/share/')));
    const allowed = elevatedAllowedIds(m, withoutShare);
    expect(allowed.filter((id) => id.includes('/share/'))).toEqual([]);
    expect(allowed.length).toBeGreaterThan(0);
  });

  test('a request with no extra permission has an empty allow', () => {
    const m = modelOf([kvGet, ownKeys]);
    expect(elevatedAllowedIds(m, allIds(m))).toEqual([]);
  });
});

describe('every extra permission is marked Sensitive on the review screen', () => {
  const EXTRA: Array<[string, Array<Record<string, Record<string, unknown[]>>>]> = [
    ['decrypt on a folder prefix', [sharePrefix]],
    ['key creation on the whole network', [{ [urn('')]: { [`${E}key.create`]: [{}] } }]],
    ['block keys on the whole network', [{ [urn('')]: { [`${E}key.block`]: [{}] } }]],
    ['unblock keys on the whole network', [{ [urn('')]: { [`${E}key.unblock`]: [{}] } }]],
    ['block keys on a folder outside the app\'s own keys', [{ [urn('/Shared/')]: { [`${E}key.block`]: [{}] } }]],
    ['unblock keys on a folder outside the app\'s own keys', [{ [urn('/Shared/')]: { [`${E}key.unblock`]: [{}] } }]],
  ];
  test.each(EXTRA)('%s', async (_name: string, resources: Array<Record<string, Record<string, unknown[]>>>) => {
    const m = modelOf(resources);
    const { target, events, cleanup } = mounted(m);
    const rows = [...target.querySelectorAll('.summary-statement')].map((row) => text(row) ?? '');
    expect(rows.some((row) => row.includes('Sensitive'))).toBe(true);
    expect(elevatedAllowedIds(m, allIds(m)).length).toBeGreaterThan(0);
    await click(approve(target));
    expect(target.querySelector('.elevated')).toBeNull();
    expect(events.approved).toBe(1);
    cleanup();
  });
});

describe('no extra permission', () => {
  const NO_EXTRA: Array<[string, Array<Record<string, Record<string, unknown[]>>>]> = [
    ['ordinary data', [kvGet]],
    ['the app\'s own keys', [ownKeys]],
    ['network.create alone', [{ [urn('')]: { [`${E}network.create`]: [{}] } }]],
    ['an exact single named secret key', [{ [urn('/secrets/fireflies_api_key')]: { [`${E}decrypt`]: [{}] } }]],
    ['an exact single named key at network root', [{ [urn('/bot_history')]: { [`${E}decrypt`]: [{}] } }]],
    ['an exact single named key under a folder', [{ [urn('/qa/k')]: { [`${E}decrypt`]: [{}] } }]],
  ];
  test.each(NO_EXTRA)('%s approves at once', async (_name: string, resources: Array<Record<string, Record<string, unknown[]>>>) => {
    const { target, events, cleanup } = mounted(modelOf(resources));
    await click(approve(target));
    expect(events.approved).toBe(1);
    expect(elevatedAllowedIds(modelOf(resources), allIds(modelOf(resources)))).toEqual([]);
    cleanup();
  });

  test('an exact single named key still shows the Sensitive badge on SigningApproval and approves directly', async () => {
    const { target, events, cleanup } = mounted(modelOf([{ [urn('/secrets/fireflies_api_key')]: { [`${E}decrypt`]: [{}] } }]));
    expect(text(target.querySelector('.summary-statement'))).toContain('Sensitive');
    await click(approve(target));
    expect(events.approved).toBe(1);
    cleanup();
  });
});
