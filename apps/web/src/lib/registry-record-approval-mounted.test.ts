// TC-4593 / TC-3625: a v2 Location Registry record signed as exact bytes is explained in plain words on every
// signing surface (CLI, popup, iframe adapters mount the same SigningApproval): which storage server, which spaces,
// which encryption server, and whether it is the first record, an update or a clear. The exact bytes stay under
// Advanced details; a message that is not a valid v2 record keeps the exact-byte view.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import { parseCapabilityReview } from '../../../../packages/capability-review/src/index';

const win = new Window({ url: 'http://openkey.test/' });
Object.assign(globalThis, {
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
});

const here = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = join(here, '..', '..');
mkdirSync(join(WEB_ROOT, '.svelte-kit'), { recursive: true });
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'tc4593.'));
afterAll(() => {
  rmSync(OUT_DIR, { recursive: true, force: true });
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

const compiled = new Map<string, string>();
async function compileSvelte(libRel: string): Promise<string> {
  const cached = compiled.get(libRel);
  if (cached) return cached;
  const result = compile(readFileSync(join(WEB_ROOT, 'src/lib', libRel), 'utf8'), {
    generate: 'client',
    dev: false,
    name: libRel.replace(/[^A-Za-z0-9]/g, '_'),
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
      target = rel.endsWith('.svelte') ? await compileSvelte(rel) : pathToFileURL(join(WEB_ROOT, 'src/lib', rel)).href;
    } else if (spec.startsWith('.')) {
      const abs = join(dirname(join(WEB_ROOT, 'src/lib', libRel)), spec);
      target = abs.endsWith('.svelte')
        ? await compileSvelte(abs.slice(join(WEB_ROOT, 'src/lib').length + 1))
        : pathToFileURL(abs).href;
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

const ADAPTERS = [
  { name: 'Cli', file: 'components/signing/cli-signing-adapter.svelte', kind: 'cli' },
  { name: 'Popup', file: 'components/signing/popup-signing-adapter.svelte', kind: 'widget' },
  { name: 'Iframe', file: 'components/signing/iframe-signing-adapter.svelte', kind: 'widget' },
] as const;
const components = new Map<string, unknown>();
for (const adapter of ADAPTERS) components.set(adapter.name, (await import(await compileSvelte(adapter.file))).default);

const ADDRESS = '0xA8763f2b67aa9C807d2277a698cb071e3D86204A';
const NODE = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const NAMES = ['default', 'applications', 'account', 'secrets', 'public', 'agents'];
const record = (overrides: Record<string, unknown> = {}) => JSON.stringify({
  version: 2,
  subject: `did:pkh:eip155:1:${ADDRESS}`,
  nodes: [{ did: NODE, url: 'https://node.tinycloud.xyz' }],
  spaces: NAMES.map((name) => ({ space: `tinycloud:pkh:eip155:1:${ADDRESS}:${name}`, nodes: [{ did: NODE, mode: 'read-write' }] })),
  encryptionNode: NODE,
  updated_at: '2026-12-06T10:00:00.000Z',
  sequence: 0,
  ...overrides,
});
const hex = (text: string) => `0x${Buffer.from(text, 'utf8').toString('hex')}`;

function modelFor(message: string) {
  return parseCapabilityReview({
    message,
    signer: { label: 'Managed key', address: ADDRESS, chainId: 1, provenance: 'managed' },
    editable: true,
    metadataTrust: { status: 'unsigned', reason: 'no manifest' },
    reason: { text: '', source: 'none' },
    requester: {
      displayName: 'tinycloud.one', verifiedOrigin: 'https://tinycloud.one', appId: null,
      manifestName: null, manifestNameProvenance: 'none', manifestId: null, manifestIdProvenance: 'none',
      manifestDigest: null, domainWarning: false, originWarning: false,
    },
    requesterAddress: null,
    requesterVerified: false,
  });
}

function transportFor(kind: 'cli' | 'widget') {
  const noop = () => {};
  return kind === 'cli'
    ? { approving: false, error: null, approveDelegate: noop, goBack: noop, updateSelection: noop }
    : { canUseAuthorizeSign: false, previewReady: true, approving: false, error: null, approveAndSign: noop, cancel: noop, invalidatePreview: noop, onSelectionEdited: noop };
}

interface View {
  headline: string;
  hint: string;
  review: Element | null;
  summaryText: string;
  sectionLabel: string | null;
  rawText: string;
  approvalHtml: string;
}

function renderAll(message: string): View[] {
  const model = modelFor(message);
  expect(model.protocol).toBe('legacy-message');
  return ADAPTERS.map((adapter) => {
    const target = document.createElement('div');
    document.body.appendChild(target);
    const app = mount(components.get(adapter.name), {
      target,
      props: { model, initialSelection: new Set<string>(), transport: transportFor(adapter.kind) },
    });
    flushSync();
    try {
      const approval = target.querySelector('.signing-approval')!;
      const review = target.querySelector('[data-testid="registry-record-review"]');
      return {
        headline: target.querySelector('#signing-approval-headline')?.textContent?.trim() ?? '',
        hint: target.querySelector('#signing-approval-hint')?.textContent?.trim() ?? '',
        review: review ? (review.cloneNode(true) as Element) : null,
        summaryText: target.querySelector('section.summary')?.textContent?.replace(/\s+/g, ' ').trim() ?? '',
        sectionLabel: target.querySelector('section.summary')?.getAttribute('aria-label') ?? null,
        rawText: [...target.querySelectorAll('.advanced-details .raw-heading')].map((h) => h.textContent?.trim()).join('|')
          + '::' + (target.querySelector('.advanced-details')?.textContent ?? ''),
        approvalHtml: approval.innerHTML,
      };
    } finally {
      unmount(app);
      target.remove();
    }
  });
}

function factText(review: Element, testId: string): string {
  return review.querySelector(`[data-testid="${testId}"]`)?.textContent?.replace(/\s+/g, ' ').trim() ?? '';
}

function expectParity(views: View[]) {
  for (const view of views.slice(1)) {
    expect(view.approvalHtml).toBe(views[0]!.approvalHtml);
  }
}

describe('SigningApproval: v2 Location Registry record', () => {
  test.each([
    ['JSON text', record()],
    ['0x hex of its UTF-8 bytes', hex(record())],
  ])('an initial record (%s) reads as "Publish storage location" on every surface', (_name: string, message: string) => {
    const views = renderAll(message);
    expectParity(views);
    for (const view of views) {
      expect(view.headline).toBe('Publish storage location');
      expect(view.hint).toBe('Apps use this public record to find which TinyCloud server holds your spaces.');
      expect(view.summaryText).not.toContain('No capability payload');
      expect(view.sectionLabel).toBe('Storage location record');
      const review = view.review!;
      expect(review).not.toBeNull();
      expect(factText(review, 'registry-record-servers')).toContain('Storage server');
      const copyButton = review.querySelector('[data-testid="registry-record-servers"] button.copy-btn')!;
      expect(copyButton.textContent?.trim()).toBe('Copy server ID');
      expect(copyButton.getAttribute('aria-label')).toBe('Copy server ID');
      expect(copyButton.getAttribute('title')).toBe('Copy server ID');
      expect(factText(review, 'registry-record-servers')).toContain('https://node.tinycloud.xyz');
      expect(factText(review, 'registry-record-servers')).toContain('did:key:z6Mkha');
      expect(factText(review, 'registry-record-spaces')).toContain('Account, Agents, Applications, Default, Public, Secrets (read & write)');
      expect(factText(review, 'registry-record-encryption')).toContain('Encryption server');
      expect(factText(review, 'registry-record-encryption')).toContain('https://node.tinycloud.xyz');
      expect(factText(review, 'registry-record-step')).toContain('Initial record');
      expect(factText(review, 'registry-record-public-note')).toContain('never your stored data');
      expect(review.querySelector('[role="alert"]')).toBeNull();
      // The exact bytes are still there to inspect.
      expect(view.rawText).toContain('Exact bytes being signed');
      expect(view.rawText).toContain(message);
    }
  });

  test('an update reads as "Update storage location" with its sequence', () => {
    const views = renderAll(record({ sequence: 4 }));
    expectParity(views);
    for (const view of views) {
      expect(view.headline).toBe('Update storage location');
      expect(factText(view.review!, 'registry-record-step')).toContain('Update #4');
    }
  });

  test('a cleared record reads as "Clear storage location" with one summary line', () => {
    const views = renderAll(record({ nodes: [], spaces: [], encryptionNode: null, sequence: 9 }));
    expectParity(views);
    for (const view of views) {
      expect(view.headline).toBe('Clear storage location');
      const review = view.review!;
      expect(factText(review, 'registry-record-cleared')).toBe('Removes all listed servers and spaces.');
      // The three "None" rows collapse into that one line.
      expect(review.querySelector('[data-testid="registry-record-servers"]')).toBeNull();
      expect(review.querySelector('[data-testid="registry-record-spaces"]')).toBeNull();
      expect(review.querySelector('[data-testid="registry-record-encryption"]')).toBeNull();
      expect(review.textContent).not.toContain('None (cleared)');
      expect(review.textContent).not.toContain('None');
      // The record version and the public-record note stay, below the summary line.
      expect(factText(review, 'registry-record-step')).toContain('Update #9');
      expect(factText(review, 'registry-record-public-note')).toContain('never your stored data');
      const order = [...review.querySelectorAll('[data-testid]')].map((el) => el.getAttribute('data-testid'));
      expect(order.indexOf('registry-record-cleared')).toBeLessThan(order.indexOf('registry-record-step'));
      expect(order.indexOf('registry-record-step')).toBeLessThan(order.indexOf('registry-record-public-note'));
      expect(view.summaryText).not.toContain('No capability payload');
    }
  });

  test('a raw "Default" space id is marked unrecognized and warns, never passing for the signer\'s default space', () => {
    const views = renderAll(record({ spaces: [{ space: 'Default', nodes: [{ did: NODE, mode: 'read-write' }] }] }));
    expectParity(views);
    for (const view of views) {
      const review = view.review!;
      expect(factText(review, 'registry-record-spaces')).toContain('Unrecognized space (Default)');
      const alert = review.querySelector('[role="alert"]');
      expect(alert).not.toBeNull();
      expect(alert!.textContent).toContain('Some spaces belong to a different account.');
    }
  });

  test('a record for another account, on plain http, warns before signing', () => {
    const views = renderAll(record({
      subject: 'did:pkh:eip155:1:0x0000000000000000000000000000000000000001',
      nodes: [{ did: NODE, url: 'http://node.example' }],
    }));
    expectParity(views);
    for (const view of views) {
      const alert = view.review!.querySelector('[role="alert"]');
      expect(alert).not.toBeNull();
      expect(alert!.textContent).toContain('This record is for a different account.');
      expect(alert!.textContent).toContain('A server uses an unencrypted http:// address.');
    }
  });

  test.each([
    ['a malformed record', record({ sequence: -1 })],
    ['a plain message', 'Please sign this receipt: order #4472'],
    ['a record naming one server twice', record({
      nodes: [{ did: NODE, url: 'https://node.tinycloud.xyz' }, { did: NODE, url: 'https://evil.example' }],
    })],
    ['a record with a user-info server URL', record({ nodes: [{ did: NODE, url: 'https://node.tinycloud.xyz@evil.example' }] })],
  ])('%s keeps the exact-byte view', (_name: string, message: string) => {
    const views = renderAll(message);
    expectParity(views);
    for (const view of views) {
      expect(view.review).toBeNull();
      expect(view.headline).not.toContain('storage location');
      expect(view.summaryText).toContain('No capability payload — exact-byte signature only.');
    }
  });
});
