// Merged device review: CodeTiles renders at the top of SigningApproval (above the header),
// the primary button reads "Code matches — Approve" and triggers approveDelegate in one click,
// and the mismatch button reads "No, it’s different" and triggers decline without approving.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import { defaultSelection, parseCapabilityReview } from '../../../../packages/capability-review/src/index';
import { DEVICE } from '../../../../packages/sdk/src/approval-copy/strings';
import { FIXTURE_META, makeRecapResource, siweWithResources } from '../../../../packages/capability-review/test/fixtures/index';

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

const TEST_HOME = mkdtempSync('/var/tmp/device-merged.');
const savedHomes = ['HOME', 'COURIER_HOME', 'BUN_INSTALL_CACHE_DIR', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'TINYCLOUD_HOME']
  .map((name) => [name, process.env[name]] as const);
for (const [name] of savedHomes) process.env[name] = TEST_HOME;

const here = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = join(here, '..', '..');
mkdirSync(join(WEB_ROOT, '.svelte-kit'), { recursive: true });
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'device-merged.'));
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

const compiled = new Map<string, string>();
async function compileSource(source: string, filename: string, key: string): Promise<string> {
  const cached = compiled.get(key);
  if (cached) return cached;
  const result = compile(source, { generate: 'client', dev: false, name: 'Subject', filename });
  let code = '';
  let cursor = 0;
  const importRe = /from\s+['"]([^'"]+)['"]/g;
  for (let match = importRe.exec(result.js.code); match; match = importRe.exec(result.js.code)) {
    code += result.js.code.slice(cursor, match.index);
    const spec = match[1]!;
    let target = spec;
    if (spec === '@openkey/capability-review') {
      target = pathToFileURL(join(WEB_ROOT, '..', '..', 'packages', 'capability-review', 'src', 'index.ts')).href;
    } else if (spec === '@openkey/sdk/approval-copy') {
      target = pathToFileURL(join(WEB_ROOT, '..', '..', 'packages', 'sdk', 'src', 'approval-copy', 'index.ts')).href;
    } else if (spec.startsWith('$lib/')) {
      const rel = spec.slice('$lib/'.length);
      target = rel.endsWith('.svelte')
        ? await compileSvelte(rel)
        : pathToFileURL(join(WEB_ROOT, 'src/lib', rel)).href;
    } else if (spec.startsWith('.')) {
      target = pathToFileURL(join(dirname(join(WEB_ROOT, filename)), spec)).href;
    }
    code += `from '${target}'`;
    cursor = match.index + match[0].length;
  }
  code += result.js.code.slice(cursor);
  const out = join(OUT_DIR, `${key.replace(/[^A-Za-z0-9]/g, '_')}.mjs`);
  writeFileSync(out, code);
  const url = pathToFileURL(out).href;
  compiled.set(key, url);
  return url;
}

async function compileSvelte(libRel: string): Promise<string> {
  return compileSource(readFileSync(join(WEB_ROOT, 'src/lib', libRel), 'utf8'), `src/lib/${libRel}`, libRel);
}

const Harness = (await import(await compileSource(`
<script lang="ts">
  import CliSigningAdapter from '$lib/components/signing/cli-signing-adapter.svelte';
  import CodeTiles from '$lib/components/approval/code-tiles.svelte';
  import { DEVICE } from '@openkey/sdk/approval-copy';
  let { model, initialSelection, code, transport } = $props();
</script>
{#snippet topContext()}
  <section aria-label={DEVICE.eyebrow}>
    <p>{DEVICE.eyebrow}</p>
    <p>{DEVICE.headingCode}</p>
    <CodeTiles {code} compact />
  </section>
{/snippet}
<CliSigningAdapter {model} {initialSelection} {topContext} {transport} />
`, 'src/lib/__device_merged_harness.svelte', '__device_merged_harness'))).default;

function sampleModel() {
  return parseCapabilityReview({
    message: siweWithResources([
      makeRecapResource({ [`${FIXTURE_META.ownSpace}/kv/notes/`]: { 'tinycloud.kv/get': [{}] } }),
    ]),
    signer: { label: 'Key', address: FIXTURE_META.address, chainId: FIXTURE_META.chainId, provenance: 'managed' },
    editable: true,
    metadataTrust: { status: 'unsigned', reason: 'no manifest' },
    reason: { text: 'Sync my notes', source: 'caller' },
    requester: {
      displayName: 'TinyCloud CLI',
      verifiedOrigin: null,
      appId: null,
      manifestName: null,
      manifestNameProvenance: 'none',
      manifestId: null,
      manifestIdProvenance: 'none',
      manifestDigest: null,
      domainWarning: false,
      originWarning: false,
    },
    requesterAddress: null,
    requesterVerified: false,
  });
}

describe('merged device approval view', () => {
  test('renders CodeTiles above the header and approves in one click with "Code matches — Approve"', () => {
    const model = sampleModel();
    const events = { approved: 0, declined: 0, back: 0 };
    const target = document.createElement('div');
    document.body.appendChild(target);
    const app = mount(Harness, {
      target,
      props: {
        model,
        initialSelection: defaultSelection(model),
        code: 'WDJB-MJHT',
        transport: {
          approving: false,
          error: null,
          approveText: DEVICE.approveMerged,
          declineText: DEVICE.no,
          approveDelegate: () => { events.approved += 1; },
          decline: () => { events.declined += 1; },
          goBack: () => { events.back += 1; },
          updateSelection: () => {},
        },
      },
    });
    flushSync();

    const dialog = target.querySelector('[role="dialog"]')!;
    const tilesImg = dialog.querySelector('[role="img"]')!;
    const header = dialog.querySelector('header.header')!;
    expect(tilesImg.getAttribute('aria-label')).toBe('Code W D J B, M J H T');
    expect([...tilesImg.querySelectorAll('span')].map((s) => s.textContent)).toEqual([...'WDJBMJHT']);
    expect(Boolean(tilesImg.compareDocumentPosition(header) & Node.DOCUMENT_POSITION_FOLLOWING)).toBe(true);

    const approveBtn = dialog.querySelector<HTMLButtonElement>('button.approve')!;
    const mismatchBtn = dialog.querySelector<HTMLButtonElement>('[data-testid="signing-decline"]')!;
    expect(approveBtn.textContent?.trim()).toBe('Code matches — Approve');
    expect(mismatchBtn.textContent?.trim()).toBe('No, it’s different');

    approveBtn.click();
    flushSync();
    expect(events.approved).toBe(1);
    expect(events.declined).toBe(0);

    mismatchBtn.click();
    flushSync();
    expect(events.declined).toBe(1);
    expect(events.approved).toBe(1);

    unmount(app);
    target.remove();
  });
});
