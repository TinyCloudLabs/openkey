// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import {
  buildSummaryStatements,
  parseCapabilityReview,
  sensitiveSummaryCount,
} from '../../../../packages/capability-review/src/index';
import type { CapabilityReviewModel } from '../../../../packages/capability-review/src/index';
import {
  courier015DelegationRevokeTuple,
  courier015RoomManagerTuples,
  courier015WebAppTuples,
  courierContext,
  courierMessage,
  courierRoomId,
  courierRoomManagerVerbs,
  courierSpace,
  courierTuples,
  courierWebAppVerbs,
} from '../../../../packages/capability-review/test/fixtures/courier';
import { groupCapabilities } from './siwe-parser';

const win = new Window({ url: 'http://openkey.test/' });
const browserGlobals: Record<string, unknown> = {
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
  getComputedStyle: win.getComputedStyle.bind(win),
  requestAnimationFrame: win.requestAnimationFrame.bind(win),
  cancelAnimationFrame: win.cancelAnimationFrame.bind(win),
};
Object.assign(globalThis, browserGlobals);

// HOME and tool homes point at a temp dir for this file.
const TEST_HOME = mkdtempSync('/var/tmp/courierui.');
const savedHomes = ['HOME', 'COURIER_HOME', 'BUN_INSTALL_CACHE_DIR', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'TINYCLOUD_HOME']
  .map((name) => [name, process.env[name]] as const);
for (const [name] of savedHomes) process.env[name] = TEST_HOME;
if (process.env.HOME !== TEST_HOME) throw new Error('HOME is not the test home');

const here = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = join(here, '..', '..');
mkdirSync(join(WEB_ROOT, '.svelte-kit'), { recursive: true });
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'courierui.'));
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

function render(model: CapabilityReviewModel) {
  const target = document.createElement('div');
  document.body.appendChild(target);
  const selection = new Set<string>(
    model.permissions.flatMap((grant) => grant.actions.filter((action) => action.selected).map((action) => action.id)),
  );
  const app = mount(Approval, {
    target,
    props: { model, selection, editing: false, onApprove() {}, onCancel() {}, onSelectionChange() {}, onEditingChange() {} },
  });
  flushSync();
  return { target, cleanup: () => { unmount(app); target.remove(); } };
}

const text = (el: Element | null | undefined) => el?.textContent?.replace(/\s+/g, ' ').trim() ?? null;

describe('tinycloud.courier approval screen', () => {
  test('renders single-signature Room Manager manifest in plain words with accurate Sensitive pills', () => {
    const model = parseCapabilityReview(
      courierContext(courierMessage([...courierTuples, ['tinycloud.courier', 'rooms/', courierRoomManagerVerbs]])),
    );
    const { target, cleanup } = render(model);
    const summaryText = text(target.querySelector('.summary')) ?? '';
    expect(summaryText).toContain('Create Courier rooms');
    expect(summaryText).toContain('Add members to your Courier rooms');
    expect(summaryText).toContain('Create invites for your Courier rooms');
    expect(summaryText).toContain('Add agents to your Courier rooms');
    expect(summaryText).not.toContain('Remove members from your Courier rooms');
    expect(summaryText).not.toMatch(/Unrecognized|Unknown service/);
    const expectedSensitive = sensitiveSummaryCount(buildSummaryStatements(model.permissions));
    expect(target.querySelectorAll('.summary-sensitive-pill')).toHaveLength(expectedSensitive);
    cleanup();
  });

  test('renders Web App manifest including room.post with a Sensitive pill', () => {
    const model = parseCapabilityReview(
      courierContext(courierMessage([...courierTuples, ['tinycloud.courier', 'rooms/', courierWebAppVerbs]])),
    );
    const { target, cleanup } = render(model);
    const postRow = [...target.querySelectorAll('.summary-statement')].find((row) =>
      text(row)?.includes('Post messages as you in your Courier rooms'),
    );
    expect(postRow).toBeDefined();
    expect(postRow?.querySelector('.summary-sensitive-pill')).not.toBeNull();
    expect(text(target.querySelector('.summary'))).not.toMatch(/Unrecognized|Unknown service/);
    cleanup();
  });

  test('renders Invite room.join with monospace room ID and zero Sensitive pills', () => {
    const model = parseCapabilityReview(
      courierContext(courierMessage([['tinycloud.courier', `rooms/${courierRoomId}`, ['room.join']]])),
    );
    const { target, cleanup } = render(model);
    const summaryRow = target.querySelector('.summary-statement');
    expect(text(summaryRow)).toBe(`Join Courier room ${courierRoomId}`);
    expect(text(summaryRow?.querySelector('code.mono'))).toBe(courierRoomId);
    expect(target.querySelector('.summary-sensitive-pill')).toBeNull();
    cleanup();
  });

  test('renders Courier 0.15 3-entry Room Manager tuple with plain-English KV, hooks, and room rows', () => {
    const model = parseCapabilityReview(courierContext(courierMessage(courier015RoomManagerTuples)));
    const summaryRows = buildSummaryStatements(model.permissions);
    expect(summaryRows.every((row) => row.unmapped === false)).toBe(true);
    expect(summaryRows.find((row) => row.primaryText === 'Read, write, list and delete your Courier data')?.severity).toBe('sensitive');
    expect(summaryRows.find((row) => row.primaryText === 'Get notified when your Courier data changes')?.severity).toBe('attention');

    const { target, cleanup } = render(model);
    const summaryText = text(target.querySelector('.summary')) ?? '';
    expect(summaryText).toContain('Create Courier rooms');
    expect(summaryText).toContain('Add members to your Courier rooms');
    expect(summaryText).toContain('Remove members from your Courier rooms');
    expect(summaryText).toContain('Create invites for your Courier rooms');
    expect(summaryText).toContain('Add agents to your Courier rooms');
    expect(summaryText).toContain('Join your Courier rooms');
    expect(summaryText).toContain('Read, write, list and delete your Courier data');
    expect(summaryText).toContain('Get notified when your Courier data changes');
    expect(summaryText).not.toContain('Post messages as you in your Courier rooms');
    expect(summaryText).not.toMatch(/Unrecognized|Unknown service/);

    const rows = [...target.querySelectorAll('.summary-statement')];
    const kvRow = rows.find((row) => text(row)?.includes('Read, write, list and delete your Courier data'));
    const hooksRow = rows.find((row) => text(row)?.includes('Get notified when your Courier data changes'));
    expect(kvRow?.querySelector('.summary-sensitive-pill')).not.toBeNull();
    expect(hooksRow?.querySelector('.summary-sensitive-pill')).toBeNull();
    expect(target.querySelectorAll('.summary-sensitive-pill')).toHaveLength(6);
    cleanup();
  });

  test('renders Courier 0.15 3-entry Web App tuple with plain-English KV, hooks, and all 7 room rows', () => {
    const model = parseCapabilityReview(courierContext(courierMessage(courier015WebAppTuples)));
    const summaryRows = buildSummaryStatements(model.permissions);
    expect(summaryRows.every((row) => row.unmapped === false)).toBe(true);

    const { target, cleanup } = render(model);
    const summaryText = text(target.querySelector('.summary')) ?? '';
    expect(summaryText).toContain('Post messages as you in your Courier rooms');
    expect(summaryText).toContain('Join your Courier rooms');
    expect(summaryText).toContain('Read, write, list and delete your Courier data');
    expect(summaryText).toContain('Get notified when your Courier data changes');
    expect(summaryText).not.toMatch(/Unrecognized|Unknown service/);

    const rows = [...target.querySelectorAll('.summary-statement')];
    const kvRow = rows.find((row) => text(row)?.includes('Read, write, list and delete your Courier data'));
    const hooksRow = rows.find((row) => text(row)?.includes('Get notified when your Courier data changes'));
    const postRow = rows.find((row) => text(row)?.includes('Post messages as you in your Courier rooms'));
    expect(kvRow?.querySelector('.summary-sensitive-pill')).not.toBeNull();
    expect(hooksRow?.querySelector('.summary-sensitive-pill')).toBeNull();
    expect(postRow?.querySelector('.summary-sensitive-pill')).not.toBeNull();
    expect(target.querySelectorAll('.summary-sensitive-pill')).toHaveLength(7);
    cleanup();
  });

  test('renders Courier 0.15 4-entry bundles with tinycloud.delegation/revoke and zero unrecognized labels', () => {
    for (const [bundle, expectedSensitive] of [
      [[...courier015RoomManagerTuples, courier015DelegationRevokeTuple], 7],
      [[...courier015WebAppTuples, courier015DelegationRevokeTuple], 8],
    ] as const) {
      const model = parseCapabilityReview(courierContext(courierMessage(bundle)));
      const summaryRows = buildSummaryStatements(model.permissions);
      expect(summaryRows.every((row) => row.unmapped === false)).toBe(true);

      const { target, cleanup } = render(model);
      const summaryText = text(target.querySelector('.summary')) ?? '';
      expect(summaryText).toContain('Read, write, list and delete your Courier data');
      expect(summaryText).toContain('Get notified when your Courier data changes');
      expect(summaryText).toContain('Remove access you gave');
      expect(summaryText).not.toMatch(/Unrecognized|Unknown service/);

      const rows = [...target.querySelectorAll('.summary-statement')];
      const revokeRow = rows.find((row) => text(row)?.includes('Remove access you gave'));
      const kvRow = rows.find((row) => text(row)?.includes('Read, write, list and delete your Courier data'));
      const hooksRow = rows.find((row) => text(row)?.includes('Get notified when your Courier data changes'));
      expect(revokeRow?.querySelector('.summary-sensitive-pill')).not.toBeNull();
      expect(kvRow?.querySelector('.summary-sensitive-pill')).not.toBeNull();
      expect(hooksRow?.querySelector('.summary-sensitive-pill')).toBeNull();
      expect(target.querySelectorAll('.summary-sensitive-pill')).toHaveLength(expectedSensitive);
      cleanup();
    }
  });

  test('groupCapabilities maps tinycloud.courier to Courier', () => {
    const grouped = groupCapabilities([
      {
        resource: `${courierSpace}/courier/rooms/${courierRoomId}`,
        abilities: [{ namespace: 'tinycloud.courier', action: 'room.join' }],
      },
    ]);
    expect(grouped).toHaveLength(1);
    expect(grouped[0]?.label).toBe('Courier');
  });
});
