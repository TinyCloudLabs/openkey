// TC-4759: Canonical TinyCloud `credentials` space grants render clear
// credentials wording ("Read and change your credentials" / "Read your
// credentials") across CLI, popup, and iframe approval surfaces instead of
// generic "Read and change your data" / "Read your data".
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import {
  defaultSelection,
  parseCapabilityReview,
  type CapabilityReviewModel,
} from '../../../../packages/capability-review/src/index';
import {
  FIXTURE_META,
  makeRecapResource,
  siweWithResources,
} from '../../../../packages/capability-review/test/fixtures/index';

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
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'tc4759.'));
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
  const out = join(OUT_DIR, `${libRel.replace(/[/\\]/g, '__')}.mjs`);
  writeFileSync(out, code);
  const url = pathToFileURL(out).href;
  compiled.set(libRel, url);
  return url;
}

const SigningApproval = (await import(await compileSvelte('components/signing/signing-approval.svelte'))).default;

const SIGNER = FIXTURE_META.address;
const SIGNER_LOWER = SIGNER.toLowerCase();
const CHAIN = FIXTURE_META.chainId;
const CRED_SPACE = `tinycloud:pkh:eip155:${CHAIN}:${SIGNER}:credentials`;

function buildModel(resources: Record<string, Record<string, unknown[]>>): CapabilityReviewModel {
  return parseCapabilityReview({
    message: siweWithResources([makeRecapResource(resources)]),
    signer: { label: 'Managed key', address: SIGNER, chainId: CHAIN, provenance: 'managed' },
    editable: true,
    metadataTrust: { status: 'unsigned', reason: 'no manifest' },
    reason: { text: '', source: 'none' },
    requester: {
      displayName: 'artful-reed-0f25be.tinycloud.site',
      verifiedOrigin: 'https://artful-reed-0f25be.tinycloud.site',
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

function mountApproval(model: CapabilityReviewModel, surface: 'cli' | 'popup' | 'iframe') {
  const target = document.createElement('div');
  document.body.appendChild(target);
  const selection = defaultSelection(model);
  const app = mount(SigningApproval, {
    target,
    props: {
      model,
      surface,
      selection,
      onToggleAction: () => {},
      onResetSelection: () => {},
      onApprove: () => {},
      onCancel: () => {},
      approving: false,
      error: null,
      canUseAuthorizeSign: true,
    },
  });
  flushSync();
  return {
    target,
    text: () => (target.textContent ?? '').replace(/\s+/g, ' ').trim(),
    cleanup: () => {
      unmount(app);
      target.remove();
    },
  };
}

describe('credentials space approval rendering (CLI, popup, iframe)', () => {
  const gateModel = buildModel({
    [`${CRED_SPACE}/kv/v1/held/${SIGNER_LOWER}/`]: {
      'tinycloud.kv/get': [{}],
      'tinycloud.kv/list': [{}],
      'tinycloud.kv/put': [{}],
    },
    [`${CRED_SPACE}/kv/v1/records/`]: {
      'tinycloud.kv/get': [{}],
      'tinycloud.kv/list': [{}],
    },
    [`${CRED_SPACE}/capabilities`]: {
      'tinycloud.capabilities/read': [{}],
    },
  });

  test.each(['cli', 'popup', 'iframe'] as const)(
    'renders "Read and change your credentials" (Sensitive) without generic data rows on %s',
    (surface: 'cli' | 'popup' | 'iframe') => {
      const mounted = mountApproval(gateModel, surface);
      try {
        const rows = [...mounted.target.querySelectorAll('.summary-statement .statement-primary')].map((el) =>
          (el.textContent ?? '').trim(),
        );
        expect(rows).toEqual([
          'See which permissions are already granted',
          'Read and change your credentials',
        ]);
        expect(mounted.text()).toContain('1 permission is marked Sensitive');
        expect(mounted.text()).not.toContain('Read and change your data');
        expect(mounted.text()).not.toContain('Read your data');

        const pills = [...mounted.target.querySelectorAll('.summary-sensitive-pill')].map((el) =>
          (el.textContent ?? '').trim(),
        );
        expect(pills).toEqual(['Sensitive']);
      } finally {
        mounted.cleanup();
      }
    },
  );

  test('renders read-only credentials approval as "Read your credentials" with no Sensitive badge', () => {
    const readOnlyModel = buildModel({
      [`${CRED_SPACE}/kv/v1/held/${SIGNER_LOWER}/`]: {
        'tinycloud.kv/get': [{}],
        'tinycloud.kv/list': [{}],
      },
      [`${CRED_SPACE}/kv/v1/records/`]: {
        'tinycloud.kv/get': [{}],
        'tinycloud.kv/list': [{}],
      },
      [`${CRED_SPACE}/capabilities`]: {
        'tinycloud.capabilities/read': [{}],
      },
    });
    const mounted = mountApproval(readOnlyModel, 'iframe');
    try {
      const rows = [...mounted.target.querySelectorAll('.summary-statement .statement-primary')].map((el) =>
        (el.textContent ?? '').trim(),
      );
      expect(rows).toEqual([
        'See which permissions are already granted',
        'Read your credentials',
      ]);
      expect(mounted.target.querySelectorAll('.summary-sensitive-pill')).toHaveLength(0);
      expect(mounted.text()).not.toContain('marked Sensitive');
    } finally {
      mounted.cleanup();
    }
  });
});
