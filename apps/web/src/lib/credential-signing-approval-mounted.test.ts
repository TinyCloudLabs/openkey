// TC-4750: OpenCredentials account-binding and held-presentation signing messages render clear
// credential-specific details across every OpenKey signing surface (CLI, popup, iframe) instead of
// "No capability payload — exact-byte signature only." Raw bytes remain unchanged in Advanced details.
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import {
  ACCOUNT_BINDING_DOMAIN,
  CREDENTIAL_ACQUISITION_PROTOCOL,
  EMAIL_HELD_PROFILE,
  HELD_PRESENTATION_STATEMENT,
  SD_HASH_RESOURCE_PREFIX,
  parseCapabilityReview,
} from '../../../../packages/capability-review/src/index';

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
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'tc4750.'));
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

const ADDRESS = '0xD55900000000000000000000000000000000F412';
const OTHER_ADDRESS = '0x1111111111111111111111111111111111111111';
const SITE_HOST = 'artful-reed-0f25be.tinycloud.site';
const SITE_ORIGIN = `https://${SITE_HOST}`;

const bindingMessage = (overrides: Record<string, unknown> = {}) =>
  `${ACCOUNT_BINDING_DOMAIN}\0${JSON.stringify({
    audience: 'tinycloud://credentials',
    challengeNonce: 'n'.repeat(32),
    completionContext: 'sdk-acquisition',
    completionOrigin: 'https://localhost',
    credentialLifetimeSeconds: 31_536_000,
    descriptorDigest: 'dc3_DuvzipXwYkTfjKqTaK1c3VS0YSPnaBsYSQriC0w',
    expiresAt: '2026-12-17T17:15:00Z',
    holderDid: `did:pkh:eip155:1:${ADDRESS}`,
    issuedAt: '2026-12-17T17:05:00Z',
    issuer: 'did:web:issuer.credentials.org',
    issuerKid: 'did:web:issuer.credentials.org#controller',
    jti: 'urn:uuid:00000000-0000-4000-8000-000000000001',
    normalizedClaimsDigest: 'b'.repeat(43),
    openerOrigin: 'https://localhost',
    profile: EMAIL_HELD_PROFILE,
    profileVersion: 1,
    protocol: CREDENTIAL_ACQUISITION_PROTOCOL,
    requestId: 'r'.repeat(32),
    requirementDigest: 'd'.repeat(43),
    type: ACCOUNT_BINDING_DOMAIN,
    ...overrides,
  })}`;

const presentationSiwe = (domain = SITE_HOST, address = ADDRESS) =>
  [
    `${domain} wants you to sign in with your Ethereum account:`,
    address,
    '',
    HELD_PRESENTATION_STATEMENT,
    '',
    `URI: https://${domain}`,
    'Version: 1',
    'Chain ID: 1',
    'Nonce: AbCdEfGhIjKlMnOpQrStUvWx',
    'Issued At: 2026-12-17T17:05:00Z',
    'Expiration Time: 2026-12-17T17:08:00Z',
    'Resources:',
    `- ${SD_HASH_RESOURCE_PREFIX}${'a'.repeat(43)}`,
  ].join('\n');

function modelFor(message: string, verifiedOrigin: string | null = SITE_ORIGIN, originWarning = false) {
  return parseCapabilityReview({
    message,
    postMessageOrigin: verifiedOrigin,
    signer: { label: 'Managed key', address: ADDRESS, chainId: 1, provenance: 'managed' },
    editable: false,
    metadataTrust: { status: 'unsigned', reason: 'no manifest' },
    reason: { text: '', source: 'none' },
    requester: {
      displayName: SITE_HOST,
      verifiedOrigin,
      appId: null,
      manifestName: null,
      manifestNameProvenance: 'none',
      manifestId: null,
      manifestIdProvenance: 'none',
      manifestDigest: null,
      domainWarning: false,
      originWarning,
    },
    requesterAddress: null,
    requesterVerified: false,
  });
}

function transportFor(kind: 'cli' | 'widget') {
  const noop = () => {};
  return kind === 'cli'
    ? { approving: false, error: null, approveDelegate: noop, goBack: noop, updateSelection: noop }
    : {
        canUseAuthorizeSign: false,
        previewReady: true,
        approving: false,
        error: null,
        approveAndSign: noop,
        cancel: noop,
        invalidatePreview: noop,
        onSelectionEdited: noop,
      };
}

function renderAll(message: string, verifiedOrigin: string | null = SITE_ORIGIN, originWarning = false) {
  const model = modelFor(message, verifiedOrigin, originWarning);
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
      const review = target.querySelector('[data-testid="credential-signing-review"]');
      return {
        headline: target.querySelector('#signing-approval-headline')?.textContent?.trim() ?? '',
        hint: target.querySelector('#signing-approval-hint')?.textContent?.trim() ?? '',
        badge: target.querySelector('[data-testid="credential-signing-badge"]')?.textContent?.trim() ?? '',
        warningText: target.querySelector('[data-testid="credential-signing-warning"]')?.textContent?.replace(/\s+/g, ' ').trim() ?? '',
        summaryText: target.querySelector('section.summary')?.textContent?.replace(/\s+/g, ' ').trim() ?? '',
        sectionLabel: target.querySelector('section.summary')?.getAttribute('aria-label') ?? null,
        hasReview: review !== null,
        advancedText: target.querySelector('.advanced-details')?.textContent ?? '',
        approvalHtml: approval.innerHTML,
      };
    } finally {
      unmount(app);
      target.remove();
    }
  });
}

describe('SigningApproval: OpenCredentials signing messages', () => {
  test('account-binding email credential renders OpenCredentials details with full surface parity', () => {
    const raw = bindingMessage();
    const views = renderAll(raw);
    for (const view of views.slice(1)) expect(view.approvalHtml).toBe(views[0]!.approvalHtml);

    const view = views[0]!;
    expect(view.hasReview).toBe(true);
    expect(view.headline).toBe('Save verified email credential');
    expect(view.badge).toBe('OpenCredentials');
    expect(view.sectionLabel).toBe('Credential signature');
    expect(view.summaryText).not.toContain('No capability payload');
    expect(view.summaryText).toContain('Verified email');
    expect(view.summaryText).toContain('OpenCredentials (issuer.credentials.org)');
    expect(view.summaryText).toContain('1 year');
    expect(view.summaryText).toContain('No storage or secret access');
    expect(view.warningText).toBe('');
    expect(view.advancedText).toContain(ACCOUNT_BINDING_DOMAIN);
  });

  test('held-presentation SIWE renders clear credential proof details with full surface parity', () => {
    const raw = presentationSiwe();
    const views = renderAll(raw);
    for (const view of views.slice(1)) expect(view.approvalHtml).toBe(views[0]!.approvalHtml);

    const view = views[0]!;
    expect(view.hasReview).toBe(true);
    expect(view.headline).toBe('Confirm your credential');
    expect(view.badge).toBe('OpenCredentials');
    expect(view.summaryText).not.toContain('No capability payload');
    expect(view.summaryText).not.toContain('presentation');
    expect(view.summaryText).toContain('Shared with');
    expect(view.summaryText).toContain(SITE_HOST);
    expect(view.summaryText).toContain('One-time credential check');
    expect(view.summaryText).toContain('Expires in');
    expect(view.summaryText).toContain('3 minutes');
    expect(view.summaryText).toContain('No account access');
    expect(view.warningText).toBe('');
    expect(view.advancedText).toContain(HELD_PRESENTATION_STATEMENT);
  });

  test('account mismatch, origin mismatch, and unverified origin surface alert warnings', () => {
    const bindingViews = renderAll(bindingMessage({ holderDid: `did:pkh:eip155:1:${OTHER_ADDRESS}` }));
    expect(bindingViews[0]!.warningText).toContain('different account');

    const presViews = renderAll(presentationSiwe('other.tinycloud.site', OTHER_ADDRESS));
    expect(presViews[0]!.warningText).toContain('different account');
    expect(presViews[0]!.warningText).toContain('other.tinycloud.site');

    const unverifiedViews = renderAll(presentationSiwe(), null, true);
    expect(unverifiedViews[0]!.warningText).toContain("couldn't verify which site sent this request");
  });

  test('ordinary non-credential plain text still falls back to exact-byte review', () => {
    const views = renderAll('Just a regular message');
    expect(views[0]!.hasReview).toBe(false);
    expect(views[0]!.headline).toBe('Sign message');
    expect(views[0]!.summaryText).toContain('No capability payload');
  });
});
