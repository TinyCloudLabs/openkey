// Mounted UI parity tests (CLI, popup, iframe) for Compute over Data (`tinycloud.compute/*`),
// node-resident signing keys (`tinycloud.signing/*`), and `tinycloud.credentials/account-binding/v1`.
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
  CREDENTIALS_ACCOUNT_BINDING_STATEMENT,
  CREDENTIAL_ACQUISITION_PROTOCOL,
  CREDENTIAL_SIGNING_COPY,
  EMAIL_KEY_HELD_PROFILE,
  EXPECTED_REBIND_AUDIENCE,
  KEY_BINDING_DOMAIN,
  REBIND_OWNER_APPROVAL_DOMAIN,
  SIGNING_PRIVACY_FRAMING,
  abbreviateCid,
  abbreviateDid,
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
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'codreview.'));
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

const ADAPTERS = [
  { name: 'Cli', file: 'components/signing/cli-signing-adapter.svelte', kind: 'cli' },
  { name: 'Popup', file: 'components/signing/popup-signing-adapter.svelte', kind: 'widget' },
  { name: 'Iframe', file: 'components/signing/iframe-signing-adapter.svelte', kind: 'widget' },
] as const;
const components = new Map<string, unknown>();
for (const adapter of ADAPTERS) {
  components.set(adapter.name, (await import(await compileSvelte(adapter.file))).default);
}

const SIGNER = FIXTURE_META.address;
const CHAIN = FIXTURE_META.chainId;
const PERSONAL_SPACE = `tinycloud:pkh:eip155:${CHAIN}:${SIGNER}:personal`;
const CREDENTIALS_SPACE = `tinycloud:pkh:eip155:${CHAIN}:${SIGNER}:credentials`;
const SIGNING_URN = `urn:tinycloud:signing:did:pkh:eip155:${CHAIN}:${SIGNER}:credentials/email-forum`;
const FUNCTION_CID = 'bafkreigw2eyevaox3iiymlamg3uwmm7ipldvfytdmncmaomvk4y5x6nip4';
const NODE_KEY_DID = 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH';

function recapModel(att: Record<string, Record<string, unknown[]>>): CapabilityReviewModel {
  return parseCapabilityReview({
    message: siweWithResources([makeRecapResource(att)]),
    signer: { label: 'Managed key', address: SIGNER, chainId: CHAIN, provenance: 'managed' },
    editable: true,
    metadataTrust: { status: 'unsigned', reason: 'no manifest' },
    reason: { text: '', source: 'none' },
    requester: {
      displayName: 'cod-gmail-proof.tinycloud.site',
      verifiedOrigin: 'https://cod-gmail-proof.tinycloud.site',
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

function legacyModel(message: string): CapabilityReviewModel {
  return parseCapabilityReview({
    message,
    postMessageOrigin: 'https://cod-gmail-proof.tinycloud.site',
    signer: { label: 'Managed key', address: SIGNER, chainId: CHAIN, provenance: 'managed' },
    editable: false,
    metadataTrust: { status: 'unsigned', reason: 'no manifest' },
    reason: { text: '', source: 'none' },
    requester: {
      displayName: 'cod-gmail-proof.tinycloud.site',
      verifiedOrigin: 'https://cod-gmail-proof.tinycloud.site',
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

function transportFor(
  kind: 'cli' | 'widget',
  onApproveSpy?: () => void,
  withExpiry = false,
) {
  const noop = () => {};
  const approve = onApproveSpy ?? noop;
  const expiry = withExpiry ? { chosenMs: 3_600_000, onChange: noop } : undefined;
  return kind === 'cli'
    ? { approving: false, error: null, approveDelegate: approve, goBack: noop, updateSelection: noop, expiry }
    : {
        canUseAuthorizeSign: false,
        previewReady: true,
        approving: false,
        error: null,
        approveAndSign: approve,
        cancel: noop,
        invalidatePreview: noop,
        onSelectionEdited: noop,
        expiry,
      };
}

function renderAll(model: CapabilityReviewModel, options: { withExpiry?: boolean } = {}) {
  return ADAPTERS.map((adapter) => {
    let approvedCount = 0;
    const target = document.createElement('div');
    document.body.appendChild(target);
    const app = mount(components.get(adapter.name), {
      target,
      props: {
        model,
        initialSelection: defaultSelection(model),
        transport: transportFor(
          adapter.kind,
          () => {
            approvedCount += 1;
          },
          Boolean(options.withExpiry),
        ),
      },
    });
    flushSync();
    try {
      const approveBtn = target.querySelector('button.approve') as HTMLButtonElement | null;
      const html = target.querySelector('.signing-approval')?.innerHTML ?? '';
      const text = (target.textContent ?? '').replace(/\s+/g, ' ').trim();
      const summaryRows = [...target.querySelectorAll('.summary-statement .statement-primary')].map((el) =>
        (el.textContent ?? '').trim(),
      );
      const details = [...target.querySelectorAll('.summary-statement .statement-detail')].map((el) =>
        (el.textContent ?? '').trim(),
      );
      const scopeNote =
        target.querySelector('[data-testid="credential-signing-scope-note"]')?.textContent?.replace(/\s+/g, ' ').trim() ??
        '';
      const targetsText =
        target.querySelector('[data-testid="credential-signing-targets"]')?.textContent?.replace(/\s+/g, ' ').trim() ??
        '';
      const targetCodes = [...target.querySelectorAll('[data-testid="credential-signing-targets"] code')].map((el) =>
        (el.textContent ?? '').trim(),
      );
      const targetTitles = [...target.querySelectorAll('[data-testid="credential-signing-targets"] code')].map((el) =>
        el.getAttribute('title') ?? '',
      );
      const rawBytesText = target.querySelector('.raw-bytes')?.textContent ?? '';
      const hasExpiryControl = target.querySelector('.expiry[aria-label="Access length"]') !== null;
      const hasAccessLine = target.querySelector('[data-testid="approval-access-line"]') !== null;
      const hasExpiryFold = target.querySelector('details.expiry-fold') !== null;
      const hasPermissionsActions = target.querySelector('.permissions-actions') !== null;
      const audienceText =
        target.querySelector('[data-testid="credential-signing-audience"]')?.textContent?.replace(/\s+/g, ' ').trim() ??
        '';
      const validForText =
        target.querySelector('[data-testid="credential-signing-valid-for"]')?.textContent?.replace(/\s+/g, ' ').trim() ??
        '';
      const approveDisabled = Boolean(approveBtn?.disabled);
      const approveLabel = (approveBtn?.textContent ?? '').replace(/\s+/g, ' ').trim();
      approveBtn?.click();
      flushSync();
      const approvedAfterClick = approvedCount;
      if (approveDisabled && approveBtn) {
        approveBtn.disabled = false;
        approveBtn.click();
        flushSync();
      }
      const approvedAfterForceClick = approvedCount;
      return {
        html,
        text,
        summaryRows,
        details,
        scopeNote,
        targetsText,
        targetCodes,
        targetTitles,
        rawBytesText,
        hasExpiryControl,
        hasAccessLine,
        hasExpiryFold,
        hasPermissionsActions,
        audienceText,
        validForText,
        approveDisabled,
        approveLabel,
        approvedAfterClick,
        approvedAfterForceClick,
      };
    } finally {
      unmount(app);
      target.remove();
    }
  });
}

describe('SigningApproval: Compute, Signing, and Account Binding (CLI, popup, iframe)', () => {
  test('renders 1-click plain-English Compute over Data review across all surfaces', () => {
    const model = recapModel({
      [`${PERSONAL_SPACE}/compute/artifacts/${FUNCTION_CID}`]: {
        'tinycloud.compute/deploy': [{}],
      },
      [`${PERSONAL_SPACE}/compute/bindings/am-i-in-region`]: {
        'tinycloud.compute/bind': [
          {
            functionCid: FUNCTION_CID,
            provenance: { kind: 'custom' },
            outputSchema: {
              type: 'object',
              properties: { present: { type: 'boolean' } },
              additionalProperties: false,
            },
          },
        ],
        'tinycloud.compute/execute': [
          { quota: { maxInvocations: 6, window: 'P1D', scope: 'per-principal' } },
        ],
      },
    });

    const views = renderAll(model);
    for (const view of views.slice(1)) expect(view.html).toBe(views[0]!.html);
    const view = views[0]!;
    expect(view.summaryRows).toEqual([
      'Upload your compute function',
      'Connect and run your function am-i-in-region',
    ]);
    expect(view.text).toContain('1 permission is marked Sensitive');
    expect(view.text).toContain(`Custom function ${abbreviateCid(FUNCTION_CID)}`);
    expect(view.text).toContain('Returns only present (yes or no)');
    expect(view.text).toContain('Up to 6 runs per day');
    expect(view.text).toContain('Apps receive only the fact you approve.');
    expect(view.text).toContain('Compute');
  });

  test('renders plain-English tinycloud.signing/* statements and approves valid scoped grants across all surfaces', () => {
    const model = recapModel({
      [SIGNING_URN]: {
        'tinycloud.signing/key.create': [{}],
        'tinycloud.signing/sign.kb-jwt': [
          {
            credentialType: 'tinycloud.email-key-held/v1',
            allowedDisclosures: ['/emailDomain'],
            allowedAudiences: ['https://forum.example.com'],
          },
        ],
      },
    });

    const views = renderAll(model);
    for (const view of views.slice(1)) expect(view.html).toBe(views[0]!.html);
    for (const view of views) {
      expect(view.summaryRows).toEqual([
        'Create a credential signing key',
        'Prove your email domain to forum.example.com',
      ]);
      expect(view.text).toContain(SIGNING_PRIVACY_FRAMING);
      expect(view.text).not.toMatch(/did:pkh|did:key/i);
      expect(view.text).toContain('Signing');
      expect(view.approveDisabled).toBe(false);
      expect(view.approvedAfterClick).toBe(1);
    }
  });

  test('disables Approve and blocks firing across CLI, popup, and iframe on refused signing grants', () => {
    const scopeUrn = `urn:tinycloud:signing:did:pkh:eip155:${CHAIN}:${SIGNER}:credentials`;
    const wildcardUrn = `urn:tinycloud:signing:did:pkh:eip155:${CHAIN}:${SIGNER}:credentials/*`;
    const cases: Array<{ label: string; att: Record<string, Record<string, unknown[]>>; expectedRow: string }> = [
      {
        label: 'key.delete',
        att: { [SIGNING_URN]: { 'tinycloud.signing/key.create': [{}], 'tinycloud.signing/key.delete': [{}] } },
        expectedRow: 'Refused: only you can delete key email-forum',
      },
      {
        label: 'KEY.DELETE',
        att: { [SIGNING_URN]: { 'tinycloud.signing/KEY.DELETE': [{}] } },
        expectedRow: 'Refused: only you can delete key email-forum',
      },
      {
        label: 'witness sign.kb-jwt',
        att: {
          [SIGNING_URN]: {
            'tinycloud.signing/sign.kb-jwt': [
              { allowedDisclosures: ['/emailDomain'], allowedAudiences: ['https://witness.credentials.org'] },
            ],
          },
        },
        expectedRow: 'Refused: proof signing cannot target issuer',
      },
      {
        label: 'unscoped sign.kb-jwt',
        att: { [SIGNING_URN]: { 'tinycloud.signing/sign.kb-jwt': [{}] } },
        expectedRow: 'Refused: proof signing must name exact facts and sites',
      },
      {
        label: 'scope-only sign.kb-jwt',
        att: {
          [scopeUrn]: {
            'tinycloud.signing/sign.kb-jwt': [
              { allowedDisclosures: ['/emailDomain'], allowedAudiences: ['https://forum.example.com'] },
            ],
          },
        },
        expectedRow: 'Refused: proof signing must name exact facts and sites',
      },
      {
        label: 'wildcard resource sign.kb-jwt',
        att: {
          [wildcardUrn]: {
            'tinycloud.signing/sign.kb-jwt': [
              { allowedDisclosures: ['/emailDomain'], allowedAudiences: ['https://forum.example.com'] },
            ],
          },
        },
        expectedRow: 'Refused: proof signing must name exact facts and sites',
      },
      {
        label: 'wildcard signing',
        att: { [SIGNING_URN]: { 'tinycloud.signing/*': [{}] } },
        expectedRow: 'Refused: wildcard signing access is not allowed',
      },
      {
        label: 'mixed valid kv + refused sign.kb-jwt',
        att: {
          [`${PERSONAL_SPACE}/kv/notes/`]: { 'tinycloud.kv/get': [{}] },
          [SIGNING_URN]: { 'tinycloud.signing/sign.kb-jwt': [{}] },
        },
        expectedRow: 'Refused: proof signing must name exact facts and sites',
      },
    ];

    for (const entry of cases) {
      const model = recapModel(entry.att);
      const views = renderAll(model, { withExpiry: true });
      for (const view of views.slice(1)) expect(view.html).toBe(views[0]!.html);
      for (const view of views) {
        expect(view.text).toContain(entry.expectedRow);
        expect(view.text).not.toContain('No optional access selected.');
        expect(view.text).not.toContain('How long it lasts');
        expect(view.hasExpiryControl).toBe(false);
        expect(view.hasAccessLine).toBe(false);
        expect(view.hasExpiryFold).toBe(false);
        expect(view.hasPermissionsActions).toBe(false);
        expect(view.approveDisabled).toBe(true);
        expect(view.approveLabel).toBe('Cannot approve');
        expect(view.approvedAfterClick).toBe(0);
        expect(view.approvedAfterForceClick).toBe(0);
      }
    }

    // Confirm valid editable requests still render expiry and Edit/Reset controls when enabled
    const validWithExpiry = renderAll(
      recapModel({
        [`${PERSONAL_SPACE}/kv/notes/`]: { 'tinycloud.kv/get': [{}] },
      }),
      { withExpiry: true },
    );
    expect(validWithExpiry[0]!.hasExpiryControl).toBe(true);
    expect(validWithExpiry[0]!.hasExpiryFold).toBe(true);
    expect(validWithExpiry[0]!.hasPermissionsActions).toBe(true);
  });

  test('renders ReCap tinycloud.credentials/account-binding/v1, key-binding/v1, and rebind-owner-approval/v1 cleanly', () => {
    const recap = recapModel({
      [`${CREDENTIALS_SPACE}/credentials/account-binding/v1`]: {
        'tinycloud.credentials/account-binding/v1': [{}],
      },
    });
    const recapViews = renderAll(recap);
    for (const view of recapViews.slice(1)) expect(view.html).toBe(recapViews[0]!.html);
    expect(recapViews[0]!.summaryRows).toEqual([CREDENTIALS_ACCOUNT_BINDING_STATEMENT]);

    const keyBindingRaw = `${KEY_BINDING_DOMAIN}\0${JSON.stringify({
      audience: 'tinycloud://credentials',
      challengeNonce: 'n'.repeat(32),
      completionContext: 'sdk-acquisition',
      completionOrigin: 'https://cod-gmail-proof.tinycloud.site',
      credentialLifetimeSeconds: 31_536_000,
      descriptorDigest: 'dc3_DuvzipXwYkTfjKqTaK1c3VS0YSPnaBsYSQriC0w',
      expiresAt: '2026-12-17T17:15:00Z',
      holderDid: NODE_KEY_DID,
      ownerDid: `did:pkh:eip155:1:${SIGNER}`,
      issuedAt: '2026-12-17T17:05:00Z',
      issuer: 'did:web:issuer.credentials.org',
      issuerKid: 'did:web:issuer.credentials.org#controller',
      jti: 'urn:uuid:00000000-0000-4000-8000-000000000001',
      normalizedClaimsDigest: 'b'.repeat(43),
      openerOrigin: 'https://cod-gmail-proof.tinycloud.site',
      profile: EMAIL_KEY_HELD_PROFILE,
      profileVersion: 1,
      protocol: CREDENTIAL_ACQUISITION_PROTOCOL,
      requestId: 'r'.repeat(32),
      requirementDigest: 'd'.repeat(43),
      type: KEY_BINDING_DOMAIN,
    })}`;
    const bindingViews = renderAll(legacyModel(keyBindingRaw));
    for (const view of bindingViews.slice(1)) expect(view.html).toBe(bindingViews[0]!.html);
    expect(bindingViews[0]!.text).toContain('Save verified email credential');
    expect(bindingViews[0]!.scopeNote).toContain(CREDENTIAL_SIGNING_COPY.keyBinding.scopeNote);
    expect(bindingViews[0]!.text).not.toContain(ACCOUNT_BINDING_DOMAIN);

    const targetTwo = 'did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2';
    const rebindRaw = `${REBIND_OWNER_APPROVAL_DOMAIN}\0${JSON.stringify({
      type: REBIND_OWNER_APPROVAL_DOMAIN,
      audience: EXPECTED_REBIND_AUDIENCE,
      ownerRootDid: `did:pkh:eip155:${CHAIN}:${SIGNER}`,
      sourceDid: `did:pkh:eip155:${CHAIN}:${SIGNER}`,
      sourceCredentialHash: 'a'.repeat(43),
      allowedTargetDids: [NODE_KEY_DID, targetTwo],
      issuedAt: 1_700_000_000,
      expiresAt: 1_700_000_300,
    })}`;
    const rebindViews = renderAll(legacyModel(rebindRaw));
    for (const view of rebindViews.slice(1)) expect(view.html).toBe(rebindViews[0]!.html);
    expect(rebindViews[0]!.text).toContain(CREDENTIAL_SIGNING_COPY.rebindApproval.headline);
    expect(rebindViews[0]!.targetsText).toContain('Target keys');
    expect(rebindViews[0]!.targetsText).not.toContain('Target DIDs');
    expect(rebindViews[0]!.targetsText).not.toContain(NODE_KEY_DID);
    expect(rebindViews[0]!.targetCodes).toEqual([abbreviateDid(NODE_KEY_DID), abbreviateDid(targetTwo)]);
    expect(rebindViews[0]!.targetTitles).toEqual([NODE_KEY_DID, targetTwo]);
    expect(rebindViews[0]!.rawBytesText).toContain(NODE_KEY_DID);
    expect(rebindViews[0]!.rawBytesText).toContain(targetTwo);
    expect(rebindViews[0]!.audienceText).toContain('witness.credentials.org');
    expect(rebindViews[0]!.validForText).toContain('5 minutes');
    expect(rebindViews[0]!.scopeNote).toContain(CREDENTIAL_SIGNING_COPY.rebindApproval.scopeNote);
  });
});
