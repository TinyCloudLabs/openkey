// Mounted tests for the biometric release screen and the biometric permission view: unticked defaults, Skip and
// Deny that never block, copy from the server and reload on a stale copy, the receipt download, the 12-month
// duration cap, no automatic renewal, and refusal of raw-template or bundled requests. Details: TC-4607
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterAll, describe, expect, test } from 'bun:test';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { Window } from 'happy-dom';
import { compile } from 'svelte/compiler';
import { biometricReviewFixture } from '../../../routes/__parity_harness/biometrics/fixture';

const win = new Window({ url: 'http://openkey.test/' });
Object.assign(globalThis, {
  window: win,
  document: win.document,
  HTMLElement: win.HTMLElement,
  Element: win.Element,
  Node: win.Node,
  HTMLInputElement: win.HTMLInputElement,
  HTMLButtonElement: win.HTMLButtonElement,
  HTMLAnchorElement: win.HTMLAnchorElement,
  Text: win.Text,
  Comment: win.Comment,
  navigator: win.navigator,
  CustomEvent: win.CustomEvent,
  Event: win.Event,
  MouseEvent: win.MouseEvent,
  getComputedStyle: win.getComputedStyle.bind(win),
  requestAnimationFrame: win.requestAnimationFrame.bind(win),
  cancelAnimationFrame: win.cancelAnimationFrame.bind(win),
});

const here = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = join(here, '..', '..', '..', '..');
// Compiled components go under .svelte-kit so their `svelte` imports resolve.
mkdirSync(join(WEB_ROOT, '.svelte-kit'), { recursive: true });
const OUT_DIR = mkdtempSync(join(WEB_ROOT, '.svelte-kit', 'tc4607.'));
afterAll(() => rmSync(OUT_DIR, { recursive: true, force: true }));

const require = createRequire(import.meta.url);
interface SvelteClient {
  mount: (component: unknown, options: { target: HTMLElement; props: Record<string, unknown> }) => unknown;
  unmount: (app: unknown) => void;
  flushSync: () => void;
}
const { mount, unmount, flushSync } = (await import(
  pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/index-client.js')).href
)) as SvelteClient;


const SVELTE_CLIENT = pathToFileURL(join(dirname(require.resolve('svelte/package.json')), 'src/index-client.js')).href;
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
    if (spec === 'svelte') {
      // `onMount` lives in the client entry; the default condition resolves to the server one.
      target = SVELTE_CLIENT;
    } else if (spec === '@openkey/capability-review') {
      target = pathToFileURL(join(WEB_ROOT, '..', '..', 'packages', 'capability-review', 'src', 'index.ts')).href;
    } else if (spec.startsWith('$lib/')) {
      const rel = spec.slice('$lib/'.length);
      target = rel.endsWith('.svelte')
        ? await compileSvelte(rel)
        : pathToFileURL(join(WEB_ROOT, 'src/lib', rel.endsWith('.ts') ? rel : `${rel}.ts`)).href;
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

const ReleaseScreen = (await import(await compileSvelte('components/biometrics/BiometricReleaseScreen.svelte'))).default;
const PermissionView = (await import(await compileSvelte('components/biometrics/BiometricPermissionView.svelte'))).default;

const settle = async () => {
  for (let i = 0; i < 5; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    flushSync();
  }
};

function render(component: unknown, props: Record<string, unknown>) {
  const target = document.createElement('div');
  document.body.appendChild(target);
  const app = mount(component, { target, props });
  flushSync();
  return { target, cleanup: () => { unmount(app); target.remove(); } };
}

const $ = <T extends Element = HTMLElement>(root: HTMLElement, id: string) => root.querySelector<T>(`[data-testid="${id}"]`);
const click = (element: HTMLElement | null) => { element!.click(); flushSync(); };
const tick = (box: HTMLInputElement | null) => { box!.click(); flushSync(); };

const COPY = {
  enabled: true,
  policyVersion: '2026-12-v1',
  copySha256: 'a'.repeat(64),
  policyUrl: 'https://tinycloud.xyz/biometrics',
  text: 'Voice recognition consent and written release\n\nVersion one text.',
};
const RECORD = {
  id: '00000000-0000-4000-8000-000000000042',
  eventType: 'release_granted',
  purpose: 'voiceprint_self',
  policyVersion: COPY.policyVersion,
  copySha256: COPY.copySha256,
  createdAt: '2026-12-06T00:00:00.000Z',
};
const RECEIPT = { receiptVersion: 1, issuer: 'OpenKey', record: RECORD, integrity: { algorithm: 'sha256' }, policy: { policyVersion: COPY.policyVersion, policyUrl: COPY.policyUrl, text: COPY.text } };

type Reply = { status: number; body: unknown };
function scriptedFetch(routes: Record<string, Reply[]>, calls: Array<{ url: string; body: unknown }>) {
  return async (url: string, init?: RequestInit): Promise<Response> => {
    const path = new URL(url, 'http://openkey.test').pathname;
    calls.push({ url: path, body: init?.body ? JSON.parse(String(init.body)) : null });
    const queue = routes[path];
    const reply = queue && queue.length > 1 ? queue.shift()! : queue?.[0];
    if (!reply) return new Response('{}', { status: 404 });
    return new Response(JSON.stringify(reply.body), { status: reply.status, headers: { 'Content-Type': 'application/json' } });
  };
}

describe('BiometricReleaseScreen', () => {
  test('loads the versioned copy from the server, starts unticked, and links the policy before sign-in', async () => {
    const calls: Array<{ url: string; body: unknown }> = [];
    const fetchImpl = scriptedFetch({ '/api/biometrics/copy': [{ status: 200, body: COPY }] }, calls);
    const { target, cleanup } = render(ReleaseScreen, { signedIn: false, fetchImpl });
    await settle();
    expect(calls.map((call) => call.url)).toEqual(['/api/biometrics/copy']);
    expect($(target, 'biometric-copy-text')!.textContent).toBe(COPY.text);
    expect($(target, 'biometric-policy-version')!.textContent).toBe(COPY.policyVersion);
    const link = $<HTMLAnchorElement>(target, 'biometric-policy-link')!;
    expect(link.getAttribute('href')).toBe('https://tinycloud.xyz/biometrics');
    expect(link.getAttribute('target')).toBe('_blank');
    expect(link.getAttribute('rel')).toBe('noopener noreferrer');
    expect($<HTMLInputElement>(target, 'biometric-release-checkbox')!.checked).toBe(false);
    expect($(target, 'biometric-sign-in')).not.toBeNull();
    // Signed out: even a ticked box cannot sign.
    tick($<HTMLInputElement>(target, 'biometric-release-checkbox'));
    expect($<HTMLButtonElement>(target, 'biometric-release-agree')!.disabled).toBe(true);
    cleanup();
  });

  test('Agree is disabled until the 18+ release box is ticked; labels name the voiceprint', () => {
    const { target, cleanup } = render(ReleaseScreen, { copy: COPY, signedIn: true });
    const agree = $<HTMLButtonElement>(target, 'biometric-release-agree')!;
    expect(agree.textContent!.trim()).toBe('I Agree & Electronically Sign Release');
    expect($(target, 'biometric-release-skip')!.textContent!.trim()).toBe('Skip — Do Not Create a Voiceprint');
    expect(agree.disabled).toBe(true);
    const label = $<HTMLInputElement>(target, 'biometric-release-checkbox')!.closest('label')!.textContent!.replace(/\s+/g, ' ');
    expect(label).toContain('18 or older');
    expect(label).toContain('voiceprint');
    expect(label).toContain('Biometric Information Privacy Policy');
    tick($<HTMLInputElement>(target, 'biometric-release-checkbox'));
    expect(agree.disabled).toBe(false);
    expect($(target, 'biometric-processing-surface')!.textContent).toBe('Confidential-compute enclave (attested_tee)');
    expect(target.textContent!.toLowerCase()).not.toContain('end-to-end');
    cleanup();
  });

  test('Skip records nothing, never blocks, and reports the skip', async () => {
    const calls: Array<{ url: string; body: unknown }> = [];
    const skips: string[] = [];
    const { target, cleanup } = render(ReleaseScreen, {
      copy: COPY, signedIn: true, fetchImpl: scriptedFetch({}, calls), onskip: () => skips.push('skip'),
    });
    expect($<HTMLButtonElement>(target, 'biometric-release-skip')!.disabled).toBe(false);
    click($(target, 'biometric-release-skip'));
    await settle();
    expect(skips).toEqual(['skip']);
    expect(calls).toEqual([]);
    expect($(target, 'biometric-release-skipped')).not.toBeNull();
    cleanup();
  });

  test('when the server flag is off, the screen says so and cannot sign', () => {
    const { target, cleanup } = render(ReleaseScreen, { copy: { ...COPY, enabled: false }, signedIn: true });
    expect($(target, 'biometric-disabled')).not.toBeNull();
    expect($<HTMLInputElement>(target, 'biometric-release-checkbox')!.disabled).toBe(true);
    expect($<HTMLButtonElement>(target, 'biometric-release-agree')!.disabled).toBe(true);
    expect($<HTMLButtonElement>(target, 'biometric-release-skip')!.disabled).toBe(false);
    cleanup();
  });

  test('a stale copy (409 policy_version_mismatch) reloads the current copy and asks again from an unticked box', async () => {
    const calls: Array<{ url: string; body: unknown }> = [];
    const next = { ...COPY, policyVersion: '2027-01-v2', copySha256: 'c'.repeat(64), text: 'Version two text.' };
    const fetchImpl = scriptedFetch({
      '/api/biometrics/release': [
        { status: 409, body: { error: 'policy_version_mismatch', policyVersion: next.policyVersion, copySha256: next.copySha256 } },
        { status: 201, body: { record: { ...RECORD, policyVersion: next.policyVersion }, receipt: RECEIPT } },
      ],
      '/api/biometrics/copy': [{ status: 200, body: next }],
    }, calls);
    const { target, cleanup } = render(ReleaseScreen, { copy: COPY, signedIn: true, fetchImpl });
    tick($<HTMLInputElement>(target, 'biometric-release-checkbox'));
    click($(target, 'biometric-release-agree'));
    await settle();
    expect(calls.map((call) => call.url)).toEqual(['/api/biometrics/release', '/api/biometrics/copy']);
    expect((calls[0]!.body as Record<string, unknown>).policyVersion).toBe(COPY.policyVersion);
    expect($(target, 'biometric-copy-updated')).not.toBeNull();
    expect($(target, 'biometric-copy-text')!.textContent).toBe('Version two text.');
    expect($<HTMLInputElement>(target, 'biometric-release-checkbox')!.checked).toBe(false);
    expect($<HTMLButtonElement>(target, 'biometric-release-agree')!.disabled).toBe(true);
    tick($<HTMLInputElement>(target, 'biometric-release-checkbox'));
    click($(target, 'biometric-release-agree'));
    await settle();
    expect((calls[2]!.body as Record<string, unknown>).policyVersion).toBe('2027-01-v2');
    expect((calls[2]!.body as Record<string, unknown>).copySha256).toBe('c'.repeat(64));
    expect($(target, 'biometric-release-confirmation')).not.toBeNull();
    cleanup();
  });

  test('a signed release shows the confirmation and downloads the JSON receipt', async () => {
    const calls: Array<{ url: string; body: unknown }> = [];
    const accepted: unknown[] = [];
    const fetchImpl = scriptedFetch({ '/api/biometrics/release': [{ status: 201, body: { record: RECORD, receipt: RECEIPT } }] }, calls);
    const { target, cleanup } = render(ReleaseScreen, { copy: COPY, signedIn: true, fetchImpl, onaccepted: (r: unknown) => accepted.push(r) });
    tick($<HTMLInputElement>(target, 'biometric-release-checkbox'));
    click($(target, 'biometric-release-agree'));
    await settle();
    expect(calls[0]!.body).toEqual({
      ageVerified18Plus: true,
      policyVersion: COPY.policyVersion,
      copySha256: COPY.copySha256,
      signatureMethod: 'openkey_esign_checkbox',
      purpose: 'voiceprint_self',
      processingSurface: 'attested_tee',
      modelId: null,
      requesterDid: null,
      requesterName: null,
      requesterLegalEntity: null,
      expiresAt: null,
    });
    expect(accepted).toHaveLength(1);

    const blobs: Blob[] = [];
    const downloads: string[] = [];
    const urlApi = URL as unknown as { createObjectURL: (b: Blob) => string; revokeObjectURL: (u: string) => void };
    const saved = { create: urlApi.createObjectURL, revoke: urlApi.revokeObjectURL };
    urlApi.createObjectURL = (blob: Blob) => { blobs.push(blob); return 'blob:receipt'; };
    urlApi.revokeObjectURL = () => {};
    const proto = win.HTMLAnchorElement.prototype as unknown as { click: () => void };
    const savedClick = proto.click;
    proto.click = function (this: HTMLAnchorElement) { downloads.push(this.download); };
    try {
      click($(target, 'biometric-receipt-download'));
    } finally {
      urlApi.createObjectURL = saved.create;
      urlApi.revokeObjectURL = saved.revoke;
      proto.click = savedClick;
    }
    expect(downloads).toEqual([`openkey-biometric-consent-${RECORD.id}.json`]);
    expect(JSON.parse(await blobs[0]!.text())).toEqual(RECEIPT);
    cleanup();
  });

  test('a release for someone else carries the requester context', async () => {
    const calls: Array<{ url: string; body: unknown }> = [];
    const fetchImpl = scriptedFetch({ '/api/biometrics/release': [{ status: 201, body: { record: RECORD, receipt: RECEIPT } }] }, calls);
    const { target, cleanup } = render(ReleaseScreen, {
      copy: COPY, signedIn: true, fetchImpl, purpose: 'voiceprint_peer_match',
      requesterDid: 'did:key:z6Mkexample', requesterName: 'Sam', requesterLegalEntity: null,
    });
    expect($(target, 'biometric-requester')!.textContent).toContain('legal entity not provided');
    tick($<HTMLInputElement>(target, 'biometric-release-checkbox'));
    click($(target, 'biometric-release-agree'));
    await settle();
    const body = calls[0]!.body as Record<string, unknown>;
    expect(body.purpose).toBe('voiceprint_peer_match');
    expect(body.requesterDid).toBe('did:key:z6Mkexample');
    expect(body.requesterName).toBe('Sam');
    cleanup();
  });
});

describe('BiometricReleaseScreen (TC-4607 audit polish)', () => {
  test('a 409 whose fresh copy fails to load shows the load error, not "updated"', async () => {
    const calls: Array<{ url: string; body: unknown }> = [];
    const fetchImpl = scriptedFetch({
      '/api/biometrics/release': [{ status: 409, body: { error: 'policy_version_mismatch' } }],
      '/api/biometrics/copy': [{ status: 503, body: { error: 'unavailable' } }],
    }, calls);
    const { target, cleanup } = render(ReleaseScreen, { copy: COPY, signedIn: true, fetchImpl });
    tick($<HTMLInputElement>(target, 'biometric-release-checkbox'));
    click($(target, 'biometric-release-agree'));
    await settle();
    expect(calls.map((call) => call.url)).toEqual(['/api/biometrics/release', '/api/biometrics/copy']);
    expect($(target, 'biometric-copy-updated')).toBeNull();
    expect(target.querySelector('[role="alert"]')!.textContent).toContain('Try again');
    expect($<HTMLInputElement>(target, 'biometric-release-checkbox')!.checked).toBe(false);
    cleanup();
  });

  test('signed out with the feature off: no "Sign in to sign" notice', () => {
    const off = render(ReleaseScreen, { copy: { ...COPY, enabled: false }, signedIn: false });
    expect($(off.target, 'biometric-disabled')).not.toBeNull();
    expect($(off.target, 'biometric-sign-in')).toBeNull();
    off.cleanup();
    const on = render(ReleaseScreen, { copy: COPY, signedIn: false, signInHref: '/auth/login?redirect=%2Fbiometrics%2Frelease' });
    expect($<HTMLAnchorElement>(on.target, 'biometric-sign-in')!.querySelector('a')!.getAttribute('href'))
      .toBe('/auth/login?redirect=%2Fbiometrics%2Frelease');
    on.cleanup();
  });

  test('a validated return page is offered after signing or skipping', async () => {
    const calls: Array<{ url: string; body: unknown }> = [];
    const fetchImpl = scriptedFetch({ '/api/biometrics/release': [{ status: 201, body: { record: RECORD, receipt: RECEIPT } }] }, calls);
    const signed = render(ReleaseScreen, { copy: COPY, signedIn: true, fetchImpl, returnHref: '/delegate?x=1' });
    tick($<HTMLInputElement>(signed.target, 'biometric-release-checkbox'));
    click($(signed.target, 'biometric-release-agree'));
    await settle();
    expect($<HTMLAnchorElement>(signed.target, 'biometric-release-return')!.getAttribute('href')).toBe('/delegate?x=1');
    signed.cleanup();
    const skipped = render(ReleaseScreen, { copy: COPY, signedIn: true, returnHref: '/delegate?x=1' });
    click($(skipped.target, 'biometric-release-skip'));
    expect($<HTMLAnchorElement>(skipped.target, 'biometric-release-return')!.getAttribute('href')).toBe('/delegate?x=1');
    skipped.cleanup();
    const plain = render(ReleaseScreen, { copy: COPY, signedIn: true });
    click($(plain.target, 'biometric-release-skip'));
    expect($(plain.target, 'biometric-release-return')).toBeNull();
    plain.cleanup();
  });
});

describe('BiometricPermissionView', () => {
  function view(props: Record<string, unknown> = {}) {
    return render(PermissionView, {
      reviewModel: biometricReviewFixture('match'),
      requester: { displayName: 'Listen', legalName: 'Listen Labs Inc.' },
      verifiedRequester: true,
      ...props,
    });
  }

  test('is its own biometric screen, not the shared approval card', () => {
    const { target, cleanup } = view();
    expect($(target, 'biometric-access-banner')!.textContent).toContain('Biometric Access Request');
    expect(target.querySelector('footer.actions')).toBeNull();
    expect($(target, 'biometric-requester-name')!.textContent).toContain('Listen');
    expect($(target, 'biometric-requester-entity')!.textContent).toContain('Listen Labs Inc.');
    expect($(target, 'biometric-purpose')!.textContent).toContain('Let this app check whether a speaker matches your voice');
    expect($(target, 'biometric-purpose')!.textContent).toContain('Label speakers in your meetings');
    expect($(target, 'biometric-processing-surface')!.textContent!.trim()).toBe('Confidential-compute enclave (attested_tee)');
    expect($(target, 'biometric-match-only')).not.toBeNull();
    expect($(target, 'biometric-revoke-note')!.textContent).toContain('stops future matching immediately');
    cleanup();
  });

  test('an unverified requester is flagged', () => {
    const { target, cleanup } = view({ verifiedRequester: false });
    expect($(target, 'biometric-requester-entity')!.textContent).toContain('Unverified entity');
    expect($(target, 'biometric-requester-name')!.textContent).toContain('Unverified');
    cleanup();
  });

  test('on-device processing is named as such', () => {
    const { target, cleanup } = view({ processingSurface: 'on_device' });
    expect($(target, 'biometric-processing-surface')!.textContent!.trim()).toBe('On-device processing (on_device)');
    cleanup();
  });

  test('the consent box starts unticked and Allow waits for it', () => {
    const allowed: unknown[] = [];
    const { target, cleanup } = view({ onallow: (choice: unknown) => allowed.push(choice) });
    const box = $<HTMLInputElement>(target, 'biometric-consent-checkbox')!;
    const allow = $<HTMLButtonElement>(target, 'biometric-allow')!;
    expect(box.checked).toBe(false);
    expect(allow.textContent!.trim()).toBe('Allow Biometric Access');
    expect(allow.disabled).toBe(true);
    click(allow);
    expect(allowed).toEqual([]);
    tick(box);
    expect(allow.disabled).toBe(false);
    click(allow);
    expect(allowed).toEqual([{ durationMs: 86_400_000, presetId: '24h' }]);
    cleanup();
  });

  test('Deny never waits for the box and reports one deny', () => {
    const calls: string[] = [];
    const { target, cleanup } = view({ ondeny: () => calls.push('deny'), onallow: () => calls.push('allow') });
    const deny = $<HTMLButtonElement>(target, 'biometric-deny')!;
    expect(deny.textContent!.trim()).toBe('Deny');
    expect(deny.disabled).toBe(false);
    click(deny);
    expect(calls).toEqual(['deny']);
    cleanup();
  });

  test('offers 24 hours, 90 days and 1 year at most, defaulting to the longest preset inside the request', () => {
    const allowed: Array<{ durationMs: number; presetId: string }> = [];
    const { target, cleanup } = view({ requestedDurationMs: 5 * 31_536_000_000, onallow: (c: { durationMs: number; presetId: string }) => allowed.push(c) });
    const radios = [...target.querySelectorAll<HTMLInputElement>('input[name="biometric-duration"]')];
    expect(radios.map((radio) => radio.value)).toEqual(['24h', '90d', '1y']);
    expect($<HTMLInputElement>(target, 'biometric-duration-1y')!.checked).toBe(true);
    expect(target.textContent).toContain('1 year (maximum)');
    tick($<HTMLInputElement>(target, 'biometric-duration-90d'));
    tick($<HTMLInputElement>(target, 'biometric-consent-checkbox'));
    click($(target, 'biometric-allow'));
    expect(allowed).toEqual([{ durationMs: 7_776_000_000, presetId: '90d' }]);
    for (const choice of allowed) expect(choice.durationMs).toBeLessThanOrEqual(365 * 86_400_000);
    cleanup();
  });

  test('presets longer than the request allows are not offered', () => {
    const { target, cleanup } = view({ requestedDurationMs: 100 * 86_400_000, maxDurationMs: 100 * 86_400_000 });
    const radios = [...target.querySelectorAll<HTMLInputElement>('input[name="biometric-duration"]')];
    expect(radios.map((radio) => radio.value)).toEqual(['24h', '90d']);
    cleanup();
  });

  test('offers no Auto-Sign and no renewal control', () => {
    const { target, cleanup } = view();
    const text = target.textContent!.toLowerCase();
    expect(text).not.toContain('auto-sign');
    expect(text).not.toContain('renew automatically');
    // The only checkbox is the explicit consent.
    expect(target.querySelectorAll('input[type="checkbox"]')).toHaveLength(1);
    cleanup();
  });

  test('a request that reaches the stored template is refused with no Allow', () => {
    const calls: string[] = [];
    const { target, cleanup } = view({ reviewModel: biometricReviewFixture('raw'), ondeny: () => calls.push('deny') });
    expect($(target, 'biometric-refusal')!.textContent).toContain('cannot include raw template access');
    expect($(target, 'biometric-allow')).toBeNull();
    expect($(target, 'biometric-consent-checkbox')).toBeNull();
    click($(target, 'biometric-deny'));
    expect(calls).toEqual(['deny']);
    cleanup();
  });

  test('a biometric request bundled with other permissions is refused with no Allow', () => {
    const { target, cleanup } = view({ reviewModel: biometricReviewFixture('mixed') });
    expect($(target, 'biometric-refusal')!.textContent).toContain('bundled with other permissions');
    expect($(target, 'biometric-allow')).toBeNull();
    cleanup();
  });

  test('while approving, both buttons wait; an error is shown', () => {
    const { target, cleanup } = view({ approving: true, error: 'Could not prepare.' });
    expect($<HTMLButtonElement>(target, 'biometric-deny')!.disabled).toBe(true);
    expect($<HTMLButtonElement>(target, 'biometric-allow')!.disabled).toBe(true);
    expect($(target, 'biometric-error')!.textContent).toBe('Could not prepare.');
    cleanup();
  });
});

describe('BiometricPermissionView (TC-4607 audit blockers 2 and 3)', () => {
  function view(props: Record<string, unknown> = {}) {
    return render(PermissionView, {
      reviewModel: biometricReviewFixture('match'),
      requester: { displayName: 'Listen', legalName: 'Listen Labs Inc.' },
      verifiedRequester: true,
      ...props,
    });
  }

  test('a fixed plain link of 1 hour offers only that hour, selected, and allows exactly it', () => {
    const allowed: Array<{ durationMs: number; presetId: string }> = [];
    const { target, cleanup } = view({ requestedDurationMs: 3_600_000, maxDurationMs: 3_600_000, onallow: (c: { durationMs: number; presetId: string }) => allowed.push(c) });
    const radios = [...target.querySelectorAll<HTMLInputElement>('input[name="biometric-duration"]')];
    expect(radios.map((radio) => radio.value)).toEqual(['requested']);
    expect(radios[0]!.checked).toBe(true);
    expect(target.textContent).toContain('1 hour');
    tick($<HTMLInputElement>(target, 'biometric-consent-checkbox'));
    click($(target, 'biometric-allow'));
    expect(allowed).toEqual([{ durationMs: 3_600_000, presetId: 'requested' }]);
    cleanup();
  });

  test('a fixed 30-day link starts on the longest preset inside it and never offers longer', () => {
    const { target, cleanup } = view({ requestedDurationMs: 30 * 86_400_000, maxDurationMs: 30 * 86_400_000 });
    const radios = [...target.querySelectorAll<HTMLInputElement>('input[name="biometric-duration"]')];
    expect(radios.map((radio) => radio.value)).toEqual(['24h']);
    expect(radios[0]!.checked).toBe(true);
    cleanup();
  });

  test('an unbounded plain link seeded from the message starts on the longest preset inside the request', () => {
    const { target, cleanup } = view({ requestedDurationMs: 120 * 86_400_000, maxDurationMs: null });
    const radios = [...target.querySelectorAll<HTMLInputElement>('input[name="biometric-duration"]')];
    expect(radios.map((radio) => radio.value)).toEqual(['24h', '90d', '1y']);
    expect($<HTMLInputElement>(target, 'biometric-duration-90d')!.checked).toBe(true);
    cleanup();
  });

  test('a missing-release refusal is shown inline with a link to the release page', () => {
    const { target, cleanup } = view({
      error: 'Biometric access needs an active biometric release on your account.',
      releaseHref: '/biometrics/release?returnTo=%2Fdelegate',
    });
    expect($(target, 'biometric-error')!.textContent).toBe('Biometric access needs an active biometric release on your account.');
    expect($<HTMLAnchorElement>(target, 'biometric-release-link')!.getAttribute('href')).toBe('/biometrics/release?returnTo=%2Fdelegate');
    expect($(target, 'biometric-permission-view')).not.toBeNull();
    expect($<HTMLButtonElement>(target, 'biometric-deny')!.disabled).toBe(false);
    cleanup();
  });

  test('other errors carry no release link', () => {
    const { target, cleanup } = view({ error: 'Biometric access lasts at most 12 months and is never renewed automatically.' });
    expect($(target, 'biometric-release-link')).toBeNull();
    cleanup();
  });
});
