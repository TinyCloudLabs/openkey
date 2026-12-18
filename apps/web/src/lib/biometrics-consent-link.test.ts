// Browser helpers of the biometric consent link: the voiceprint hand-off, no audio and no browser storage during
// enrollment, and callback sanitizing.
// Details: TC-4610
// @ts-expect-error bun:test is supplied by the web test runner
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { readFile } from 'node:fs/promises';
import {
  acceptTemplateMessage,
  consentLinkApi,
  handoffAvailable,
  initialStorageHost,
  HANDOFF_ENROLLED,
  HANDOFF_READY,
  normalizeInvite,
  postHandoffEnrolled,
  postHandoffReady,
  sanitizeTemplate,
  submitEnrollmentTemplate,
  type ConsentLinkInvite,
  CALLBACK_FIELDS,
  ConsentLinkApiError,
  consentLinkErrorMessage,
  durationChoices,
  normalizeDisplayName,
  safeRedirectUrl,
  sanitizeCallback,
} from './biometrics-consent-link';

/** Records every storage-like call made while a callback runs. */
function storageSpy() {
  const calls: string[] = [];
  const storage = (name: string) => ({
    get length() { return 0; },
    setItem: () => { calls.push(`${name}.setItem`); },
    getItem: () => { calls.push(`${name}.getItem`); return null; },
    removeItem: () => { calls.push(`${name}.removeItem`); },
    clear: () => { calls.push(`${name}.clear`); },
    key: () => null,
  });
  const previous = {
    localStorage: Object.getOwnPropertyDescriptor(globalThis, 'localStorage'),
    sessionStorage: Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage'),
    indexedDB: Object.getOwnPropertyDescriptor(globalThis, 'indexedDB'),
    caches: Object.getOwnPropertyDescriptor(globalThis, 'caches'),
  };
  Object.defineProperty(globalThis, 'localStorage', { value: storage('localStorage'), configurable: true });
  Object.defineProperty(globalThis, 'sessionStorage', { value: storage('sessionStorage'), configurable: true });
  Object.defineProperty(globalThis, 'indexedDB', { value: { open: () => { calls.push('indexedDB.open'); throw new Error('no'); } }, configurable: true });
  Object.defineProperty(globalThis, 'caches', { value: { open: () => { calls.push('caches.open'); throw new Error('no'); } }, configurable: true });
  return {
    calls,
    restore() {
      for (const [name, descriptor] of Object.entries(previous)) {
        if (descriptor) Object.defineProperty(globalThis, name, descriptor);
        else delete (globalThis as Record<string, unknown>)[name];
      }
    },
  };
}

describe('enrollment', () => {
  let spy: ReturnType<typeof storageSpy>;
  beforeEach(() => { spy = storageSpy(); });
  afterEach(() => spy.restore());

  test('the module has no audio path: nothing records, encodes or posts audio', async () => {
    const module = await import('./biometrics-consent-link');
    for (const name of ['submitEnrollmentClip', 'startRecorder', 'decodeEnrollmentFile', 'encodeWav16k', 'serverExtractionEnabled']) {
      expect(name in module).toBe(false);
    }
    const source = await readFile(new URL('./biometrics-consent-link.ts', import.meta.url), 'utf8');
    const code = source.replace(/\/\/.*$/gm, '');
    for (const api of ['getUserMedia', 'AudioContext', 'audio_b64', 'clip:']) expect(code).not.toContain(api);
    expect(spy.calls).toEqual([]);
  });

  test('the module source never names browser storage', async () => {
    const source = await readFile(new URL('./biometrics-consent-link.ts', import.meta.url), 'utf8');
    const code = source.replace(/\/\/.*$/gm, '');
    for (const api of ['localStorage', 'sessionStorage', 'indexedDB', 'caches.open']) expect(code).not.toContain(api);
  });
});

describe('callback', () => {
  const callback = {
    delegationCid: 'bafkreiexample', delegation: 'abc', ownerDid: 'did:pkh:eip155:1:0x1', optionalDisplayName: 'Alex',
    purpose: 'voiceprint_peer_match', expiresAt: '2027-01-01T00:00:00.000Z', biometricOnly: true, linkId: 'abc',
  };

  test('keeps only the callback fields, in order, dropping template, embedding or audio fields', () => {
    const clean = sanitizeCallback({ ...callback, embedding_fp32_b64: 'AAAA', template: {}, audio_b64: 'UklG', dim: 192 });
    expect(Object.keys(clean)).toEqual([...CALLBACK_FIELDS]);
    expect(JSON.stringify(clean)).not.toMatch(/embedding|template|audio|dim/);
  });

  test('refuses a callback that is not biometric-only or is incomplete', () => {
    expect(() => sanitizeCallback({ ...callback, biometricOnly: false })).toThrow();
    expect(() => sanitizeCallback({ ...callback, delegationCid: undefined })).toThrow();
    expect(() => sanitizeCallback(null)).toThrow();
    expect(sanitizeCallback({ ...callback, optionalDisplayName: undefined }).optionalDisplayName).toBeNull();
  });

  test('redirects only to https (loopback http only when allowed)', () => {
    expect(safeRedirectUrl('https://requester.example/r#x')).toBe('https://requester.example/r#x');
    expect(safeRedirectUrl('http://requester.example/r')).toBeNull();
    expect(safeRedirectUrl('javascript:alert(1)')).toBeNull();
    expect(safeRedirectUrl('http://localhost:3000/r')).toBeNull();
    expect(safeRedirectUrl('http://localhost:3000/r', true)).toBe('http://localhost:3000/r');
    expect(safeRedirectUrl(null)).toBeNull();
  });
});

describe('choices and labels', () => {
  test('duration choices never exceed the invite or one year', () => {
    expect(durationChoices(86_400).map((c) => c.seconds)).toEqual([86_400]);
    expect(durationChoices(7_776_000).map((c) => c.seconds)).toEqual([86_400, 7_776_000]);
    expect(durationChoices(31_536_000).map((c) => c.seconds)).toEqual([86_400, 7_776_000, 31_536_000]);
    expect(durationChoices(99_999_999).map((c) => c.seconds).at(-1)).toBe(31_536_000);
    expect(durationChoices(3_600)).toEqual([{ seconds: 3_600, label: '1 hour' }]);
  });

  test('display name: trimmed, at most 100 characters, empty is null', () => {
    expect(normalizeDisplayName('  Alex  ')).toBe('Alex');
    expect(normalizeDisplayName('   ')).toBeNull();
    expect(() => normalizeDisplayName('x'.repeat(101))).toThrow();
  });

  test('error copy', () => {
    expect(consentLinkErrorMessage(new ConsentLinkApiError(404, 'biometrics_disabled', {}))).toContain('not available');
    expect(consentLinkErrorMessage(new Error('internal_code'))).toBe('Something went wrong. Please try again.');
  });
});

describe('invite fields (backward compatible)', () => {
  const base = {
    linkId: 'bcl_1', requesterDid: 'did:key:z', requesterName: 'Acme', requesterLegalEntity: 'Acme Ltd',
    purpose: 'voiceprint_peer_match', processingSurface: 'attested_tee', scopePreset: 'this_meeting', durationSeconds: 86_400,
    meetingId: null, groupName: null, hasCallback: true, status: 'pending', expiresAt: '2027-01-01T00:00:00.000Z',
  } as unknown as ConsentLinkInvite;

  test('missing fields read as unverified, no app, no origins, no callback host', () => {
    expect(normalizeInvite(base)).toMatchObject({ requesterVerified: false, appName: null, appOrigins: [], callbackHost: null });
  });

  test('requesterVerified is always false and only exact origins are kept', () => {
    const invite = normalizeInvite({
      ...base, requesterVerified: true as unknown as false, appName: ' Notetaker ', callbackHost: 'app.example',
      appOrigins: ['https://app.example', 'https://app.example/path', '*', 'javascript:alert(1)', 'https://app.example', 7 as unknown as string],
    });
    expect(invite).toMatchObject({ requesterVerified: false, appName: 'Notetaker', callbackHost: 'app.example', appOrigins: ['https://app.example'] });
  });

  test('only accepts the complete OpenKey family disclosure for an account-bound peer match', () => {
    const family = {
      scope: 'tinycloud-one/v1', name: 'TinyCloud One',
      surfaces: ['Web', 'macOS', 'iOS', 'Android'], digest: 'c'.repeat(64),
    } as const;
    const invite = { ...base, requesterDid: `did:pkh:eip155:1:0x${'a'.repeat(40)}`, family };
    expect(normalizeInvite(invite)).toMatchObject({ family, requesterVerified: false });
    expect(normalizeInvite({ ...base, appName: family.name }).family).toBeUndefined();
    for (const change of [
      { family: null }, { family: { ...family, scope: 'tinycloud-one/v2' } }, { family: { ...family, name: 'Other app' } },
      { family: { ...family, surfaces: ['Web'] } }, { family: { ...family, surfaces: [...family.surfaces, 'Desktop'] } },
      { family: { ...family, digest: 'z'.repeat(64) } }, { family: { ...family, digest: undefined } },
      { purpose: 'voiceprint_app_match' }, { processingSurface: 'on_device' }, { requesterDid: base.requesterDid },
    ]) {
      expect(() => normalizeInvite({ ...invite, ...change } as ConsentLinkInvite)).toThrow('family_scope_changed');
    }
  });

  test('read() normalizes the answer', async () => {
    const fetcher = (async () => new Response(JSON.stringify({ invite: base, signedIn: false }), { status: 200 })) as unknown as typeof fetch;
    const view = await consentLinkApi.read('bcl_1', fetcher);
    expect(view.invite.appOrigins).toEqual([]);
  });
});

describe('client-computed template hand-off', () => {
  const opener = { name: 'opener' };
  const context = { opener, appOrigins: ['https://app.example'], linkId: 'bcl_1' };
  const template = {
    schema: 'openkey.voiceprint.v1', embedding_fp32_b64: 'AAAA', dim: 192, model_id: 'ecapa', model_version: '1',
    channel_type: 'close_talk', enrolled_speech_secs: 12, calibration_version: 'c1',
  };
  const message = (overrides: Partial<{ source: unknown; origin: string; data: unknown }> = {}) => ({
    source: opener, origin: 'https://app.example', data: { type: 'openkey:biometrics:template', linkId: 'bcl_1', template }, ...overrides,
  });

  test('accepts a template from the opener, from an app origin, for this link', () => {
    expect(acceptTemplateMessage(message(), context)).toEqual(template);
  });

  test('refuses another source, another origin, another type, another link, or no opener', () => {
    expect(acceptTemplateMessage(message({ source: {} }), context)).toBeNull();
    expect(acceptTemplateMessage(message({ source: null }), { ...context, opener: null })).toBeNull();
    expect(acceptTemplateMessage(message({ origin: 'https://evil.example' }), context)).toBeNull();
    expect(acceptTemplateMessage(message({ origin: 'https://app.example' }), { ...context, appOrigins: [] })).toBeNull();
    expect(acceptTemplateMessage(message({ data: { type: 'openkey:biometrics:ready', linkId: 'bcl_1', template } }), context)).toBeNull();
    expect(acceptTemplateMessage(message({ data: { type: 'openkey:biometrics:template', linkId: 'bcl_2', template } }), context)).toBeNull();
    expect(acceptTemplateMessage(message({ data: 'openkey:biometrics:template' }), context)).toBeNull();
  });

  test('refuses a template that is not a plain object, and keeps only the template fields', () => {
    for (const bad of [null, 'AAAA', ['AAAA'], new Date(), { embedding_fp32_b64: 42 }, {}]) {
      expect(acceptTemplateMessage(message({ data: { type: 'openkey:biometrics:template', linkId: 'bcl_1', template: bad } }), context)).toBeNull();
    }
    const extra = { ...template, audio_b64: 'UklGRg==', userId: 'u', __proto__x: 1 };
    const kept = sanitizeTemplate(extra)!;
    expect(Object.keys(kept)).toEqual(['schema', 'embedding_fp32_b64', 'dim', 'model_id', 'model_version', 'channel_type', 'enrolled_speech_secs', 'calibration_version']);
  });

  test('ready and enrolled go to exact origins only, never "*"', () => {
    const posted: Array<[unknown, string]> = [];
    const target = { postMessage: (data: unknown, origin: string) => { posted.push([data, origin]); } };
    postHandoffReady(target, ['https://a.example', '*', 'https://b.example'], 'bcl_1');
    postHandoffEnrolled(target, 'https://a.example', 'bcl_1');
    postHandoffEnrolled(target, '*', 'bcl_1');
    expect(posted).toEqual([
      [{ type: HANDOFF_READY, linkId: 'bcl_1' }, 'https://a.example'],
      [{ type: HANDOFF_READY, linkId: 'bcl_1' }, 'https://b.example'],
      [{ type: HANDOFF_ENROLLED, linkId: 'bcl_1' }, 'https://a.example'],
    ]);
    expect(handoffAvailable(target, ['https://a.example'])).toBe(true);
    expect(handoffAvailable(null, ['https://a.example'])).toBe(false);
    expect(handoffAvailable(target, [])).toBe(false);
  });

  test('submitEnrollmentTemplate posts only {template} with the template fields to /enroll', async () => {
    const captured: { url: string; body: any }[] = [];
    const fetcher = (async (url: string, init: RequestInit) => {
      captured.push({ url, body: JSON.parse(String(init.body)) });
      return new Response(JSON.stringify({ enrolled: true, metadata: {} }), { status: 200 });
    }) as unknown as typeof fetch;
    await submitEnrollmentTemplate('bcl_1', { ...template, extra: 'x' } as never, fetcher);
    expect(captured[0]!.url).toBe('/api/biometrics/consent-links/bcl_1/enroll');
    expect(Object.keys(captured[0]!.body)).toEqual(['template']);
    expect(captured[0]!.body.template).toEqual(template);
  });
});

describe('passkey approval', () => {
  test('asks /passkey with an empty body and sends the assertion with the approval', async () => {
    const captured: { url: string; body: any; credentials?: string }[] = [];
    const fetcher = (async (url: string, init: RequestInit) => {
      captured.push({ url, body: JSON.parse(String(init.body)), credentials: init.credentials });
      return new Response(JSON.stringify(url.endsWith('/passkey') ? { required: false } : { callback: {}, redirectUrl: null }), { status: 200 });
    }) as unknown as typeof fetch;
    expect(await consentLinkApi.passkey('bcl_1', fetcher)).toEqual({ required: false });
    const passkeyAssertion = { challengeToken: 't', response: { id: 'c' } as never };
    await consentLinkApi.approve('bcl_1', { expiresInSeconds: 60, optionalDisplayName: null, passkeyAssertion }, fetcher);
    expect(captured[0]).toEqual({ url: '/api/biometrics/consent-links/bcl_1/passkey', body: {}, credentials: 'include' });
    expect(captured[1]!.body.passkeyAssertion).toEqual(passkeyAssertion);
  });

  test('error copy for the new refusals', () => {
    const message = (code: string) => consentLinkErrorMessage(new ConsentLinkApiError(403, code, {}));
    expect(message('invalid_template')).toBe('That voice sample could not be used. Nothing was kept. Please try again.');
    expect(message('passkey_approval_required')).toBe('This approval needs your passkey. Tap Allow Biometric Access to try again.');
    expect(message('passkey_approval_invalid')).toBe("Your passkey didn't confirm this. Tap Allow Biometric Access to try again.");
    expect(message('passkey_not_step_up_capable')).toBe(
      "This passkey can sign in but can't approve. In Settings, add a passkey and confirm it with one that can approve, then try again.",
    );
    expect(message('user_exclusive')).toContain('exclusive mode');
  });
});

describe('where the template is stored', () => {
  const tinycloud = { host: 'https://node.tinycloud.xyz', hostname: 'node.tinycloud.xyz', tinycloud: true };
  const own = { host: 'https://node.example.org', hostname: 'node.example.org', tinycloud: false };

  test('TinyCloud is preselected only when there is a choice', () => {
    expect(initialStorageHost({ defaultHost: tinycloud.host, hosts: [tinycloud, own], choose: true, fixed: false })).toBe(tinycloud.host);
    expect(initialStorageHost({ defaultHost: tinycloud.host, hosts: [tinycloud], choose: false, fixed: false })).toBeNull();
    expect(initialStorageHost({ defaultHost: tinycloud.host, hosts: [own], choose: false, fixed: true })).toBeNull();
    expect(initialStorageHost(null)).toBeNull();
  });

  test('the enrollment sends storageHost only when one was chosen', async () => {
    const bodies: any[] = [];
    const fetcher = (async (url: string, init?: RequestInit) => {
      if (init?.body) bodies.push(JSON.parse(String(init.body)));
      const payload = url.endsWith('/storage')
        ? { defaultHost: tinycloud.host, hosts: [tinycloud, own], choose: true, fixed: false }
        : { enrolled: true, metadata: {} };
      return new Response(JSON.stringify(payload), { status: 200 });
    }) as unknown as typeof fetch;
    const template = { schema: 'tinycloud.biometrics.voiceprint/v1', embedding_fp32_b64: 'AAAA', dim: 1 };
    expect((await consentLinkApi.storage('link_1', fetcher)).choose).toBe(true);
    await submitEnrollmentTemplate('link_1', { ...template }, fetcher);
    await submitEnrollmentTemplate('link_1', { ...template }, fetcher, own.host);
    expect(Object.keys(bodies[0])).toEqual(['template']);
    expect(bodies[1].storageHost).toBe(own.host);
    expect(consentLinkErrorMessage(new ConsentLinkApiError(400, 'storage_host_not_offered', {}))).toContain('not available');
  });
});
