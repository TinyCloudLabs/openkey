// Browser helpers of the biometric consent link: in-memory WAV encoding, buffer zeroing after the enrollment
// post (on success and on failure), no browser storage during enrollment, and callback sanitizing.
// Details: TC-4610
// @ts-expect-error bun:test is supplied by the web test runner
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { readFile } from 'node:fs/promises';
import {
  acceptTemplateMessage,
  bytesToBase64,
  consentLinkApi,
  handoffAvailable,
  initialStorageHost,
  HANDOFF_ENROLLED,
  HANDOFF_READY,
  normalizeInvite,
  postHandoffEnrolled,
  postHandoffReady,
  sanitizeTemplate,
  serverExtractionEnabled,
  submitEnrollmentTemplate,
  type ConsentLinkInvite,
  CALLBACK_FIELDS,
  concatAndZero,
  ConsentLinkApiError,
  consentLinkErrorMessage,
  durationChoices,
  encodeWav16k,
  formatClock,
  normalizeDisplayName,
  resampleTo16k,
  safeRedirectUrl,
  sanitizeCallback,
  submitEnrollmentClip,
  zeroAudioBuffer,
} from './biometrics-consent-link';

const allZero = (buffer: ArrayLike<number>) => Array.prototype.every.call(buffer, (value: number) => value === 0);

function tone(seconds: number, rate: number): Float32Array {
  const samples = new Float32Array(Math.round(seconds * rate));
  for (let i = 0; i < samples.length; i++) samples[i] = Math.sin(i / 7) * 0.4;
  return samples;
}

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

describe('audio buffers', () => {
  test('zeroAudioBuffer clears Float32Array, Int16Array and Uint8Array, and tolerates null', () => {
    const f = new Float32Array([0.5, -0.25, 1]);
    const i = new Int16Array([1, -2, 3]);
    const u = new Uint8Array([1, 2, 3]);
    for (const buffer of [f, i, u]) zeroAudioBuffer(buffer);
    expect(allZero(f) && allZero(i) && allZero(u)).toBe(true);
    expect(() => zeroAudioBuffer(null)).not.toThrow();
    expect(() => zeroAudioBuffer(undefined)).not.toThrow();
  });

  test('encodes a 16 kHz mono 16-bit WAV', () => {
    const samples = tone(0.5, 16_000);
    const wav = encodeWav16k(samples);
    const view = new DataView(wav.buffer);
    expect(String.fromCharCode(...wav.subarray(0, 4))).toBe('RIFF');
    expect(String.fromCharCode(...wav.subarray(8, 12))).toBe('WAVE');
    expect(view.getUint16(22, true)).toBe(1);
    expect(view.getUint32(24, true)).toBe(16_000);
    expect(view.getUint16(34, true)).toBe(16);
    expect(view.getUint32(40, true)).toBe(samples.length * 2);
    expect(wav.length).toBe(44 + samples.length * 2);
  });

  test('resamples 48 kHz to 16 kHz, and returns 16 kHz input as is', () => {
    const input = tone(1, 48_000);
    expect(resampleTo16k(input, 48_000).length).toBe(16_000);
    const same = tone(1, 16_000);
    expect(resampleTo16k(same, 16_000)).toBe(same);
  });

  test('concatAndZero joins chunks and zeroes every chunk', () => {
    const chunks = [new Float32Array([0.1, 0.2]), new Float32Array([0.3])];
    const held = [...chunks];
    const joined = concatAndZero(chunks);
    expect(Array.from(joined).map((v) => Math.round(v * 10))).toEqual([1, 2, 3]);
    expect(chunks).toHaveLength(0);
    for (const chunk of held) expect(allZero(chunk)).toBe(true);
  });

  test('bytesToBase64 matches Buffer for large inputs', () => {
    const bytes = new Uint8Array(100_000).map((_, i) => i % 251);
    expect(bytesToBase64(bytes)).toBe(Buffer.from(bytes).toString('base64'));
  });
});

describe('submitEnrollmentClip', () => {
  let spy: ReturnType<typeof storageSpy>;
  beforeEach(() => { spy = storageSpy(); });
  afterEach(() => spy.restore());

  test('posts one in-memory 16 kHz WAV, then zeroes the recorded, resampled and encoded buffers', async () => {
    const samples = tone(12, 48_000);
    const captured: { url: string; body: any; init: RequestInit }[] = [];
    let encodedAtPost: Uint8Array | null = null;
    const fetcher = (async (url: string, init: RequestInit) => {
      const body = JSON.parse(String(init.body));
      captured.push({ url, body, init });
      encodedAtPost = Uint8Array.from(Buffer.from(body.clip.audio_b64, 'base64'));
      // Samples are still intact while the request is in flight.
      expect(allZero(samples)).toBe(false);
      return new Response(JSON.stringify({ enrolled: true, metadata: { modelId: 'm', processingSurface: 'attested_tee', channelType: 'close_talk', enrolledSpeechSecs: 12, consentRecordId: 'r' } }), { status: 200 });
    }) as unknown as typeof fetch;

    const result = await submitEnrollmentClip('link_ABC-123', samples, 48_000, fetcher);
    expect(result.enrolled).toBe(true);
    expect(captured).toHaveLength(1);
    expect(captured[0]!.url).toBe('/api/biometrics/consent-links/link_ABC-123/enroll');
    expect(captured[0]!.init.credentials).toBe('include');
    expect(captured[0]!.body.clip).toMatchObject({ encoding: 'wav', sample_rate: 16000, channel_type: 'close_talk' });
    expect(Object.keys(captured[0]!.body)).toEqual(['clip']);
    expect(encodedAtPost!.length).toBe(44 + 16_000 * 12 * 2);
    expect(allZero(samples)).toBe(true);
    expect(spy.calls).toEqual([]);
  });

  test('zeroes the samples when the server refuses, and surfaces the refusal code', async () => {
    const samples = tone(11, 16_000);
    const fetcher = (async () => new Response(JSON.stringify({ error: 'biometric_release_required' }), { status: 403 })) as unknown as typeof fetch;
    const failure = await submitEnrollmentClip('abc', samples, 16_000, fetcher).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ConsentLinkApiError);
    expect((failure as ConsentLinkApiError).code).toBe('biometric_release_required');
    expect(allZero(samples)).toBe(true);
    expect(spy.calls).toEqual([]);
  });

  test('zeroes the samples when the network fails', async () => {
    const samples = tone(10, 16_000);
    const fetcher = (async () => { throw new TypeError('network'); }) as unknown as typeof fetch;
    await expect(submitEnrollmentClip('abc', samples, 16_000, fetcher)).rejects.toThrow('network');
    expect(allZero(samples)).toBe(true);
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

  test('clock and error copy', () => {
    expect(formatClock(7.8)).toBe('00:07 / 00:15');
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

  test('read() normalizes the answer; serverExtraction is on unless the API says false', async () => {
    const fetcher = (async () => new Response(JSON.stringify({ invite: base, signedIn: false }), { status: 200 })) as unknown as typeof fetch;
    const view = await consentLinkApi.read('bcl_1', fetcher);
    expect(view.invite.appOrigins).toEqual([]);
    expect(serverExtractionEnabled(view)).toBe(true);
    expect(serverExtractionEnabled({ enrollment: { serverExtraction: true } })).toBe(true);
    expect(serverExtractionEnabled({ enrollment: { serverExtraction: false } })).toBe(false);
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
    expect(message('passkey_not_step_up_capable')).toBe("Your passkey didn't confirm this. Tap Allow Biometric Access to try again.");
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
