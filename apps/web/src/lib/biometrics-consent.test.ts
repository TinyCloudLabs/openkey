// Biometric consent client helpers: server-driven copy, release submission (including a stale copy), receipts,
// the 365-day duration cap and the permission view model. Details: TC-4607
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import {
  BIOMETRIC_DURATION_PRESETS,
  BIOMETRIC_MAX_DURATION_MS,
  BIOMETRIC_REFUSALS,
  DEFAULT_BIOMETRICS_POLICY_URL,
  biometricDelegateDurations,
  biometricExpiryNeedsPrepare,
  buildBiometricPermissionViewModel,
  clampBiometricDurationMs,
  defaultBiometricPreset,
  fetchBiometricConsentCopy,
  fetchBiometricStatus,
  formatReceiptBlob,
  receiptDownloadUrl,
  receiptFileName,
  submitBiometricRelease,
  type BiometricReceipt,
  type BiometricReleaseInput,
} from './biometrics-consent';
import { biometricReviewFixture } from '../routes/__parity_harness/biometrics/fixture';
import {
  biometricRefusalText,
  biometricReleaseHref,
  delegateResponseFailureText,
  delegateServerMessage,
  isBiometricRefusalCode,
} from './delegate-failure-text';
import { requestedExpiryMs } from './approval-expiry';

type Call = { url: string; init?: RequestInit };

function fakeFetch(status: number, body: unknown, calls: Call[] = []) {
  return async (url: string, init?: RequestInit): Promise<Response> => {
    calls.push({ url, init });
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  };
}

const COPY = {
  enabled: true,
  policyVersion: '2026-12-v1',
  copySha256: 'a'.repeat(64),
  policyUrl: 'https://tinycloud.xyz/biometrics',
  text: 'Voice recognition consent and written release',
};

const RELEASE: BiometricReleaseInput = {
  ageVerified18Plus: true,
  policyVersion: COPY.policyVersion,
  copySha256: COPY.copySha256,
  signatureMethod: 'openkey_esign_checkbox',
  purpose: 'voiceprint_self',
  processingSurface: 'attested_tee',
};

const RECEIPT: BiometricReceipt = {
  receiptVersion: 1,
  issuer: 'OpenKey',
  record: {
    id: '00000000-0000-4000-8000-000000000001',
    eventType: 'release_granted',
    purpose: 'voiceprint_self',
    policyVersion: COPY.policyVersion,
    copySha256: COPY.copySha256,
    createdAt: '2026-12-06T00:00:00.000Z',
  },
  integrity: { algorithm: 'sha256', recordSha256: 'b'.repeat(64) },
  policy: { policyVersion: COPY.policyVersion, policyUrl: COPY.policyUrl, text: COPY.text },
};

describe('fetchBiometricConsentCopy', () => {
  test('reads the versioned copy from the server with credentials and no caching', async () => {
    const calls: Call[] = [];
    const copy = await fetchBiometricConsentCopy(fakeFetch(200, COPY, calls));
    expect(copy).toEqual(COPY);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url.endsWith('/api/biometrics/copy')).toBe(true);
    expect(calls[0]!.init?.credentials).toBe('include');
    expect(calls[0]!.init?.method).toBe('GET');
  });

  test('a policy URL that is not https falls back to the published policy', async () => {
    const copy = await fetchBiometricConsentCopy(fakeFetch(200, { ...COPY, policyUrl: 'javascript:alert(1)' }));
    expect(copy.policyUrl).toBe(DEFAULT_BIOMETRICS_POLICY_URL);
  });

  test('an unreadable body or failed request is an error', async () => {
    await expect(fetchBiometricConsentCopy(fakeFetch(200, { enabled: true }))).rejects.toThrow();
    await expect(fetchBiometricConsentCopy(fakeFetch(500, {}))).rejects.toThrow();
  });
});

describe('fetchBiometricStatus', () => {
  test('returns the status when signed in and null when signed out', async () => {
    const status = { ...COPY, hasActiveRelease: false, activeReleaseAt: null, withdrawnAt: null, lastEventType: null };
    const calls: Call[] = [];
    expect(await fetchBiometricStatus(fakeFetch(200, status, calls))).toEqual(status);
    expect(calls[0]!.url.endsWith('/api/biometrics/status')).toBe(true);
    expect(calls[0]!.init?.credentials).toBe('include');
    expect(await fetchBiometricStatus(fakeFetch(401, { error: 'unauthorized' }))).toBeNull();
  });
});

describe('submitBiometricRelease', () => {
  test('posts the release and returns the record and receipt on 201', async () => {
    const calls: Call[] = [];
    const result = await submitBiometricRelease(RELEASE, fakeFetch(201, { record: RECEIPT.record, receipt: RECEIPT }, calls));
    expect(result).toEqual({ ok: true, record: RECEIPT.record, receipt: RECEIPT });
    expect(calls[0]!.url.endsWith('/api/biometrics/release')).toBe(true);
    expect(calls[0]!.init?.method).toBe('POST');
    expect(calls[0]!.init?.credentials).toBe('include');
    expect(JSON.parse(String(calls[0]!.init?.body))).toEqual(RELEASE);
  });

  test('409 policy_version_mismatch reports the current version so the screen can reload', async () => {
    const result = await submitBiometricRelease(RELEASE, fakeFetch(409, {
      error: 'policy_version_mismatch', policyVersion: '2027-01-v2', copySha256: 'c'.repeat(64),
    }));
    expect(result).toEqual({ ok: false, reason: 'policy_version_mismatch', policyVersion: '2027-01-v2', copySha256: 'c'.repeat(64) });
  });

  test('a switched-off server, a signed-out session and other failures are told apart', async () => {
    expect(await submitBiometricRelease(RELEASE, fakeFetch(404, { error: 'biometrics_disabled' }))).toEqual({ ok: false, reason: 'biometrics_disabled' });
    expect(await submitBiometricRelease(RELEASE, fakeFetch(401, {}))).toEqual({ ok: false, reason: 'signed_out' });
    expect(await submitBiometricRelease(RELEASE, fakeFetch(400, { error: 'invalid_request' }))).toEqual({
      ok: false, reason: 'error', status: 400, error: 'invalid_request',
    });
  });
});

describe('receipts', () => {
  test('the download URL encodes the record id', () => {
    expect(receiptDownloadUrl('a/b')).toEndWith('/api/biometrics/receipt/a%2Fb');
  });

  test('the file name is openkey-biometric-consent-<id>.json', () => {
    expect(receiptFileName(RECEIPT.record.id)).toBe(`openkey-biometric-consent-${RECEIPT.record.id}.json`);
  });

  test('the JSON blob carries the receipt exactly', async () => {
    const blob = formatReceiptBlob(RECEIPT);
    expect(blob.type.startsWith('application/json')).toBe(true);
    expect(JSON.parse(await blob.text())).toEqual(RECEIPT);
  });
});

describe('duration presets (365 days at most)', () => {
  test('the presets are 24 hours, 90 days and one year', () => {
    expect(BIOMETRIC_DURATION_PRESETS.map((preset) => [preset.id, preset.seconds, preset.ms])).toEqual([
      ['24h', 86_400, 86_400_000],
      ['90d', 7_776_000, 7_776_000_000],
      ['1y', 31_536_000, 31_536_000_000],
    ]);
    for (const preset of BIOMETRIC_DURATION_PRESETS) expect(preset.ms).toBeLessThanOrEqual(365 * 24 * 3_600_000);
  });

  test('longer durations are clamped to one year; unusable ones become 24 hours', () => {
    expect(clampBiometricDurationMs(2 * BIOMETRIC_MAX_DURATION_MS)).toBe(BIOMETRIC_MAX_DURATION_MS);
    expect(clampBiometricDurationMs(Number.POSITIVE_INFINITY)).toBe(86_400_000);
    expect(clampBiometricDurationMs(-1)).toBe(86_400_000);
    expect(clampBiometricDurationMs(null)).toBe(86_400_000);
    expect(clampBiometricDurationMs(3_600_000)).toBe(3_600_000);
  });

  test('the default is the longest preset inside the request, else 24 hours', () => {
    expect(defaultBiometricPreset(null).id).toBe('24h');
    expect(defaultBiometricPreset(3_600_000).id).toBe('24h');
    expect(defaultBiometricPreset(100 * 86_400_000).id).toBe('90d');
    expect(defaultBiometricPreset(5 * BIOMETRIC_MAX_DURATION_MS).id).toBe('1y');
  });
});

describe('buildBiometricPermissionViewModel', () => {
  const NOW = Date.parse('2026-12-06T00:00:00.000Z');

  test('a match-only request can be allowed and names purpose, surface and requester', () => {
    const view = buildBiometricPermissionViewModel({
      reviewModel: biometricReviewFixture('match'),
      requester: { displayName: 'Listen', legalName: 'Listen Labs Inc.' },
      verifiedRequester: true,
      processingSurface: 'on_device',
      purpose: 'voiceprint_peer_match',
      expiryChoiceMs: 10 * BIOMETRIC_MAX_DURATION_MS,
      nowMs: NOW,
    });
    expect(view.allowable).toBe(true);
    expect(view.matchOnly).toBe(true);
    expect(view.refusal).toBeNull();
    expect(view.requesterName).toBe('Listen');
    expect(view.requesterLegalEntity).toBe('Listen Labs Inc.');
    expect(view.processingSurfaceLabel).toBe('On-device processing (on_device)');
    expect(view.statedReason).toBe('Label speakers in your meetings');
    expect(view.requestedDurationMs).toBe(BIOMETRIC_MAX_DURATION_MS);
    expect(view.defaultPreset.id).toBe('1y');
    expect(view.defaultExpiresAt).toBe(new Date(NOW + BIOMETRIC_MAX_DURATION_MS).toISOString());
  });

  test('an unverified requester is flagged as an unverified entity', () => {
    const view = buildBiometricPermissionViewModel({
      reviewModel: biometricReviewFixture('match'),
      requester: { displayName: 'Listen', legalName: 'Claimed Name LLC' },
      verifiedRequester: false,
    });
    expect(view.requesterVerified).toBe(false);
    expect(view.requesterLegalEntity).toBe('Unverified entity');
    expect(view.processingSurfaceLabel).toBe('Confidential-compute enclave (attested_tee)');
    expect(view.defaultPreset.id).toBe('24h');
  });

  test('raw template access is refused', () => {
    const view = buildBiometricPermissionViewModel({ reviewModel: biometricReviewFixture('raw') });
    expect(view.rawTemplateAccess).toBe(true);
    expect(view.allowable).toBe(false);
    expect(view.refusal).toBe(BIOMETRIC_REFUSALS.raw);
  });

  test('a biometric grant bundled with other permissions is refused', () => {
    const view = buildBiometricPermissionViewModel({ reviewModel: biometricReviewFixture('mixed') });
    expect(view.mixed).toBe(true);
    expect(view.allowable).toBe(false);
    expect(view.refusal).toBe(BIOMETRIC_REFUSALS.mixed);
  });
});

describe('/delegate biometric durations (TC-4607 audit blocker 2)', () => {
  const H = 3_600_000;
  const D = 24 * H;
  const none = { approvalRequestStartMs: null, approvalRequestAskedMs: null, expiryChoiceMs: null, expiryMaxMs: null };

  test('a fixed plain /delegate link falls back to the length its prepared message carries, as requested and as cap', () => {
    const immutableRequestedMs = requestedExpiryMs('2026-12-06T00:00:00.000Z', '2027-01-05T00:00:00.000Z');
    expect(immutableRequestedMs).toBe(30 * D);
    expect(biometricDelegateDurations({ ...none, immutableRequestedMs, bounded: true }))
      .toEqual({ requestedMs: 30 * D, maxMs: 30 * D });
  });

  test('a changeable plain link seeds the request from the message but has no cap of its own', () => {
    expect(biometricDelegateDurations({ ...none, immutableRequestedMs: 30 * D, bounded: false }))
      .toEqual({ requestedMs: 30 * D, maxMs: null });
    expect(biometricDelegateDurations({ ...none, expiryChoiceMs: 90 * D, immutableRequestedMs: 30 * D, bounded: false }))
      .toEqual({ requestedMs: 90 * D, maxMs: null });
  });

  test('a signed approval request starts on its start length and is capped by what was signed', () => {
    expect(biometricDelegateDurations({
      approvalRequestStartMs: 7 * D, approvalRequestAskedMs: 60 * D, expiryChoiceMs: null, expiryMaxMs: 60 * D,
      immutableRequestedMs: 7 * D, bounded: true,
    })).toEqual({ requestedMs: 7 * D, maxMs: 60 * D });
    expect(biometricDelegateDurations({
      approvalRequestStartMs: null, approvalRequestAskedMs: 60 * D, expiryChoiceMs: null, expiryMaxMs: 60 * D,
      immutableRequestedMs: null, bounded: true,
    })).toEqual({ requestedMs: 60 * D, maxMs: 60 * D });
  });

  test('a device request is capped by its signed TTL', () => {
    expect(biometricDelegateDurations({ ...none, expiryMaxMs: 2 * H, immutableRequestedMs: H, bounded: true }))
      .toEqual({ requestedMs: 2 * H, maxMs: 2 * H });
  });

  test('no length anywhere leaves both unset (the screen starts on 24 hours)', () => {
    expect(biometricDelegateDurations({ ...none, immutableRequestedMs: null, bounded: true })).toEqual({ requestedMs: null, maxMs: null });
  });

  test('allowing the length a fixed plain link already carries does not re-prepare it as an owner pick', () => {
    expect(biometricExpiryNeedsPrepare({ durationMs: H, expiryChoiceMs: null, immutableRequestedMs: H, fixedPlainLink: true })).toBe(false);
    expect(biometricExpiryNeedsPrepare({ durationMs: D, expiryChoiceMs: null, immutableRequestedMs: 30 * D, fixedPlainLink: true })).toBe(true);
    expect(biometricExpiryNeedsPrepare({ durationMs: D, expiryChoiceMs: D, immutableRequestedMs: 30 * D, fixedPlainLink: true })).toBe(false);
    // Elsewhere the requested length is not a pick yet, so Allow prepares the chosen one.
    expect(biometricExpiryNeedsPrepare({ durationMs: H, expiryChoiceMs: null, immutableRequestedMs: H, fixedPlainLink: false })).toBe(true);
    expect(biometricExpiryNeedsPrepare({ durationMs: H, expiryChoiceMs: H, immutableRequestedMs: H, fixedPlainLink: false })).toBe(false);
  });

  test('a fixed link shorter than every preset starts on 24h in the model; the view offers only the link length', () => {
    // The view model's default stays the shortest preset; BiometricPermissionView offers the 1h length alone
    // (covered by the mounted test in biometrics-components.test.ts).
    expect(defaultBiometricPreset(H).id).toBe('24h');
    expect(BIOMETRIC_DURATION_PRESETS.filter((preset) => preset.ms <= H)).toEqual([]);
  });
});

describe('biometric guard refusals on /delegate (TC-4607 audit blocker 3)', () => {
  const RELEASE = 'Biometric access needs an active biometric release on your account.';

  test('recognises every biometric_* code and nothing else', () => {
    for (const code of [
      'biometric_release_required', 'biometric_explicit_consent_required', 'biometric_unbundled_consent_required',
      'biometric_expiry_exceeds_limit', 'biometric_raw_template_export_forbidden',
    ]) expect(isBiometricRefusalCode(code)).toBe(true);
    for (const code of [undefined, null, 42, 'renewal_refused', 'biometrics_disabled', 'biometric_<script>']) {
      expect(isBiometricRefusalCode(code)).toBe(false);
    }
  });

  test('reads the server words from `error` (the guard sends no `message`), and still prefers `message`', () => {
    expect(delegateServerMessage({ error: RELEASE, code: 'biometric_release_required' })).toBe(RELEASE);
    expect(delegateServerMessage({ message: 'Prefer me', error: RELEASE, code: 'biometric_release_required' })).toBe('Prefer me');
    // Unchanged for other codes: `error` is not shown as the server message.
    expect(delegateServerMessage({ error: 'internal', code: 'invalid_permissions' })).toBeUndefined();
  });

  test('every biometric refusal has plain words, never the generic "Error 403" line', () => {
    expect(biometricRefusalText('biometric_release_required')).toBe(RELEASE);
    expect(biometricRefusalText('biometric_release_required', 'Server words.')).toBe('Server words.');
    expect(biometricRefusalText('biometric_expiry_exceeds_limit')).toContain('12 months');
    expect(biometricRefusalText('biometric_future_code')).toContain('biometric access');
    for (const code of ['biometric_release_required', 'biometric_unbundled_consent_required', 'biometric_raw_template_export_forbidden']) {
      expect(delegateResponseFailureText(403, code)).not.toContain('Error 403');
    }
    expect(delegateResponseFailureText(403, 'biometric_release_required', { serverMessage: RELEASE })).toBe(RELEASE);
  });

  test('the release link carries the page to come back to', () => {
    expect(biometricReleaseHref()).toBe('/biometrics/release');
    expect(biometricReleaseHref('/delegate?jwk=abc&expiry=1h')).toBe('/biometrics/release?returnTo=%2Fdelegate%3Fjwk%3Dabc%26expiry%3D1h');
  });
});
