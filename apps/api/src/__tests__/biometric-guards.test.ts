// Hard server guards for biometric delegations. Details: TC-4606.
import { afterEach, describe, expect, test } from 'bun:test';
import {
  BIOMETRIC_MAX_LIFETIME_MS,
  BiometricGuardError,
  assertBiometricGuards,
  biometricApprovalRequestRefusal,
  biometricEntriesOfPermissions,
  biometricEntriesOfSiwe,
  biometricExpiryCap,
  biometricExpiryRefusal,
  biometricPolicyRefusal,
  enforceBiometricGuards,
  failClosedBiometricReleaseProvider,
  getBiometricReleaseProvider,
  prismaBiometricReleaseProvider,
  requestTouchesBiometrics,
  setBiometricReleaseProvider,
  type BiometricReleaseProvider,
} from '../services/biometric-guards';
import { exceedsBiometricExpiryCap } from '../services/approval-expiry';
import {
  evaluateAutoSignPolicy,
  evaluateBiometricAutoSign,
  evaluateBootstrapHostScope,
  evaluateBootstrapSessionScope,
  evaluateBootstrapSigningScope,
} from '../routes/delegate-autosign';

const ADDR = '0x1111111111111111111111111111111111111111';
const OWNER = `did:pkh:eip155:1:${ADDR}`;
const space = (name: string) => `tinycloud:pkh:eip155:1:${ADDR}:${name}`;
const urn = (rest: string) => `urn:tinycloud:encryption:${OWNER}:default${rest}`;
const DAY = 86_400_000;
const NOW = Date.parse('2026-12-01T00:00:00.000Z');
const iso = (ms: number) => new Date(ms).toISOString();

function recap(att: Record<string, Record<string, unknown[]>>): string {
  const json = JSON.stringify({ att, prf: [] });
  return `urn:recap:${Buffer.from(json, 'utf8').toString('base64url')}`;
}

function siwe(att: Record<string, Record<string, unknown[]>>, lifetime: { issuedAt?: number; expiresAt?: number | null } = {}): string {
  const issuedAt = lifetime.issuedAt ?? NOW;
  const expiresAt = lifetime.expiresAt === undefined ? issuedAt + 30 * DAY : lifetime.expiresAt;
  return [
    'app.example wants you to sign in with your Ethereum account:',
    ADDR,
    '',
    'TinyCloud delegation',
    '',
    'URI: did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
    'Version: 1',
    'Chain ID: 1',
    'Nonce: abcdef123456',
    `Issued At: ${iso(issuedAt)}`,
    ...(expiresAt === null ? [] : [`Expiration Time: ${iso(expiresAt)}`]),
    'Resources:',
    `- ${recap(att)}`,
  ].join('\n');
}

const MATCH = { [`${space('biometrics')}/biometrics/voiceprint`]: { 'biometrics.voiceprint/match': [{}] } };
const DEFAULT_READ = { [`${space('default')}/kv/notes`]: { 'tinycloud.kv/get': [{}] } };

const allow: BiometricReleaseProvider = { hasActiveBiometricRelease: async () => true };
const deny: BiometricReleaseProvider = { hasActiveBiometricRelease: async () => false };
const throws: BiometricReleaseProvider = { hasActiveBiometricRelease: async () => { throw new Error('db down'); } };

// The invariants below are those of the consent-link flow, the one path that may sign a biometric grant.
const guard = (message: string, extra: Partial<Parameters<typeof enforceBiometricGuards>[0]> = {}, provider = allow) =>
  enforceBiometricGuards({ siwe: message, userId: 'user_1', now: NOW, consentLinkGrant: true, ...extra }, provider);

describe('only the consent-link flow signs biometric grants', () => {
  test('every other signing path is refused, even with an active release', async () => {
    expect(await guard(siwe(MATCH), { consentLinkGrant: undefined })).toMatchObject({ code: 'biometric_consent_link_required' });
    expect(await guard(siwe(MATCH), { consentLinkGrant: false })).toMatchObject({ code: 'biometric_consent_link_required' });
    expect(await guard(siwe(DEFAULT_READ), { consentLinkGrant: undefined })).toBeNull();
  });
});

describe('reading a request', () => {
  test('ReCap resources become entries, as written and from 0x hex', () => {
    const message = siwe(MATCH);
    expect(biometricEntriesOfSiwe(message)).toHaveLength(1);
    const hex = `0x${Buffer.from(message, 'utf8').toString('hex')}`;
    expect(requestTouchesBiometrics({ siwe: hex })).toBe(true);
  });
  test('permission lists skip malformed items', () => {
    expect(biometricEntriesOfPermissions([null, 3, { space: space('biometrics'), actions: ['biometrics.voiceprint/match', 7] }]))
      .toEqual([{ space: space('biometrics'), path: '', actions: ['biometrics.voiceprint/match'] }]);
    expect(biometricEntriesOfPermissions('nope')).toEqual([]);
  });
});

describe('invariant 1: no Auto-Sign', () => {
  test('any biometric request is refused for Auto-Sign, even match-only with a release', async () => {
    expect(await guard(siwe(MATCH), { autoSign: true })).toMatchObject({ code: 'biometric_explicit_consent_required' });
  });
  test('Auto-Sign is refused before every other biometric check', async () => {
    const all = siwe({ ...MATCH, ...DEFAULT_READ, [`${space('biometrics')}/kv/voiceprint`]: { 'tinycloud.kv/get': [{}] } }, { expiresAt: NOW + 400 * DAY });
    expect(await guard(all, { autoSign: true }, deny)).toMatchObject({ code: 'biometric_explicit_consent_required' });
  });
  test('delegate-autosign scopes refuse biometric entries with their own code', () => {
    const entries = [{ service: 'biometrics', space: space('biometrics'), path: 'voiceprint', actions: ['biometrics.voiceprint/match'] }];
    for (const decision of [
      evaluateBiometricAutoSign(entries),
      evaluateBootstrapSigningScope({ entries, address: ADDR, chainId: 1 }),
      evaluateBootstrapSessionScope({ entries, address: ADDR, chainId: 1, spaceId: space('default') }),
      evaluateBootstrapHostScope({ entries, address: ADDR, chainId: 1, spaceId: space('default') }),
    ]) {
      expect(decision).toMatchObject({ allowed: false, code: 'biometric_explicit_consent_required' });
    }
  });
  test('the biometric refusal stands whatever the Auto-Sign setting', () => {
    const scope = evaluateBiometricAutoSign([{ service: 'kv', space: space('BIOMETRICS'), path: '', actions: ['tinycloud.kv/get'] }]);
    expect(evaluateAutoSignPolicy(false, scope)).toMatchObject({ code: 'biometric_explicit_consent_required' });
    expect(evaluateAutoSignPolicy(true, scope)).toMatchObject({ code: 'biometric_explicit_consent_required' });
  });
  test('non-biometric Auto-Sign decisions are unchanged', () => {
    expect(evaluateBiometricAutoSign([{ service: 'kv', space: space('default'), path: '', actions: ['tinycloud.kv/get'] }])).toEqual({ allowed: true });
    expect(evaluateAutoSignPolicy(false, { allowed: true })).toMatchObject({ code: 'auto_sign_disabled' });
  });
});

describe('invariant 2: no bundling', () => {
  test.each([
    ['default', DEFAULT_READ],
    ['applications', { [`${space('applications')}/kv/app`]: { 'tinycloud.kv/get': [{}] } }],
    ['secrets', { [`${space('secrets')}/kv/vault/secrets/X`]: { 'tinycloud.kv/get': [{}] } }],
    ['an encryption network', { [urn('')]: { 'tinycloud.encryption/network.create': [{}] } }],
  ])('match-only biometrics beside %s is refused', async (_label, other) => {
    expect(await guard(siwe({ ...MATCH, ...other }))).toMatchObject({ code: 'biometric_unbundled_consent_required' });
  });
  test('approval-request permissions are held to the same rule', () => {
    const refused = biometricPolicyRefusal(biometricEntriesOfPermissions([
      { service: 'biometrics', space: space('biometrics'), path: 'voiceprint', actions: ['biometrics.voiceprint/match'] },
      { service: 'tinycloud.kv', space: space('default'), path: 'notes', actions: ['tinycloud.kv/get'] },
    ]), { issuedAt: NOW, expiresAt: NOW + DAY }, { now: NOW });
    expect(refused).toMatchObject({ code: 'biometric_unbundled_consent_required' });
  });
});

describe('invariant 3: active release', () => {
  test('a match-only request is signed only with an active release', async () => {
    expect(await guard(siwe(MATCH), {}, allow)).toBeNull();
    expect(await guard(siwe(MATCH), {}, deny)).toMatchObject({ code: 'biometric_release_required' });
  });
  test('a provider that throws fails closed', async () => {
    expect(await guard(siwe(MATCH), {}, throws)).toMatchObject({ code: 'biometric_release_required' });
  });
  test('a missing user fails closed without asking the provider', async () => {
    let asked = false;
    const spy: BiometricReleaseProvider = { hasActiveBiometricRelease: async () => { asked = true; return true; } };
    expect(await enforceBiometricGuards({ siwe: siwe(MATCH), userId: null, now: NOW, consentLinkGrant: true }, spy)).toMatchObject({ code: 'biometric_release_required' });
    expect(asked).toBe(false);
  });
  test('a non-biometric request never asks the provider', async () => {
    let asked = false;
    const spy: BiometricReleaseProvider = { hasActiveBiometricRelease: async () => { asked = true; return false; } };
    expect(await guard(siwe(DEFAULT_READ), {}, spy)).toBeNull();
    expect(asked).toBe(false);
  });
  test('the fail-closed provider answers false', async () => {
    expect(await failClosedBiometricReleaseProvider.hasActiveBiometricRelease('user_1')).toBe(false);
  });
  test('the record provider fails closed without the model, on error, on a non-array answer, and for an empty user', async () => {
    expect(await prismaBiometricReleaseProvider(() => ({})).hasActiveBiometricRelease('user_1')).toBe(false);
    const broken = prismaBiometricReleaseProvider(() => ({ biometricConsentRecord: { findMany: async () => { throw new Error('no table'); } } }));
    expect(await broken.hasActiveBiometricRelease('user_1')).toBe(false);
    const odd = prismaBiometricReleaseProvider(() => ({ biometricConsentRecord: { findMany: async () => null as unknown as [] } }));
    expect(await odd.hasActiveBiometricRelease('user_1')).toBe(false);
    const present = prismaBiometricReleaseProvider(() => ({ biometricConsentRecord: { findMany: async () => [{ eventType: 'release_granted', expiresAt: null }] } }));
    expect(await present.hasActiveBiometricRelease('')).toBe(false);
    expect(await present.hasActiveBiometricRelease('user_1')).toBe(true);
  });
  test('the record provider reads the ledger of that user, oldest event first', async () => {
    let query: unknown;
    const provider = prismaBiometricReleaseProvider(() => ({
      biometricConsentRecord: { findMany: async (args: unknown) => { query = args; return [{ eventType: 'release_granted', expiresAt: null }]; } },
    }), () => new Date(NOW));
    expect(await provider.hasActiveBiometricRelease('user_1')).toBe(true);
    expect(query).toEqual({
      where: { userId: 'user_1' },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      select: { eventType: true, expiresAt: true },
    });
  });
  describe('the record provider replays the ledger', () => {
    const replay = (rows: Array<{ eventType?: unknown; expiresAt?: unknown }>) =>
      prismaBiometricReleaseProvider(() => ({ biometricConsentRecord: { findMany: async () => rows } }), () => new Date(NOW))
        .hasActiveBiometricRelease('user_1');
    test('a granted release is active', async () => {
      expect(await replay([{ eventType: 'release_granted', expiresAt: null }])).toBe(true);
    });
    test('a delegation event leaves the release active', async () => {
      expect(await replay([{ eventType: 'release_granted', expiresAt: null }, { eventType: 'delegation_granted', expiresAt: null }])).toBe(true);
    });
    test('a withdrawn consent ends the release', async () => {
      expect(await replay([{ eventType: 'release_granted', expiresAt: null }, { eventType: 'consent_withdrawn', expiresAt: null }])).toBe(false);
    });
    test('a purged template ends the release', async () => {
      expect(await replay([{ eventType: 'release_granted', expiresAt: null }, { eventType: 'template_purged', expiresAt: null }])).toBe(false);
    });
    test('a release granted after a withdrawal is active', async () => {
      expect(await replay([
        { eventType: 'release_granted', expiresAt: null },
        { eventType: 'consent_withdrawn', expiresAt: null },
        { eventType: 'release_granted', expiresAt: iso(NOW + DAY) },
      ])).toBe(true);
    });
    test('an expired release is not active', async () => {
      expect(await replay([{ eventType: 'release_granted', expiresAt: new Date(NOW) }])).toBe(false);
      expect(await replay([{ eventType: 'release_granted', expiresAt: iso(NOW - DAY) }])).toBe(false);
    });
    test('a release expiring later is active', async () => {
      expect(await replay([{ eventType: 'release_granted', expiresAt: new Date(NOW + DAY) }])).toBe(true);
      expect(await replay([{ eventType: 'release_granted', expiresAt: iso(NOW + DAY) }])).toBe(true);
    });
    test('an unreadable expiry is not active', async () => {
      expect(await replay([{ eventType: 'release_granted', expiresAt: 'not a date' }])).toBe(false);
    });
    test('an empty ledger is not active', async () => {
      expect(await replay([])).toBe(false);
      expect(await replay([{ eventType: 'delegation_granted', expiresAt: null }])).toBe(false);
    });
  });

  describe('the installed provider', () => {
    let previous: BiometricReleaseProvider | null = null;
    afterEach(() => {
      if (previous) setBiometricReleaseProvider(previous);
      previous = null;
    });
    test('is used by default and can be replaced', async () => {
      previous = setBiometricReleaseProvider(allow);
      expect(getBiometricReleaseProvider()).toBe(allow);
      expect(await enforceBiometricGuards({ siwe: siwe(MATCH), userId: 'user_1', now: NOW, consentLinkGrant: true })).toBeNull();
      setBiometricReleaseProvider(deny);
      await expect(assertBiometricGuards({ siwe: siwe(MATCH), userId: 'user_1', now: NOW, consentLinkGrant: true })).rejects.toBeInstanceOf(BiometricGuardError);
    });
  });
});

describe('invariant 4: 12-month expiry cap', () => {
  test('exactly 365 days passes, 365 days and 1 ms fails, 366 days fails', async () => {
    expect(BIOMETRIC_MAX_LIFETIME_MS).toBe(31_536_000_000);
    expect(await guard(siwe(MATCH, { expiresAt: NOW + 365 * DAY }))).toBeNull();
    expect(await guard(siwe(MATCH, { expiresAt: NOW + 365 * DAY + 1000 }))).toMatchObject({ code: 'biometric_expiry_exceeds_limit' });
    expect(await guard(siwe(MATCH, { expiresAt: NOW + 366 * DAY }))).toMatchObject({ code: 'biometric_expiry_exceeds_limit' });
  });
  test('no expiry is over the cap', async () => {
    expect(await guard(siwe(MATCH, { expiresAt: null }))).toMatchObject({ code: 'biometric_expiry_exceeds_limit' });
  });
  test('a backdated or future Issued At cannot stretch the grant', async () => {
    // Issued At a year ago: 365 days from Issued At but the cap is held from it.
    expect(await guard(siwe(MATCH, { issuedAt: NOW - 10 * DAY, expiresAt: NOW + 360 * DAY }))).toMatchObject({ code: 'biometric_expiry_exceeds_limit' });
    // Issued At in the future: 365 days from it is more than 365 days from now.
    expect(await guard(siwe(MATCH, { issuedAt: NOW + 30 * DAY, expiresAt: NOW + 395 * DAY }))).toMatchObject({ code: 'biometric_expiry_exceeds_limit' });
  });
  test('silent renewal is refused', async () => {
    expect(await guard(siwe(MATCH), { silentRenewal: true })).toMatchObject({ code: 'biometric_expiry_exceeds_limit' });
  });
  test('a renewal may not run past 365 days from the consent it renews', () => {
    const lifetime = { issuedAt: NOW, expiresAt: NOW + 100 * DAY };
    expect(biometricExpiryRefusal(lifetime, { now: NOW, consentIssuedAt: NOW - 200 * DAY })).toBeNull();
    expect(biometricExpiryRefusal(lifetime, { now: NOW, consentIssuedAt: NOW - 300 * DAY })).toMatchObject({ code: 'biometric_expiry_exceeds_limit' });
    expect(biometricExpiryRefusal(lifetime, { now: NOW, consentIssuedAt: 'not a date' })).toMatchObject({ code: 'biometric_expiry_exceeds_limit' });
  });
  test('an expiry pick on a biometric request is held to the cap (approval-expiry)', () => {
    const message = siwe(MATCH);
    expect(exceedsBiometricExpiryCap(message, iso(NOW + 365 * DAY), NOW)).toBe(false);
    expect(exceedsBiometricExpiryCap(message, iso(NOW + 366 * DAY), NOW)).toBe(true);
    expect(exceedsBiometricExpiryCap(siwe(DEFAULT_READ), iso(NOW + 4000 * DAY), NOW)).toBe(false);
  });
  test('the cap helper names the last allowed time', () => {
    expect(biometricExpiryCap(NOW)).toBe(iso(NOW + 365 * DAY));
  });
});

describe('invariant 5: a sign-in grant may also enroll', () => {
  const VOICEPRINT = `${space('biometrics')}/biometrics.voiceprint/biometrics/voiceprint/v1`;
  const ENROLL_AND_MATCH = { [VOICEPRINT]: { 'tinycloud.biometrics.voiceprint/match': [{}], 'tinycloud.biometrics.voiceprint/enroll': [{}] } };
  test('voiceprint enroll passes only with enrollGrant on the consent flow', async () => {
    expect(await guard(siwe(ENROLL_AND_MATCH), { enrollGrant: true })).toBeNull();
    expect(await guard(siwe(ENROLL_AND_MATCH))).toMatchObject({ code: 'biometric_raw_template_export_forbidden' });
    expect(await guard(siwe(ENROLL_AND_MATCH), { enrollGrant: true, consentLinkGrant: false }))
      .toMatchObject({ code: 'biometric_raw_template_export_forbidden' });
  });
  test('enrollGrant allows no other non-match ability', async () => {
    for (const ability of ['tinycloud.biometrics.voiceprint/extract', 'tinycloud.kv/get', 'tinycloud.biometrics.voiceprint/*', 'biometrics.voiceprint/enroll/read']) {
      expect(await guard(siwe({ [VOICEPRINT]: { [ability]: [{}] } }), { enrollGrant: true }))
        .toMatchObject({ code: 'biometric_raw_template_export_forbidden' });
    }
    expect(await guard(siwe({ ...ENROLL_AND_MATCH, ...DEFAULT_READ }), { enrollGrant: true }))
      .toMatchObject({ code: 'biometric_unbundled_consent_required' });
  });
});

describe('invariant 5: no raw template export', () => {
  test.each([
    ['kv/get', { [`${space('biometrics')}/kv/voiceprint/v1`]: { 'tinycloud.kv/get': [{}] } }],
    ['kv/list', { [`${space('biometrics')}/kv/`]: { 'tinycloud.kv/list': [{}] } }],
    ['kv/put', { [`${space('biometrics')}/kv/voiceprint/v1`]: { 'tinycloud.kv/put': [{}] } }],
    ['kv/del', { [`${space('biometrics')}/kv/voiceprint/v1`]: { 'tinycloud.kv/del': [{}] } }],
    ['decrypt on biometrics/ key', { [urn('/biometrics/voiceprint/v1')]: { 'tinycloud.encryption/decrypt': [{}] } }],
    ['decrypt on biometrics/ prefix', { [urn('/biometrics/')]: { 'tinycloud.encryption/decrypt': [{}] } }],
    ['extract', { [`${space('biometrics')}/biometrics/voiceprint`]: { 'biometrics.voiceprint/extract': [{}] } }],
    ['wildcard', { [`${space('biometrics')}/kv/`]: { 'tinycloud.kv/*': [{}] } }],
    ['match beside a raw read on the same template', {
      [`${space('biometrics')}/kv/voiceprint/v1`]: { 'tinycloud.kv/get': [{}], 'biometrics.voiceprint/match': [{}] },
    }],
  ])('%s is refused for an app', async (_label, att) => {
    expect(await guard(siwe(att))).toMatchObject({ code: 'biometric_raw_template_export_forbidden' });
  });
  test('mixed-case and encoded forms are refused', async () => {
    for (const resource of [
      `tinycloud:pkh:eip155:1:${ADDR}:BioMetrics/kv/voiceprint`,
      `tinycloud:pkh:eip155:1:${ADDR}%3Abiometrics/kv/voiceprint`,
      urn('/BIOMETRICS%2Fvoiceprint'),
      urn('/apps/../biometrics/voiceprint'),
      `${space('default')}/encryption/biometrics/voiceprint`,
    ]) {
      expect(await guard(siwe({ [resource]: { 'tinycloud.kv/get': [{}], 'tinycloud.encryption/decrypt': [{}] } })), resource)
        .toMatchObject({ code: 'biometric_raw_template_export_forbidden' });
    }
  });
  test('raw template access is refused before bundling, expiry and release', async () => {
    const message = siwe({ ...DEFAULT_READ, [`${space('biometrics')}/kv/v`]: { 'tinycloud.kv/get': [{}] } }, { expiresAt: NOW + 500 * DAY });
    expect(await guard(message, {}, deny)).toMatchObject({ code: 'biometric_raw_template_export_forbidden' });
  });
  test('the owner\'s own enrollment may write the template', async () => {
    const enroll = siwe({ [`${space('biometrics')}/kv/voiceprint/v1`]: { 'tinycloud.kv/put': [{}] } });
    expect(await guard(enroll, { ownerSelfEnrollment: true })).toBeNull();
    // Enrollment is still never Auto-Signed and still needs the release.
    expect(await guard(enroll, { ownerSelfEnrollment: true, autoSign: true })).toMatchObject({ code: 'biometric_explicit_consent_required' });
    expect(await guard(enroll, { ownerSelfEnrollment: true }, deny)).toMatchObject({ code: 'biometric_release_required' });
  });
  test('match-only with both ability namespaces passes', async () => {
    expect(await guard(siwe({ [`${space('biometrics')}/biometrics/voiceprint`]: {
      'biometrics.voiceprint/match': [{}], 'tinycloud.biometrics.voiceprint/match': [{}],
    } }))).toBeNull();
  });
});

describe('non-biometric requests are unchanged', () => {
  test.each([
    ['a default-space read', DEFAULT_READ],
    ['a secrets read', { [`${space('secrets')}/kv/vault/secrets/X`]: { 'tinycloud.kv/get': [{}] } }],
    ['a kv folder named biometrics in default', { [`${space('default')}/kv/biometrics/notes`]: { 'tinycloud.kv/put': [{}] } }],
    ['a space whose name only contains biometrics', { [`${space('biometrics-archive')}/kv/x`]: { 'tinycloud.kv/get': [{}] } }],
    ['decrypt on a secrets key', { [urn('/secrets/biometrics')]: { 'tinycloud.encryption/decrypt': [{}] } }],
  ])('%s passes every guard, with no release and a 10-year expiry', async (_label, att) => {
    const message = siwe(att, { expiresAt: NOW + 3650 * DAY });
    expect(requestTouchesBiometrics({ siwe: message })).toBe(false);
    expect(await guard(message, { autoSign: true, silentRenewal: true }, deny)).toBeNull();
  });
  test('text that is not SIWE passes', async () => {
    expect(await guard('hello world', {}, deny)).toBeNull();
  });
});

describe('approval requests (checked at /load)', () => {
  test('refuses biometric requests that break a rule, and lets the rest through', () => {
    const match = { service: 'biometrics', space: space('biometrics'), path: 'voiceprint', actions: ['biometrics.voiceprint/match'] };
    const read = { service: 'tinycloud.kv', space: space('default'), path: 'notes', actions: ['tinycloud.kv/get'] };
    const raw = { service: 'tinycloud.kv', space: space('biometrics'), path: 'voiceprint', actions: ['tinycloud.kv/get'] };
    const codeOf = (permissions: unknown, seconds: unknown) => biometricApprovalRequestRefusal(permissions, seconds, NOW)?.code ?? null;
    // A biometric grant is never signed through an approval request: only through a consent link.
    expect(codeOf([match], 365 * 86_400)).toBe('biometric_consent_link_required');
    expect(codeOf([match], 366 * 86_400)).toBe('biometric_consent_link_required');
    expect(codeOf([match, read], 3600)).toBe('biometric_unbundled_consent_required');
    expect(codeOf([raw], 3600)).toBe('biometric_raw_template_export_forbidden');
    expect(codeOf([read], 10 * 365 * 86_400)).toBeNull();
  });
});
