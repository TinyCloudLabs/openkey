// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import {
  allowedSigningOriginsForOrgKey,
  buildPlainConsentView,
  clearStoredOrgInviteToken,
  isValidOrgHandle,
  normalizeAdminInviteEmail,
  ORG_INVITE_STORAGE_KEY,
  ORG_INVITE_STORAGE_TTL_MS,
  orgKeyErrorMessage,
  parseOrgInviteFragment,
  readStoredOrgInviteToken,
  storeOrgInviteToken,
} from './org-keys';

function createMemoryStorage() {
  const map = new Map<string, string>();
  return {
    getItem: (key: string) => map.get(key) ?? null,
    setItem: (key: string, value: string) => { map.set(key, value); },
    removeItem: (key: string) => { map.delete(key); },
  };
}

describe('org invite fragment parsing and storage', () => {
  test('parses valid fragment token and rejects malformed fragments', () => {
    expect(parseOrgInviteFragment('#token=invite_token_aaaaaaa')).toEqual({
      ok: true,
      token: 'invite_token_aaaaaaa',
    });
    expect(parseOrgInviteFragment('')).toEqual({ ok: false, reason: 'missing' });
    expect(parseOrgInviteFragment('#')).toEqual({ ok: false, reason: 'missing' });
    expect(parseOrgInviteFragment('#token=short')).toEqual({ ok: false, reason: 'invalid' });
    expect(parseOrgInviteFragment('#token=invite_token_aaaaaaa&extra=1')).toEqual({ ok: false, reason: 'invalid' });
    expect(parseOrgInviteFragment('#token=invite_token_aaaaaaa?q=1')).toEqual({ ok: false, reason: 'invalid' });
  });

  test('stores, reads, expires, and clears invite token safely', () => {
    const storage = createMemoryStorage();
    const now = 1_700_000_000_000;
    expect(storeOrgInviteToken(storage, 'invite_token_aaaaaaa', now)).toBe(true);
    expect(readStoredOrgInviteToken(storage, now + 1000)).toEqual({
      state: 'ready',
      token: 'invite_token_aaaaaaa',
    });
    expect(readStoredOrgInviteToken(storage, now + ORG_INVITE_STORAGE_TTL_MS)).toEqual({
      state: 'expired',
    });
    expect(storage.getItem(ORG_INVITE_STORAGE_KEY)).toBeNull();

    storeOrgInviteToken(storage, 'invite_token_aaaaaaa', now);
    clearStoredOrgInviteToken(storage);
    expect(readStoredOrgInviteToken(storage, now)).toEqual({ state: 'missing' });
  });
});

describe('org key invite email & origin clamping', () => {
  test('validates and lowercases admin invite email addresses', () => {
    expect(normalizeAdminInviteEmail('  Alice@Example.COM ')).toBe('alice@example.com');
    expect(normalizeAdminInviteEmail('bad')).toBeNull();
    expect(normalizeAdminInviteEmail('a@b')).toBeNull();
    expect(normalizeAdminInviteEmail('alice\u202e@example.com')).toBeNull();
  });

  test('clamps allowed origins based on tier and validated handle', () => {
    expect(allowedSigningOriginsForOrgKey({ tier: 'free', handle: 'acme' })).toEqual([
      'https://credentials.org',
    ]);
    expect(allowedSigningOriginsForOrgKey({ tier: 'paid', handle: 'acme-labs' })).toEqual([
      'https://credentials.org',
      'https://acme-labs.credentials.org',
    ]);
    expect(allowedSigningOriginsForOrgKey({ tier: 'paid', handle: 'admin' })).toEqual([
      'https://credentials.org',
    ]);
    expect(isValidOrgHandle('a--b')).toBe(false);
    expect(isValidOrgHandle('acme-labs')).toBe(true);
  });
});

describe('plain-words org signing consent formatter', () => {
  test('formats issuer authorization without raw JSON', () => {
    const view = buildPlainConsentView({
      kind: 'issuer_authorization',
      action: 'authorize',
      headline: 'AUTHORISE',
      summary: 'Authorize issuer did:web:issuer.example for Acme Corp',
      org: { orgId: 'oaaaaaaaaaaaaaaaaaaaaaaaaaa', slug: 'acme', orgName: 'Acme Corp' },
      controller: 'did:pkh:eip155:1:0x1111111111111111111111111111111111111111',
      issuerDid: 'did:web:issuer.example',
      kid: 'did:web:issuer.example#key-1',
      verifiedOrigin: 'https://credentials.org',
      seq: 3,
      validity: { notBefore: '2026-12-17T16:00:00.000Z' },
      ownerConfirmationRequired: true,
    });
    expect(view.badge).toBe('Issuer authority');
    expect(view.title).toBe('Authorize organization issuer');
    expect(view.notice).toContain('Check these details');
    expect(view.details.map((d) => d.label)).toEqual([
      'Organization',
      'Handle',
      'Requested by',
      'Issuer DID',
      'Key identifier',
      'Sequence',
      'Effective from',
    ]);
  });

  test('formats org space SIWE consent with human capability descriptions', () => {
    const view = buildPlainConsentView({
      kind: 'org_space_siwe',
      action: 'delegate_admin',
      headline: 'AUTHORISE ORG ADMIN KEY',
      summary: 'Approve org admin policy delegation for Acme Corp requested by https://credentials.org',
      org: { orgId: 'oaaaaaaaaaaaaaaaaaaaaaaaaaa', slug: null, orgName: 'Acme Corp' },
      space: 'org/oaaaaaaaaaaaaaaaaaaaaaaaaaa',
      domain: 'credentials.org',
      uri: 'https://credentials.org/orgs/acme',
      verifiedOrigin: 'https://credentials.org',
      issuedAt: '2026-12-17T16:00:00.000Z',
      expiresAt: '2026-12-24T16:00:00.000Z',
      capabilities: [
        {
          resource: 'tinycloud:kv/org/oaaaaaaaaaaaaaaaaaaaaaaaaaa/policies',
          abilities: ['tinycloud.kv/put'],
          description: 'Write organization policy documents in KV storage.',
        },
      ],
    });
    expect(view.badge).toBe('Organization space');
    expect(view.title).toBe('Approve org admin key');
    expect(view.permissions).toEqual([
      {
        target: 'tinycloud:kv/org/oaaaaaaaaaaaaaaaaaaaaaaaaaa/policies',
        summary: 'Write organization policy documents in KV storage.',
      },
    ]);
  });

  test('maps API error codes to plain user copy', () => {
    expect(orgKeyErrorMessage({ code: 'invite_email_mismatch' }, 'Fallback')).toContain('different email address');
    expect(orgKeyErrorMessage({ code: 'owner_required' }, 'Fallback')).toContain('organization owner');
    expect(orgKeyErrorMessage({ code: 'terms_version_mismatch' }, 'Fallback')).toContain('Terms were updated');
    expect(orgKeyErrorMessage(new Error('HTTP 500'), 'Fallback')).toBe('Fallback');
  });
});
