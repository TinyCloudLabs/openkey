/**
 * Client-side helpers, types, origin clamping, fragment storage, and plain-words
 * consent formatting for OpenKey Organization Keys (`/org/invites/accept`,
 * `/org-keys/[keyId]`, and Dashboard org key listing).
 */

export const ORG_INVITE_STORAGE_KEY = 'openkey.org-invite.token.v1';
export const ORG_INVITE_STORAGE_TTL_MS = 10 * 60 * 1000;
export const ORG_KEY_ORIGIN = 'https://credentials.org';

const INVITE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{16,512}$/;
const INVITE_MAX_BYTES = 1024;
const CONTROL_OR_BIDI = /[\x00-\x1f\x7f\u200e\u200f\u202a-\u202e\u2066-\u2069]/;
const EMAIL_PATTERN = /^[^\s<>()[\]\\,;:@"]+(?:\.[^\s<>()[\]\\,;:@"]+)*@[^\s<>()[\]\\,;:@"]+\.[^\s<>()[\]\\,;:@"]+$/;
const HANDLE_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ORG_ID_PATTERN = /^o[a-z2-7]{26}$/;
const RESERVED_HANDLES = new Set([
  'issuer', 'orgs', 'witness', 'control', 'account', 'www', 'api', 'app', 'admin', 'mail', 'email',
  'smtp', 'mx', 'auth', 'login', 'id', 'oauth', 'openkey', 'tinycloud-internal', 'status', 'docs',
  'cdn', 'static', 'assets', 'pages', 'billing', 'pay', 'support', 'help', 'security', 'abuse',
  'postmaster', 'hostmaster', 'webmaster', 'root', 'ns', 'ns1', 'ns2', 'dns', 'test', 'staging', 'dev', 'preview',
]);

export interface OrgKeyPickerItem {
  keyId: string;
  orgId: string;
  address: string;
  label: string | null;
  orgName: string;
  handle: string | null;
  tier: string;
  role: 'OWNER' | 'ADMIN';
  usage: 'org-controller';
  badge: { kind: 'org'; text: string };
}

export interface OrgKeyGrantItem {
  id: string;
  keyId: string;
  role: 'OWNER' | 'ADMIN';
  status: 'active' | 'pending';
  userId: string | null;
  email: string | null;
  invitedEmail: string | null;
  invitedAt: string;
  acceptedAt: string | null;
}

export interface OrgInviteChallengeResponse {
  nonce: string;
  challenge: string;
  expiresAt: string;
  allowCredentials: Array<{ id: string; type: 'public-key' }>;
  acceptChallenge: {
    nonce: string;
    challenge: string;
    expiresAt: string;
  };
  invite: {
    id: string;
    grantId: string;
    keyId: string;
    orgId: string;
    orgName: string;
    handle: string | null;
    role: 'ADMIN';
    invitedEmail: string;
    expiresAt: string;
  };
  terms?: { version: string; url: string } | null;
}

export interface OrgInviteAcceptResponse {
  grant: {
    id: string;
    keyId: string;
    role: 'OWNER' | 'ADMIN';
    granteeUserId: string | null;
    invitedEmail: string | null;
    invitedAt: string;
    acceptedAt: string | null;
  };
  key: {
    keyId: string;
    orgId: string;
    orgName: string;
    handle: string | null;
  };
}

export interface IssuerAuthorizationConsent {
  kind: 'issuer_authorization';
  action: 'authorize' | 'retire' | 'revoke';
  headline: 'AUTHORISE' | 'RETIRE' | 'REVOKE';
  summary: string;
  org: { orgId: string; slug: string; orgName: string };
  controller: string;
  issuerDid: string;
  kid: string;
  verifiedOrigin: string;
  seq: number;
  validity: { notBefore: string } | { retiredAt: string } | { notAfter: string };
  ownerConfirmationRequired?: boolean;
}

export interface OrgSpaceCapabilitySummary {
  resource: string;
  abilities: string[];
  description: string;
}

export interface OrgSpaceSiweConsent {
  kind: 'org_space_siwe';
  action: 'host_space' | 'delegate_admin' | 'delegate_renewal' | 'revoke_delegation' | 'org_space_access';
  headline: string;
  summary: string;
  org: { orgId: string; slug: string | null; orgName: string };
  space: string;
  domain: string;
  uri: string;
  verifiedOrigin: string;
  issuedAt: string;
  expiresAt: string;
  capabilities: OrgSpaceCapabilitySummary[];
}

export type OrgKeyConsent = IssuerAuthorizationConsent | OrgSpaceSiweConsent;

export interface OrgSignChallengeResponse {
  nonce: string;
  challenge: string;
  expiresAt: string;
  allowCredentials: Array<{ id: string; type: 'public-key' }>;
  messageKind: 'issuer_authorization' | 'org_space_siwe';
  action: string;
  summary: string;
  consent: OrgKeyConsent;
  consentDigest: string;
}

export interface OrgSignResponse {
  signature: string;
  address: string;
  messageKind: 'issuer_authorization' | 'org_space_siwe';
  action: string;
}

export type StoredOrgInviteToken = {
  token: string;
  capturedAt: number;
  expiresAt: number;
};

export type PlainConsentView = {
  badge: string;
  title: string;
  summary: string;
  notice: string | null;
  details: Array<{ label: string; value: string }>;
  permissions: Array<{ target: string; summary: string }>;
};

export type StorageLike = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

export function parseOrgInviteFragment(
  hash: string,
): { ok: true; token: string } | { ok: false; reason: 'missing' | 'invalid' } {
  if (!hash || hash === '#') return { ok: false, reason: 'missing' };
  const raw = hash.startsWith('#') ? hash.slice(1) : hash;
  if (!raw || raw.includes('?')) return { ok: false, reason: 'invalid' };
  const params = new URLSearchParams(raw);
  const entries = [...params.entries()];
  if (entries.length !== 1 || entries[0]?.[0] !== 'token') {
    return { ok: false, reason: entries.length === 0 ? 'missing' : 'invalid' };
  }
  const token = entries[0][1];
  if (!INVITE_TOKEN_PATTERN.test(token)) return { ok: false, reason: 'invalid' };
  if (new TextEncoder().encode(token).length > INVITE_MAX_BYTES) return { ok: false, reason: 'invalid' };
  return { ok: true, token };
}

export function storeOrgInviteToken(
  storage: StorageLike | null | undefined,
  token: string,
  now = Date.now(),
): boolean {
  if (!storage || !INVITE_TOKEN_PATTERN.test(token)) return false;
  try {
    const payload: StoredOrgInviteToken = {
      token,
      capturedAt: now,
      expiresAt: now + ORG_INVITE_STORAGE_TTL_MS,
    };
    storage.setItem(ORG_INVITE_STORAGE_KEY, JSON.stringify(payload));
    return true;
  } catch {
    return false;
  }
}

export function readStoredOrgInviteToken(
  storage: StorageLike | null | undefined,
  now = Date.now(),
): { state: 'ready'; token: string } | { state: 'missing' | 'expired' | 'unavailable' } {
  if (!storage) return { state: 'unavailable' };
  let raw: string | null;
  try {
    raw = storage.getItem(ORG_INVITE_STORAGE_KEY);
  } catch {
    return { state: 'unavailable' };
  }
  if (!raw) return { state: 'missing' };
  try {
    const parsed = JSON.parse(raw) as Partial<StoredOrgInviteToken>;
    if (typeof parsed.token !== 'string' || !INVITE_TOKEN_PATTERN.test(parsed.token)) {
      clearStoredOrgInviteToken(storage);
      return { state: 'missing' };
    }
    if (typeof parsed.expiresAt !== 'number' || !Number.isFinite(parsed.expiresAt) || now >= parsed.expiresAt) {
      clearStoredOrgInviteToken(storage);
      return { state: 'expired' };
    }
    return { state: 'ready', token: parsed.token };
  } catch {
    clearStoredOrgInviteToken(storage);
    return { state: 'missing' };
  }
}

export function clearStoredOrgInviteToken(storage: StorageLike | null | undefined): void {
  if (!storage) return;
  try {
    storage.removeItem(ORG_INVITE_STORAGE_KEY);
  } catch {
    // Best-effort cleanup; expired records are discarded on next read.
  }
}

export function normalizeAdminInviteEmail(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 254 || CONTROL_OR_BIDI.test(trimmed) || !EMAIL_PATTERN.test(trimmed)) {
    return null;
  }
  const atIndex = trimmed.indexOf('@');
  const local = trimmed.slice(0, atIndex);
  const domain = trimmed.slice(atIndex + 1);
  if (local.length === 0 || local.length > 64 || domain.length > 253) return null;
  if (domain.split('.').some((label) => label.length === 0)) return null;
  return trimmed.toLowerCase();
}

export function isValidOrgHandle(value: string | null | undefined): value is string {
  return typeof value === 'string'
    && value.length >= 2
    && value.length <= 63
    && HANDLE_PATTERN.test(value)
    && !value.includes('--')
    && !RESERVED_HANDLES.has(value)
    && !ORG_ID_PATTERN.test(value);
}

/**
 * Clamps selectable signing origins to the exact origins permitted on the server
 * (https://credentials.org, plus https://<handle>.credentials.org when paid).
 */
export function allowedSigningOriginsForOrgKey(orgKey: { tier?: string | null; handle?: string | null }): string[] {
  const origins = [ORG_KEY_ORIGIN];
  if (orgKey.tier === 'paid' && isValidOrgHandle(orgKey.handle)) {
    origins.push(`https://${orgKey.handle}.credentials.org`);
  }
  return origins;
}

export function formatOrgDate(iso: string | null | undefined): string {
  if (!iso) return 'Unknown';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function issuerActionTitle(action: IssuerAuthorizationConsent['action']): string {
  if (action === 'authorize') return 'Authorize organization issuer';
  if (action === 'retire') return 'Retire organization issuer';
  return 'Revoke organization issuer';
}

function spaceActionTitle(action: OrgSpaceSiweConsent['action']): string {
  if (action === 'host_space') return 'Approve org space hosting';
  if (action === 'delegate_admin') return 'Approve org admin key';
  if (action === 'delegate_renewal') return 'Approve renewal key';
  if (action === 'revoke_delegation') return 'Revoke delegation';
  return 'Approve org space access';
}

/** Formats verified server consent fields in plain words with zero raw JSON. */
export function buildPlainConsentView(consent: OrgKeyConsent): PlainConsentView {
  if (consent.kind === 'issuer_authorization') {
    const details: Array<{ label: string; value: string }> = [
      { label: 'Organization', value: consent.org.orgName || consent.org.orgId },
    ];
    if (consent.org.slug) details.push({ label: 'Handle', value: consent.org.slug });
    details.push(
      { label: 'Requested by', value: consent.verifiedOrigin },
      { label: 'Issuer DID', value: consent.issuerDid },
      { label: 'Key identifier', value: consent.kid },
      { label: 'Sequence', value: String(consent.seq) },
    );
    if ('notBefore' in consent.validity) {
      details.push({ label: 'Effective from', value: formatOrgDate(consent.validity.notBefore) });
    } else if ('retiredAt' in consent.validity) {
      details.push({ label: 'Retired at', value: formatOrgDate(consent.validity.retiredAt) });
    } else if ('notAfter' in consent.validity) {
      details.push({ label: 'Revoked after', value: formatOrgDate(consent.validity.notAfter) });
    }

    return {
      badge: 'Issuer authority',
      title: issuerActionTitle(consent.action),
      summary: consent.summary,
      notice: consent.ownerConfirmationRequired
        ? 'Check these details carefully before signing with your passkey.'
        : null,
      details,
      permissions: [],
    };
  }

  const details: Array<{ label: string; value: string }> = [
    { label: 'Organization', value: consent.org.orgName || consent.org.orgId },
  ];
  if (consent.org.slug) details.push({ label: 'Handle', value: consent.org.slug });
  details.push(
    { label: 'Requested by', value: consent.verifiedOrigin },
    { label: 'Space', value: consent.space },
    { label: 'Issued', value: formatOrgDate(consent.issuedAt) },
    { label: 'Expires', value: formatOrgDate(consent.expiresAt) },
  );

  return {
    badge: 'Organization space',
    title: spaceActionTitle(consent.action),
    summary: consent.summary,
    notice: null,
    details,
    permissions: consent.capabilities.map((cap) => ({
      target: cap.resource,
      summary: cap.description,
    })),
  };
}

const ERROR_MESSAGES: Record<string, string> = {
  invalid_email: 'Enter a valid email address.',
  owner_required: 'Only an active organization owner can perform this action.',
  already_has_grant: 'This email already belongs to an active member of this organization key.',
  invite_delivery_failed: 'OpenKey could not send the invite email right now. Please try again.',
  grant_not_found: 'This admin grant could not be found.',
  owner_grant_protected: 'Owner access cannot be removed through admin revocation.',
  invite_invalid: 'This admin invite link is not valid.',
  invite_consumed: 'This admin invite has already been accepted.',
  invite_revoked: 'This admin invite was cancelled by an organization owner.',
  invite_expired: 'This admin invite link has expired. Ask an organization owner for a new invite.',
  email_not_verified: 'Verify your account email address before accepting an organization admin invite.',
  invite_email_mismatch: 'This invite belongs to a different email address than your current session.',
  passkey_required: 'Confirm with a registered passkey to continue.',
  passkey_invalid: 'Your passkey confirmation could not be verified. Please try again.',
  assertion_consumed: 'That passkey confirmation was already used. Please tap again to issue a fresh check.',
  challenge_invalid: 'This confirmation prompt no longer matches your request. Start the review again.',
  challenge_consumed: 'This confirmation was already used. Start a fresh review to sign again.',
  challenge_expired: 'This confirmation prompt expired after 5 minutes. Start a fresh review to continue.',
  origin_not_allowed: 'That requesting site is not permitted for this organization key.',
  origin_mismatch: 'The selected requesting site changed during confirmation. Review the request again.',
  no_active_grant: 'Your access to this organization key is no longer active.',
  consent_mismatch: 'The signed request summary changed. Review the request again before signing.',
  unsupported_message_kind: 'This statement format is not supported for organization keys.',
  binding_bytes_refused: 'Organization keys cannot sign account binding payloads.',
  credentials_capability_refused: 'This permission type is not valid for organization keys.',
  siwe_lifetime_exceeded: 'The requested permission duration exceeds the allowed limit.',
  terms_version_mismatch: 'The Terms were updated. Review the latest terms and try again.',
};

export function orgKeyErrorMessage(error: unknown, fallback: string): string {
  const code = typeof error === 'object' && error !== null && 'code' in error
    ? (error as { code?: unknown }).code
    : undefined;
  if (typeof code === 'string' && Object.hasOwn(ERROR_MESSAGES, code)) {
    return ERROR_MESSAGES[code];
  }
  if (error instanceof Error && error.message.trim().length > 0 && !error.message.startsWith('HTTP ')) {
    return error.message;
  }
  return fallback;
}
