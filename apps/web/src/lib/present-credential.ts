// The presentCredential widget's rules and words: which site is asking, which screen to show, which saved email to
// share, and what each screen says. The widget pages render these; nothing here touches the network.
import { keccak_256 } from '@noble/hashes/sha3.js';
import type { EthereumKey } from './api';

export const PRESENT_CREDENTIAL_PROTOCOL_VERSION = 1;

/** The frame keeps this one height in every state, and its content scrolls inside it. */
export const PRESENT_CREDENTIAL_FRAME_HEIGHT = 560;

/** Where an account without a registered credentials space finishes its TinyCloud setup. */
export const TINYCLOUD_ONE_SETUP_URL = 'https://tinycloud.one/?finish-setup=registry';

export const PRESENT_CREDENTIAL_PROFILE = 'tinycloud.email-held/v1';
export const PRESENT_CREDENTIAL_VCT = 'opencredentials.email/v1';

const OWNER_HINT = /^[A-Za-z0-9_-]{43}$/;
const DOMAIN = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const KEY_ID = /^[A-Za-z0-9_:.-]{1,128}$/;
const AUDIENCE = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::([1-9][0-9]{0,4}))?$/;
const EMAIL = /^[^\s@]{1,64}@([^\s@]{1,253})$/;
const MAX_EMAIL = 254;
const MAX_DISPLAY_NAME = 64;
const MAX_DOMAINS = 50;
const MAX_ISSUERS = 8;

export type AcceptedIssuer = { issuerDid: string; kid?: string };

export type PresentRequirement =
  | {
      kind: 'emailDomain';
      profile: typeof PRESENT_CREDENTIAL_PROFILE;
      vct: typeof PRESENT_CREDENTIAL_VCT;
      domains: string[];
      discloseClaims: ['emailDomain'];
      acceptedIssuers: AcceptedIssuer[];
    }
  | {
      kind: 'exactEmail';
      profile: typeof PRESENT_CREDENTIAL_PROFILE;
      vct: typeof PRESENT_CREDENTIAL_VCT;
      discloseClaims: ['email'];
      acceptedIssuers: AcceptedIssuer[];
    };

/** The request as the widget holds it, after its own checks. */
export interface PresentRequest {
  requirement: PresentRequirement | null;
  ownerHint?: string;
  emailHint?: string;
  allowAcquire: boolean;
  keyId?: string;
  displayName?: string;
}

export type HeldChallenge = { kind: 'held'; nonce: string; challengeId?: string; expiresAt?: string };
export type OwnerChallenge = { kind: 'owner'; challengeId: string; nonce: string; issuedAt: string; expiresAt: string };
export type PresentChallenge = HeldChallenge | OwnerChallenge;

/** One saved email the account holds for this requirement, as `/prepare` lists it. */
export interface SavedEmail {
  recordId: string;
  email: string;
  issuedAt: string;
  expiresAt: string;
}

export type SavePlan = 'registered' | 'auto-register' | 'present-once';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function onlyKeys(value: Record<string, unknown>, allowed: readonly string[]): boolean {
  return Object.keys(value).every((key) => allowed.includes(key));
}

/**
 * The site's host, read from the origin the browser reported for its message: an https origin only, as a bare
 * lowercase authority without the default port. Null for anything else.
 */
export function verifiedHost(origin: string | null | undefined): string | null {
  if (!origin) return null;
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' || url.origin !== origin) return null;
  const host = url.host;
  const match = AUDIENCE.exec(host);
  if (!match || (match[1] !== undefined && (Number(match[1]) > 65535 || match[1] === '443'))) return null;
  return host;
}

/** A message counts only from the window that opened the widget, on the origin it was opened for. */
export function fromCounterparty(
  event: Pick<MessageEvent, 'origin' | 'source'>,
  origin: string | null,
  counterparty: Window | null,
): boolean {
  return origin !== null && counterparty !== null && event.origin === origin && event.source === counterparty;
}

function checkedIssuers(value: unknown): AcceptedIssuer[] | null {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_ISSUERS) return null;
  const issuers: AcceptedIssuer[] = [];
  for (const entry of value) {
    if (!isRecord(entry) || !onlyKeys(entry, ['issuerDid', 'kid']) || typeof entry.issuerDid !== 'string') return null;
    if (entry.kid !== undefined && typeof entry.kid !== 'string') return null;
    issuers.push(entry.kid === undefined ? { issuerDid: entry.issuerDid } : { issuerDid: entry.issuerDid, kid: entry.kid });
  }
  return issuers;
}

function checkedRequirement(value: unknown): PresentRequirement | null {
  if (!isRecord(value) || value.profile !== PRESENT_CREDENTIAL_PROFILE || value.vct !== PRESENT_CREDENTIAL_VCT) return null;
  const claims = value.discloseClaims;
  const acceptedIssuers = checkedIssuers(value.acceptedIssuers);
  if (!acceptedIssuers) return null;
  if (value.kind === 'emailDomain') {
    if (!onlyKeys(value, ['kind', 'profile', 'vct', 'domains', 'discloseClaims', 'acceptedIssuers'])) return null;
    const domains = value.domains;
    if (!Array.isArray(domains) || domains.length === 0 || domains.length > MAX_DOMAINS) return null;
    if (!domains.every((domain) => typeof domain === 'string' && DOMAIN.test(domain))) return null;
    if (!Array.isArray(claims) || claims.length !== 1 || claims[0] !== 'emailDomain') return null;
    return {
      kind: 'emailDomain', profile: PRESENT_CREDENTIAL_PROFILE, vct: PRESENT_CREDENTIAL_VCT,
      domains: [...new Set(domains as string[])], discloseClaims: ['emailDomain'], acceptedIssuers,
    };
  }
  if (value.kind === 'exactEmail') {
    if (!onlyKeys(value, ['kind', 'profile', 'vct', 'discloseClaims', 'acceptedIssuers'])) return null;
    if (!Array.isArray(claims) || claims.length !== 1 || claims[0] !== 'email') return null;
    return {
      kind: 'exactEmail', profile: PRESENT_CREDENTIAL_PROFILE, vct: PRESENT_CREDENTIAL_VCT,
      discloseClaims: ['email'], acceptedIssuers,
    };
  }
  return null;
}

/** Checks the request the SDK forwarded. Null when it is not one the widget can show. */
export function checkedPresentRequest(value: unknown): PresentRequest | null {
  if (!isRecord(value) || value.protocolVersion !== PRESENT_CREDENTIAL_PROTOCOL_VERSION) return null;
  if (!onlyKeys(value, [
    'protocolVersion', 'requirements', 'ownerHint', 'emailHint', 'allowAcquire', 'keyId', 'displayName', 'challengeExpiresAt',
  ])) return null;
  if (!Array.isArray(value.requirements) || value.requirements.length > 1) return null;
  const requirement = value.requirements.length === 1 ? checkedRequirement(value.requirements[0]) : null;
  if (value.requirements.length === 1 && !requirement) return null;
  const { ownerHint, emailHint, allowAcquire, keyId, displayName } = value;
  if (ownerHint !== undefined && (typeof ownerHint !== 'string' || !OWNER_HINT.test(ownerHint))) return null;
  if (!requirement && ownerHint === undefined) return null;
  if (emailHint !== undefined && (typeof emailHint !== 'string' || emailHint.length > MAX_EMAIL)) return null;
  if (allowAcquire !== undefined && typeof allowAcquire !== 'boolean') return null;
  if (keyId !== undefined && (typeof keyId !== 'string' || !KEY_ID.test(keyId))) return null;
  if (displayName !== undefined && typeof displayName !== 'string') return null;
  const label = typeof displayName === 'string'
    ? displayName.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '').trim().slice(0, MAX_DISPLAY_NAME)
    : '';
  const hint = typeof emailHint === 'string' ? emailHint.trim().toLowerCase() : '';
  return {
    requirement,
    ...(ownerHint !== undefined ? { ownerHint: ownerHint as string } : {}),
    ...(hint !== '' ? { emailHint: hint } : {}),
    allowAcquire: allowAcquire !== false,
    ...(keyId !== undefined ? { keyId: keyId as string } : {}),
    ...(label !== '' ? { displayName: label } : {}),
  };
}

/** EIP-55 form of an Ethereum address. */
export function checksumAddress(address: string): string {
  const lower = address.toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(lower)) throw new Error('not an address');
  const hash = keccak_256(new TextEncoder().encode(lower));
  let out = '0x';
  for (let i = 0; i < 40; i += 1) {
    const nibble = (hash[i >> 1]! >> (i % 2 === 0 ? 4 : 0)) & 0x0f;
    out += nibble >= 8 ? lower[i]!.toUpperCase() : lower[i]!;
  }
  return out;
}

export function accountDidOf(address: string): string {
  return `did:pkh:eip155:1:${checksumAddress(address)}`;
}

function base64url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** base64url(SHA-256("tinycloud.site/owner-hint/v1" || 0x00 || host || 0x00 || ownerDid)) */
export async function ownerHintFor(host: string, ownerDid: string): Promise<string> {
  const encoder = new TextEncoder();
  const parts = [encoder.encode('tinycloud.site/owner-hint/v1'), new Uint8Array([0]), encoder.encode(host), new Uint8Array([0]), encoder.encode(ownerDid)];
  const input = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    input.set(part, offset);
    offset += part.length;
  }
  return base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', input)));
}

/** Whether the site's owner hint names this account. Compared here, in OpenKey, before anything is read. */
export async function ownsSite(host: string, address: string, ownerHint: string | undefined): Promise<boolean> {
  if (!ownerHint) return false;
  return (await ownerHintFor(host, accountDidOf(address))) === ownerHint;
}

/**
 * The key that answers: the request's key when the account holds it (an unknown key is passed over without a word),
 * else the account's primary key. The same choice the API makes.
 */
export function answeringKey(keys: readonly EthereumKey[], keyId: string | undefined): EthereumKey | null {
  const live = keys.filter((key) => !key.archivedAt);
  const named = keyId ? live.find((key) => key.id === keyId) : undefined;
  return named ?? live.find((key) => key.isPrimary && key.keyType === 'MANAGED') ?? null;
}

/** `0xAB…12`: the start and end of an address, as the external-wallet button names it. */
export function shortAddress(address: string): string {
  const checksummed = /^0x[0-9a-fA-F]{40}$/.test(address) ? checksumAddress(address) : address;
  return `${checksummed.slice(0, 4)}…${checksummed.slice(-2)}`;
}

export function emailDomainOf(email: string): string | null {
  const match = EMAIL.exec(email.trim().toLowerCase());
  return match && DOMAIN.test(match[1]!) ? match[1]! : null;
}

export type EmailCheck = { ok: true; email: string } | { ok: false; message: string };

/** Checked before any code is sent: an email address, and for a domain rule one at a domain the site accepts. */
export function checkEmail(raw: string, requirement: PresentRequirement): EmailCheck {
  const email = raw.trim().toLowerCase();
  const domain = emailDomainOf(email);
  if (!domain || email.length > MAX_EMAIL) return { ok: false, message: presentCredentialCopy.emailInvalid };
  if (requirement.kind === 'emailDomain' && !requirement.domains.includes(domain)) {
    return { ok: false, message: domainNotAccepted(requirement.domains) };
  }
  return { ok: true, email };
}

function domainNotAccepted(domains: readonly string[]): string {
  if (domains.length === 1) return `Use an email address at @${domains[0]}.`;
  if (domains.length <= 3) return `Use an email address at ${domains.map((d) => `@${d}`).join(', ')}.`;
  return "This site doesn't accept that email domain.";
}

/** A pasted or typed code without spaces or hyphens. */
export function cleanCode(raw: string): string {
  return raw.replace(/[\s-]/g, '');
}

export function codeComplete(code: string): boolean {
  return /^[0-9]{8}$/.test(code);
}

const freshestFirst = (a: SavedEmail, b: SavedEmail) => Date.parse(b.issuedAt) - Date.parse(a.issuedAt);

/** What the modal shows once it knows what the account holds. */
export type HeldScreen =
  | { screen: 'confirm'; choices: SavedEmail[]; chosen: SavedEmail }
  | { screen: 'verify'; email: string }
  | { screen: 'none' };

/**
 * Picks the screen for a returning or first-time visitor.
 * - A domain rule shares only the domain, so there is nothing to pick: the freshest saved email, or the hinted one
 *   when it is saved.
 * - An exact-email rule lists the saved emails (the hinted one first chosen). A hinted email that is not saved goes
 *   straight to the verify screen, filled in; no code is sent until the user asks.
 * - Nothing saved: the verify screen, or a plain "nothing to share" when the site asked for saved emails only.
 */
export function heldScreen(request: PresentRequest, matches: readonly SavedEmail[]): HeldScreen {
  const requirement = request.requirement!;
  const hint = request.emailHint;
  const usable = requirement.kind === 'emailDomain'
    ? matches.filter((match) => {
        const domain = emailDomainOf(match.email);
        return domain !== null && requirement.domains.includes(domain);
      })
    : [...matches];
  const sorted = usable.sort(freshestFirst);
  const hinted = hint ? sorted.find((match) => match.email.toLowerCase() === hint) : undefined;
  if (sorted.length === 0) {
    return request.allowAcquire ? { screen: 'verify', email: hint ?? '' } : { screen: 'none' };
  }
  if (requirement.kind === 'emailDomain') {
    const chosen = hinted ?? sorted[0]!;
    return { screen: 'confirm', choices: [chosen], chosen };
  }
  if (hint && !hinted && request.allowAcquire) return { screen: 'verify', email: hint };
  return { screen: 'confirm', choices: sorted, chosen: hinted ?? sorted[0]! };
}

/** What the site receives, as the Sharing row says it. */
export function sharingLabel(requirement: PresentRequirement, email: string): string {
  if (requirement.kind === 'exactEmail') return email;
  const domain = emailDomainOf(email);
  return domain ? `@${domain}` : 'your email domain';
}

export function savesToTinyCloud(plan: SavePlan): boolean {
  return plan !== 'present-once';
}

/** The one consent line of the first-time screen. */
export function consentLine(options: { requirement: PresentRequirement; email: string; host: string; plan: SavePlan }): string {
  const { requirement, host, plan } = options;
  const email = options.email.trim().toLowerCase();
  const valid = emailDomainOf(email) !== null;
  const shown = valid ? email : 'your email';
  let shared: string;
  if (requirement.kind === 'exactEmail') {
    shared = valid ? email : 'it';
  } else if (valid) {
    shared = `only @${emailDomainOf(email)}`;
  } else {
    shared = requirement.domains.length === 1 ? `only @${requirement.domains[0]}` : 'only its domain';
  }
  return savesToTinyCloud(plan)
    ? `Verify ${shown}, save it to your TinyCloud, and share ${shared} with ${host}.`
    : `Verify ${shown} and share ${shared} with ${host} for this visit (not saved to your TinyCloud).`;
}

export const presentCredentialCopy = {
  sharedWith: (host: string) => `Shared with ${host}`,
  sharing: (label: string) => `Sharing: ${label}`,
  noAccountAccess: 'No account access',
  confirm: 'Confirm',
  cancel: 'Cancel',
  close: 'Close',
  verifyDifferent: 'Verify a different email',
  chooseEmail: 'Choose the email to share',
  ownerLine: (host: string) => `You own ${host}. OpenKey signs you in as its owner.`,
  ownerButton: 'Open your own site as its owner',
  notOwner: (host: string) => `Only the owner of ${host} can open it here.`,
  externalLine: (host: string) => `This account signs with your own wallet. ${host} will ask your wallet to sign.`,
  externalButton: (host: string, address: string) => `Continue to ${host} as ${shortAddress(address)}`,
  noneFound: (host: string) => `You don't have a saved email that ${host} accepts.`,
  verifyTitle: 'Verify your email',
  emailLabel: 'Email address',
  sendCode: 'Send code',
  setupLink: 'Finish setting up your TinyCloud in TinyCloud One',
  emailInvalid: 'Enter a valid email address.',
  codeTitle: 'Enter the code',
  codeSent: (email: string) => `We sent an 8-digit code to ${email}.`,
  codeLabel: '8-digit code',
  verify: 'Verify',
  changeEmail: 'Change email',
  sendNewCode: 'Send a new code',
  newCodeSent: 'We sent a new code.',
  notSaved: 'Shared for this visit — couldn’t save to your TinyCloud right now.',
  sharingNow: 'Sharing…',
  loading: 'Loading…',
  signInPrompt: (host: string) => `Sign in to OpenKey to continue to ${host}.`,
  signIn: 'Sign in',
  noKey: 'This OpenKey account has no key to use here.',
  failed: 'OpenKey could not finish this. Try again.',
  invalidRequest: "This site's request can't be shown.",
  reopenInWindow: 'Continue in a new window to confirm.',
} as const;
