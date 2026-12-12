// TC-1441: typed calls for key export, its cancel and freeze actions, and the authenticator app (TOTP) factor.
//
// Every call is a cookie session from this OpenKey tab: never an Authorization header (the API refuses one on these
// routes), so a token held for an embedded frame is never sent here.
import type { ApprovalPasskeyAssertion, ApprovalPasskeyOffer } from './approval-passkey';

const API_URL = import.meta.env.VITE_API_URL || '';

export type ExportStatus = 'NOTIFYING' | 'PENDING_TIMELOCK' | 'READY_TO_CLAIM' | 'COMPLETED' | 'CANCELLED' | 'EXPIRED';

/** The account's one active export, as `GET /api/account/exports/active` and the bootstrap report it. */
export interface ActiveExport {
  id: string;
  keyId: string;
  keyLabel: string | null;
  keyAddress: string;
  status: ExportStatus;
  requestedAt: string;
  /** When the export can be claimed (the later of the timelock and 24 hours after the first alert). */
  unlockAt: string;
  claimExpiresAt: string;
  /** The server's clock when this was read, so countdowns do not trust a skewed device clock. */
  serverNow: string;
}

export type ExportBlocker =
  | 'email_undeliverable_for_export' | 'email_bounced' | 'factor_maturing' | 'second_factor_required' | 'export_already_active'
  | (string & {});

export interface ExportEligibility {
  eligible: boolean;
  /** `['passkey', 'email_otp|totp']` when the account has a passkey that counts; else `['email_otp', 'totp']`. */
  requiredFactors: string[];
  hasMaturePasskey: boolean;
  hasDeliverableEmail: boolean;
  hasMatureTotp: boolean;
  nextEligibleAt: string | null;
  blockers: ExportBlocker[];
}

export interface ActiveExportStatus {
  activeExport: ActiveExport | null;
  eligibility: ExportEligibility | null;
}

export interface ExportHistoryEntry {
  id: string;
  status: ExportStatus;
  requestedAt: string;
  claimedAt: string | null;
  cancelledAt: string | null;
  cancelledReason: string | null;
  expiredAt: string | null;
}

export interface KeyExportStatus {
  exportable: boolean;
  lastExportedAt: string | null;
  exportCount: number;
  activeExport: ActiveExport | null;
  /** Another key of this account has the active export. */
  otherActiveExport: boolean;
  /** For this key's active export: whether its claim needs a passkey (as its request did). Null with no export. */
  claimRequiresPasskey: boolean | null;
  eligibility: ExportEligibility | null;
  history: ExportHistoryEntry[];
}

export interface CodeSent {
  status: 'sent' | 'pending';
  expiresInSeconds: number;
}

/** The second factor sent with the passkey (or, with no passkey, both codes). */
export interface ExportProof {
  passkeyAssertion?: ApprovalPasskeyAssertion;
  emailOtp?: string;
  totpCode?: string;
}

export interface StartedExport {
  export: { id: string; status: 'PENDING_TIMELOCK'; requestedAt: string; unlockAt: string; claimExpiresAt: string };
}

export interface ExportEnvelope {
  suite: 'HPKE-Base-P256-SHA256-AES256GCM';
  /** base64url of the sender's 65-byte encapsulated P-256 key. */
  enc: string;
  /** base64url of the AES-256-GCM ciphertext with its tag. */
  ciphertext: string;
  info: string;
  aad: string;
}

export interface ClaimedExport {
  export: { id: string; status: 'COMPLETED'; claimedAt: string };
  envelope: ExportEnvelope;
  quote?: { quote: string; eventLog: string; reportDataSha256: string };
}

export type CancelAction = 'cancel' | 'cancel_and_sign_out_others' | 'cancel_and_lock_account';

export interface CancelResult {
  cancelled: boolean;
  locked: boolean;
  exportId: string | null;
}

export interface TotpStatus {
  enrolled: boolean;
  pending: boolean;
  verifiedAt: string | null;
}

export interface TotpEnrolment {
  status: 'started';
  /** Base32 seed, for typing into the app by hand. */
  secret: string;
  otpauthUri: string;
}

/** A refusal from an export or TOTP route, with its machine code. */
export class KeyExportError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string | null,
    readonly eligibleAt: string | null = null,
  ) {
    super(message);
    this.name = 'KeyExportError';
  }
}

export const exportErrorCode = (error: unknown): string | null => (error instanceof KeyExportError ? error.code : null);

type Fetch = typeof fetch;
let fetcher: Fetch = (...args) => fetch(...args);

/** Tests replace the network. */
export function setKeyExportFetchForTests(replacement: Fetch | null): void {
  fetcher = replacement ?? ((...args) => fetch(...args));
}

async function call<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetcher(`${API_URL}${path}`, {
      method,
      credentials: 'include',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      headers: method === 'POST' ? { 'Content-Type': 'application/json' } : undefined,
      body: method === 'POST' ? JSON.stringify(body ?? {}) : undefined,
    });
  } catch {
    throw new KeyExportError("Couldn't reach OpenKey. Check your connection and try again.", 0, 'network');
  }
  const json = await response.json().catch(() => null) as Record<string, unknown> | null;
  if (!response.ok) {
    const message = typeof json?.error === 'string' ? json.error : `Request failed (${response.status}).`;
    throw new KeyExportError(
      message, response.status, typeof json?.code === 'string' ? json.code : null,
      typeof json?.eligibleAt === 'string' ? json.eligibleAt : null,
    );
  }
  return json as T;
}

const keyPath = (keyId: string) => `/api/keys/${encodeURIComponent(keyId)}/export`;
const claimPath = (keyId: string, exportId: string) => `${keyPath(keyId)}/${encodeURIComponent(exportId)}/claim`;

export const keyExportApi = {
  /** The account's active export and whether it may start one. A way out: answers while the Terms are owed. */
  active: () => call<ActiveExportStatus>('GET', '/api/account/exports/active'),

  status: (keyId: string) => call<KeyExportStatus>('GET', `${keyPath(keyId)}/status`),

  requestPasskeyOptions: (keyId: string) => call<ApprovalPasskeyOffer>('POST', `${keyPath(keyId)}/request/passkey-options`),

  requestEmailCode: (keyId: string) => call<CodeSent>('POST', `${keyPath(keyId)}/request/email-otp`),

  request: (keyId: string, confirmation: string, proof: ExportProof) =>
    call<StartedExport>('POST', `${keyPath(keyId)}/request`, { confirmation, ...proof }),

  /** `ephemeralPublicKey`: the canonical base64url 65-byte P-256 key; the passkey challenge is bound to its hash. */
  claimPasskeyOptions: (keyId: string, exportId: string, ephemeralPublicKey: string) =>
    call<ApprovalPasskeyOffer>('POST', `${claimPath(keyId, exportId)}/passkey-options`, { ephemeralPublicKey }),

  claimEmailCode: (keyId: string, exportId: string) => call<CodeSent>('POST', `${claimPath(keyId, exportId)}/email-otp`),

  claim: (keyId: string, exportId: string, ephemeralPublicKey: string, proof: ExportProof) =>
    call<ClaimedExport>('POST', claimPath(keyId, exportId), { ephemeralPublicKey, ...proof }),

  /** No second factor: stopping an export only ever needs the session. */
  cancel: (exportId: string, action: CancelAction = 'cancel') =>
    call<CancelResult>('POST', `/api/keys/exports/${encodeURIComponent(exportId)}/cancel`, { action }),
};

export const totpApi = {
  status: () => call<TotpStatus>('GET', '/api/account/totp'),
  /** Needs a fresh step-up on this session (passkey, or a `totp_register` email code without one). */
  begin: () => call<TotpEnrolment>('POST', '/api/account/totp/begin'),
  confirm: (code: string) => call<{ status: 'enrolled' }>('POST', '/api/account/totp/confirm', { code }),
  /** Needs a fresh step-up; without a passkey, the current code too. */
  remove: (code?: string) => call<{ removed: boolean }>('POST', '/api/account/totp/remove', code ? { code } : {}),
};

/** Fired on `window` when this tab starts, cancels or claims an export, so the banner reads the state again. */
export const KEY_EXPORT_CHANGED_EVENT = 'openkey:key-export-changed';

export function notifyKeyExportChanged(): void {
  if (typeof window !== 'undefined') window.dispatchEvent(new Event(KEY_EXPORT_CHANGED_EVENT));
}

/** The phrase the custody warning asks for: `EXPORT` and the address's last six hex digits, as the API checks it. */
export function exportConfirmationPhrase(address: string): string {
  return `EXPORT ${address.slice(-6).toUpperCase()}`;
}

export function confirmationMatches(typed: string, address: string): boolean {
  return typed.trim().toUpperCase() === exportConfirmationPhrase(address);
}

/** True when the account must use its passkey (plus a code); false for the email code + authenticator app pair. */
export function needsPasskey(eligibility: Pick<ExportEligibility, 'requiredFactors'> | null): boolean {
  return eligibility?.requiredFactors.includes('passkey') ?? false;
}

/** Milliseconds left until `target`, measured on the server's clock (`serverNow`) captured at `readAt` locally. */
export function msUntil(target: string, serverNow: string, readAt: number, now = Date.now()): number {
  const skew = Date.parse(serverNow) - readAt;
  return Math.max(0, Date.parse(target) - (now + skew));
}

export function formatCountdown(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${hours}:${pad(minutes)}:${pad(seconds)}`;
}

export function shortAddress(address: string): string {
  return address.length > 12 ? `${address.slice(0, 6)}…${address.slice(-4)}` : address;
}

/** Plain words for an eligibility blocker; null for one the page handles by itself. */
export function blockerCopy(blocker: ExportBlocker): string | null {
  switch (blocker) {
    case 'email_undeliverable_for_export':
      return "Export alerts can't reach your email address. Update it or turn email forwarding back on first.";
    case 'email_bounced':
      return 'Recent alerts to your email bounced. You will confirm with an email code to prove it arrives.';
    case 'factor_maturing':
      return 'A newly added passkey or authenticator app can confirm an export 24 hours after it was added.';
    case 'second_factor_required':
      return 'Add a passkey or an authenticator app first: an export always needs two different ways to confirm.';
    case 'export_already_active':
      return 'An export is already in progress on this account.';
    default:
      return null;
  }
}
