// Confirming an approval from a window that can't show a passkey prompt (some desktop app windows): with a code sent
// to the account's email, or with a passkey on a phone that scans a QR code (or opens the link). The approval screen
// asks through `requestApprovalStepUp`; the dialog mounted once in the root layout answers it.
import { writable, get, type Readable } from 'svelte/store';
import type {
  ApprovalPasskeyNeed, ApprovalStepUpDescriptor, ApprovalStepUpMethod, RequiredApprovalPasskeyNeed,
} from './approval-passkey';

export type { ApprovalStepUpMethod } from './approval-passkey';

/**
 * One open request for the dialog. `resolve`, `cancel` and `expire` settle it once; later calls do nothing. `expire`
 * closes it because the API no longer knows its challenge, so the approval screen fetches a new offer.
 */
export interface ApprovalStepUpRequest {
  key: number;
  challengeToken: string;
  stepUp: ApprovalStepUpDescriptor;
  resolve: (approvalStepUpId: string) => void;
  cancel: () => void;
  expire: () => void;
}

/** The dialog was closed without confirming. */
export class ApprovalStepUpCancelled extends Error {
  constructor() {
    super('Not confirmed');
    this.name = 'ApprovalStepUpCancelled';
  }
}

/** The API's code for a step-up asked for with a challenge it no longer keeps. */
export const STEP_UP_CHALLENGE_EXPIRED = 'step_up_challenge_expired';

/** The dialog was closed after the API said the request's challenge expired: the screen needs a new offer. */
export class ApprovalStepUpExpired extends Error {
  readonly code = STEP_UP_CHALLENGE_EXPIRED;

  constructor() {
    super('Request expired');
    this.name = 'ApprovalStepUpExpired';
  }
}

/** True when the API refused to start a step-up because the request's challenge expired. */
export function isStepUpChallengeExpired(error: unknown): boolean {
  return (error as { code?: unknown } | null)?.code === STEP_UP_CHALLENGE_EXPIRED;
}

const current = writable<ApprovalStepUpRequest | null>(null);
let nextKey = 1;

/** The request the dialog shows, or null when it is closed. */
export const approvalStepUpRequest: Readable<ApprovalStepUpRequest | null> = { subscribe: current.subscribe };

/**
 * Opens the dialog for this request. Resolves with the id of the confirmed step-up, which the approval sends as
 * `approvalStepUpId`; rejects with `ApprovalStepUpCancelled` when the dialog is closed, or `ApprovalStepUpExpired`
 * when it is closed after the request's challenge expired. A newer request replaces an open one, which is cancelled.
 */
export function requestApprovalStepUp(
  need: RequiredApprovalPasskeyNeed & { stepUp: ApprovalStepUpDescriptor },
): Promise<string> {
  get(current)?.cancel();
  return new Promise<string>((resolve, reject) => {
    let settled = false;
    const key = nextKey++;
    const finish = () => {
      if (settled) return false;
      settled = true;
      if (get(current)?.key === key) current.set(null);
      return true;
    };
    current.set({
      key,
      challengeToken: need.challengeToken,
      stepUp: need.stepUp,
      resolve: (approvalStepUpId) => { if (finish()) resolve(approvalStepUpId); },
      cancel: () => { if (finish()) reject(new ApprovalStepUpCancelled()); },
      expire: () => { if (finish()) reject(new ApprovalStepUpExpired()); },
    });
  });
}

/** What the API answers when a step-up starts. */
export type ApprovalStepUpStarted =
  | { stepUpId: string; method: 'email'; email: string | null; expiresAt: string; trustRequested: boolean }
  | { stepUpId: string; method: 'qr_passkey'; link: string; expiresAt: string; trustRequested: boolean };

export type ApprovalStepUpStatus = 'pending' | 'opened' | 'verified' | 'declined' | 'expired' | 'consumed';

/** What the phone sees when it opens the link. */
export interface ApprovalStepUpOpened {
  summary: string;
  callerLabel: string | null;
  trustRequested: boolean;
  managedSigning: boolean;
  expiresAt: string;
  options: import('@simplewebauthn/browser').PublicKeyCredentialRequestOptionsJSON;
}

/** One app this session is not asking again for, as Settings lists it. */
export interface ApprovalSessionTrustEntry {
  id: string;
  callerLabel: string;
  /** True for the session this page is signed in with. */
  current: boolean;
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string;
}

export type ApprovalStepUpView = 'chooser' | 'email' | 'qr';

/** Where the dialog opens: the chooser when both ways are offered, else straight into the one offered. */
export function initialStepUpView(methods: readonly ApprovalStepUpMethod[]): ApprovalStepUpView {
  const qr = methods.includes('qr_passkey');
  const email = methods.includes('email');
  if (qr && email) return 'chooser';
  return email ? 'email' : 'qr';
}

/** True when the dialog may offer "Don't ask again for {callerLabel} this session". */
export function sessionSkipOffered(stepUp: ApprovalStepUpDescriptor): boolean {
  return stepUp.sessionSkipEligible && !!stepUp.callerLabel;
}

/** A typed or pasted code, without spaces or hyphens, at most six digits. */
export function sanitizeApprovalCode(raw: string): string {
  return raw.replace(/[\s-]/g, '').replace(/\D/g, '').slice(0, 6);
}

const STEP_UP_ID_RE = /^[A-Za-z0-9_-]{22}$/;
const STEP_UP_SECRET_RE = /^[A-Za-z0-9_-]{43}$/;

/** The step-up id and secret in a confirmation link's fragment (`#<id>.<secret>`), or null. */
export function parseApprovalLinkFragment(hash: string | null | undefined): { id: string; secret: string } | null {
  if (!hash) return null;
  const raw = hash.startsWith('#') ? hash.slice(1) : hash;
  const dot = raw.indexOf('.');
  if (dot < 0) return null;
  const id = raw.slice(0, dot);
  const secret = raw.slice(dot + 1);
  if (!STEP_UP_ID_RE.test(id) || !STEP_UP_SECRET_RE.test(secret)) return null;
  return { id, secret };
}

/** The confirmation page's own path; its link (with the fragment) is kept across sign-in. */
export const APPROVAL_LINK_PATH = '/approve/x';
const APPROVAL_LINK_STORAGE_KEY = 'openkey:approve-link';
/** How long a kept link waits for sign-in. The API keeps a step-up for a few minutes, so this is a ceiling. */
const APPROVAL_LINK_STORAGE_TTL_MS = 15 * 60 * 1000;

type StorageLike = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

export function storeApprovalLink(
  storage: StorageLike | null | undefined, link: { id: string; secret: string }, now = Date.now(),
): boolean {
  if (!storage) return false;
  try {
    storage.setItem(APPROVAL_LINK_STORAGE_KEY, JSON.stringify({ ...link, expiresAt: now + APPROVAL_LINK_STORAGE_TTL_MS }));
    return true;
  } catch {
    return false;
  }
}

export function readStoredApprovalLink(
  storage: StorageLike | null | undefined, now = Date.now(),
): { id: string; secret: string } | null {
  if (!storage) return null;
  try {
    const raw = storage.getItem(APPROVAL_LINK_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { id?: unknown; secret?: unknown; expiresAt?: unknown };
    const link = typeof parsed.id === 'string' && typeof parsed.secret === 'string'
      ? parseApprovalLinkFragment(`${parsed.id}.${parsed.secret}`)
      : null;
    if (!link || typeof parsed.expiresAt !== 'number' || now >= parsed.expiresAt) {
      storage.removeItem(APPROVAL_LINK_STORAGE_KEY);
      return null;
    }
    return link;
  } catch {
    return null;
  }
}

export function clearStoredApprovalLink(storage: StorageLike | null | undefined): void {
  try {
    storage?.removeItem(APPROVAL_LINK_STORAGE_KEY);
  } catch {
    // Expired entries are dropped on the next read.
  }
}

/** Seconds until `expiresAt` (ISO), never below zero. */
export function secondsLeft(expiresAt: string | null | undefined, now = Date.now()): number {
  const at = expiresAt ? Date.parse(expiresAt) : NaN;
  if (!Number.isFinite(at)) return 0;
  return Math.max(0, Math.ceil((at - now) / 1000));
}

export const approvalStepUpCopy = {
  skipLabel: (callerLabel: string) => `Don't ask again for ${callerLabel} this session`,
  skipHelp: (callerLabel: string) =>
    `Only on this device for ${callerLabel}. Clears after 30 minutes of inactivity, after 8 hours, or when you sign out.`,

  chooserTitle: "Verify it's you",
  chooserSubtitle: (callerLabel: string | null) => callerLabel
    ? `This app window can't use passkeys. Confirm this request for ${callerLabel} with your phone or an email code.`
    : "This app window can't use passkeys. Confirm this request with your phone or an email code.",
  usePhone: 'Approve with your phone',
  useEmail: 'Email me a code',
  cancel: 'Cancel',

  emailTitle: 'Enter your email code',
  emailSending: 'Sending a 6-digit code...',
  emailSubtitle: (email: string | null, callerLabel: string | null) => {
    const to = email ? `to ${email}` : 'to your OpenKey email';
    return callerLabel
      ? `We sent a 6-digit code ${to} to confirm this request for ${callerLabel}.`
      : `We sent a 6-digit code ${to} to confirm this request.`;
  },
  codeLabel: '6-digit code',
  verify: 'Verify and approve',
  verifying: 'Verifying...',
  resend: 'Send a new code',
  phoneInstead: 'Approve with your phone instead',
  codeResent: 'New code sent.',
  preferenceUpdatedCode: 'Updated preference. New code sent.',
  codeInvalid: "That code didn't work or expired. Check your email or send a new code.",
  sendFailed: "Couldn't send a code right now. Try again.",
  rateLimited: 'Too many codes requested. Wait a moment and try again.',
  tooManyAttempts: (hasQr: boolean) => hasQr
    ? 'Too many wrong codes. Send a new code or approve with your phone.'
    : 'Too many wrong codes. Send a new code.',

  qrTitle: (managedSigning: boolean) => managedSigning ? 'Confirm signing with your phone' : 'Approve with your phone',
  qrSubtitle: (managedSigning: boolean, callerLabel: string | null) => {
    if (managedSigning) {
      return callerLabel
        ? `This app window can't use passkeys, and message signing requires a passkey. Scan this QR code with your phone to confirm for ${callerLabel}.`
        : "This app window can't use passkeys, and message signing requires a passkey. Scan this QR code with your phone to confirm.";
    }
    return callerLabel
      ? `Scan this QR code with your phone to confirm ${callerLabel} with your passkey.`
      : 'Scan this QR code with your phone to confirm with your passkey.';
  },
  qrAriaLabel: 'QR code to confirm with your passkey on another device',
  noPhone: 'No phone handy?',
  copyLink: 'Copy link',
  linkCopied: 'Link copied. Open it in Safari or Chrome to confirm with your passkey.',
  copyFailed: "Couldn't copy automatically. Scan the QR code with your phone.",
  emailInstead: 'Use an email code instead',
  qrExpired: 'This QR code expired.',
  newQr: 'Show a new QR code',
  declined: 'You declined this request on your phone.',
  tryAgain: 'Try again',
  reconnecting: 'Connection interrupted. Trying to reconnect...',
  connectionLost: "Couldn't check your phone confirmation. Try again.",
  startFailed: "Couldn't start this confirmation. Try again.",
  requestExpired: 'This request expired. Close this and tap Approve again.',
  close: 'Close',
} as const;

/** The live line under the QR code for the step-up's status. Null once it has ended (expired, declined, used). */
export function qrStatusText(status: ApprovalStepUpStatus, secondsRemaining: number): string | null {
  switch (status) {
    case 'pending':
      return secondsRemaining <= 60
        ? `Waiting for your phone... Expires in ${secondsRemaining}s.`
        : 'Waiting for your phone...';
    case 'opened':
      return 'Phone connected. Confirm with your passkey on your phone.';
    case 'verified':
      return 'Confirmed. Finishing up...';
    default:
      return null;
  }
}

/** The alert for a failed email code step: send, resend or verify. */
export function emailStepUpErrorMessage(error: unknown, hasQr: boolean, sending: boolean): string {
  const { code, status } = (error ?? {}) as { code?: unknown; status?: unknown };
  if (code === 'step_up_code_attempts') return approvalStepUpCopy.tooManyAttempts(hasQr);
  if (code === 'step_up_rate_limited' || (sending && status === 429)) return approvalStepUpCopy.rateLimited;
  if (code === STEP_UP_CHALLENGE_EXPIRED) return approvalStepUpCopy.requestExpired;
  if (sending) return approvalStepUpCopy.sendFailed;
  return approvalStepUpCopy.codeInvalid;
}

/** "Not asking again for {callerLabel} this session." on an approval screen, with Stop skipping. */
export const approvalSkipCopy = {
  status: (callerLabel: string) => `Not asking again for ${callerLabel} this session.`,
  stop: 'Stop skipping',
  stopping: 'Stopping...',
  stopFailed: "Couldn't change this right now. Try again.",
} as const;

/** The session skip an offer carries, if any. */
export function offerSessionTrust(need: ApprovalPasskeyNeed | null | undefined) {
  return need?.required ? need.sessionTrust ?? null : null;
}

export const approveLinkCopy = {
  title: (managedSigning: boolean) => managedSigning ? 'Confirm signing' : 'Confirm request',
  loading: 'Checking this request...',
  requestedElsewhere: 'Requested on another device.',
  trustNotice: (callerLabel: string | null) =>
    `Confirming also skips repeat passkey checks for ${callerLabel ?? 'this app'} on that device for up to 8 hours (or 30 minutes of inactivity).`,
  confirm: 'Confirm with passkey',
  confirming: 'Confirming...',
  decline: 'Decline',
  confirmed: 'Confirmed. You can return to your other device and close this tab.',
  declined: 'Request declined. You can close this tab.',
  wrongAccount: (maskedEmail: string | null) => maskedEmail
    ? `You're signed into a different OpenKey account on this device. Sign in as ${maskedEmail} to confirm.`
    : "You're signed into a different OpenKey account on this device. Sign in with the account that made this request to confirm.",
  switchAccount: 'Switch account',
  expired: 'This confirmation link expired or was already used.',
  missing: 'Open the confirmation link from your other device again.',
  signIn: 'Sign in to confirm this request from your other device.',
  signInButton: 'Sign in',
  noPasskey: 'Add a passkey that can approve to this account, then scan the QR code again.',
  failed: "Couldn't confirm this request. Try again.",
  passkeyUnavailable: "This browser can't use passkeys. Open the link in Safari or Chrome.",
  passkeyCancelled: "Your passkey didn't confirm this. Try again.",
} as const;

export const approvalSkipsCopy = {
  title: 'Devices',
  help: "Apps you chose not to be asked again for during a session. Stop one to be asked again on its next request.",
  empty: "You're not skipping checks for any app.",
  thisDevice: 'This device',
  otherDevice: 'Another session',
  stop: 'Stop',
  loadFailed: "Couldn't load this list.",
} as const;
