// TC-1441: helpers for the authenticator app (TOTP) card on Settings.
import { exportErrorCode } from './key-export';

const API_URL = import.meta.env.VITE_API_URL || '';

/** A newly added authenticator app can confirm a key export this long after it was verified. */
export const TOTP_MATURITY_MS = 24 * 60 * 60 * 1000;

export type TotpStepUpPurpose = 'totp_register' | 'totp_remove';

/** The base32 key in groups of four, for typing into an app by hand. */
export function groupSecret(secret: string): string {
  return secret.replace(/\s+/g, '').match(/.{1,4}/g)?.join(' ') ?? '';
}

/** Keeps the digits of a typed or pasted code, at most six. */
export function normaliseTotpCode(value: string): string {
  return value.replace(/\D/g, '').slice(0, 6);
}

/** When the app can confirm key exports, or null without a verified date. */
export function totpMatureAt(verifiedAt: string | null): Date | null {
  if (!verifiedAt) return null;
  const verified = Date.parse(verifiedAt);
  return Number.isNaN(verified) ? null : new Date(verified + TOTP_MATURITY_MS);
}

export function formatTotpDate(date: Date | string): string {
  return new Date(date).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export function formatTotpDateTime(date: Date | string): string {
  return new Date(date).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

/** Plain words for a refusal from the TOTP routes or the step-up that precedes them. */
export function totpErrorCopy(error: unknown, fallback = 'Something went wrong. Try again.'): string {
  switch (exportErrorCode(error)) {
    case 'totp_invalid':
      return "That code didn't work. Enter the 6-digit code your authenticator app shows now.";
    case 'totp_locked':
      return 'Too many wrong codes. Try again in an hour.';
    case 'totp_already_enrolled':
      return 'An authenticator app is already set up on this account.';
    case 'step_up_required':
      return "Confirm it's you again, then try once more.";
  }
  if (error && typeof error === 'object' && 'name' in error && error.name === 'NotAllowedError') {
    return 'Passkey confirmation was cancelled. Try again when you are ready.';
  }
  return error instanceof Error && error.message ? error.message : fallback;
}

/**
 * Emails a confirmation code for adding or removing the app. `'passkey'` when the account has a passkey that
 * confirms this change instead (the API then sends no email).
 */
export async function sendTotpStepUpCode(purpose: TotpStepUpPurpose): Promise<'sent' | 'passkey'> {
  let response: Response;
  try {
    // Cookie session only: the API refuses step-up requests that carry a bearer token.
    response = await fetch(`${API_URL}/api/account/step-up/email-otp/send`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ purpose }),
    });
  } catch {
    throw new Error("Couldn't reach OpenKey. Check your connection and try again.");
  }
  if (response.ok) return 'sent';
  if (response.status === 403) return 'passkey';
  if (response.status === 503) throw new Error("Couldn't send an email right now. Try again in a few minutes.");
  throw new Error("Couldn't send a verification code. Try again.");
}
