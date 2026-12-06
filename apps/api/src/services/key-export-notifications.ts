// TC-1441: the export alert emails. Every dynamic field is HTML-escaped; none carries key material. Each alert that
// can be acted on carries a fresh single-use cancel link in the URL fragment (`#token=`), which never reaches a
// server log or a Referer, and the page behind it only cancels on an explicit POST (scanner-safe).
import { createHmac, randomBytes } from 'node:crypto';
import { Resend } from 'resend';

export type ExportMail = { to: string; subject: string; html: string; text: string; idempotencyKey: string };
/** Sends one email and returns the provider's message id. Throws when the provider did not accept it. */
export type ExportMailer = (mail: ExportMail) => Promise<{ id: string }>;

/**
 * Resend in any deployment; with no key, a development stand-in that accepts every mail (never in production:
 * there the missing key fails closed, so no export starts without its alert).
 */
export function createResendExportMailer(apiKey = process.env.RESEND_API_KEY): ExportMailer {
  const isDev = process.env.NODE_ENV !== 'production' && process.env.TEE_MODE !== 'production';
  const resend = apiKey ? new Resend(apiKey) : null;
  return async (mail) => {
    if (!resend) {
      if (isDev) return { id: `dev-${randomBytes(8).toString('hex')}` };
      throw new Error('email delivery unconfigured');
    }
    const result = await resend.emails.send(
      { from: 'OpenKey <noreply@openkey.so>', to: mail.to, subject: mail.subject, html: mail.html, text: mail.text },
      { idempotencyKey: mail.idempotencyKey },
    );
    if (result.error || !result.data?.id) throw new Error('email not accepted');
    return { id: result.data.id };
  };
}

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]!);
}

function cancelTokenSecret(): string {
  const configured = process.env.BETTER_AUTH_SECRET;
  if (configured) return configured;
  if (process.env.NODE_ENV !== 'test') throw new Error('BETTER_AUTH_SECRET is required');
  return 'openkey-test-export-cancel-secret-only';
}

/** Only this keyed hash of a cancel token is stored. */
export function cancelTokenHash(token: string): string {
  return createHmac('sha256', cancelTokenSecret()).update(`openkey-export-cancel-v1\0${token}`).digest('hex');
}

export function newCancelToken(): string {
  return randomBytes(32).toString('base64url');
}

export const CANCEL_TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;

export function webOrigin(): string {
  return process.env.WEBAUTHN_ORIGIN || 'http://localhost:5173';
}

export function cancelUrl(token: string): string {
  return `${webOrigin()}/export/cancel#token=${token}`;
}

export type ExportMailContext = {
  exportId: string;
  keyId: string;
  keyLabel: string | null;
  keyAddress: string;
  requestedAt?: Date;
  unlockAt?: Date;
  claimExpiresAt?: Date;
  requestFactors?: string[];
  device?: string | null;
};

const utc = (date: Date | undefined) => (date ? date.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC') : '');
const factorName = (factor: string) =>
  factor.startsWith('passkey:') ? 'passkey' : factor.startsWith('totp') ? 'authenticator app' : 'email code';

function keyLine(context: ExportMailContext) {
  const label = context.keyLabel ? `${context.keyLabel} (${context.keyAddress})` : context.keyAddress;
  return label;
}

function layout(paragraphs: string[], actions: Array<{ label: string; url: string }>) {
  const html = [
    ...paragraphs.map((p) => `<p>${escapeHtml(p)}</p>`),
    ...actions.map((a) => `<p><a href="${escapeHtml(a.url)}">${escapeHtml(a.label)}</a></p>`),
    `<p>${escapeHtml('OpenKey will never ask you for this link or a code by phone or chat.')}</p>`,
  ].join('');
  const text = [...paragraphs, ...actions.map((a) => `${a.label}: ${a.url}`)].join('\n\n');
  return { html, text };
}

export function initialAlertMail(to: string, context: ExportMailContext, cancelToken: string): ExportMail {
  const body = layout([
    `Someone asked to export the private key ${keyLine(context)} from your OpenKey account.`,
    `Requested: ${utc(context.requestedAt)}. It can be claimed no earlier than ${utc(context.unlockAt)}, and only with a fresh passkey or code.`,
    `Verified with: ${(context.requestFactors ?? []).map(factorName).join(' and ')}.${context.device ? ` Device: ${context.device}.` : ''}`,
    "If this wasn't you, cancel now. You can also freeze your account from the same page.",
  ], [{ label: 'Cancel this export', url: cancelUrl(cancelToken) }]);
  return { to, subject: 'Key export requested on your OpenKey account', ...body, idempotencyKey: `export-req-${context.exportId}` };
}

export function reminderMail(to: string, context: ExportMailContext, cancelToken: string): ExportMail {
  const body = layout([
    `Reminder: an export of your private key ${keyLine(context)} is waiting.`,
    `It can be claimed from ${utc(context.unlockAt)}.`,
    "If this wasn't you, cancel now.",
  ], [{ label: 'Cancel this export', url: cancelUrl(cancelToken) }]);
  return { to, subject: 'Reminder: a key export is pending on your OpenKey account', ...body, idempotencyKey: `export-reminder-${context.exportId}` };
}

export function unlockMail(to: string, context: ExportMailContext, cancelToken: string): ExportMail {
  const body = layout([
    `The export of your private key ${keyLine(context)} can now be claimed, until ${utc(context.claimExpiresAt)}.`,
    'Claiming needs a fresh passkey or code again.',
    "If this wasn't you, cancel now.",
  ], [
    { label: 'Go to claim', url: `${webOrigin()}/dashboard/keys/${encodeURIComponent(context.keyId)}/export` },
    { label: 'Cancel this export', url: cancelUrl(cancelToken) },
  ]);
  return { to, subject: 'Your OpenKey key export is ready to claim', ...body, idempotencyKey: `export-unlock-${context.exportId}` };
}

export function completedMail(to: string, context: ExportMailContext): ExportMail {
  const body = layout([
    `Your private key ${keyLine(context)} was exported from OpenKey.`,
    'An exported key exists outside OpenKey for good: OpenKey can no longer protect or revoke it.',
    "If this wasn't you, lock your account and move your assets to a new key now.",
  ], [{ label: 'Review account security', url: `${webOrigin()}/dashboard/settings` }]);
  return { to, subject: 'A private key was exported from your OpenKey account', ...body, idempotencyKey: `export-done-${context.exportId}` };
}

export function cancelledMail(to: string, context: ExportMailContext, source: string): ExportMail {
  const body = layout([
    `The export of your private key ${keyLine(context)} was cancelled (${source}). The key never left OpenKey.`,
  ], [{ label: 'Review account security', url: `${webOrigin()}/dashboard/settings` }]);
  return { to, subject: 'Key export cancelled on your OpenKey account', ...body, idempotencyKey: `export-cancel-${context.exportId}` };
}

export function exportCodeMail(to: string, code: string, purpose: 'request' | 'claim', keyAddress: string, nonce: string): ExportMail {
  const action = purpose === 'request' ? 'start exporting' : 'claim the export of';
  const body = layout([
    `Use this code to ${action} the private key ${keyAddress} from your OpenKey account: ${code}`,
    'It expires in 5 minutes. Only enter it on openkey.so. If you did not ask for this, do not share it and cancel any pending export.',
  ], []);
  return { to, subject: `Your OpenKey key export code`, ...body, idempotencyKey: `export-code-${nonce}` };
}

export function factorEnrolledMail(to: string, factor: 'authenticator app' | 'passkey', nonce: string): ExportMail {
  const body = layout([
    `A new ${factor} was added to your OpenKey account.`,
    "It can't be used to export keys for 24 hours. If this wasn't you, remove it and lock your account.",
  ], [{ label: 'Review account security', url: `${webOrigin()}/dashboard/settings` }]);
  return { to, subject: `A new ${factor} was added to your OpenKey account`, ...body, idempotencyKey: `factor-added-${nonce}` };
}
