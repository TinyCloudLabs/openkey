import {
  createResendExportMailer,
  escapeHtml,
  type ExportMail,
  type ExportMailer,
  webOrigin,
} from './key-export-notifications';

export type OrgKeyMail = ExportMail;
export type OrgKeyMailer = ExportMailer;

/** Reuses the shared Resend mailer (and non-production dev sink when unconfigured). */
export function createOrgKeyMailer(apiKey = process.env.RESEND_API_KEY): OrgKeyMailer {
  return createResendExportMailer(apiKey);
}

/** Strips CR/LF/controls so header-adjacent subject strings cannot inject lines. */
function cleanHeaderValue(value: string): string {
  return value.replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ').trim();
}

export function orgInviteAcceptUrl(inviteToken: string): string {
  // Carry the single-use invite secret in the URL fragment so it never hits HTTP logs or referrers.
  return `${webOrigin()}/org/invites/accept#token=${encodeURIComponent(inviteToken)}`;
}

export function orgAdminInviteMail(input: {
  to: string;
  orgName: string;
  orgId: string;
  inviterDisplay: string;
  inviteToken: string;
  expiresAt: Date;
  inviteId: string;
}): OrgKeyMail {
  const orgLabel = cleanHeaderValue(input.orgName) || input.orgId;
  const inviter = cleanHeaderValue(input.inviterDisplay) || 'An organization owner';
  const url = orgInviteAcceptUrl(input.inviteToken);
  const expiryIso = input.expiresAt.toISOString();

  return {
    to: input.to,
    subject: `OpenKey: ${orgLabel} invited you as an org admin`,
    idempotencyKey: `org-invite/${input.inviteId}`,
    html: `
      <div style="font-family: system-ui, -apple-system, sans-serif; max-width: 480px; margin: 0 auto; padding: 24px;">
        <h2 style="margin: 0 0 12px;">Organization admin invite</h2>
        <p style="margin: 0 0 12px;">${escapeHtml(inviter)} invited you to become an <strong>Admin</strong> for <strong>${escapeHtml(orgLabel)}</strong> (${escapeHtml(input.orgId)}) on OpenKey.</p>
        <p style="margin: 0 0 16px;">Sign in to OpenKey with this verified email address (${escapeHtml(input.to)}) and confirm with your passkey to accept.</p>
        <p style="margin: 0 0 20px;">
          <a href="${escapeHtml(url)}" style="display: inline-block; padding: 10px 16px; background: #111; color: #fff; text-decoration: none; border-radius: 6px;">Accept invite</a>
        </p>
        <p style="color: #666; font-size: 13px; margin: 0 0 8px;">Expires at ${escapeHtml(expiryIso)}.</p>
        <p style="color: #888; font-size: 12px; margin: 16px 0 0;">If you were not expecting this invite, you can ignore this email.</p>
      </div>
    `,
    text: [
      `Organization admin invite for ${orgLabel} (${input.orgId})`,
      '',
      `${inviter} invited you to become an Admin on OpenKey.`,
      `Accept with your verified OpenKey account (${input.to}) and passkey:`,
      url,
      '',
      `Expires at: ${expiryIso}`,
    ].join('\n'),
  };
}

export function orgKeySignedMail(input: {
  to: string;
  recipientUserId: string;
  actorDisplay: string;
  actionSummary: string;
  orgName: string;
  orgId: string;
  origin: string;
  messageKind: string;
  messageDigest: string;
  auditId: string;
  signedAt: Date;
}): OrgKeyMail {
  const actor = cleanHeaderValue(input.actorDisplay) || 'An authorized user';
  const action = cleanHeaderValue(input.actionSummary) || input.messageKind;
  const orgLabel = cleanHeaderValue(input.orgName) || input.orgId;
  const timestamp = input.signedAt.toISOString();

  return {
    to: input.to,
    subject: `${actor} signed ${action} for ${orgLabel}`,
    idempotencyKey: `org-sign/${input.auditId}/${input.recipientUserId}`,
    html: `
      <div style="font-family: system-ui, -apple-system, sans-serif; max-width: 480px; margin: 0 auto; padding: 24px;">
        <h2 style="margin: 0 0 12px;">Org key signature recorded</h2>
        <p style="margin: 0 0 12px;"><strong>${escapeHtml(actor)}</strong> signed <strong>${escapeHtml(action)}</strong> for <strong>${escapeHtml(orgLabel)}</strong> (${escapeHtml(input.orgId)}).</p>
        <p style="color: #444; font-size: 14px; margin: 0 0 8px;">Origin: ${escapeHtml(input.origin)}</p>
        <p style="color: #444; font-size: 14px; margin: 0 0 8px;">Kind: ${escapeHtml(input.messageKind)}</p>
        <p style="color: #444; font-size: 14px; margin: 0 0 8px;">Time: ${escapeHtml(timestamp)}</p>
        <p style="color: #666; font-size: 12px; font-family: monospace; word-break: break-all; margin: 12px 0 0;">SHA-256: ${escapeHtml(input.messageDigest)}</p>
      </div>
    `,
    text: [
      `${actor} signed ${action} for ${orgLabel} (${input.orgId}).`,
      `Origin: ${input.origin}`,
      `Kind: ${input.messageKind}`,
      `Time: ${timestamp}`,
      `SHA-256: ${input.messageDigest}`,
    ].join('\n'),
  };
}
