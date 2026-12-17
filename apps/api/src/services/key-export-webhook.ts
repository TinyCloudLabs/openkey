// TC-1441: Resend's delivery webhook (Svix-signed). An accepted send only means queued; a hard bounce or a
// complaint arrives later. When one hits an export alert, or the address of an account with an active export,
// the export is cancelled ('alert_email_bounced') and export stays blocked until a delivered code proves the
// mailbox again (key-export-2fa.ts). A silent timelock is never allowed.
import { createHmac, timingSafeEqual } from 'node:crypto';
import type { Context } from 'hono';
import type { PrismaClient } from '@openkey/db';
import { log } from '../log';
import { writeAuditEvent } from './key-export-2fa';

const TOLERANCE_SECONDS = 5 * 60;

/** Verifies a Svix signature (`v1,<base64 HMAC-SHA256(secret, id.timestamp.body)>`), constant time. */
export function verifySvixSignature(
  secret: string, headers: { id: string | null; timestamp: string | null; signature: string | null }, body: string, nowSeconds = Math.floor(Date.now() / 1000),
): boolean {
  if (!headers.id || !headers.timestamp || !headers.signature) return false;
  const timestamp = Number(headers.timestamp);
  if (!Number.isInteger(timestamp) || Math.abs(nowSeconds - timestamp) > TOLERANCE_SECONDS) return false;
  const key = Buffer.from(secret.startsWith('whsec_') ? secret.slice(6) : secret, 'base64');
  if (key.length === 0) return false;
  const expected = createHmac('sha256', key).update(`${headers.id}.${headers.timestamp}.${body}`).digest();
  for (const candidate of headers.signature.split(' ')) {
    const [version, value] = candidate.split(',');
    if (version !== 'v1' || !value) continue;
    const actual = Buffer.from(value, 'base64');
    if (actual.length === expected.length && timingSafeEqual(actual, expected)) return true;
  }
  return false;
}

const CANCELLING_EVENTS: Record<string, true> = { 'email.bounced': true, 'email.complained': true };

type ResendEvent = { type?: unknown; data?: { email_id?: unknown; to?: unknown } };

export async function applyResendEvent(db: PrismaClient, event: ResendEvent): Promise<'cancelled' | 'flagged' | 'ignored'> {
  if (typeof event.type !== 'string' || !CANCELLING_EVENTS[event.type]) return 'ignored';
  const messageId = typeof event.data?.email_id === 'string' ? event.data.email_id : null;
  const recipients = Array.isArray(event.data?.to) ? event.data.to.filter((to): to is string => typeof to === 'string') : [];
  const userIds = new Set<string>();
  if (messageId) {
    const rows = await db.keyExportRequest.findMany({
      where: { OR: [{ initialAlertMessageId: messageId }, { reminder12hMessageId: messageId }, { unlockAlertMessageId: messageId }] },
      select: { userId: true },
    });
    for (const row of rows) userIds.add(row.userId);
  }
  for (const to of recipients.slice(0, 10)) {
    const user = await db.user.findUnique({ where: { email: to.toLowerCase() }, select: { id: true } });
    if (user) userIds.add(user.id);
  }
  let cancelled = false;
  for (const userId of userIds) {
    await writeAuditEvent(db, { userId, eventType: 'EMAIL_BOUNCED', actor: 'resend_webhook', metadata: { type: event.type } });
    const active = await db.keyExportRequest.count({ where: { userId, status: { in: ['NOTIFYING', 'PENDING_TIMELOCK', 'READY_TO_CLAIM'] } } });
    await db.$executeRaw`SELECT key_export_cancel_active(${userId}::text, NULL::text, 'alert_email_bounced', 'resend_webhook')`;
    if (active > 0) cancelled = true;
  }
  if (cancelled) log('warn', 'key_export_bounce_cancelled', 'alert_email_bounced');
  return cancelled ? 'cancelled' : userIds.size > 0 ? 'flagged' : 'ignored';
}

/** POST /api/webhooks/resend. Not found unless RESEND_WEBHOOK_SECRET is set. */
export function createResendWebhookHandler(db: PrismaClient, secret = process.env.RESEND_WEBHOOK_SECRET) {
  return async (c: Context) => {
    if (!secret) return c.json({ error: 'Not found' }, 404);
    const body = await c.req.text();
    const valid = verifySvixSignature(secret, {
      id: c.req.header('svix-id') ?? null, timestamp: c.req.header('svix-timestamp') ?? null, signature: c.req.header('svix-signature') ?? null,
    }, body);
    if (!valid) {
      log('warn', 'key_export_webhook_rejected', 'signature_mismatch');
      return c.json({ error: 'invalid_signature' }, 401);
    }
    let event: ResendEvent;
    try {
      event = JSON.parse(body) as ResendEvent;
    } catch {
      return c.json({ error: 'invalid_body' }, 400);
    }
    const outcome = await applyResendEvent(db, event);
    return c.json({ outcome });
  };
}
