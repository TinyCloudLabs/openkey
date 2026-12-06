import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { PrismaClient } from '@openkey/db';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { requireSession, type SessionContext } from '../middleware/session';
import {
  appendBiometricEvent,
  biometricAuditLog,
  biometricStatus,
  biometricsEnabled,
  buildReceipt,
  deriveBiometricState,
  recordRelease,
  serializeRecord,
  validateRelease,
  WITHDRAWAL_SIGNATURE_METHOD,
  type RequestContext,
} from '../services/biometrics-consent';
import { biometricPolicyUrl, currentBiometricConsentCopy } from '../services/biometrics-consent-copy';

const NO_STORE = { 'Cache-Control': 'no-store' } as const;
const RECEIPT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * TC-4605: biometric consent (voiceprint) for the signed-in account, backed by the append-only ledger.
 *
 * `BIOMETRICS_ENABLED=true` turns on new releases; while it is off, a release answers 404 `biometrics_disabled`
 * and the status reports `enabled: false`. Reading the account's own ledger and receipts, and withdrawing,
 * always answer: what was given can always be seen and taken back, whatever the flag.
 * Details: TC-4605
 */
export function createBiometricsConsentRouter(database: PrismaClient) {
  const router = new Hono<SessionContext>();
  router.use('*', async (c, next) => {
    await next();
    for (const [name, value] of Object.entries(NO_STORE)) c.header(name, value);
  });

  // Published copy, version and digest so the release screen reads copy from server config (TC-4607).
  router.get('/copy', (c) => {
    const copy = currentBiometricConsentCopy();
    return c.json({
      enabled: biometricsEnabled(),
      policyVersion: copy.policyVersion,
      copySha256: copy.copySha256,
      policyUrl: biometricPolicyUrl(copy),
      text: copy.text,
    });
  });

  router.use('*', requireAccountOriginForBearer);
  router.use('*', requireSession);

  router.get('/status', async (c) => c.json(await biometricStatus(database, c.get('user').id)));

  router.post('/release', bodyLimit({
    maxSize: 8 * 1024,
    onError: (c) => c.json({ error: 'invalid_request' }, 400),
  }), async (c) => {
    if (!biometricsEnabled()) return c.json({ error: 'biometrics_disabled' }, 404);
    const body = await c.req.json().catch(() => null);
    const validation = validateRelease(body);
    if (!validation.ok) {
      const { ok: _ok, status, ...error } = validation;
      return c.json(error, status);
    }
    const record = await recordRelease(database, c.get('user').id, validation.input, requestContext(c));
    return c.json({ record: serializeRecord(record), receipt: buildReceipt(record) }, 201);
  });

  router.post('/withdraw', async (c) => {
    const userId = c.get('user').id;
    const context = requestContext(c);
    // The account row lock serialises withdrawals: a second, concurrent request sees the first one's
    // `consent_withdrawn` and answers 409 instead of appending a duplicate.
    const record = await database.$transaction(async (tx) => {
      await tx.$queryRawUnsafe('SELECT "id" FROM "user" WHERE "id" = $1 FOR UPDATE', userId);
      const { activeRelease } = deriveBiometricState(await biometricAuditLog(tx, userId));
      if (!activeRelease) return null;
      return await appendBiometricEvent(tx, activeRelease, {
        eventType: 'consent_withdrawn',
        signatureMethod: WITHDRAWAL_SIGNATURE_METHOD,
        context,
      });
    });
    if (!record) return c.json({ error: 'no_active_release' }, 409);
    return c.json({ status: await biometricStatus(database, userId), record: serializeRecord(record) });
  });

  router.get('/receipt/:id', async (c) => {
    const id = c.req.param('id');
    // Another account's record answers exactly as a missing one does.
    const record = RECEIPT_ID.test(id)
      ? await database.biometricConsentRecord.findFirst({ where: { id, userId: c.get('user').id } })
      : null;
    if (!record) return c.json({ error: 'not_found' }, 404);
    c.header('Content-Disposition', `attachment; filename="openkey-biometric-consent-${record.id}.json"`);
    return c.json(buildReceipt(record));
  });

  router.get('/audit-log', async (c) => {
    const records = await biometricAuditLog(database, c.get('user').id);
    return c.json({ records: records.map(serializeRecord) });
  });

  return router;
}

/** Set by the server from the request, never from its body. */
function requestContext(c: Context<SessionContext>): RequestContext {
  return {
    surface: c.req.header('authorization') !== undefined ? 'bearer' : 'web',
    requestOrigin: c.req.header('origin')?.slice(0, 2048) ?? null,
  };
}
