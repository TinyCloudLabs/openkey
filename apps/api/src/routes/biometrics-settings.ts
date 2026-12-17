import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { PrismaClient } from '@openkey/db';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { requireSession, type SessionContext } from '../middleware/session';
import { biometricsEnabled, type RequestContext } from '../services/biometrics-consent';
import {
  BiometricNodeRevocationError,
  biometricsOverview,
  deleteVoiceprint,
  registerBiometricWebhook,
  resolveBiometricsManagementDeps,
  revokeBiometricDelegation,
  type BiometricsManagementDeps,
} from '../services/biometrics-management';
import { validateWebhookUrl } from '../services/biometric-webhooks';

const MAX_CID = 512;
const CID = /^[A-Za-z0-9._:-]+$/;

/**
 * TC-4608: Settings -> Biometrics for the signed-in account, mounted at /api/biometrics/manage.
 *
 * Reading the overview, revoking a delegation and deleting the voiceprint always answer, whatever
 * `BIOMETRICS_ENABLED` says (and, through WAYS_OUT in index.ts, before the current Terms are accepted).
 * Registering a new webhook receiver adds something, so it waits for the flag.
 * Details: TC-4608
 */
export function createBiometricsSettingsRouter(database: PrismaClient, deps: BiometricsManagementDeps = {}) {
  const router = new Hono<SessionContext>();
  router.use('*', async (c, next) => {
    await next();
    c.header('Cache-Control', 'no-store');
  });
  router.use('*', requireAccountOriginForBearer);
  router.use('*', requireSession);
  // The services answer 503 themselves; this covers a node revocation error that escapes them. Nothing was
  // recorded, the delegation stays listed, and a retry is safe.
  router.onError((error, c) => {
    if (error instanceof BiometricNodeRevocationError) {
      c.header('Cache-Control', 'no-store');
      return c.json({ error: 'node_revocation_failed' }, 503);
    }
    throw error;
  });
  const smallBody = bodyLimit({ maxSize: 4 * 1024, onError: (c) => c.json({ error: 'invalid_request' }, 400) });

  router.get('/overview', async (c) => c.json(await biometricsOverview(database, c.get('user').id, deps)));

  router.post('/delegations/:cid/revoke', smallBody, async (c) => {
    const cid = c.req.param('cid');
    if (!cid || cid.length > MAX_CID || !CID.test(cid)) return c.json({ error: 'not_found' }, 404);
    const userId = c.get('user').id;
    const result = await revokeBiometricDelegation(database, userId, cid, requestContext(c), deps);
    if (!result.ok) return c.json({ error: result.error }, result.status);
    return c.json({
      record: result.record,
      webhooks: result.webhooks,
      overview: await biometricsOverview(database, userId, deps),
    });
  });

  router.post('/delete-voiceprint', smallBody, async (c) => {
    const userId = c.get('user').id;
    const result = await deleteVoiceprint(database, userId, requestContext(c), deps);
    if (!result.ok) return c.json({ error: result.error }, result.status);
    const overview = await biometricsOverview(database, userId, deps);
    if (result.purgeFailed) {
      // The revocations and withdrawal stand; erasure is not confirmed, so no purge is recorded. Retrying is safe.
      return c.json({
        error: 'template_purge_failed',
        revokedDelegationCids: result.revokedDelegationCids,
        records: result.records,
        webhooks: result.webhooks,
        overview,
      }, 503);
    }
    return c.json({
      purged: true,
      revokedDelegationCids: result.revokedDelegationCids,
      records: result.records,
      webhooks: result.webhooks,
      overview,
    });
  });

  router.post('/webhooks/register', smallBody, async (c) => {
    if (!biometricsEnabled(deps.env)) return c.json({ error: 'biometrics_disabled' }, 404);
    const body = await c.req.json().catch(() => null) as Record<string, unknown> | null;
    if (!body || typeof body !== 'object' || Array.isArray(body)) return c.json({ error: 'invalid_request', field: 'body' }, 400);
    const unknown = Object.keys(body).find((key) => key !== 'delegationCid' && key !== 'url');
    if (unknown) return c.json({ error: 'invalid_request', field: unknown }, 400);
    const { delegationCid, url } = body;
    if (typeof delegationCid !== 'string' || delegationCid.length > MAX_CID || !CID.test(delegationCid)) {
      return c.json({ error: 'invalid_request', field: 'delegationCid' }, 400);
    }
    const validation = await validateWebhookUrl(url, resolveBiometricsManagementDeps(deps, database).delivery);
    if (!validation.ok) return c.json({ error: 'invalid_webhook_url', reason: validation.reason }, 400);
    const result = await registerBiometricWebhook(
      database, c.get('user').id, { delegationCid, url: validation.url.href }, deps,
    );
    if (!result.ok) return c.json({ error: result.error }, result.status);
    // The signing secret is shown once, here, for the receiver to verify deliveries with.
    const { webhookId, url: registeredUrl, secret, createdAt } = result.webhook;
    return c.json({ webhookId, delegationCid, url: registeredUrl, secret, createdAt }, 201);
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
