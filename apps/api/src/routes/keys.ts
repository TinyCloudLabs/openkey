// Key management routes
import { Hono } from 'hono';
import { messageAsksSiteErase, REGISTRY_RECORD_SIGN_REFUSED, registryRecordSignRefusal, registryTypedDataSignRefusal } from '@openkey/capability-review';
import { createPrismaClient } from '@openkey/db';
import { createTeeClient, seal, unseal, generatePrivateKey, getAddressFromPrivateKey, type TeeQuote } from '@openkey/tee';
import { requireSession, type SessionContext } from '../middleware/session';
import { requireAccountOriginForBearer } from '../middleware/bearer-origin';
import { getAddress, hashTypedData, validateTypedData, verifyMessage } from 'viem';
import type { Hex, TypedDataDefinition } from 'viem';
import {
  ensureTinyCloudBootstrapForApprovedSign,
} from '../services/tinycloud-bootstrap';
import { awaitTinyCloudBootstrapWithinBudget, OWN_TIMEOUT_BUDGET_MS } from '../services/tinycloud-bootstrap-budget';
import { personalKeyWhere } from '../services/primary-key';
import { parseTinyCloudSiwe, requestedOwnSpaceForSiwe } from '../services/tinycloud-siwe';
import { hostSigningRefusalBody, refusesThirdPartySpaceHost } from '../services/space-host-signing';
import { originProvisionAuthority, UNATTRIBUTED_PROVISION_AUTHORITY } from '../services/provision-authority';
import { createSealingContext, deriveKeyForRecord } from '../services/key-sealing';
import { scheduleDefaultTinyCloudAccountForUser } from '../services/default-tinycloud-account';
import { deviceTransactionUnsupportedError } from './device-delegation-window';
import { isPrimaryKey, PrimaryKeyConflictError, setPrimaryKey } from '../services/primary-key';
import { listKeysForUser } from '../services/key-listing';
import { checkSignableMessage, hexBytes } from '../services/siwe-origin';
import { invalidSiweMessage } from '../services/siwe-message-refusal';
import { BIOMETRIC_REFUSAL_STATUS, biometricRefusalBody, enforceBiometricGuards } from '../services/biometric-guards';
import {
  containsOrgIssuerAuthorizationPrefix,
  objectContainsOrgIssuerAuthorizationPrefix,
  ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE,
  ORG_ISSUER_AUTH_PERSONAL_REFUSAL_MESSAGE,
} from '../services/org-key-signing';
import {
  appKeyRefusalBody,
  appKeyRefusalForMessage,
  appKeyRefusalStatus,
  exactShareKeyRefusalForMessage,
  messageCarriesRenewalLease,
  messageHasElevatedPermissions,
  RENEWAL_LEASE_NOT_SIGNABLE_CODE,
  RENEWAL_LEASE_NOT_SIGNABLE_MESSAGE,
} from '../services/app-key-refusal';
import { messageExceedsSecretLifetime, secretLifetimeBody } from '../services/secret-lifetime';
import { ELEVATED_NOT_DECIDED_CODE, elevatedNotDecidedBody } from '../services/elevated-decision';
import { rejectNonBrowserControlRequest, rejectNonOpenKeySignRequest } from '../middleware/browser-control';
import {
  approvalPasskeyOffer,
  approvalPasskeyOfferInFlow,
  approvalRequestDigest,
  checkApprovalPasskey,
  checkApprovalPasskeySpendingFlow,
  clearFlowPasskey,
  FLOW_PASSKEY_HEADER,
  messageApprovalSensitivity,
  webFlowIdFromHeader,
  type ApprovalBinding,
} from '../services/approval-passkey';
import { managedSigningCaller, messageApprovalSummary, type ApprovalStepUpContext } from '../services/approval-step-up';

import { signMessageWithKey } from '../services/message-signing';
import { log, logError } from '../log';
const prisma = createPrismaClient();
const tee = createTeeClient();

// In-memory challenge nonce store with 5-minute TTL
const challengeStore = new Map<string, { message: string; expiresAt: number }>();

const CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes

function cleanExpiredChallenges() {
  const now = Date.now();
  for (const [nonce, entry] of challengeStore) {
    if (entry.expiresAt <= now) {
      challengeStore.delete(nonce);
    }
  }
}

export const keysRouter = new Hono<SessionContext>();

// All routes require authentication. A bearer session token is accepted only
// from an OpenKey web origin, where the embedded widgets run (TC-688).
keysRouter.use('*', requireAccountOriginForBearer);
keysRouter.use('*', requireSession);

// Generate a verification challenge for wallet linking
keysRouter.post('/link/challenge', async (c) => {
  cleanExpiredChallenges();

  const nonce = crypto.randomUUID();
  const timestamp = new Date().toISOString();
  const message = `OpenKey Wallet Verification\nNonce: ${nonce}\nTimestamp: ${timestamp}`;

  challengeStore.set(nonce, {
    message,
    expiresAt: Date.now() + CHALLENGE_TTL_MS,
  });

  return c.json({ message, nonce });
});

// Link an external wallet address to the user's account
keysRouter.post('/link', async (c) => {
  const user = c.get('user');
  const body = await c.req.json<{
    address: string;
    signature: string;
    message: string;
    label?: string;
  }>();

  if (!body.address || !body.signature || !body.message) {
    return c.json({ error: 'address, signature, and message are required' }, 400);
  }

  let address: `0x${string}`;
  try {
    address = getAddress(body.address);
  } catch {
    return c.json({ error: 'Invalid Ethereum address' }, 400);
  }

  // Verify the signature matches the address
  const isValid = await verifyMessage({
    address,
    message: body.message,
    signature: body.signature as `0x${string}`,
  });

  if (!isValid) {
    return c.json({ error: 'Invalid signature' }, 400);
  }

  // Extract nonce from message and validate against challenge store
  const nonceMatch = body.message.match(/Nonce: ([0-9a-f-]+)/);
  if (!nonceMatch) {
    return c.json({ error: 'Invalid message format: missing nonce' }, 400);
  }

  const nonce = nonceMatch[1]!;
  const challenge = challengeStore.get(nonce);

  if (!challenge) {
    return c.json({ error: 'Challenge not found or expired' }, 400);
  }

  if (challenge.expiresAt <= Date.now()) {
    challengeStore.delete(nonce);
    return c.json({ error: 'Challenge expired' }, 400);
  }
  if (body.message !== challenge.message) {
    return c.json({ error: 'Wallet verification message differs from challenge' }, 400);
  }

  // Delete the nonce after use (one-time use)
  challengeStore.delete(nonce);

  // Check if address is already linked to any user
  const existingKey = await prisma.ethereumKey.findUnique({
    where: { address },
  });

  if (existingKey) {
    return c.json({ error: 'Address already linked to an account' }, 409);
  }

  // Get next key index for this user
  const lastKey = await prisma.ethereumKey.findFirst({
    where: personalKeyWhere(user.id),
    orderBy: { keyIndex: 'desc' },
  });
  const keyIndex = (lastKey?.keyIndex ?? -1) + 1;

  // Create external key record
  const key = await prisma.ethereumKey.create({
    data: {
      userId: user.id,
      custody: 'PERSONAL',
      address,
      publicKey: address,
      keyType: 'EXTERNAL',
      sealedBlob: null,
      keyIndex,
      label: body.label || `External Key ${keyIndex}`,
    },
    select: {
      id: true,
      address: true,
      publicKey: true,
      keyType: true,
      keyIndex: true,
      label: true,
      createdAt: true,
    },
  });

  return c.json({ key }, 201);
});

// List user's keys (excludes archived by default)
keysRouter.get('/', async (c) => {
  const user = c.get('user');
  const includeArchived = c.req.query('archived') === 'true';
  // TC-4593: the owner is signed in to OpenKey (the connect and sign widgets read this list). An account with Auto-Sign
  // on that never chose its own node gets its default TinyCloud spaces and location record in the background.
  scheduleDefaultTinyCloudAccountForUser(prisma, user.id);

  return c.json({ keys: await listKeysForUser(prisma, user.id, includeArchived) });
});

// Generate a new key
keysRouter.post('/generate', async (c) => {
  const user = c.get('user');
  const body = await c.req.json<{ label?: string }>();

  // Get next key index for this user
  const lastKey = await prisma.ethereumKey.findFirst({
    where: personalKeyWhere(user.id),
    orderBy: { keyIndex: 'desc' },
  });
  const keyIndex = (lastKey?.keyIndex ?? -1) + 1;

  // Generate new private key
  const privateKey = generatePrivateKey();
  const address = getAddressFromPrivateKey(privateKey);

  const sealingContext = createSealingContext();
  const sealingKey = await tee.deriveKey(`openkey/key/${sealingContext}`);

  // Seal the private key
  const sealedBlob = await seal(privateKey, sealingKey);

  // Store in database
  const key = await prisma.ethereumKey.create({
    data: {
      userId: user.id,
      custody: 'PERSONAL',
      address,
      publicKey: address, // For Ethereum, address is derived from public key
      sealedBlob,
      sealingContext,
      keyIndex,
      label: body.label || `Key ${keyIndex}`,
    },
    select: {
      id: true,
      address: true,
      publicKey: true,
      keyIndex: true,
      label: true,
      createdAt: true,
    },
  });

  return c.json({ key }, 201);
});

// Get key details
keysRouter.get('/:keyId', async (c) => {
  const user = c.get('user');
  const keyId = c.req.param('keyId');

  const key = await prisma.ethereumKey.findFirst({
    where: { id: keyId, ...personalKeyWhere(user.id) },
    select: {
      id: true,
      address: true,
      publicKey: true,
      keyType: true,
      keyIndex: true,
      label: true,
      archivedAt: true,
      createdAt: true,
      isCanonicalTinyCloud: true,
    },
  });

  if (!key) {
    return c.json({ error: 'Key not found' }, 404);
  }

  // TC-4593: the owner's canonical managed key gets OpenKey's default account in the background, as on the key list.
  if (!key.archivedAt && key.keyType === 'MANAGED' && key.isCanonicalTinyCloud) {
    scheduleDefaultTinyCloudAccountForUser(prisma, user.id);
  }
  const { isCanonicalTinyCloud, ...publicKey } = key;
  return c.json({ key: { ...publicKey, isPrimary: isPrimaryKey(key) } });
});

// Update key label
keysRouter.patch('/:keyId', async (c) => {
  const user = c.get('user');
  const keyId = c.req.param('keyId');
  const body = await c.req.json<{ label: string }>();

  const key = await prisma.ethereumKey.updateMany({
    where: { id: keyId, ...personalKeyWhere(user.id), archivedAt: null },
    data: { label: body.label },
  });

  if (key.count === 0) {
    return c.json({ error: 'Key not found' }, 404);
  }

  return c.json({ success: true });
});

type SignBody = {
  message: string;
  format?: 'raw' | 'personal_sign'; // default: personal_sign
  /** Verified origin of the requesting site; required for SIWE-shaped messages. */
  requestOrigin?: string;
  /** TC-2927: the owner allowed the extra permissions this message carries, on the warning screen. */
  elevatedAcknowledged?: boolean;
  /** TC-3442: `{ challengeToken, response }` for the challenge from `/sign/passkey`, when Approve needs the passkey. */
  passkeyAssertion?: unknown;
  /** The verified passkey confirmation from another device for this request (`/api/approval-step-up`). */
  approvalStepUpId?: unknown;
};

// Hardening: registry record signing. Refused for any origin but TinyCloud One / Home, before a passkey is offered or a key is unsealed.
function registryRecordRefusalResponse(body: SignBody) {
  if (!registryRecordSignRefusal(body.message, body.requestOrigin)) return null;
  return { error: REGISTRY_RECORD_SIGN_REFUSED.apiMessage, code: REGISTRY_RECORD_SIGN_REFUSED.code };
}

// Hardening: typed-data signing. The registry's node-location struct gets the same refusal as a registry record.
function registryTypedDataRefusalResponse(body: { domain?: unknown; types?: unknown; primaryType?: unknown; requestOrigin?: unknown }) {
  if (!registryTypedDataSignRefusal(body, body.requestOrigin)) return null;
  return { error: REGISTRY_RECORD_SIGN_REFUSED.apiMessage, code: REGISTRY_RECORD_SIGN_REFUSED.code };
}

/** `tinycloud.site/erase` is signed for no site: refused first, before the requesting origin counts or a passkey is offered. */
function siteEraseRefusalResponse(message: string) {
  return messageAsksSiteErase(message) ? appKeyRefusalBody({ reason: 'owner_only' }, 'non_browser') : null;
}

function orgIssuerAuthorizationRefusal(value: unknown) {
  if (!containsOrgIssuerAuthorizationPrefix(value)) return null;
  return { error: ORG_ISSUER_AUTH_PERSONAL_REFUSAL_MESSAGE, code: ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE };
}

function orgIssuerAuthorizationTypedDataRefusal(body: { domain?: unknown; types?: unknown; primaryType?: unknown; message?: unknown }) {
  if (!objectContainsOrgIssuerAuthorizationPrefix({ domain: body.domain, types: body.types, primaryType: body.primaryType, message: body.message })) {
    return null;
  }
  return { error: ORG_ISSUER_AUTH_PERSONAL_REFUSAL_MESSAGE, code: ORG_ISSUER_AUTH_PERSONAL_REFUSAL_CODE };
}

/** TC-3442: a passkey on a message signature confirms this key, format, message and requesting site. */
function signPasskeyBinding(keyId: string, body: SignBody): ApprovalBinding {
  return {
    purpose: 'key_sign',
    requestDigest: approvalRequestDigest(keyId, body.format || 'personal_sign', body.message, body.requestOrigin ?? ''),
  };
}

/** TC-3442: a passkey on a typed-data signature confirms this key and the EIP-712 hash of the data. */
function signTypedDataPasskeyBinding(keyId: string, typedData: TypedDataDefinition): ApprovalBinding {
  return { purpose: 'key_sign_typed_data', requestDigest: approvalRequestDigest(keyId, hashTypedData(typedData)) };
}

/**
 * A message signature with a managed key is confirmed with a passkey only: on this device, or on a phone or another
 * browser through the QR code. No email code, and no skip of repeat checks.
 */
function signingStepUp(requestOrigin: unknown, summary: string, stepUpId: unknown, userAgent: string | undefined): ApprovalStepUpContext {
  return {
    caller: () => managedSigningCaller(typeof requestOrigin === 'string' ? requestOrigin : null),
    summary,
    stepUpId,
    userAgent,
  };
}

/** A typed-data signature cannot be classified as standard access, so the passkey setting treats it as sensitive. */
const TYPED_DATA_SENSITIVITY = 'sensitive';
const TYPED_DATA_SUMMARY = 'Sign typed data with your OpenKey account';

/** Parses typed data as viem will sign it; malformed data is a client error. */
function checkedTypedData(body: { domain?: unknown; types?: unknown; primaryType?: unknown; message?: unknown }):
  { ok: true; typedData: TypedDataDefinition } | { ok: false; error: string } {
  const typedData = { domain: body.domain, types: body.types, primaryType: body.primaryType, message: body.message } as TypedDataDefinition;
  // viem rejects malformed typed data (e.g. `uint`/`int` aliases instead of `uint256`/`int256`).
  try {
    validateTypedData(typedData);
    return { ok: true, typedData };
  } catch (error) {
    return { ok: false, error: `Invalid typed data: ${error instanceof Error ? error.message.split('\n')[0] : 'validation failed'}` };
  }
}

// TC-3442: whether Approve on a signature request needs the passkey, with the challenge for exactly this request.
// Offered before Approve, so the approval screen can go straight to the passkey prompt.
keysRouter.post('/:keyId/sign/passkey', async (c) => {
  const originRefusal = rejectNonOpenKeySignRequest(c);
  if (originRefusal) return originRefusal;
  const user = c.get('user');
  const keyId = c.req.param('keyId');
  const body = await c.req.json<SignBody>();
  if (typeof body.message !== 'string') return c.json({ error: 'message must be a string' }, 400);
  const siteEraseRefusal = siteEraseRefusalResponse(body.message);
  if (siteEraseRefusal) return c.json(siteEraseRefusal, 403);
  const orgIssuerRefusal = orgIssuerAuthorizationRefusal(body.message);
  if (orgIssuerRefusal) return c.json(orgIssuerRefusal, 403);
  const registryRefusal = registryRecordRefusalResponse(body);
  if (registryRefusal) return c.json(registryRefusal, 403);
  const key = await prisma.ethereumKey.findFirst({ where: { id: keyId, custody: 'PERSONAL', userId: user.id, archivedAt: null }, select: { keyType: true, address: true } });
  if (!key) return c.json({ error: 'Key not found' }, 404);
  if (key.keyType === 'EXTERNAL') return c.json({ required: false });
  return c.json(await approvalPasskeyOfferInFlow(
    prisma, { userId: user.id, sessionId: c.get('session')?.id ?? null }, signPasskeyBinding(keyId, body),
    messageApprovalSensitivity(body.message, key.address), webFlowIdFromHeader(c.req.header(FLOW_PASSKEY_HEADER)),
    undefined, undefined,
    { stepUp: signingStepUp(body.requestOrigin, messageApprovalSummary(body.message, key.address), undefined, c.req.header('user-agent')) },
  ));
});

keysRouter.post('/:keyId/sign-typed-data/passkey', async (c) => {
  const originRefusal = rejectNonOpenKeySignRequest(c);
  if (originRefusal) return originRefusal;
  const user = c.get('user');
  const keyId = c.req.param('keyId');
  const typedBody = await c.req.json<{ domain?: unknown; types?: unknown; primaryType?: unknown; message?: unknown; requestOrigin?: unknown }>();
  if (typedBody === null || typeof typedBody !== 'object') return c.json({ error: 'Invalid typed data: body must be an object' }, 400);
  const orgIssuerTypedRefusal = orgIssuerAuthorizationTypedDataRefusal(typedBody);
  if (orgIssuerTypedRefusal) return c.json(orgIssuerTypedRefusal, 403);
  const registryRefusal = registryTypedDataRefusalResponse(typedBody);
  if (registryRefusal) return c.json(registryRefusal, 403);
  const checked = checkedTypedData(typedBody);
  if (!checked.ok) return c.json({ error: checked.error }, 400);
  const key = await prisma.ethereumKey.findFirst({ where: { id: keyId, custody: 'PERSONAL', userId: user.id, archivedAt: null }, select: { keyType: true } });
  if (!key) return c.json({ error: 'Key not found' }, 404);
  if (key.keyType === 'EXTERNAL') return c.json({ required: false });
  return c.json(await approvalPasskeyOffer(
    prisma, { userId: user.id, sessionId: c.get('session')?.id ?? null }, signTypedDataPasskeyBinding(keyId, checked.typedData),
    TYPED_DATA_SENSITIVITY, undefined, undefined,
    { stepUp: signingStepUp(typedBody.requestOrigin, TYPED_DATA_SUMMARY, undefined, c.req.header('user-agent')) },
  ));
});

// Sign a message (internal - will be called by SDK widget)
// Supports both raw signing and EIP-191 (personal_sign) format
keysRouter.post('/:keyId/sign', async (c) => {
  const originRefusal = rejectNonOpenKeySignRequest(c);
  if (originRefusal) return originRefusal;
  const user = c.get('user');
  const keyId = c.req.param('keyId');
  const body = await c.req.json<SignBody>();
  const deviceUnsupported = deviceTransactionUnsupportedError(body);
  if (deviceUnsupported) return c.json(deviceUnsupported, 400);
  // TC-1486: a SIWE-shaped message is signable only for the origin it names.
  // `requestOrigin` is the postMessage sender the widget verified; absent
  // means unattributed, which is refused. Checked before the key is unsealed.
  // The guard must see exactly what the signer will cover, so the shape is
  // validated first: `message` is a string, and `raw` input is even-length
  // `0x` hex (decoded for the guard below).
  if (typeof body.message !== 'string') {
    return c.json({ error: 'message must be a string' }, 400);
  }
  if (body.format === 'raw' && !hexBytes(body.message)) {
    return c.json({ error: 'raw message must be even-length 0x hex' }, 400);
  }
  const siteEraseRefusal = siteEraseRefusalResponse(body.message);
  if (siteEraseRefusal) return c.json(siteEraseRefusal, 403);
  const orgIssuerRefusal = orgIssuerAuthorizationRefusal(body.message);
  if (orgIssuerRefusal) return c.json(orgIssuerRefusal, 403);
  const registryRefusal = registryRecordRefusalResponse(body);
  if (registryRefusal) return c.json(registryRefusal, 403);
  const invalidSiwe = invalidSiweMessage(body.message);
  if (invalidSiwe) return c.json(invalidSiwe, 400);
  const siweCheck = checkSignableMessage(body.message, body.requestOrigin);
  if (siweCheck.siwe && !siweCheck.ok) {
    return c.json({ error: siweCheck.message, code: 'siwe_origin_refused', reason: siweCheck.code }, 403);
  }
  // The asker is the widget's sender-checked `requestOrigin`, and only when the SIWE named exactly that origin. The raw
  // body field on its own, the Origin header (always OpenKey's own here) and the SIWE domain are not the authority.
  const authority = siweCheck.siwe && siweCheck.ok
    ? originProvisionAuthority(typeof body.requestOrigin === 'string' ? body.requestOrigin : undefined)
    : UNATTRIBUTED_PROVISION_AUTHORITY;
  const appKeyRefusal = appKeyRefusalForMessage(body.message);
  if (appKeyRefusal) {
    return c.json(appKeyRefusalBody(appKeyRefusal, 'non_browser'), appKeyRefusalStatus(appKeyRefusal));
  }
  // TC-2927: an exact share key (`share/<id>`) is signed only for an id OpenKey made for the request, for every
  // site (text and `0x` hex are both read; a ReCap that cannot be read is refused). Checked before unseal.
  const shareRefusal = exactShareKeyRefusalForMessage(body.message);
  if (shareRefusal) {
    return c.json(appKeyRefusalBody(shareRefusal, 'browser'), appKeyRefusalStatus(shareRefusal));
  }
  // TC-3821: an owner's renewal lease (`tinycloud.delegation/renew`) is signed only by OpenKey itself after the owner
  // turns on renewal on an approval screen. A caller-built lease is refused here (text and `0x` hex are both checked)
  // before unseal.
  if (messageCarriesRenewalLease(body.message)) {
    return c.json({ error: RENEWAL_LEASE_NOT_SIGNABLE_MESSAGE, code: RENEWAL_LEASE_NOT_SIGNABLE_CODE }, 403);
  }
  // These bytes cannot be shortened, so more than 7 days of `decrypt` or `key.create` on secret keys (or, with
  // `OPENKEY_NETWORK_DECRYPT_CAP=enabled`, of a whole network's `decrypt`) is refused. Checked before unseal.
  const lifetimeReach = messageExceedsSecretLifetime(body.message, Date.now());
  if (lifetimeReach) {
    return c.json(secretLifetimeBody(lifetimeReach), 400);
  }
  // TC-2927: `decrypt`, `key.create`, `key.block` or `key.unblock` on the encryption network, or on keys outside the
  // site's own `apps/`, is signed only after the owner decided on it on the warning screen. These exact bytes cannot be
  // narrowed, so the screen offers all or nothing and the request says it was shown (`elevatedAcknowledged`). Checked
  // before unseal.
  if (messageHasElevatedPermissions(body.message) && body.elevatedAcknowledged !== true) {
    return c.json({ ...elevatedNotDecidedBody(), code: ELEVATED_NOT_DECIDED_CODE }, 403);
  }
  // Biometric grants (text and `0x` hex are both read): match-only, on their own, at most 365 days, and only with an
  // active biometric release on the account. Checked before the key lookup and unseal. Details: TC-4606.
  const biometricRefusal = await enforceBiometricGuards({ siwe: body.message, userId: user.id });
  if (biometricRefusal) {
    return c.json(biometricRefusalBody(biometricRefusal), BIOMETRIC_REFUSAL_STATUS);
  }

  const key = await prisma.ethereumKey.findFirst({
    where: { id: keyId, ...personalKeyWhere(user.id), archivedAt: null },
  });

  if (!key) {
    return c.json({ error: 'Key not found' }, 404);
  }

  if (key.keyType === 'EXTERNAL') {
    return c.json({ error: 'External keys must be signed client-side' }, 400);
  }

  // A signature on a space host message is the ability to create that space on the node, whichever site holds the
  // signed bytes. TinyCloud's own apps are signed for. Any other site is signed for only to host the owner's own
  // spaces, `default` included, for an owner whose primary space is hosted (`refusesThirdPartySpaceHost`); every other message,
  // including a sign-in that names a space, is signed as before. Checked before the passkey gate and before unseal.
  if (await refusesThirdPartySpaceHost({ prisma, message: body.message, key, authorities: [authority] })) {
    return c.json(await hostSigningRefusalBody(prisma, key), 403);
  }

  // TC-3442: the account's passkey setting, before the key is unsealed. A passkey sign-in the web sign page was opened
  // with covers it for five minutes; the cover is spent the moment this approval passes the gate.
  const webFlow = webFlowIdFromHeader(c.req.header(FLOW_PASSKEY_HEADER));
  const gate = await checkApprovalPasskeySpendingFlow(
    prisma, { userId: user.id, sessionId: c.get('session')?.id ?? null }, signPasskeyBinding(keyId, body),
    messageApprovalSensitivity(body.message, key.address), body.passkeyAssertion, webFlow,
    undefined, undefined,
    { stepUp: signingStepUp(body.requestOrigin, messageApprovalSummary(body.message, key.address), body.approvalStepUpId, c.req.header('user-agent')) },
  );
  if (gate.refusal) return c.json(gate.refusal, 403);
  await clearFlowPasskey(prisma, webFlow);

  const sealingKey = await deriveKeyForRecord(tee, key);
  const privateKey = await unseal(key.sealedBlob!, sealingKey) as Hex;

  // personal_sign adds EIP-191 prefix, raw signs the message directly
  const format = body.format || 'personal_sign';
  // Bound bootstrap's synchronous wait; background work keeps its existing lock/heartbeat. A sign-in that
  // names one of the signer's own spaces (and no account-space entry) waits for that space instead, bounded
  // by the requested-space timeout inside the bootstrap, so the SDK never has to host it itself.
  // The cheap refusals come first, so a message that will be skipped anyway is not parsed a second time.
  const mayHostOwnSpace = format !== 'raw' && process.env.TINYCLOUD_BOOTSTRAP_ON_SIGN !== 'off';
  const siwe = mayHostOwnSpace ? parseTinyCloudSiwe(body.message) : null;
  const waitsForOwnSpace = siwe !== null && requestedOwnSpaceForSiwe(siwe, key.address) !== null;
  const bootstrap = await awaitTinyCloudBootstrapWithinBudget(
    ensureTinyCloudBootstrapForApprovedSign({ prisma, userId: user.id, key, privateKey, message: body.message, format, authority }),
    waitsForOwnSpace ? { budgetMs: OWN_TIMEOUT_BUDGET_MS, ownLogsBackground: true } : {},
  );
  if (bootstrap.status === 'failed') {
    log('error', 'tinycloud_bootstrap_failed', bootstrap.errorCode);
  }

  const signature = await signMessageWithKey(privateKey, format === 'raw' ? { raw: body.message as Hex } : body.message);

  return c.json({
    signature,
    address: key.address,
    format,
    tinycloudBootstrap: bootstrap.status === 'failed'
      ? { status: 'failed', errorCode: bootstrap.errorCode }
      : { status: bootstrap.status },
  });
});

// Sign typed data (EIP-712), behind the same origin gate as /sign.
keysRouter.post('/:keyId/sign-typed-data', async (c) => {
  const originRefusal = rejectNonOpenKeySignRequest(c);
  if (originRefusal) return originRefusal;
  const user = c.get('user');
  const keyId = c.req.param('keyId');
  const body = await c.req.json<{
    domain: any;
    types: any;
    primaryType: string;
    message: any;
    /** TC-3442: `{ challengeToken, response }` for the challenge from `/sign-typed-data/passkey`. */
    passkeyAssertion?: unknown;
    /** Verified origin of the requesting site, as for `/sign`. */
    requestOrigin?: string;
    /** The verified passkey confirmation from another device for this request. */
    approvalStepUpId?: unknown;
  }>();
  if (body === null || typeof body !== 'object') return c.json({ error: 'Invalid typed data: body must be an object' }, 400);
  const orgIssuerTypedRefusal = orgIssuerAuthorizationTypedDataRefusal(body);
  if (orgIssuerTypedRefusal) return c.json(orgIssuerTypedRefusal, 403);
  const registryRefusal = registryTypedDataRefusalResponse(body);
  if (registryRefusal) return c.json(registryRefusal, 403);

  const key = await prisma.ethereumKey.findFirst({
    where: { id: keyId, ...personalKeyWhere(user.id), archivedAt: null },
  });

  if (!key) {
    return c.json({ error: 'Key not found' }, 404);
  }

  if (key.keyType === 'EXTERNAL') {
    return c.json({ error: 'External keys must be signed client-side' }, 400);
  }

  const checked = checkedTypedData(body);
  if (!checked.ok) return c.json({ error: checked.error }, 400);

  // TC-3442: the account's passkey setting, before the key is unsealed.
  const passkeyRefusal = await checkApprovalPasskey(
    prisma, { userId: user.id, sessionId: c.get('session')?.id ?? null }, signTypedDataPasskeyBinding(keyId, checked.typedData),
    TYPED_DATA_SENSITIVITY, body.passkeyAssertion, undefined, undefined,
    { stepUp: signingStepUp(body.requestOrigin, TYPED_DATA_SUMMARY, body.approvalStepUpId, c.req.header('user-agent')) },
  );
  if (passkeyRefusal) return c.json(passkeyRefusal, 403);

  // Unseal and sign
  const sealingKey = await deriveKeyForRecord(tee, key);
  const privateKey = await unseal(key.sealedBlob!, sealingKey) as Hex;

  const { createWalletFromPrivateKey } = await import('@openkey/tee');
  const account = createWalletFromPrivateKey(privateKey);

  const signature = await account.signTypedData({
    domain: body.domain,
    types: body.types,
    primaryType: body.primaryType,
    message: body.message,
  });

  return c.json({
    signature,
    address: key.address,
  });
});

// Get an attestation quote binding a managed key's address to this TEE. The
// quote is issued only after the TEE unseals the key and finds the recorded
// address, so it means: code with this measurement holds the key (TC-1193).
keysRouter.get('/:keyId/quote', async (c) => {
  const user = c.get('user');
  const keyId = c.req.param('keyId');
  // Optional verifier challenge: 16-64 bytes as lowercase hex.
  const nonce = c.req.query('nonce') ?? null;
  if (nonce !== null && !/^[0-9a-f]{32,128}$/.test(nonce)) {
    return c.json({ error: 'invalid_nonce' }, 400);
  }

  const key = await prisma.ethereumKey.findFirst({
    where: { id: keyId, ...personalKeyWhere(user.id), archivedAt: null },
  });

  if (!key) {
    return c.json({ error: 'Key not found' }, 404);
  }

  if (key.keyType === 'EXTERNAL') {
    return c.json({ error: 'External keys are not held in the TEE' }, 400);
  }

  let binding: string;
  let quote: TeeQuote;
  try {
    const privateKey = await unseal(key.sealedBlob!, await deriveKeyForRecord(tee, key)) as Hex;
    if (getAddressFromPrivateKey(privateKey).toLowerCase() !== key.address.toLowerCase()) {
      log('error', 'key_quote_failed', 'quote_key_custody_mismatch');
      return c.json({ error: 'quote_unavailable' }, 503);
    }
    // The quote's REPORTDATA carries SHA-256 of this exact string; it is
    // returned so a verifier can recompute the digest (docs/tee-overview.md).
    binding = JSON.stringify({
      type: 'openkey.key-quote',
      version: 1,
      nonce,
      address: key.address,
      timestamp: Date.now(),
    });
    quote = await tee.getQuote(binding);
  } catch (error) {
    logError('error', 'key_quote_failed', error);
    return c.json({ error: 'quote_unavailable' }, 503);
  }

  return c.json({
    quote: quote.quote,
    eventLog: quote.eventLog,
    binding,
    bindingSha256: quote.reportDataSha256,
    address: key.address,
    inTee: tee.isInTee(),
  });
});

// Make a key the user's primary key: the canonical TinyCloud key that
// `tinycloud:manage-key` signs with and the OAuth canonical identity claim
// names. A TinyCloud signing control, so it takes the same cookie-session,
// OpenKey-origin boundary as the account signing controls.
const PRIMARY_KEY_ERRORS = {
  not_found: { status: 404, message: 'Key not found' },
  external_key: {
    status: 400,
    message: 'An external wallet cannot be your primary key because OpenKey cannot sign with it',
  },
  archived: { status: 400, message: 'Restore this key before making it your primary key' },
  unavailable: { status: 400, message: 'OpenKey cannot sign with this key, so it cannot be your primary key' },
} as const;
const PRIMARY_KEY_ERROR_CODES = {
  not_found: 'key_not_found',
  external_key: 'external_key_not_eligible',
  archived: 'key_archived',
  unavailable: 'key_unavailable',
} as const;

keysRouter.post('/:keyId/primary', async (c) => {
  const rejected = rejectNonBrowserControlRequest(c);
  if (rejected) return rejected;
  const user = c.get('user');
  const keyId = c.req.param('keyId');

  let result;
  try {
    result = await setPrimaryKey(prisma, user.id, keyId);
  } catch (error) {
    if (error instanceof PrimaryKeyConflictError) {
      return c.json({
        error: { code: 'primary_key_conflict', message: 'Your primary key changed at the same time. Reload and try again.' },
      }, 409);
    }
    throw error;
  }

  if (result.kind !== 'changed' && result.kind !== 'unchanged') {
    const failure = PRIMARY_KEY_ERRORS[result.kind];
    return c.json({ error: { code: PRIMARY_KEY_ERROR_CODES[result.kind], message: failure.message } }, failure.status);
  }

  if (result.kind === 'changed') {
    log('info', 'primary_key_changed');
  }

  return c.json({
    changed: result.kind === 'changed',
    key: result.key,
  });
});

// Archive a key (soft delete)
keysRouter.post('/:keyId/archive', async (c) => {
  const user = c.get('user');
  const keyId = c.req.param('keyId');

  const archivedAt = new Date();
  const key = await prisma.ethereumKey.updateMany({
    where: { id: keyId, ...personalKeyWhere(user.id), archivedAt: null },
    data: { archivedAt },
  });

  if (key.count === 0) {
    return c.json({ error: 'Key not found or already archived' }, 404);
  }

  return c.json({ success: true, archivedAt: archivedAt.toISOString() });
});

// Unarchive a key
keysRouter.post('/:keyId/unarchive', async (c) => {
  const user = c.get('user');
  const keyId = c.req.param('keyId');

  const key = await prisma.ethereumKey.updateMany({
    where: { id: keyId, ...personalKeyWhere(user.id), archivedAt: { not: null } },
    data: { archivedAt: null },
  });

  if (key.count === 0) {
    return c.json({ error: 'Key not found or not archived' }, 404);
  }

  return c.json({ success: true });
});
