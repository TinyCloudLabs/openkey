// presentCredential routes, called by OpenKey's own present-credential screen (embedded frame or window).
//
//   POST /prepare           read the owner's held email credentials for one requirement and open a request
//   POST /offer             open a request with no credential read (opening the site as its owner)
//   POST /acquire-start     send a verification code to an email for that request
//   POST /acquire-complete  enter the code: verify the email, save the credential where it can be saved
//   POST /sign              sign the site's challenge for that request
//
// Every route needs an OpenKey browser Origin and a session. The site's audience comes from the screen, which takes it
// only from the verified origin of the page that opened it.
import { Hono, type Context } from 'hono';
import { createWalletFromPrivateKey } from '@openkey/tee';
import { createPrismaClient } from '@openkey/db';
import { completeEmailProof, requestEmailProofCode } from '@tinycloud/node-sdk-credentials/credentials';
import { rejectNonOpenKeySignRequest } from '../middleware/browser-control';
import { requireSession, type SessionContext } from '../middleware/session';
import { log } from '../log';
import { approvalPasskeyOffer, checkApprovalPasskey } from '../services/approval-passkey';
import { egressUserNodeRunner, ownerChosenStorageNode } from '../services/biometrics-storage-host';
import { locateCredentialsSpace, openHeldReader, putHeldRecord } from '../services/credentials-space-client';
import { signManagedKey, unsealManagedKey } from '../services/managed-key-signing';
import { takeOwnNodeAttempt, withOwnNodeSlot } from '../services/own-node-egress';
import {
  createPresentCredentialService,
  PRESENT_CREDENTIAL_PROFILE,
  PresentCredentialError,
  PresentCredentialPasskeyRefusal,
  type EmailVerificationContextClaims,
  type PresentCredentialDeps,
  type PresentCredentialKey,
  type PresentCredentialService,
} from '../services/present-credential';
import { personalKeyWhere, primaryKeyWhere } from '../services/primary-key';
import { resolveSpaceRegistrationPlan } from '../services/space-registration';
import { ownerChoseOwnNode, trustedTinyCloudBootstrapHost } from '../services/tinycloud-bootstrap';
import { canonicalTrustedTinyCloudHost } from '../services/tinycloud-hosts';
import {
  autoRegisterSpace,
  autoRegistrationPlanAllowed,
  spaceAutoRegistrationEnabled,
  type ReadySpaceRegistrationPlan,
} from './space-registration';

let prismaClient: ReturnType<typeof createPrismaClient> | undefined;
const db = () => (prismaClient ??= createPrismaClient());

const KEY_SELECT = {
  id: true, userId: true, address: true, keyType: true, sealedBlob: true, sealingContext: true,
} as const;

function sealed(key: PresentCredentialKey): string {
  if (!key.sealedBlob) throw new Error('This key has no sealed private key.');
  return key.sealedBlob;
}

interface EmailVerificationContextJwtApi {
  signJWT(input: { body: { payload: EmailVerificationContextClaims } }): Promise<{ token: string }>;
}

/** The live dependencies: OpenKey's database, key custody, passkey setting, the owner's storage and OpenCredentials. */
export function livePresentCredentialDeps(): PresentCredentialDeps {
  const runUserNode = egressUserNodeRunner();
  return {
    findKey: async (userId, keyId) => await db().ethereumKey.findFirst({
      where: { id: keyId, ...personalKeyWhere(userId), archivedAt: null },
      select: KEY_SELECT,
    }),
    // The primary key, else the oldest active wallet, so an account with only a wallet still reaches its answer.
    findPrimaryKey: async (userId) => await db().ethereumKey.findFirst({ where: primaryKeyWhere(userId), select: KEY_SELECT })
      ?? await db().ethereumKey.findFirst({
        where: { ...personalKeyWhere(userId), keyType: 'EXTERNAL', archivedAt: null },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        select: KEY_SELECT,
      }),
    unsealKey: async (key) => await unsealManagedKey(key, sealed(key)),
    signText: async (key, message) => await signManagedKey(key, sealed(key), message),
    signBytes: async (key, bytes) => {
      const privateKey = await unsealManagedKey(key, sealed(key));
      return await createWalletFromPrivateKey(privateKey).signMessage({ message: { raw: bytes } });
    },
    passkeyOffer: async (subject, binding, sensitivity) => await approvalPasskeyOffer(db(), subject, binding, sensitivity),
    passkeyCheck: async (subject, binding, sensitivity, assertion) =>
      await checkApprovalPasskey(db(), subject, binding, sensitivity, assertion),
    ownNodeOf: async (key) => await ownerChosenStorageNode(db(), key),
    ownerChoseOwnNode: async (keyId) => await ownerChoseOwnNode(db(), keyId),
    locate: locateCredentialsSpace,
    registration: {
      enabled: spaceAutoRegistrationEnabled,
      plan: async (address) => await resolveSpaceRegistrationPlan({ address, spaceName: 'credentials' }),
      allowed: async (plan, keyId) => await autoRegistrationPlanAllowed(plan as unknown as ReadySpaceRegistrationPlan, keyId),
      register: async (input) => (await autoRegisterSpace({
        userId: input.userId,
        sessionId: input.sessionId,
        key: { id: input.key.id, address: input.key.address },
        plan: input.plan as unknown as ReadySpaceRegistrationPlan,
        requestOrigin: input.requestOrigin,
      })).outcome,
    },
    trustedHost: (nodeUrl) => canonicalTrustedTinyCloudHost(nodeUrl, trustedTinyCloudBootstrapHost()),
    openReader: async (input) => await openHeldReader(input),
    putRecord: async (input) => await putHeldRecord(input),
    runUserNode: async (host, fn) => await runUserNode(host, fn),
    takeOwnNodeAttempt: (userId) => takeOwnNodeAttempt(userId),
    withOwnNodeSlot,
    requestEmailCode: async (input) => await requestEmailProofCode({
      address: input.address,
      holder: input.holder,
      profile: PRESENT_CREDENTIAL_PROFILE,
      allowHeldProfile: true,
      fetch: input.fetch,
      now: input.now,
    }),
    completeEmailCode: async (input) => await completeEmailProof({
      pending: input.pending,
      code: input.code,
      holder: input.holder,
      allowHeldProfile: true,
      fetch: input.fetch,
      signal: input.signal,
    }),
    signEmailVerificationContext: async (payload) => {
      const { auth } = await import('../auth');
      return (await (auth.api as typeof auth.api & EmailVerificationContextJwtApi).signJWT({ body: { payload } })).token;
    },
    onEvent: (event) => log('info', `present_credential_${event}`),
  };
}

type Handler = keyof Pick<PresentCredentialService, 'prepare' | 'offer' | 'acquireStart' | 'acquireComplete' | 'sign'>;

export function createPresentCredentialRouter(service: PresentCredentialService) {
  const router = new Hono<SessionContext>();

  router.use('*', async (c, next) => {
    const rejected = rejectNonOpenKeySignRequest(c);
    if (rejected) return rejected;
    // An embedded frame signs in with its session token; the cookie is not read alongside it.
    if (c.req.header('authorization')) {
      const headers = new Headers(c.req.raw.headers);
      headers.delete('cookie');
      c.req.raw = new Request(c.req.raw, { headers });
    }
    await next();
  });
  router.use('*', requireSession);

  const handle = (method: Handler) => async (c: Context<SessionContext>) => {
    const body = await c.req.json().catch(() => null);
    const subject = { userId: c.get('user').id, sessionId: c.get('session').id };
    try {
      return c.json(await service[method](subject, body));
    } catch (error) {
      if (error instanceof PresentCredentialPasskeyRefusal) {
        return c.json({ ...error.refusal, passkey: error.passkey }, 403);
      }
      if (error instanceof PresentCredentialError) {
        return c.json({ error: error.message, code: error.code }, error.status);
      }
      log('error', 'present_credential_failed');
      return c.json({ error: 'OpenKey could not finish this request. Try again.', code: 'unavailable' }, 500);
    }
  };

  router.post('/prepare', handle('prepare'));
  router.post('/offer', handle('offer'));
  router.post('/acquire-start', handle('acquireStart'));
  router.post('/acquire-complete', handle('acquireComplete'));
  router.post('/sign', handle('sign'));
  return router;
}

export const presentCredentialRouter = createPresentCredentialRouter(createPresentCredentialService(livePresentCredentialDeps()));
