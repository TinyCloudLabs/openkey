// Fixtures for the presentCredential tests: an issuer key, held email credentials minted under it, an account whose
// signatures are real, and in-memory stand-ins for the owner's storage, the passkey setting and OpenCredentials.
import { createHash, createPrivateKey, generateKeyPairSync, randomUUID, sign as edSign } from 'node:crypto';
import { getAddress, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { parseIssuerSet, type IssuerSet } from '@tinycloud/sdk-core-credentials/held-credentials';
import { ACCOUNT_BINDING_DOMAIN, CREDENTIAL_ACQUISITION_PROTOCOL } from '@openkey/capability-review';
import type { EmailProofPending, EmailProofResult, HolderSigner } from '@tinycloud/node-sdk-credentials/credentials';
import type { ApprovalBinding, ApprovalSensitivity } from '../services/approval-passkey';
import {
  PRESENT_CREDENTIAL_BINDING,
  PRESENT_CREDENTIAL_DID_METHODS,
  PRESENT_CREDENTIAL_ISSUER_SET,
  PRESENT_CREDENTIAL_PROFILE,
  PRESENT_CREDENTIAL_VCT,
  type PasskeyOffer,
  type PresentCredentialDeps,
  type PresentCredentialKey,
} from '../services/present-credential';
import type { CredentialsSpaceLocation } from '../services/credentials-space-client';

export const NOW = new Date('2026-12-18T12:00:00.000Z');
export const TINYCLOUD = 'https://node.tinycloud.xyz';
export const DAY_S = 86_400;
export const ISSUER = PRESENT_CREDENTIAL_ISSUER_SET.issuers[0]!;

const b64u = (bytes: Uint8Array | string) => Buffer.from(bytes).toString('base64url');

const issuerKeys = generateKeyPairSync('ed25519');
const issuerX = issuerKeys.publicKey.export({ format: 'jwk' }).x as string;

/** The pinned issuer entry with a test key in place of the production one. */
export function testIssuerSet(): IssuerSet {
  return parseIssuerSet({
    ...PRESENT_CREDENTIAL_ISSUER_SET,
    issuers: [{ ...ISSUER, publicKey: issuerX }],
  }, { didMethods: PRESENT_CREDENTIAL_DID_METHODS });
}

export function newAccount() {
  const privateKey = generatePrivateKey();
  const account = privateKeyToAccount(privateKey);
  const address = getAddress(account.address);
  return { privateKey, account, address, did: `did:pkh:eip155:1:${address}` };
}
export type TestAccount = ReturnType<typeof newAccount>;

/** A held email credential for `ownerDid`, signed by the test issuer key. */
export function mintCredential(input: {
  ownerDid: string;
  email: string;
  issuedAt?: Date;
  lifetimeS?: number;
  signer?: ReturnType<typeof createPrivateKey>;
}): string {
  const iat = Math.floor((input.issuedAt ?? new Date(NOW.getTime() - 3_600_000)).getTime() / 1000);
  const disclosures = [
    ['email', input.email],
    ['emailDomain', input.email.slice(input.email.indexOf('@') + 1)],
  ].map(([name, value]) => b64u(JSON.stringify([randomUUID(), name, value])));
  const payload = {
    iss: ISSUER.issuerDid,
    sub: input.ownerDid,
    iat,
    nbf: iat,
    exp: iat + (input.lifetimeS ?? 365 * DAY_S),
    jti: `urn:uuid:${randomUUID()}`,
    vct: PRESENT_CREDENTIAL_VCT,
    profile: PRESENT_CREDENTIAL_PROFILE,
    profileVersion: 1,
    holderBinding: { did: input.ownerDid, signingDomain: ACCOUNT_BINDING_DOMAIN },
    status: { method: 'none' },
    _sd_alg: 'sha-256',
    _sd: disclosures.map((text) => createHash('sha256').update(text, 'ascii').digest('base64url')),
  };
  const header = { alg: 'EdDSA', typ: 'vc+sd-jwt', kid: ISSUER.kid };
  const signingInput = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  const signature = edSign(null, Buffer.from(signingInput, 'ascii'), input.signer ?? issuerKeys.privateKey);
  return `${signingInput}.${b64u(signature)}~${disclosures.join('~')}~`;
}

/** A foreign issuer key: credentials signed with it do not verify under the pinned set. */
export const foreignIssuerKey = generateKeyPairSync('ed25519').privateKey;

/** The account binding OpenCredentials asks the holder to sign. */
export function accountBindingText(holderDid: string, overrides: Record<string, unknown> = {}): string {
  const issuedAt = NOW.toISOString();
  const body = {
    type: ACCOUNT_BINDING_DOMAIN,
    protocol: CREDENTIAL_ACQUISITION_PROTOCOL,
    profile: PRESENT_CREDENTIAL_PROFILE,
    profileVersion: 1,
    issuer: PRESENT_CREDENTIAL_BINDING.issuer,
    issuerKid: ISSUER.kid,
    holderDid,
    audience: PRESENT_CREDENTIAL_BINDING.audience,
    credentialLifetimeSeconds: 365 * DAY_S,
    issuedAt,
    expiresAt: new Date(NOW.getTime() + 600_000).toISOString(),
    requestId: 'req-1',
    challengeNonce: 'nonce-1',
    jti: `urn:uuid:${randomUUID()}`,
    descriptorDigest: 'descriptor',
    requirementDigest: 'requirement',
    normalizedClaimsDigest: 'claims',
    openerOrigin: 'https://localhost',
    completionOrigin: 'https://localhost',
    completionContext: 'sdk-acquisition',
    ...overrides,
  };
  return `${ACCOUNT_BINDING_DOMAIN}\0${JSON.stringify(body)}`;
}

type KvEntry = { key: string; value: unknown };

export class FakeStore {
  readonly records = new Map<string, unknown>();
  readonly reads: { host: string; userNode: boolean; ownerDid: string }[] = [];
  readonly listCalls: { prefix?: string; limit?: number }[] = [];
  readonly getCalls: string[] = [];
  readonly writes: { host: string; exactKey: string; userNode: boolean }[] = [];
  failReads = false;
  failWrites = false;

  put(entry: KvEntry) {
    this.records.set(entry.key, entry.value);
  }

  reader(host: string, userNode: boolean, ownerDid: string) {
    this.reads.push({ host, userNode, ownerDid });
    if (this.failReads) throw new Error('node unavailable');
    return {
      list: async (options?: { prefix?: string; limit?: number }) => {
        this.listCalls.push({ ...options });
        const keys = [...this.records.keys()].filter((key) => key.startsWith(options?.prefix ?? ''));
        return { ok: true, data: { keys } };
      },
      get: async (key: string) => {
        this.getCalls.push(key);
        return this.records.has(key) ? { ok: true, data: { data: this.records.get(key) } } : { ok: false };
      },
    };
  }
}

export type Harness = ReturnType<typeof harness>;

/** A presentCredential service's dependencies, all in memory, with every call recorded. */
export function harness(options: { account?: TestAccount; keyType?: string } = {}) {
  const owner = options.account ?? newAccount();
  const clock = { now: new Date(NOW) };
  const key: PresentCredentialKey = {
    id: 'key-primary',
    userId: 'user-1',
    address: owner.address,
    keyType: options.keyType ?? 'MANAGED',
    sealedBlob: options.keyType === 'EXTERNAL' ? null : 'sealed',
    sealingContext: null,
  };
  const otherKeys = new Map<string, PresentCredentialKey>();
  const store = new FakeStore();
  const signed: string[] = [];
  const signedBytes: string[] = [];
  const passkeyChecks: { binding: ApprovalBinding; sensitivity: ApprovalSensitivity; assertion: unknown }[] = [];
  const passkeyOffers: { binding: ApprovalBinding; sensitivity: ApprovalSensitivity }[] = [];
  const unseals: string[] = [];
  const witness = {
    sent: [] as string[],
    completed: 0,
    rejectNext: null as null | { code: string; recoverable: boolean },
    bindingOverrides: {} as Record<string, unknown>,
    issueFor: null as null | string,
    issueSigner: undefined as undefined | ReturnType<typeof createPrivateKey>,
    signerArmedAtRequest: null as null | boolean,
  };
  const egress = { hosts: [] as string[], attempts: 0, allow: true, slots: 0 };
  const registration = {
    enabled: true,
    plan: { state: 'ready', spaceName: 'credentials', targetSequence: 0, host: { nodeUrl: TINYCLOUD, nodeDid: 'did:key:node', placement: 'tinycloud' } } as
      { state: string } | { state: 'ready'; spaceName: string; targetSequence: number; host: { nodeUrl: string; nodeDid: string; placement: string } },
    allowed: true,
    outcome: 'published',
    registered: 0,
  };
  const state = {
    location: { trustedHost: TINYCLOUD, ownNodeHost: null } as CredentialsSpaceLocation,
    ownNode: null as string | null,
    choseOwnNode: false,
    passkey: null as null | ((sensitivity: ApprovalSensitivity, assertion: unknown) => 'ok' | 'required' | 'invalid'),
  };

  const deps: PresentCredentialDeps = {
    now: () => new Date(clock.now),
    issuerSet: testIssuerSet,
    findKey: async (userId, keyId) => (userId === key.userId ? (keyId === key.id ? key : otherKeys.get(keyId) ?? null) : null),
    findPrimaryKey: async (userId) => (userId === key.userId ? key : null),
    unsealKey: async (k) => {
      unseals.push(k.id);
      return owner.privateKey;
    },
    signText: async (_k, message) => {
      signed.push(message);
      return await owner.account.signMessage({ message });
    },
    signBytes: async (_k, bytes) => {
      signedBytes.push(new TextDecoder().decode(bytes));
      return await owner.account.signMessage({ message: { raw: bytes } });
    },
    passkeyOffer: async (_subject, binding, sensitivity): Promise<PasskeyOffer> => {
      passkeyOffers.push({ binding, sensitivity });
      return state.passkey ? { required: true, challengeToken: `token-${passkeyOffers.length}`, options: {} } : { required: false };
    },
    passkeyCheck: async (_subject, binding, sensitivity, assertion) => {
      passkeyChecks.push({ binding, sensitivity, assertion });
      const verdict = state.passkey?.(sensitivity, assertion) ?? 'ok';
      if (verdict === 'ok') return null;
      return verdict === 'required'
        ? { error: 'Confirm with your passkey.', code: 'passkey_approval_required' } as never
        : { error: 'That passkey did not match.', code: 'passkey_approval_invalid' } as never;
    },
    ownNodeOf: async () => state.ownNode,
    ownerChoseOwnNode: async () => state.choseOwnNode,
    locate: async () => state.location,
    registration: {
      enabled: async () => registration.enabled,
      plan: async () => registration.plan,
      allowed: async () => registration.allowed,
      register: async () => {
        registration.registered += 1;
        return { state: registration.outcome };
      },
    },
    trustedHost: (url) => (url === TINYCLOUD ? TINYCLOUD : null),
    openReader: async (input) => store.reader(input.host, input.userNode, input.ownerDid) as never,
    putRecord: async (input) => {
      store.writes.push({ host: input.host, exactKey: input.exactKey, userNode: input.userNode === true });
      if (store.failWrites) return false;
      store.put({ key: input.exactKey, value: input.record });
      return true;
    },
    runUserNode: async (host, fn) => {
      egress.hosts.push(host);
      return await fn(`${host}`);
    },
    takeOwnNodeAttempt: () => {
      egress.attempts += 1;
      return egress.allow;
    },
    withOwnNodeSlot: async (work) => {
      egress.slots += 1;
      return await work();
    },
    requestEmailCode: async (input) => {
      witness.sent.push(input.address);
      try {
        await input.holder.sign(new TextEncoder().encode(accountBindingText(owner.did)));
        witness.signerArmedAtRequest = true;
      } catch {
        witness.signerArmedAtRequest = false;
      }
      return { type: 'TinyCloudEmailProofPending', address: input.address, holderDid: input.holder.did } as unknown as EmailProofPending;
    },
    completeEmailCode: async (input) => {
      if (witness.rejectNext) {
        const failure = Object.assign(new Error('refused'), witness.rejectNext);
        witness.rejectNext = null;
        throw failure;
      }
      witness.completed += 1;
      await completeWithHolder(input.holder, owner.did, witness.bindingOverrides);
      const email = witness.issueFor ?? input.pending.address;
      const credential = mintCredential({
        ownerDid: owner.did, email, issuedAt: clock.now,
        ...(witness.issueSigner ? { signer: witness.issueSigner } : {}),
      });
      return { envelope: { credential } } as unknown as EmailProofResult;
    },
    witnessFetch: (async () => {
      throw new Error('no network in tests');
    }) as unknown as typeof fetch,
  };

  return {
    owner, key, otherKeys, clock, store, signed, signedBytes, passkeyChecks, passkeyOffers, unseals, witness, egress,
    registration, state, deps,
    subject: { userId: 'user-1', sessionId: 'session-1' },
  };
}

async function completeWithHolder(holder: HolderSigner, did: string, overrides: Record<string, unknown>): Promise<Hex> {
  const signature = await holder.sign(new TextEncoder().encode(accountBindingText(did, overrides)));
  return `0x${Buffer.from(signature).toString('hex')}` as Hex;
}

export const EMAIL_DOMAIN_REQUIREMENT = {
  kind: 'emailDomain',
  profile: PRESENT_CREDENTIAL_PROFILE,
  vct: PRESENT_CREDENTIAL_VCT,
  domains: ['acme.com'],
  discloseClaims: ['emailDomain'],
  acceptedIssuers: [{ issuerDid: ISSUER.issuerDid }],
};

export const EXACT_EMAIL_REQUIREMENT = {
  kind: 'exactEmail',
  profile: PRESENT_CREDENTIAL_PROFILE,
  vct: PRESENT_CREDENTIAL_VCT,
  discloseClaims: ['email'],
  acceptedIssuers: [{ issuerDid: ISSUER.issuerDid, kid: ISSUER.kid }],
};

export const NONCE = 'n0nceN0nceN0nceN0nceN0nce12';
