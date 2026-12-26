// OpenKey SDK - Browser client for third-party apps
// Provides "Sign with OpenKey" functionality via popup or iframe

import {
  generateCodeVerifier,
  generateCodeChallenge,
  generateState,
  buildAuthorizationUrl,
} from '@openkey/core';
import { OpenKeyNostr } from './nostr';
import { hasTransientUserActivation, isEmbeddedAppWebView, isUsablePopup, popupUnavailableError } from './popup-capability';
import {
  createPresentCredentialSession,
  framesCanConfirm,
  presentCredentialError,
  validatePresentCredentialRequest,
  type PresentCredentialRequestV1,
  type PresentCredentialResultV1,
} from './present-credential';

export { OpenKeyNostr } from './nostr';
export {
  PRESENT_CREDENTIAL_ISSUERS,
  validatePresentCredentialRequest,
  validatePresentCredentialChallenge,
} from './present-credential';
export type {
  PresentCredentialRequirementV1,
  PresentCredentialChallengeV1,
  PresentCredentialRequestV1,
  PresentCredentialResultV1,
  PresentCredentialError,
  PresentCredentialErrorCode,
} from './present-credential';
export type {
  UnsignedNostrEvent,
  SignedNostrEvent,
  NostrIdentity,
  NostrError,
} from './nostr';

export interface EIP1193Provider {
  request(args: { method: string; params?: any[] }): Promise<any>;
}

interface EIP6963ProviderInfo {
  uuid: string;
  name: string;
  icon: string;
  rdns: string;
}

interface EIP6963ProviderDetail {
  info: EIP6963ProviderInfo;
  provider: EIP1193Provider;
}

export type OpenKeyMode = 'iframe' | 'popup' | 'redirect';

export interface OpenKeyConfig {
  /** OpenKey host URL (default: https://openkey.so) */
  host?: string;
  /** OAuth API host URL (default: derived from host by prefixing 'api.') */
  oauthHost?: string;
  /** App identifier for display */
  appName?: string;
  /** UI mode: 'iframe' (default), 'popup', or 'redirect' */
  mode?: OpenKeyMode;
  /** App-provided wallet provider for external key signing */
  externalProvider?: EIP1193Provider;
}

/**
 * What the app says about a `signMessage()` request, for OpenKey's sign screen to show as the app's own words. It is
 * display-only: the signed bytes are the `message` and nothing here is signed or stored. OpenKey shows it beneath the
 * verified origin, marked as unchecked, and leaves out any part it does not accept (a name that imitates OpenKey or a
 * TinyCloud product, an image that is not a small PNG, JPEG or WebP data URI).
 */
export type SignMessagePresentationV1 = Pick<CapabilityPresentationEnvelopeV1, 'protocolVersion' | 'displayName' | 'reason'> & {
  /** Who the grant is for, such as "Notes in Acme". */
  onBehalfOf?: string;
  /** A `data:image/png|jpeg|webp;base64,...` URI of at most 32768 characters. */
  iconUrl?: string;
};

export interface SignMessageRequest {
  message: string;
  keyId?: string; // If not provided, user selects
  /** Sent only to an OpenKey window that reports it can show it (`openkey:ready` with `presentation: 1`). */
  presentation?: SignMessagePresentationV1;
}

/** The fields of a `signMessage()` presentation that go on the wire; nothing else the caller attached is sent. */
function signMessagePresentationField(presentation: SignMessagePresentationV1): SignMessagePresentationV1 {
  const { protocolVersion, displayName, reason, onBehalfOf, iconUrl } = presentation;
  return { protocolVersion, displayName, reason, onBehalfOf, iconUrl };
}

/**
 * A plain sign request (one with no `protocolVersion`; the TinyCloud authorization request carries its own
 * presentation) keeps its `presentation` only for an OpenKey window whose `openkey:ready` says `presentation: 1`.
 */
function messageForWidget(message: object, ready: { presentation?: unknown }): object {
  if (ready.presentation === 1 || !('presentation' in message) || 'protocolVersion' in message) return message;
  return Object.fromEntries(Object.entries(message).filter(([field]) => field !== 'presentation'));
}

export interface SignTypedDataRequest {
  domain: {
    name?: string;
    version?: string;
    chainId?: number;
    verifyingContract?: string;
  };
  types: Record<string, Array<{ name: string; type: string }>>;
  primaryType: string;
  message: Record<string, unknown>;
  keyId?: string;
}

export interface SignResult {
  signature: string;
  address: string;
}

export interface AuthResult {
  address: string;
  keyId: string;
  keyType: 'MANAGED' | 'EXTERNAL';
}

/**
 * What {@link OpenKey.setupAccount} resolves with. `published`: OpenKey set the account up on TinyCloud hosting and
 * published its location record. `present`: the account has a location record; nothing was written. `skipped`: the
 * owner chose Skip and went on without setting the account up; nothing was written, and the app continues without it.
 * None carries the account's address or node: the app reads the registry itself.
 */
export interface AccountSetupResult {
  outcome: 'published' | 'present' | 'skipped';
}

export type SpaceRegistrationOutcome = 'published' | 'present' | 'skipped';

export interface SpaceRegistrationRequestOptions {
  spaceName: string;
  keyId?: string;
}

export interface SpaceRegistrationResult {
  outcome: SpaceRegistrationOutcome;
}

/**
 * Confirmation returned by {@link OpenKey.signOut}. `requestId` is generated
 * by the SDK and echoed by the OpenKey-owned widget, so callers can associate
 * the acknowledgement with the sign-out they initiated.
 */
export interface SignOutAcknowledgement {
  requestId: string;
  /**
   * Whether the widget confirmed that the previous bearer no longer
   * authenticates. `false` means the SDK is locally signed out, but remote
   * revocation could not be verified.
   */
  revoked: boolean;
}

/**
 * The server's definite refusals of a signing request. Asking again with the same request cannot succeed.
 * `APP_KEY_GRANT_REFUSED`: the request asks for an encryption key this website may not be granted.
 * `ACCOUNT_SETUP_COMPLETED`: the owner set the account up from the sign widget and the request is refused a second
 * time: setup created the account's spaces, so the app asks without hosting them.
 * `ACCOUNT_SETUP_SKIPPED`: the owner chose Skip on the sign widget's setup step: the account is not set up, so the app
 * asks without hosting the account's spaces (or continues without them).
 */
export type OpenKeyRefusalCode =
  | 'APP_KEY_GRANT_REFUSED' | 'KEY_DELETE_NOT_GRANTABLE' | 'INVALID_SIWE_RECAP' | 'ACCOUNT_SETUP_COMPLETED' | 'ACCOUNT_SETUP_SKIPPED';

export interface OpenKeyError {
  code:
    | 'USER_CANCELLED' | 'POPUP_BLOCKED' | 'TIMEOUT' | 'NO_KEY' | 'UNAUTHORIZED' | 'UNKNOWN' | 'STATE_MISMATCH'
    | 'ACCOUNT_SETUP_FAILED' | 'ACCOUNT_SETUP_UNAVAILABLE'
    | 'SPACE_REGISTRATION_FAILED' | 'SPACE_REGISTRATION_UNAVAILABLE' | OpenKeyRefusalCode
    | 'INVALID_ORIGIN' | 'ISSUER_NOT_ALLOWED' | 'INVALID_REQUEST' | 'NOT_PRESENTED' | 'EXTERNAL_WALLET_UNSUPPORTED';
  message: string;
  /** On `EXTERNAL_WALLET_UNSUPPORTED` from `presentCredential`: the account the user chose to continue with. */
  accountDid?: string;
  /** On `EXTERNAL_WALLET_UNSUPPORTED` from `presentCredential`: the wallet key the user chose to continue with. */
  keyId?: string;
  /** On `POPUP_BLOCKED`: `'embedded-webview'` when the page runs in an app WebView that cannot open popups. */
  reason?: 'embedded-webview';
  /** On `ACCOUNT_SETUP_UNAVAILABLE` or `SPACE_REGISTRATION_UNAVAILABLE`: where the owner finishes setup (TinyCloud One). */
  setupUrl?: string;
}

/** The widget reports a definite refusal as `{ code: 'UNKNOWN', message: <refusal code> }`. */
const REFUSAL_CODES: ReadonlySet<string> = new Set<OpenKeyRefusalCode>([
  'APP_KEY_GRANT_REFUSED', 'KEY_DELETE_NOT_GRANTABLE', 'INVALID_SIWE_RECAP', 'ACCOUNT_SETUP_COMPLETED', 'ACCOUNT_SETUP_SKIPPED',
]);

// ======= OAuth 2.1 Types =======

/** OAuth configuration for third-party apps */
export interface OAuthConfig {
  /** OAuth client_id (registered with OpenKey) */
  clientId: string;
  /** Redirect URI (must match registered URI) */
  redirectUri: string;
  /** State parameter for CSRF protection (auto-generated if not provided) */
  state?: string;
}

/** Result from OAuth authorization */
export interface OAuthResult {
  /** Authorization code (exchange for tokens) */
  code: string;
  /** State parameter (verify matches request) */
  state: string;
}

/** Response from token exchange */
export interface OAuthTokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  id_token: string;
  scope: string;
  refresh_token?: string;
}

// ======= Versioned TinyCloud authorization protocol =======
//
// This protocol replaces the legacy `signMessage()` path for TinyCloud
// SIWE-ReCap requests. It preserves the legacy exact-byte behavior for
// existing callers: `signMessage()` continues to sign the caller's exact
// bytes and OpenKey NEVER rewrites them. Callers who want to let the user
// narrow the requested capabilities call `authorizeTinyCloud()` instead.
//
// The response carries `signedMessage` — the exact bytes the signature
// verifies against. TinyCloud completes the session with these bytes, not
// the caller's original request. See `NodeUserAuthorization` in the
// js-sdk for the consumer side of this contract.

/** The key the person chose in the first step of {@link OpenKey.beginTinyCloudSignIn}. */
export interface TinyCloudSignInIdentity {
  readonly address: string;
  readonly chainId: number;
  readonly keyId: string;
  readonly keyType: 'MANAGED' | 'EXTERNAL';
  /** Fresh for each sign-in. */
  readonly requestId: string;
}

/** A sign-in started by {@link OpenKey.beginTinyCloudSignIn}. */
export interface TinyCloudSignInContinuation {
  /**
   * Runs the sign-in in the window opened at the start: the person picks a key, `prepare` builds the request for that
   * key, and the same window shows the approval. Resolves only after the `verify` given at the start accepted the
   * result. Can be called once.
   */
  authorize(prepare: (identity: TinyCloudSignInIdentity) => Promise<TinyCloudAuthorizationRequestV1>): Promise<TinyCloudAuthorizationResultV1>;
  /** Closes the window if the sign-in has not finished with it. Safe to call at any time, more than once. */
  cancel(): void;
}

/** The options of {@link OpenKey.beginTinyCloudSignIn}. */
export interface BeginTinyCloudSignInOptions {
  /** The chain of the signing key, or a function that resolves it once the key is known. */
  chainId: number | (() => Promise<number>);
  /** UI mode: defaults to the OpenKey instance's resolved mode ('iframe' by default). */
  mode?: OpenKeyMode;
  /**
   * Checks the signed result before `authorize` resolves. Return true to accept it; returning false or throwing
   * rejects the sign-in.
   */
  verify(input: {
    result: TinyCloudAuthorizationResultV1;
    identity: TinyCloudSignInIdentity;
    request: TinyCloudAuthorizationRequestV1;
    origin: string;
  }): Promise<boolean>;
}

export interface TinyCloudAuthorizationRequestV1 {
  protocolVersion: 1;
  /** Suggested SIWE (may be edited server-side before signing). */
  siwe: string;
  /** The keyId the user picked, if the caller has one in mind. */
  keyId?: string;
  /**
   * The session-key JWK bound to `siwe`. Required so the server can
   * regenerate a narrowed SIWE tied to the SAME session key when the
   * user removes capabilities. Passing a mismatched jwk (or omitting it
   * when the widget attempts to narrow) causes the /authorize-sign call
   * to fail — never a silent fallback to the caller's exact bytes.
   */
  jwk?: Record<string, unknown>;
  /**
   * The TinyCloud host the resulting session will activate against.
   * Bound into the /authorize-sign-prepare context so /authorize-sign
   * cannot swap hosts server-side. Optional for callers that do not
   * plan to activate a delegation (they should still forward it when
   * known; the empty string is treated as "unknown").
   */
  host?: string;
  /** Optional presentation envelope (name, reason, manifest). */
  presentation?: CapabilityPresentationEnvelopeV1;
  /**
   * Set only when the caller accepts a signed message whose `Expiration Time`
   * differs from `siwe` (shorter or longer): OpenKey then shows "This app's access
   * to your data lasts …" with the time under "How long it lasts", and signs the time the user picks. Read the signed
   * expiry from the returned `signedMessage`. Forwarded only when literally `true`.
   */
  expiryChangeable?: boolean;
  /**
   * Asks OpenKey to offer the owner automatic renewal for this grant, for up to `leaseLifetimeSeconds` (at most one
   * year). Needs `expiryChangeable: true`: renewing sensitive access shortens the signed expiry to 7 days. OpenKey
   * shows its renewal checkbox only where renewal is available; `purpose: 'standing'` (ongoing access, such as an app
   * sign-in) lets the box start ticked, `'task'` or none leaves it unticked. The owner decides; read `renewalChoice`
   * and `renewal` from the result.
   */
  renewal?: TinyCloudRenewalRequestV1;
  /**
   * Also asks for voiceprint access to the owner's Biometrics space, on a second screen of the same approval window.
   * The grant is signed to the session key in `siwe`.
   */
  biometrics?: TinyCloudBiometricsRequestV1;
}

/** The voiceprint ask. The voiceprint is never exported and no audio is stored; both are stated, not optional. */
export interface TinyCloudBiometricsRequestV1 {
  modality: 'voiceprint';
  /** `match` checks a voice against the saved voiceprint; `enroll` saves (replaces) it. */
  actions: Array<'match' | 'enroll'>;
  /** Shown to the owner. Up to 280 characters each. */
  purpose: string;
  retention: string;
  exported: false;
  audioStored: false;
  /** How long the grant lasts: 60 seconds to one year; 30 days when unset. */
  durationSeconds?: number;
  legalEntity?: string;
}

/** The owner's answer to the voiceprint ask. */
export type TinyCloudBiometricsResultV1 =
  | {
      status: 'granted';
      delegationCid: string;
      /** base64url JSON `{siwe, signature}`. */
      delegation: string;
      ownerDid: string;
      spaceId: string;
      expiresAt: string;
      actions: Array<'match' | 'enroll'>;
      /** Base URL of `/match`, `/enroll`, `/status` and `/revoke`, called with session-key invocations. */
      invokeUrl: string;
      /** Host of the node that keeps the Biometrics space; null when OpenKey has none configured. */
      storageHost: string | null;
    }
  | { status: 'declined' }
  | { status: 'error'; code: string };

export interface TinyCloudRenewalRequestV1 {
  version: 1;
  /** The longest renewal the app accepts, in seconds. */
  leaseLifetimeSeconds: number;
  purpose?: 'standing' | 'task';
}

/**
 * The owner-signed renewal lease for a renewing grant, in the shape of the js-sdk approval-renewal codec
 * (`parseApprovalRenewal` in `@tinycloud/share-envelope`). The lease lets the node's renewer renew exactly
 * `receipt.originalCid` until `receipt.leaseExpiresAt`, and nothing else. Signed, not admitted: OpenKey has not sent
 * it to the node, and records it so the owner's stops can revoke it (`receipt` is the codec's field name). Once the
 * grant is registered with its node, the app has the node admit the lease by passing these fields to
 * `admitOwnerRenewalLease` in `@tinycloud/sdk-core`, which returns the same values. Until then nothing renews.
 */
export interface TinyCloudSignedRenewalLeaseV1 {
  version: 1;
  approvedLeaseLifetimeSeconds: number;
  approvedAt: string;
  receipt: {
    originalCid: string;
    leaseCid: string;
    leaseAuthorization: string;
    leaseExpiresAt: string;
    leaseGeneration: 1;
    /** The node's renewer identity as it publishes it at `/.well-known/tinycloud/node-keys`. */
    nodeIdentity: { nodeDid: string; renewerDid: string; renewerPublicKey: string; renewerEpoch: number };
  };
}

export interface TinyCloudAuthorizationResultV1 {
  protocolVersion: 1;
  /** EIP-55 signer address. */
  address: string;
  /** Signature over `signedMessage`. */
  signature: string;
  /** The EXACT bytes the signature verifies against. Never the caller's original. */
  signedMessage: string;
  /** The action IDs the user (or default consent) selected. */
  selectedActionKeys: string[];
  /** Effective grant set after any narrowing. */
  permissions: Array<{
    service: string;
    space: string;
    path: string;
    actions: string[];
  }>;
  /**
   * Set when the request asked for renewal and OpenKey offered it: `'leased'` (the owner turned renewal on; `renewal`
   * holds the signed lease for the app to have its node admit) or `'finite'` (the grant ends at its signed expiry).
   * Unset when renewal was not offered.
   */
  renewalChoice?: 'finite' | 'leased';
  renewal?: TinyCloudSignedRenewalLeaseV1;
  /** Set when the request asked for `biometrics`. Declining it does not fail the sign-in. */
  biometrics?: TinyCloudBiometricsResultV1;
}

const MAX_RENEWAL_LEASE_SECONDS = 365 * 86_400;

const BIOMETRICS_FIELDS = new Set(['modality', 'actions', 'purpose', 'retention', 'exported', 'audioStored', 'durationSeconds', 'legalEntity']);

/** The widget's copy of `request.biometrics`, checked so a malformed ask fails in the app. OpenKey checks it again. */
export function biometricsRequestField(request: Pick<TinyCloudAuthorizationRequestV1, 'biometrics'>): { biometrics?: TinyCloudBiometricsRequestV1 } {
  const value = request.biometrics as unknown;
  if (value === undefined) return {};
  const bad = (what: string): never => { throw new Error(`authorizeTinyCloud: biometrics.${what}`); };
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return bad('must be an object');
  const ask = value as Record<string, unknown>;
  for (const key of Object.keys(ask)) if (!BIOMETRICS_FIELDS.has(key)) bad(`${key} is not a known field`);
  if (ask.modality !== 'voiceprint') bad("modality must be 'voiceprint'");
  const actions = ask.actions;
  if (!Array.isArray(actions) || actions.length === 0 || new Set(actions).size !== actions.length
    || !actions.every((action) => action === 'match' || action === 'enroll')) bad("actions must be 'match' and/or 'enroll'");
  if (ask.exported !== false) bad('exported must be false');
  if (ask.audioStored !== false) bad('audioStored must be false');
  const text = (field: string, max: number) => {
    const v = ask[field];
    if (typeof v !== 'string' || v.trim() === '' || v.length > max) bad(`${field} must be 1-${max} characters`);
    if (/[\p{Cc}\p{Cf}\u2028\u2029]/u.test(v as string)) bad(`${field} must not contain control or format characters`);
  };
  text('purpose', 280);
  text('retention', 280);
  if (ask.legalEntity !== undefined) text('legalEntity', 200);
  const seconds = ask.durationSeconds;
  if (seconds !== undefined && (typeof seconds !== 'number' || !Number.isSafeInteger(seconds) || seconds < 60 || seconds > MAX_RENEWAL_LEASE_SECONDS)) {
    bad('durationSeconds must be 60 seconds to one year');
  }
  return { biometrics: value as TinyCloudBiometricsRequestV1 };
}

/** The biometrics part of an authorization result. A widget that did not answer the ask is an `unsupported` error. */
function biometricsResult(asked: boolean, raw: { biometrics?: unknown }): Pick<TinyCloudAuthorizationResultV1, 'biometrics'> {
  if (!asked) return {};
  const answer = raw.biometrics as { status?: unknown; code?: unknown } | undefined;
  if (answer?.status === 'granted' || answer?.status === 'declined') return { biometrics: answer as TinyCloudBiometricsResultV1 };
  if (answer?.status === 'error' && typeof answer.code === 'string') return { biometrics: { status: 'error', code: answer.code } };
  return { biometrics: { status: 'error', code: 'unsupported' } };
}

/**
 * The widget's copy of `request.renewal`, checked here so a malformed ask fails in the app, not in the window.
 * Renewing sensitive access shortens the window, so renewal needs `expiryChangeable: true`.
 */
function renewalRequestField(request: Pick<TinyCloudAuthorizationRequestV1, 'renewal' | 'expiryChangeable'>): { renewal?: TinyCloudRenewalRequestV1 } {
  const value = request.renewal;
  if (value === undefined) return {};
  if (request.expiryChangeable !== true) throw new Error('authorizeTinyCloud: renewal needs expiryChangeable: true');
  const seconds = value?.leaseLifetimeSeconds;
  const purpose = value?.purpose;
  if (value?.version !== 1 || typeof seconds !== 'number' || !Number.isSafeInteger(seconds) || seconds <= 0 ||
    seconds > MAX_RENEWAL_LEASE_SECONDS || (purpose !== undefined && purpose !== 'standing' && purpose !== 'task')) {
    throw new Error('authorizeTinyCloud: renewal must be { version: 1, leaseLifetimeSeconds (up to one year), purpose? }');
  }
  return { renewal: { version: 1, leaseLifetimeSeconds: seconds, ...(purpose ? { purpose } : {}) } };
}

/** The renewal part of an authorization result. A leased choice without its lease is a protocol error. */
function signInRenewalResult(raw: { renewalChoice?: unknown; renewal?: unknown }): Pick<TinyCloudAuthorizationResultV1, 'renewalChoice' | 'renewal'> {
  if (raw.renewalChoice === 'finite') return { renewalChoice: 'finite' };
  if (raw.renewalChoice !== 'leased') return {};
  const renewal = raw.renewal as Partial<TinyCloudSignedRenewalLeaseV1> | null | undefined;
  if (renewal?.version !== 1 || typeof renewal.receipt?.leaseAuthorization !== 'string' || typeof renewal.receipt.originalCid !== 'string') {
    throw new Error('authorizeTinyCloud: OpenKey turned renewal on but returned no renewal lease');
  }
  return { renewalChoice: 'leased', renewal: renewal as TinyCloudSignedRenewalLeaseV1 };
}

export interface CapabilityPresentationEnvelopeV1 {
  protocolVersion: 1;
  /** Human-readable requester name shown in the review. */
  displayName?: string;
  /**
   * Reason string the requester supplied for the delegation. Rendered as
   * caller-supplied (never as verified) unless a signed manifest carries
   * the same reason string.
   */
  reason?: string;
  /**
   * Manifest ID + digest, when the app publishes /.well-known/openkey-manifest.json.
   * The manifest is not signed: OpenKey fetches it from the app's origin and
   * compares its digest. Optional for app keys; see docs/app-keys-for-builders.md.
   */
  manifestId?: string;
  manifestDigest?: string;
  /**
   * Full manifest payload(s) the caller wants surfaced in the review. The
   * receiving route validates and size-bounds this before it is used. This
   * is display-only: no metadata may expand authority beyond what the
   * ReCap already grants. Bounded to a reasonable size at the transport
   * boundary — oversized envelopes are dropped.
   */
  manifests?: Array<{
    name?: string;
    appId?: string;
    payload?: Record<string, unknown>;
  }>;
}

// Sol MAJOR-3: transport messages must carry `requestId` and
// `protocolVersion` for the SDK to correlate concurrent flows. Legacy
// (unversioned) messages are allowed for backward compatibility with
// the plain signMessage path, but versioned flows (authorizeTinyCloud)
// always carry both fields and the SDK matches them on response.
type MessageType =
  | { type: 'openkey:auth:request'; appName: string; requestId?: string; protocolVersion?: number }
  | { type: 'openkey:auth:response'; success: true; address: string; keyId: string; keyType?: 'MANAGED' | 'EXTERNAL'; requestId?: string; protocolVersion?: number }
  | { type: 'openkey:auth:response'; success: false; error: OpenKeyError; requestId?: string; protocolVersion?: number }
  | { type: 'openkey:sign:request'; message: string; keyId?: string; presentation?: SignMessagePresentationV1; requestId?: string; protocolVersion?: number; authorizationProtocolVersion?: 1; expiryChangeable?: true; renewal?: TinyCloudRenewalRequestV1; biometrics?: TinyCloudBiometricsRequestV1 }
  | { type: 'openkey:sign:response'; success: true; signature: string; address: string; requestId?: string; protocolVersion?: number }
  | {
      type: 'openkey:sign:response';
      success: true;
      signature: string;
      address: string;
      /** Versioned: exact bytes the signature verifies against. */
      signedMessage?: string;
      /** Versioned: action IDs selected by the user. */
      selectedActionKeys?: string[];
      /** Versioned: effective grants after narrowing. */
      permissions?: Array<{
        service: string;
        space: string;
        path: string;
        actions: string[];
      }>;
      requestId?: string;
      protocolVersion?: number;
    }
  | { type: 'openkey:sign:response'; success: false; error: OpenKeyError; requestId?: string; protocolVersion?: number }
  // Sol MAJOR-3 (continuation): external-key review flow. The widget
  // renders the shared SigningApproval UI, calls /authorize-sign-prepare
  // and /authorize-sign-preview on the user's behalf, and — instead of
  // signing server-side with a managed key — hands the SDK back the
  // preview data so the SDK can invoke the user's wallet. The SDK then
  // completes /authorize-sign with the resulting `externalSignature`.
  | {
      type: 'openkey:externalSign:approve';
      success: true;
      requestId: string;
      protocolVersion: number;
      authorizationContextToken: string;
      previewApprovalToken: string;
      signedMessage: string;
      selectedActionIds: string[];
      address: string;
    }
  | {
      type: 'openkey:externalSign:approve';
      success: false;
      requestId: string;
      protocolVersion: number;
      error: OpenKeyError;
    }
  | { type: 'openkey:signTypedData:request'; data: SignTypedDataRequest; requestId?: string; protocolVersion?: number }
  | { type: 'openkey:signTypedData:response'; success: true; signature: string; address: string; requestId?: string; protocolVersion?: number }
  | { type: 'openkey:signTypedData:response'; success: false; error: OpenKeyError; requestId?: string; protocolVersion?: number }
  | { type: 'openkey:link-wallet:request' }
  | { type: 'openkey:link-wallet:response'; success: true; address: string; keyId: string }
  | { type: 'openkey:link-wallet:response'; success: false; error: OpenKeyError }
  | { type: 'openkey:link-wallet:delegate'; requestId?: string; protocolVersion?: number }
  | { type: 'openkey:link-wallet:result'; success: true; address: string; keyId: string; requestId?: string; protocolVersion?: number }
  | { type: 'openkey:link-wallet:result'; success: false; error: OpenKeyError; requestId?: string; protocolVersion?: number }
  | { type: 'openkey:auth:use-external-wallet'; requestId?: string; protocolVersion?: number }
  | { type: 'openkey:sign-out:request'; requestId: string; protocolVersion: 1 }
  | { type: 'openkey:sign-out:confirmed'; requestId: string; protocolVersion: 1 }
  | { type: 'openkey:sign-out:response'; success: true; requestId: string; protocolVersion: 1; revoked: boolean }
  | { type: 'openkey:sign-out:response'; success: false; requestId: string; protocolVersion: 1; error: OpenKeyError }
  | { type: 'openkey:account-setup:request'; requestId: string; protocolVersion: 1; keyId?: string }
  | { type: 'openkey:account-setup:response'; success: true; requestId: string; protocolVersion: 1; outcome: 'published' | 'present' | 'skipped' }
  | { type: 'openkey:account-setup:response'; success: false; requestId: string; protocolVersion: 1; error: OpenKeyError }
  | { type: 'openkey:space-register:request'; requestId: string; protocolVersion: 1; spaceName: string; keyId?: string }
  | { type: 'openkey:space-register:response'; success: true; requestId: string; protocolVersion: 1; outcome: SpaceRegistrationOutcome }
  | { type: 'openkey:space-register:response'; success: false; requestId: string; protocolVersion: 1; error: OpenKeyError }
  | { type: 'openkey:resize'; height: number; requestId?: string; protocolVersion?: number; layoutId?: number; step?: 'biometrics' }
  | { type: 'openkey:layout-applied'; height: number; requestId: string; protocolVersion: 2; layoutId: number }
  | { type: 'openkey:layout-ready'; requestId: string; protocolVersion: 2; layoutId: number }
  | { type: 'openkey:layout-invalidated'; requestId: string; protocolVersion: 2; layoutId: number }
  | { type: 'openkey:ready'; requestId?: string; protocolVersion?: number; presentation?: 1 }
  /** Posted by the embedded widget's page as soon as its HTML runs, before its scripts load: the frame is not blocked. */
  | { type: 'openkey:loading' }
  | { type: 'openkey:close'; requestId?: string; protocolVersion?: number };

type WidgetResponseMessage = Extract<MessageType, { success: boolean }>;

const DEFAULT_HOST = 'https://openkey.so';
/** A popup window opened in the caller's gesture, before the flow knows its URL. */
interface ReservedPopup {
  window: Window;
  /** Set once `openPopup` took the window over. */
  used: boolean;
  /** Leave the window open after a successful response, for the next step of the same sign-in to use. */
  keepOpen?: boolean;
}

const POPUP_WIDTH = 400;
const POPUP_HEIGHT = 600;
const DEFAULT_TIMEOUT = 5 * 60 * 1000; // 5 minutes
/**
 * An embedded frame not ready this long after opening gets the "Open in a new window" offer. Only a CSP violation the
 * page reports for the frame opens a popup by itself (TC-4438).
 */
const IFRAME_LOADING_TIMEOUT = 15000;
const OAUTH_STORAGE_KEY = 'openkey_oauth';

/**
 * Sol final continuation contract requirement 5: pure validation of an
 * incoming iframe resize message envelope. Exported so unit tests can
 * exercise every rejection branch — wrong requestId, wrong version,
 * malformed height — without booting the browser runtime that
 * `IframeModal` requires.
 *
 * Two modes, chosen by the modal's bound correlation:
 * - Versioned request bound (`requestId` AND `protocolVersion` set): the
 *   resize MUST carry that exact pair.
 * - No versioned request (both null — `connect`, `signMessage`, and the
 *   other unversioned flows): the widget sends a plain
 *   `{ type, height }`. It is accepted only when it carries no
 *   `requestId`. The caller has already checked that the message came
 *   from this modal's iframe (`event.source`) on the OpenKey origin
 *   (TC-647).
 * A half-bound correlation (only one of the two set) drops everything.
 *
 * Returns the height clamped to 85% of the viewport when acceptable, or
 * `null` when the message must be dropped.
 */
export function validateIframeResize(
  incoming: unknown,
  expected: {
    requestId: string | null;
    protocolVersion: number | null;
    viewportHeight: number;
  },
): number | null {
  if (!incoming || typeof incoming !== 'object') return null;
  const data = incoming as Record<string, unknown>;
  if (data.type !== 'openkey:resize') return null;
  if (expected.requestId === null && expected.protocolVersion === null) {
    // No versioned request on this modal: a correlated resize cannot
    // belong to it.
    if (data.requestId !== undefined) return null;
  } else {
    if (expected.requestId === null || expected.protocolVersion === null) return null;
    if (typeof data.protocolVersion !== 'number' || data.protocolVersion !== expected.protocolVersion) {
      return null;
    }
    if (typeof data.requestId !== 'string' || data.requestId !== expected.requestId) {
      return null;
    }
  }
  if (typeof data.height !== 'number' || !Number.isFinite(data.height) || data.height <= 0) {
    return null;
  }
  return Math.min(data.height, Math.floor(expected.viewportHeight * 0.85));
}

/**
 * Sol MAJOR-4 (final): pure routing helper — decides whether an
 * `authorizeTinyCloud` call should route through the external-wallet
 * preview→sign→finalize flow or the managed-key widget-signs-server-side
 * flow. Exported so unit tests can exercise every branch
 * (explicit-external + external-session, explicit-external + external-
 * session with different keyId, no-explicit + external-session,
 * explicit-managed + managed-session, no-session) without booting the
 * browser runtime.
 *
 * The decision is authoritative from the ACTIVE session's keyType when
 * no explicit `requestKeyId` was supplied.
 *
 * Kept as a thin wrapper for backwards compatibility. New callers should
 * prefer `resolveAuthorizeTinyCloudRouting` which also considers the
 * request's explicit `keyId`.
 */
export function shouldRouteAuthorizeTinyCloudExternal(state: {
  lastAuth: { keyType?: 'MANAGED' | 'EXTERNAL' | null } | null;
}): boolean {
  return state.lastAuth?.keyType === 'EXTERNAL';
}

/**
 * Sol MAJOR-4 (final continuation): resolve the target key's identity and
 * route by that key's type — NOT by `lastAuth.keyType` alone.
 *
 * Sol's rejection: when the caller supplies an explicit `requestKeyId`
 * that identifies a DIFFERENT key than `lastAuth.keyId` (address vs
 * internal id, or a genuinely different key), the SDK must
 *   - resolve THAT key's type,
 *   - route by that resolved type (external ⇒ wallet path, managed ⇒
 *     server-signing path), and
 *   - reject an inconsistent explicit pin whose resolved type contradicts
 *     the caller's other implicit assumptions (e.g. `lastAuth` is
 *     external but the caller pinned a managed key).
 *
 * Inputs:
 *   - `lastAuth`: the connected-session key metadata (may be null on
 *     boot; the widget renders a connect flow first in that case).
 *   - `requestKeyId`: the caller's explicit pin (may be absent).
 *   - `knownKeys`: any keys we have metadata for; the SDK's higher-level
 *     `authorizeTinyCloud` populates this from the server before calling
 *     the resolver so the pure helper is fully synchronous and testable.
 *
 * Return shape:
 *   { route: 'external' | 'managed', resolvedKeyId: string | null,
 *     resolvedKeyType: 'EXTERNAL' | 'MANAGED' | null }
 *
 * `resolvedKeyId` is null only when neither `requestKeyId` nor
 * `lastAuth.keyId` exists. When both exist and identify the same key
 * (matching id OR matching known-key type), the resolver returns that
 * shared identity. When both exist and identify different keys AND we
 * know both types AND those types disagree, the resolver throws
 * `KEY_ID_TYPE_MISMATCH` so no silent route coercion occurs.
 */
export interface AuthorizeTinyCloudRouting {
  route: 'external' | 'managed';
  resolvedKeyId: string | null;
  resolvedKeyType: 'EXTERNAL' | 'MANAGED' | null;
}

export class KeyIdTypeMismatchError extends Error {
  code: 'KEY_ID_TYPE_MISMATCH';
  requestKeyId: string;
  lastAuthKeyId: string | null;
  requestKeyType: 'EXTERNAL' | 'MANAGED' | null;
  lastAuthKeyType: 'EXTERNAL' | 'MANAGED' | null;
  constructor(fields: {
    message: string;
    requestKeyId: string;
    lastAuthKeyId: string | null;
    requestKeyType: 'EXTERNAL' | 'MANAGED' | null;
    lastAuthKeyType: 'EXTERNAL' | 'MANAGED' | null;
  }) {
    super(fields.message);
    this.name = 'KeyIdTypeMismatchError';
    this.code = 'KEY_ID_TYPE_MISMATCH';
    this.requestKeyId = fields.requestKeyId;
    this.lastAuthKeyId = fields.lastAuthKeyId;
    this.requestKeyType = fields.requestKeyType;
    this.lastAuthKeyType = fields.lastAuthKeyType;
  }
}

export function resolveAuthorizeTinyCloudRouting(state: {
  lastAuth: { keyId?: string | null; keyType?: 'MANAGED' | 'EXTERNAL' | null } | null;
  requestKeyId?: string | null;
  knownKeys?: ReadonlyArray<{ id: string; address?: string; keyType: 'MANAGED' | 'EXTERNAL' }>;
}): AuthorizeTinyCloudRouting {
  const lastAuthKeyId = state.lastAuth?.keyId ?? null;
  const lastAuthKeyType = (state.lastAuth?.keyType ?? null) as
    | 'EXTERNAL'
    | 'MANAGED'
    | null;

  const rawRequestKeyId = state.requestKeyId ?? null;
  const requestKeyId = rawRequestKeyId && rawRequestKeyId.length > 0 ? rawRequestKeyId : null;

  const knownKeys = state.knownKeys ?? [];

  // Helper: resolve a keyId string into its known type. Matches by id
  // first, then by address (address is a valid public identifier the
  // caller may pass in place of the internal record id).
  const lookupType = (id: string): 'EXTERNAL' | 'MANAGED' | null => {
    for (const k of knownKeys) {
      if (k.id === id) return k.keyType;
      if (k.address && k.address.toLowerCase() === id.toLowerCase()) return k.keyType;
    }
    // Convention: `external:<address>` is the SDK's synthetic id for a
    // wallet-only session that never enrolled with OpenKey. Callers
    // sometimes pass the bare address in requestKeyId; treat both
    // forms as EXTERNAL.
    if (id.startsWith('external:')) return 'EXTERNAL';
    return null;
  };

  // Case A: no request pin — fall back to lastAuth.keyType.
  if (!requestKeyId) {
    const route: 'external' | 'managed' =
      lastAuthKeyType === 'EXTERNAL' ? 'external' : 'managed';
    return {
      route,
      resolvedKeyId: lastAuthKeyId,
      resolvedKeyType: lastAuthKeyType,
    };
  }

  // Case B: request pin present. Resolve its type.
  let requestKeyType = lookupType(requestKeyId);
  // If the pin string-matches lastAuth.keyId AND we did not find it in
  // knownKeys, adopt lastAuth's type (they identify the same key).
  if (!requestKeyType && lastAuthKeyId && requestKeyId === lastAuthKeyId) {
    requestKeyType = lastAuthKeyType;
  }

  // If both sides tell us a type and they disagree, hard fail —
  // conflicting pins.
  if (requestKeyType && lastAuthKeyType && requestKeyType !== lastAuthKeyType) {
    throw new KeyIdTypeMismatchError({
      message: `authorizeTinyCloud: request.keyId ${requestKeyId} resolves to ${requestKeyType} but active session key ${lastAuthKeyId} is ${lastAuthKeyType}; refuse to route silently`,
      requestKeyId,
      lastAuthKeyId,
      requestKeyType,
      lastAuthKeyType,
    });
  }

  // If we still do not know the request's type, fall back to
  // lastAuth.keyType — the widget will surface a connect prompt if the
  // key is unknown.
  const effectiveType: 'EXTERNAL' | 'MANAGED' | null =
    requestKeyType ?? lastAuthKeyType;

  return {
    route: effectiveType === 'EXTERNAL' ? 'external' : 'managed',
    resolvedKeyId: requestKeyId,
    resolvedKeyType: effectiveType,
  };
}

const TOP_LAYER_DIALOG_STYLE = `
  dialog{position:fixed;inset:0;margin:0;padding:0;border:0;width:auto;height:auto;max-width:none;max-height:none;overflow:visible;background:transparent}
  dialog::backdrop{background:transparent}
`;

function promoteCoveredCard(
  root: HTMLElement,
  shadow: ShadowRoot,
  card: HTMLElement,
  label: string,
  cancel: () => void,
): HTMLDialogElement | undefined {
  if (typeof window.HTMLDialogElement?.prototype.showModal !== 'function') return;

  const backdrop = card.parentElement;
  const { offsetParent, offsetLeft, offsetTop, offsetWidth, offsetHeight } = card;
  if (!backdrop || offsetParent !== backdrop || !offsetWidth || !offsetHeight) return;
  // Hit-test the layout center rather than the card's transient animated bounds.
  const { left, top } = backdrop.getBoundingClientRect();
  const hit = document.elementFromPoint(left + offsetLeft + offsetWidth / 2, top + offsetTop + offsetHeight / 2);
  if (!hit || hit === root) return;

  const dialog = document.createElement('dialog');
  dialog.setAttribute('aria-label', label);
  dialog.addEventListener('cancel', (event) => {
    event.preventDefault();
    cancel();
  });
  shadow.appendChild(dialog);
  dialog.appendChild(backdrop);
  try {
    dialog.showModal();
    if (!dialog.open) throw new DOMException('OpenKey dialog did not open', 'InvalidStateError');
    return dialog;
  } catch (error) {
    dialog.close();
    throw error;
  }
}

class IframeModal {
  private root: HTMLDivElement;
  private shadow: ShadowRoot;
  private dialog?: HTMLDialogElement;
  private iframe: HTMLIFrameElement;
  private card: HTMLDivElement;
  private onClose: () => void;
  private onMessage: (data: MessageType) => void;
  private messageHandler: (event: MessageEvent) => void;
  private host: string;
  // Sol final continuation contract requirement 5: when the modal carries a
  // versioned request, iframe resize traffic MUST correlate to its
  // requestId AND protocolVersion. Set by `setExpectedCorrelation` as soon
  // as the modal is created. When both are null the flow is unversioned and
  // only uncorrelated resizes from this iframe are accepted (TC-647).
  private expectedRequestId: string | null = null;
  private expectedProtocolVersion: number | null = null;
  private phaseV2 = false;
  private currentLayoutId = 0;
  private displayedHeight = 0;
  private hasDisplayedLayout = false;
  private revealTimer?: ReturnType<typeof setTimeout>;
  private newWindowOffer: HTMLDivElement | null = null;

  constructor(opts: { url: string; host: string; hideUntilLayout?: boolean; onClose: () => void; onMessage: (data: MessageType) => void }) {
    this.host = opts.host;
    this.onClose = opts.onClose;
    this.onMessage = opts.onMessage;

    const isMobile = window.matchMedia('(max-width: 639px)').matches;
    const iframeHeight = 400;

    this.root = document.createElement('div');
    this.shadow = this.root.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = `
      :host{all:initial}
      ${TOP_LAYER_DIALOG_STYLE}
      .ok-backdrop{position:fixed;inset:0;background:rgba(0,0,0,0.42);z-index:999999;display:flex;align-items:${isMobile ? 'flex-end' : 'center'};justify-content:center;animation:ok-fade-in 150ms ease-out}
      .ok-card{position:relative;background:#fafafa;width:${isMobile ? '100%' : '400px'};border-radius:${isMobile ? '16px 16px 0 0' : '16px'};box-shadow:0 25px 50px -12px rgba(0,0,0,0.25);overflow:hidden;overflow-y:auto;animation:${isMobile ? 'ok-slide-up 250ms ease-out' : 'ok-scale-in 200ms ease-out'};max-height:90vh}
      .ok-strip{position:relative;display:flex;align-items:flex-start;justify-content:flex-end;box-sizing:border-box;height:32px;padding:8px 8px 0}
      .ok-strip:only-child{margin-bottom:${iframeHeight}px}
      .ok-close{width:24px;height:24px;border:none;background:transparent;color:#6b7280;font-size:18px;cursor:pointer;display:flex;align-items:center;justify-content:center;border-radius:4px}
      .ok-close:hover{color:#111827}
      .ok-handle{position:absolute;top:8px;left:50%;width:40px;height:4px;margin-left:-20px;background:#d4d4d4;border-radius:2px}
      .ok-new-window{padding:12px 16px 16px;text-align:center;font:14px/1.4 system-ui,sans-serif;color:#4b5563}
      .ok-new-window button{border:none;background:none;padding:0;color:#2563eb;font:inherit;text-decoration:underline;cursor:pointer}
      .ok-new-window p{margin:4px 0 0;font-size:13px}
      iframe{border:none;width:100%;height:${iframeHeight}px;display:block;transition:height 200ms ease}
      .ok-backdrop.ok-exit{animation:ok-fade-out 150ms ease-in}
      .ok-backdrop.ok-exit .ok-card{animation:${isMobile ? 'ok-slide-down 200ms ease-in' : 'ok-scale-out 150ms ease-in'}}
      @keyframes ok-fade-in{from{opacity:0}to{opacity:1}}
      @keyframes ok-fade-out{from{opacity:1}to{opacity:0}}
      @keyframes ok-scale-in{from{opacity:0;transform:scale(0.95)}to{opacity:1;transform:scale(1)}}
      @keyframes ok-scale-out{from{opacity:1;transform:scale(1)}to{opacity:0;transform:scale(0.95)}}
      @keyframes ok-slide-up{from{transform:translateY(100%)}to{transform:translateY(0)}}
      @keyframes ok-slide-down{from{transform:translateY(0)}to{transform:translateY(100%)}}
    `;

    const backdrop = document.createElement('div');
    backdrop.className = 'ok-backdrop';
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) this.close();
    });

    this.card = document.createElement('div');
    this.card.className = 'ok-card';
    if (opts.hideUntilLayout) {
      // Keep the iframe in the viewport and rendering: visibility:hidden
      // throttles its animation frames before the widget can measure review.
      this.card.inert = true;
      this.card.style.opacity = '0';
      this.card.style.pointerEvents = 'none';
      this.card.style.animation = 'none';
    }

    // The handle and the close button sit in a strip above the frame, never over it: Chromium reports a
    // cross-origin frame that any element of the embedding page overlaps as occluded (intersection observer v2),
    // which keeps the sign page from honouring a covered offer.
    const strip = document.createElement('div');
    strip.className = 'ok-strip';
    if (isMobile) {
      const handle = document.createElement('div');
      handle.className = 'ok-handle';
      strip.appendChild(handle);
    }

    const closeBtn = document.createElement('button');
    closeBtn.className = 'ok-close';
    closeBtn.textContent = '\u00d7';
    closeBtn.addEventListener('click', () => this.close());
    strip.appendChild(closeBtn);
    this.card.appendChild(strip);

    this.iframe = document.createElement('iframe');
    this.iframe.src = opts.url;
    this.iframe.setAttribute('allow', 'clipboard-write *; publickey-credentials-get *; publickey-credentials-create *');
    this.iframe.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox');
    if (opts.hideUntilLayout) {
      this.iframe.style.opacity = '0';
      this.iframe.style.pointerEvents = 'none';
    }

    backdrop.appendChild(this.card);
    this.shadow.appendChild(style);
    this.shadow.appendChild(backdrop);

    this.messageHandler = (event: MessageEvent) => {
      if (event.origin !== this.host) return;
      if (event.source !== this.iframe.contentWindow) return;
      const data = event.data as MessageType;
      if (data.type === 'openkey:resize') {
        // Sol final continuation contract requirement 5: a versioned
        // request's resize MUST carry its EXACT requestId AND
        // protocolVersion; an unversioned flow accepts only uncorrelated
        // resizes (TC-647). Origin and source were checked above. Every
        // branch is covered by unit tests over `validateIframeResize`.
        const h = validateIframeResize(event.data, {
          requestId: this.expectedRequestId,
          protocolVersion: this.expectedProtocolVersion,
          viewportHeight: window.innerHeight,
        });
        if (h === null) return;
        if (this.phaseV2) {
          if (typeof data.layoutId !== 'number' || !Number.isSafeInteger(data.layoutId) ||
              data.layoutId <= this.currentLayoutId) return;
          this.currentLayoutId = data.layoutId;
          this.iframe.style.transition = 'none';
        }
        // Once Approve has been enabled, keep the visible surface fixed.
        // Later review revisions may invalidate consent, but must scroll
        // inside this frame rather than move the host card. The biometrics
        // consent screen appears after Approve is already signed, so it may
        // resize cleanly to fit its controls.
        if (!this.phaseV2 || !this.hasDisplayedLayout || data.step === 'biometrics') {
          this.iframe.style.height = `${h}px`;
          if (this.phaseV2) this.displayedHeight = h;
        }
        if (this.phaseV2) {
          this.revealFrame();
          this.postMessage({
            type: 'openkey:layout-applied',
            requestId: this.expectedRequestId,
            protocolVersion: 2,
            layoutId: data.layoutId,
            height: this.hasDisplayedLayout ? this.displayedHeight : h,
          });
        }
        return;
      }
      if (data.type === 'openkey:layout-ready' || data.type === 'openkey:layout-invalidated') {
        if (!this.phaseV2 || data.requestId !== this.expectedRequestId ||
            data.protocolVersion !== this.expectedProtocolVersion ||
            data.layoutId !== this.currentLayoutId) return;
        if (data.type === 'openkey:layout-ready') {
          this.hasDisplayedLayout = true;
        }
        return;
      }
      // Origin and iframe source have been checked before forwarding any
      // ready, close or response to the phase-scoped flow.
      this.onMessage(data);
    };
  }

  attach() {
    document.body.appendChild(this.root);
    // The strip reserves the iframe's height until placement is final. Moving
    // an already connected frame would replace its browsing context.
    this.dialog = promoteCoveredCard(this.root, this.shadow, this.card, 'OpenKey', () => this.close());
    this.card.appendChild(this.iframe);
    window.addEventListener('message', this.messageHandler);
  }

  activatePhase(requestId: string, protocolVersion: 2): void {
    this.setExpectedCorrelation(requestId, protocolVersion);
    this.phaseV2 = true;
    // A blocked or slow layout must not strand Cancel behind an invisible
    // frame. This only reveals the UI; widget consent remains layout-gated.
    this.revealTimer = setTimeout(() => this.revealFrame(), 5000);
  }

  isVersionedPhase(): boolean {
    return this.phaseV2;
  }

  private revealFrame(): void {
    clearTimeout(this.revealTimer);
    this.revealTimer = undefined;
    this.card.inert = false;
    this.iframe.style.opacity = '1';
    this.iframe.style.pointerEvents = 'auto';
    this.card.style.opacity = '1';
    this.card.style.pointerEvents = 'auto';
    this.iframe.style.visibility = 'visible';
    this.card.style.visibility = 'visible';
  }

  revealLegacy(): void {
    this.revealFrame();
  }

  /**
   * Offer the user a popup instead of a frame that is still not ready (TC-4438). Only the user's click opens it. If
   * the card is hidden until the widget's layout, this reveals the card (not the frame) so the offer can be seen.
   */
  offerNewWindow(onOpen: () => void): void {
    if (this.newWindowOffer) return;
    const offer = document.createElement('div');
    offer.className = 'ok-new-window';
    const open = document.createElement('button');
    open.textContent = 'Open in a new window';
    open.addEventListener('click', onOpen);
    const note = document.createElement('p');
    note.textContent = 'You may need to sign in again there.';
    offer.appendChild(open);
    offer.appendChild(note);
    this.card.appendChild(offer);
    this.newWindowOffer = offer;
    this.card.inert = false;
    this.card.style.opacity = '1';
    this.card.style.pointerEvents = 'auto';
    this.card.style.visibility = 'visible';
  }

  withdrawNewWindowOffer(): void {
    this.newWindowOffer?.remove();
    this.newWindowOffer = null;
  }
  hasDisplayedCurrentPhase(): boolean {
    return this.hasDisplayedLayout;
  }


  postMessage(message: object) {
    this.iframe.contentWindow?.postMessage(message, this.host);
  }

  /**
   * Sol final continuation contract requirement 5: bind the active
   * request correlation so subsequent resize (and future correlated)
   * messages can be verified against `requestId` + `protocolVersion`.
   *
   * The outer flow calls this right after creating the modal for a
   * versioned request, before the iframe can send anything, so no
   * uncorrelated resize is ever accepted for that request. Passing `null`
   * for both arguments means the flow is unversioned; passing `null` for
   * only one drops every resize.
   */
  setExpectedCorrelation(requestId: string | null, protocolVersion: number | null): void {
    this.expectedRequestId = requestId;
    this.expectedProtocolVersion = protocolVersion;
  }

  destroy() {
    clearTimeout(this.revealTimer);
    window.removeEventListener('message', this.messageHandler);
    if (this.dialog?.open && this.shadow.activeElement === this.iframe) this.dialog.focus({ preventScroll: true });
    this.dialog?.close();
    this.root.remove();
  }

  private close() {
    const backdrop = this.shadow.querySelector('.ok-backdrop');
    if (backdrop) {
      backdrop.classList.add('ok-exit');
      setTimeout(() => {
        this.destroy();
        this.onClose();
      }, 200);
    } else {
      this.destroy();
      this.onClose();
    }
  }
}

class WalletPicker {
  private root: HTMLDivElement;
  private shadow: ShadowRoot;
  private dialog?: HTMLDialogElement;

  constructor(opts: { providers: EIP6963ProviderDetail[]; onSelect: (provider: EIP1193Provider) => void; onCancel: () => void }) {
    this.root = document.createElement('div');
    this.shadow = this.root.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = `
      :host{all:initial}
      ${TOP_LAYER_DIALOG_STYLE}
      .wp-backdrop{position:fixed;inset:0;background:rgba(0,0,0,0.42);z-index:1000000;display:flex;align-items:center;justify-content:center;animation:wp-fade 150ms ease-out}
      .wp-card{background:#fff;width:340px;border-radius:16px;box-shadow:0 25px 50px -12px rgba(0,0,0,0.25);padding:20px;animation:wp-scale 200ms ease-out}
      .wp-title{font:600 16px/1.3 system-ui,sans-serif;color:#111;margin:0 0 12px}
      .wp-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:6px}
      .wp-item{display:flex;align-items:center;gap:10px;padding:10px 12px;border:1px solid #e5e7eb;border-radius:10px;background:transparent;cursor:pointer;font:14px/1.3 system-ui,sans-serif;color:#111;width:100%;text-align:left;transition:border-color 150ms}
      .wp-item:hover{border-color:#6366f1}
      .wp-icon{width:28px;height:28px;border-radius:6px}
      .wp-empty{font:14px/1.4 system-ui,sans-serif;color:#6b7280;text-align:center;padding:16px 0}
      .wp-cancel{display:block;width:100%;margin-top:12px;padding:8px;border:none;background:transparent;color:#6b7280;font:14px/1.3 system-ui,sans-serif;cursor:pointer;border-radius:8px}
      .wp-cancel:hover{background:#f3f4f6;color:#111}
      @keyframes wp-fade{from{opacity:0}to{opacity:1}}
      @keyframes wp-scale{from{opacity:0;transform:scale(0.95)}to{opacity:1;transform:scale(1)}}
      @media(prefers-color-scheme:dark){
        .wp-card{background:#1a1a1a;box-shadow:0 25px 50px -12px rgba(0,0,0,0.5)}
        .wp-title{color:#f3f4f6}
        .wp-item{border-color:#374151;color:#f3f4f6}
        .wp-item:hover{border-color:#818cf8}
        .wp-empty{color:#9ca3af}
        .wp-cancel{color:#9ca3af}
        .wp-cancel:hover{background:#262626;color:#f3f4f6}
      }
    `;

    const cancelSelection = () => { this.destroy(); opts.onCancel(); };
    const backdrop = document.createElement('div');
    backdrop.className = 'wp-backdrop';
    backdrop.addEventListener('click', (e) => { if (e.target === backdrop) cancelSelection(); });

    const card = document.createElement('div');
    card.className = 'wp-card';

    const title = document.createElement('h2');
    title.className = 'wp-title';
    title.textContent = 'Select a wallet';
    card.appendChild(title);

    if (opts.providers.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'wp-empty';
      empty.textContent = 'No wallets detected';
      card.appendChild(empty);
    } else {
      const list = document.createElement('ul');
      list.className = 'wp-list';
      for (const { info, provider } of opts.providers) {
        const item = document.createElement('button');
        item.className = 'wp-item';
        if (info.icon) {
          const icon = document.createElement('img');
          icon.className = 'wp-icon';
          icon.src = info.icon;
          icon.alt = info.name;
          item.appendChild(icon);
        }
        const name = document.createElement('span');
        name.textContent = info.name;
        item.appendChild(name);
        item.addEventListener('click', () => { this.destroy(); opts.onSelect(provider); });
        list.appendChild(item);
      }
      card.appendChild(list);
    }

    const cancel = document.createElement('button');
    cancel.className = 'wp-cancel';
    cancel.textContent = 'Cancel';
    cancel.addEventListener('click', cancelSelection);
    card.appendChild(cancel);

    backdrop.appendChild(card);
    this.shadow.appendChild(style);
    this.shadow.appendChild(backdrop);
    document.body.appendChild(this.root);
    try {
      this.dialog = promoteCoveredCard(this.root, this.shadow, card, title.textContent, cancelSelection);
    } catch {
      cancelSelection();
    }
  }

  destroy() {
    this.dialog?.close();
    this.root.remove();
  }
}

function showToast(message = 'Opening in new window\u2026', variant: 'info' | 'error' = 'info') {
  const bg = variant === 'error' ? '#dc2626' : '#1f2937';
  const root = document.createElement('div');
  const shadow = root.attachShadow({ mode: 'closed' });
  shadow.innerHTML = `<style>:host{all:initial}.ok-toast{position:fixed;top:16px;right:16px;z-index:1000000;background:${bg};color:#f9fafb;padding:10px 16px;border-radius:8px;font:14px/1.4 system-ui,sans-serif;box-shadow:0 4px 12px rgba(0,0,0,0.15);animation:ok-t-in 200ms ease-out;max-width:360px}@keyframes ok-t-in{from{opacity:0;transform:translateY(-8px)}to{opacity:1;transform:translateY(0)}}</style><div class="ok-toast">${message}</div>`;
  document.body.appendChild(root);
  setTimeout(() => root.remove(), 4000);
}

class ExternalWalletError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ExternalWalletError';
  }
}

/** What the continuation provider signs or connects for; anything else is refused before a window opens. */
const CONTINUATION_PROVIDER_METHODS = new Set(['eth_requestAccounts', 'personal_sign', 'eth_signTypedData_v4']);

export class OpenKey {
  private host: string;
  private oauthHost: string;
  private appName: string;
  private mode: OpenKeyMode;
  private config: OpenKeyConfig;
  private popup: Window | null = null;
  private lastAuth: AuthResult | null = null;
  private signOutProgress = new Map<string, (progress: 'ready' | 'confirmed') => void>();
  private discoveredProviders: EIP6963ProviderDetail[] = [];
  /** Cancels widget flows that could outlive a sign-out on this instance. */
  private activeFlowCancellations = new Set<() => void>();
  /**
   * Set once a flow on this instance ran in a popup. The popup holds a different OpenKey session than an embedded
   * frame, so from then on 'iframe' flows open a popup too (TC-4438). A page reload makes a new instance.
   */
  private popupFlowSeen = false;
  /**
   * Nostr identity custody + signing (secp256k1 Schnorr / BIP-340). Kept
   * fully separate from the Ethereum flows above: it never reuses
   * `lastAuth`, and its widget messages never carry a session token -
   * the OpenKey session and any signing grants stay inside
   * the OpenKey-origin iframe for the whole lifetime of this client.
   */
  readonly nostr: OpenKeyNostr;
  /**
   * Marker for the TinyCloud web SDK: this client sends `SignMessageRequest.presentation` to an OpenKey window that
   * reports it can show it. A client without the marker drops the field.
   */
  readonly signMessagePresentation = 1 as const;

  /** The key type of the connected key: `null` when not connected or when the connect response named no known type. */
  private connectedKeyType(): 'MANAGED' | 'EXTERNAL' | null {
    const keyType = this.lastAuth?.keyType;
    return keyType === 'MANAGED' || keyType === 'EXTERNAL' ? keyType : null;
  }

  /**
   * True when `signMessage()` opens the OpenKey approval screen: the client is connected with a key OpenKey holds
   * (a managed key). False when it goes straight to the person's own wallet (an external key), when the client is not
   * connected and when the key type is not known.
   */
  get signMessageShowsApproval(): boolean {
    return this.connectedKeyType() === 'MANAGED';
  }

  constructor(config: OpenKeyConfig = {}) {
    this.config = config;
    this.host = config.host || DEFAULT_HOST;
    this.oauthHost = config.oauthHost || this.deriveOAuthHost(this.host);
    this.appName = config.appName || window.location.hostname;
    this.mode = config.mode ?? 'iframe';
    this.nostr = new OpenKeyNostr(this.host);

    // Listen for EIP-6963 wallet announcements
    if (typeof window !== 'undefined') {
      this.discoveredProviders = [];
      window.addEventListener('eip6963:announceProvider', (event: any) => {
        this.discoveredProviders.push(event.detail);
      });
      window.dispatchEvent(new Event('eip6963:requestProvider'));
    }
  }

  /**
   * Derive the OAuth API host from the main host by prefixing 'api.'
   * @param host - The main host URL
   * @returns The derived OAuth API host URL
   */
  private deriveOAuthHost(host: string): string {
    try {
      const url = new URL(host);
      if (url.hostname === 'localhost' || url.hostname === '127.0.0.1') {
        return host.replace(/\/$/, '');
      }
      url.hostname = 'api.' + url.hostname;
      return url.toString().replace(/\/$/, '');
    } catch {
      return 'https://api.openkey.so';
    }
  }

  /**
   * Sol MAJOR-4 (final continuation): fetch the caller's registered keys
   * so `resolveAuthorizeTinyCloudRouting` can resolve an explicit pin
   * whose keyId does not match the active session key. Called only when
   * the caller passes a `requestKeyId` we do not already recognise; the
   * common no-pin path skips the network round-trip.
   *
   * Failures do NOT block routing — we fall through with `knownKeys=[]`
   * so the resolver's lastAuth-based fallback still runs. If the caller
   * pinned a genuinely unknown key that turns out to be external, the
   * widget rejects the server-signing path and the SDK surfaces that
   * error from the finalize call rather than silently routing wrong.
   */
  private async fetchKnownKeysIfNeeded(
    requestKeyId: string | undefined,
  ): Promise<Array<{ id: string; address?: string; keyType: 'MANAGED' | 'EXTERNAL' }>> {
    if (!requestKeyId) return [];
    // If lastAuth already identifies this key (id or address), we do not
    // need a network round-trip — the resolver adopts lastAuth.keyType.
    const la = this.lastAuth;
    if (la?.keyId === requestKeyId) return [];
    if (la?.address && la.address.toLowerCase() === requestKeyId.toLowerCase()) return [];
    if (requestKeyId.startsWith('external:')) return [];
    try {
      const res = await fetch(`${this.oauthHost}/api/keys`, {
        method: 'GET',
        credentials: 'include',
      });
      if (!res.ok) return [];
      const body = (await res.json()) as {
        keys?: Array<{ id: string; address?: string; keyType: 'MANAGED' | 'EXTERNAL' }>;
      };
      return Array.isArray(body?.keys) ? body.keys : [];
    } catch {
      return [];
    }
  }

  /**
   * Connect to OpenKey and get user's wallet address
   * Opens auth flow for user to select/create a key
   */
  async connect(opts?: { mode?: OpenKeyMode }): Promise<AuthResult> {
    const result = await this.openFlow<AuthResult>('connect', {
      type: 'openkey:auth:request',
      appName: this.appName,
    }, opts?.mode);
    this.lastAuth = result;
    return result;
  }

  /**
   * Signs the active OpenKey account out through the OpenKey-owned widget.
   * `onProgress` reports when the dialog is ready and when the owner confirms,
   * so callers can bound transport waits separately from the owner's decision.
   *
   * The OpenKey-owned widget revokes the OpenKey session it holds itself;
   * the SDK never holds an OpenKey session token. Local SDK state is cleared
   * before opening the widget, including when remote revocation is
   * unavailable.
   *
   * Rejects without waiting for the timeout when the widget cannot be shown
   * (code `POPUP_BLOCKED`): the iframe did not load and the popup fallback is
   * blocked, or the app is an embedded WebView that cannot open popups.
   * Remote revocation did not happen then, so clearing any app session is the
   * caller's decision.
   */
  async signOut(opts?: { mode?: OpenKeyMode; onProgress?: (progress: 'ready' | 'confirmed') => void }): Promise<SignOutAcknowledgement> {
    const requestId = `ok-signout-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
    // Redirect flows intentionally never resolve. Sign-out needs to return a
    // correlated acknowledgement, so use the OpenKey popup boundary instead.
    const mode = this.resolveMode(opts?.mode) === 'redirect' ? 'popup' : opts?.mode;

    // Stale connect/sign widgets must not later overwrite this signed-out
    // instance with their responses.
    this.cancelActiveFlows();
    // A failed/blocked widget must never leave this SDK instance authenticated.
    this.lastAuth = null;

    if (opts?.onProgress) this.signOutProgress.set(requestId, opts.onProgress);
    try {
      const acknowledgement = await this.openFlow<SignOutAcknowledgement>(
        'sign-out',
        {
          type: 'openkey:sign-out:request',
          requestId,
          protocolVersion: 1,
        },
        mode,
      );

      if (acknowledgement.requestId !== requestId) {
        throw new Error('OpenKey signOut received an acknowledgement for a different request');
      }
      return acknowledgement;
    } finally {
      this.signOutProgress?.delete(requestId);
    }
  }

  /**
   * Always null. OpenKey no longer gives its session token to the embedding
   * page (TC-688): the token unlocked OpenKey's key and account APIs, not
   * just the requesting app's flows.
   *
   * @deprecated Kept so existing callers compile. Third-party server-side
   * signing uses an OAuth access token from the OpenKey OAuth flow.
   */
  getSessionToken(): string | null {
    return null;
  }

  /**
   * Endpoint for a TinyCloud auto-sign signing strategy. `token` is always
   * null; see {@link OpenKey.getSessionToken}.
   *
   * @deprecated The endpoint accepts an OAuth access token as its bearer.
   */
  tinycloudSigningOptions(): { endpoint: string; token: string | null } {
    return {
      endpoint: `${this.oauthHost}/api/delegate/sign`,
      token: null,
    };
  }

  /**
   * Link an external wallet to the user's OpenKey account
   * Opens link-wallet widget flow
   */
  async linkWallet(opts?: { mode?: OpenKeyMode }): Promise<{ address: string; keyId: string }> {
    return this.openFlow<{ address: string; keyId: string }>('link-wallet', {
      type: 'openkey:link-wallet:request',
    }, opts?.mode);
  }

  /**
   * Opens OpenKey's own account setup page, where the owner sets their TinyCloud account up on TinyCloud hosting with
   * one approval. Call it from a user gesture: it opens a popup. When the popup is blocked, an embedded card opens and
   * its button opens the same page.
   *
   * Resolves with the outcome only (`skipped` when the owner chose Skip). Rejects with `USER_CANCELLED`, `POPUP_BLOCKED` (an app WebView that cannot open
   * popups), `ACCOUNT_SETUP_FAILED` or `ACCOUNT_SETUP_UNAVAILABLE` (with `setupUrl`, where the owner finishes setup).
   */
  async setupAccount(opts?: { keyId?: string }): Promise<AccountSetupResult> {
    const keyId = opts?.keyId ?? (this.lastAuth?.keyType === 'MANAGED' ? this.lastAuth.keyId : undefined);
    const message = {
      type: 'openkey:account-setup:request',
      requestId: crypto.randomUUID(),
      protocolVersion: 1,
      ...(keyId ? { keyId } : {}),
    };
    const result = await this.openPopupWithEmbeddedHandoff<AccountSetupResult>('account-setup', message);
    if (result.outcome !== 'published' && result.outcome !== 'present' && result.outcome !== 'skipped') {
      throw { code: 'ACCOUNT_SETUP_FAILED', message: 'OpenKey answered account setup with an unknown outcome.' } satisfies OpenKeyError;
    }
    return { outcome: result.outcome };
  }

  /**
   * Ask the signed-in OpenKey account to share a credential with this site, or to open the site as its owner, in one
   * OpenKey modal. The site learns the account only after the user confirms: from `getChallenge` and the result.
   *
   * Rejects with `INVALID_ORIGIN` (the page is not served over https), `ISSUER_NOT_ALLOWED` or `INVALID_REQUEST`
   * before anything opens, with `NOT_PRESENTED` when the user cancels or nothing matches, and with
   * `EXTERNAL_WALLET_UNSUPPORTED` (carrying `accountDid` and `keyId`) when the user continues with a wallet account.
   */
  async presentCredential(
    request: PresentCredentialRequestV1,
    opts: { mode?: 'iframe' | 'popup'; signal?: AbortSignal } = {},
  ): Promise<PresentCredentialResultV1> {
    const widgetRequest = validatePresentCredentialRequest(request);
    if (typeof window === 'undefined' || window.location.protocol !== 'https:') {
      throw presentCredentialError('INVALID_ORIGIN');
    }
    if (opts.mode !== undefined && opts.mode !== 'iframe' && opts.mode !== 'popup') {
      throw presentCredentialError('INVALID_REQUEST', 'mode must be "iframe" or "popup"');
    }
    if (opts.signal?.aborted) throw presentCredentialError('NOT_PRESENTED');
    const preferred = opts.mode ?? (this.resolveMode() === 'popup' ? 'popup' : 'iframe');
    // A frame that cannot tell whether it is fully visible cannot enable its buttons: use a window while the click
    // that called this still counts as a gesture.
    const mode = preferred === 'iframe' && opts.mode === undefined && !framesCanConfirm()
      && hasTransientUserActivation() && !isEmbeddedAppWebView()
      ? 'popup' : preferred;
    return this.runPresentCredential(request, widgetRequest, mode, opts.signal);
  }

  private runPresentCredential(
    request: PresentCredentialRequestV1,
    widgetRequest: ReturnType<typeof validatePresentCredentialRequest>,
    mode: 'iframe' | 'popup',
    signal?: AbortSignal,
  ): Promise<PresentCredentialResultV1> {
    return new Promise((resolve, reject) => {
      let settled = false;
      let teardown: () => void = () => {};
      let cancelSession: () => void = () => {};
      const origin = encodeURIComponent(window.location.origin);
      const finish = (outcome: { ok: true; result: PresentCredentialResultV1 } | { ok: false; error: unknown }) => {
        if (settled) return;
        settled = true;
        teardown();
        clearTimeout(overallTimeout);
        signal?.removeEventListener('abort', onAbort);
        this.activeFlowCancellations.delete(cancelFlow);
        if (outcome.ok) resolve(outcome.result);
        else reject(outcome.error);
      };
      const notPresented = () => finish({ ok: false, error: presentCredentialError('NOT_PRESENTED') });
      const onAbort = () => cancelSession();
      const cancelFlow = () => cancelSession();

      const session = (requestId: string, post: (message: object) => void, onReopen?: () => void, onReady?: () => void) => {
        const driver = createPresentCredentialSession({ requestId, request, widgetRequest, post, finish, onReopen, onReady });
        cancelSession = () => driver.cancel();
        return driver;
      };

      const startPopup = () => {
        const requestId = crypto.randomUUID();
        const url = `${this.host}/widget/present-credential?origin=${origin}&requestId=${encodeURIComponent(requestId)}&protocolVersion=1`;
        const left = window.screenX + (window.outerWidth - POPUP_WIDTH) / 2;
        const top = window.screenY + (window.outerHeight - POPUP_HEIGHT) / 2;
        const popup = window.open(
          url,
          `openkey-present-credential-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`,
          `width=${POPUP_WIDTH},height=${POPUP_HEIGHT},left=${left},top=${top},popup=true`,
        );
        if (!isUsablePopup(popup)) {
          const embedded = isEmbeddedAppWebView();
          if (!embedded) showToast('Popup was blocked. Please allow popups for this site.', 'error');
          finish({ ok: false, error: popupUnavailableError(embedded) });
          return;
        }
        const driver = session(requestId, (message) => popup.postMessage(message, this.host));
        const onMessage = (event: MessageEvent) => {
          if (event.origin !== this.host || event.source !== popup) return;
          driver.handle(event.data);
        };
        const pollClosed = setInterval(() => {
          if (popup.closed) notPresented();
        }, 500);
        window.addEventListener('message', onMessage);
        teardown = () => {
          window.removeEventListener('message', onMessage);
          clearInterval(pollClosed);
          if (!popup.closed) popup.close();
        };
      };

      const startIframe = () => {
        const requestId = crypto.randomUUID();
        // An in-app browser can't open a new window: the widget says to open the site in a browser instead.
        const windowFlag = isEmbeddedAppWebView() ? '&newWindow=false' : '';
        const url = `${this.host}/widget/embed/present-credential?origin=${origin}&requestId=${encodeURIComponent(requestId)}&protocolVersion=1${windowFlag}`;
        let modal: IframeModal | null = null;
        let ready = false;
        const toWindow = () => {
          if (settled) return;
          const close = teardown;
          teardown = () => {};
          cancelSession = notPresented;
          close();
          startPopup();
        };
        const offerWindow = () => {
          if (isEmbeddedAppWebView()) return;
          modal?.offerNewWindow(toWindow);
        };
        const loadingTimeout = setTimeout(() => {
          if (!ready) offerWindow();
        }, IFRAME_LOADING_TIMEOUT);
        teardown = () => {
          clearTimeout(loadingTimeout);
          modal?.destroy();
          modal = null;
        };
        const driver = session(requestId, (message) => modal?.postMessage(message), offerWindow, () => {
          ready = true;
          modal?.withdrawNewWindowOffer();
          modal?.revealLegacy();
        });
        modal = new IframeModal({
          url,
          host: this.host,
          onClose: () => notPresented(),
          onMessage: (data) => driver.handle(data),
        });
        // Every resize from this frame must carry this request's id and version.
        modal.setExpectedCorrelation(requestId, 1);
        modal.attach();
      };

      const overallTimeout = setTimeout(() => {
        finish({ ok: false, error: { code: 'TIMEOUT', message: 'Request timed out' } satisfies OpenKeyError });
      }, DEFAULT_TIMEOUT);
      signal?.addEventListener('abort', onAbort, { once: true });
      this.activeFlowCancellations.add(cancelFlow);
      if (mode === 'popup') startPopup();
      else {
        try {
          startIframe();
        } catch (error) {
          finish({ ok: false, error });
        }
      }
    });
  }

  /**
   * Register a named TinyCloud space in the owner's v2 location record via OpenKey's self-correcting popup.
   */
  async registerSpace(opts: SpaceRegistrationRequestOptions): Promise<SpaceRegistrationResult> {
    if (!opts || typeof opts.spaceName !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,62}$/.test(opts.spaceName)) {
      throw {
        code: 'SPACE_REGISTRATION_FAILED',
        message: 'Invalid TinyCloud space name.',
      } satisfies OpenKeyError;
    }
    const keyId = opts.keyId ?? (this.lastAuth?.keyType === 'MANAGED' ? this.lastAuth.keyId : undefined);
    if (keyId?.startsWith('external:') || (opts.keyId === undefined && this.lastAuth?.keyType === 'EXTERNAL')) {
      throw {
        code: 'SPACE_REGISTRATION_UNAVAILABLE',
        message: "OpenKey can't register a space for a wallet key. Finish registration in TinyCloud One.",
        setupUrl: 'https://tinycloud.one/?finish-setup=registry',
      } satisfies OpenKeyError;
    }
    const message = {
      type: 'openkey:space-register:request',
      requestId: crypto.randomUUID(),
      protocolVersion: 1 as const,
      spaceName: opts.spaceName,
      ...(keyId ? { keyId } : {}),
    };
    const result = await this.openPopupWithEmbeddedHandoff<SpaceRegistrationResult>('space-register', message);
    if (result.outcome !== 'published' && result.outcome !== 'present' && result.outcome !== 'skipped') {
      throw { code: 'SPACE_REGISTRATION_FAILED', message: 'OpenKey answered space registration with an unknown outcome.' } satisfies OpenKeyError;
    }
    return { outcome: result.outcome };
  }

  /**
   * Sign a message with the user's OpenKey wallet
   * For external keys, routes directly to the user's wallet provider
   */
  async signMessage(request: SignMessageRequest, opts?: { mode?: OpenKeyMode }): Promise<SignResult> {
    if (this.connectedKeyType() === 'EXTERNAL') {
      return this.signWithExternalWallet(request);
    }
    return this.signWithOpenKey(request, opts?.mode);
  }

  /**
   * Versioned TinyCloud authorization protocol (v1).
   *
   * Unlike `signMessage()` (which is contractually byte-exact — the returned
   * signature always verifies against the caller's exact bytes), this method
   * permits the user to narrow the requested capabilities before signing.
   * OpenKey may therefore regenerate the SIWE. The response carries
   * `signedMessage` — the exact bytes the signature actually verifies against.
   *
   * TinyCloud completes the session with `signedMessage`, not the original
   * `siwe` passed in. Consumers MUST use the returned bytes and MUST NOT
   * assume the returned grants are a superset of what they requested — the
   * user is allowed to remove any grant that is not required.
   *
   * Legacy `signMessage()` callers are unaffected: their exact-byte contract
   * remains preserved and OpenKey never rewrites their bytes.
   */
  async authorizeTinyCloud(
    request: TinyCloudAuthorizationRequestV1,
    opts?: { mode?: OpenKeyMode },
  ): Promise<TinyCloudAuthorizationResultV1> {
    // A popup opens only inside the gesture that asked for it, and the awaits
    // below (the key list, the routing) can outlast it. In popup mode the window
    // is opened here, in the caller's own tick, and navigated to the widget once
    // the route is known. A request that fails the checks below opens nothing.
    const reserved =
      request?.protocolVersion === 1 && typeof request.siwe === 'string' && request.siwe !== '' &&
      this.resolveMode(opts?.mode) === 'popup'
        ? this.reservePopup('sign')
        : null;
    try {
      return await this.authorizeTinyCloudFlow(request, opts, reserved);
    } finally {
      // Closed unless the flow took the window over (the widget closes its own).
      if (reserved && !reserved.used) {
        try { reserved.window.close(); } catch { /* the window is already gone */ }
      }
    }
  }

  /**
   * Whether {@link beginTinyCloudSignIn} can run here. Embedded ('iframe') mode works in any browser; popup mode
   * requires a non-embedded-webview environment where popups can open.
   */
  async supportsTinyCloudSignIn(opts?: { mode?: OpenKeyMode }): Promise<boolean> {
    if (typeof window === 'undefined') return false;
    const mode = this.resolveMode(opts?.mode);
    if (mode === 'iframe') return true;
    if (mode === 'redirect') return false;
    return !isEmbeddedAppWebView();
  }

  /**
   * An EIP-1193 provider for an app that signs in with {@link beginTinyCloudSignIn}. It opens nothing by itself to
   * answer `eth_accounts` or `eth_chainId`: before a key is chosen `eth_accounts` is empty. Signing requests use the
   * chosen key, as {@link OpenKeyProvider} does; `eth_requestAccounts` connects when no key is chosen yet. Other
   * methods are refused without opening anything.
   */
  getContinuationProvider(): EIP1193Provider {
    return {
      request: async ({ method, params }: { method: string; params?: any[] }) => {
        if (method === 'eth_chainId') return '0x1';
        if (method === 'eth_accounts') return this.lastAuth ? [this.lastAuth.address] : [];
        if (!CONTINUATION_PROVIDER_METHODS.has(method)) throw new Error(`Unsupported method: ${method}`);
        const auth = this.lastAuth ?? await this.connect();
        return new OpenKeyProvider(this, auth).request({ method, ...(params === undefined ? {} : { params }) });
      },
    };
  }

  /**
   * Signs in to TinyCloud through OpenKey. Uses embedded ('iframe') mode by default, or opens one popup window in the
   * click handler when configured with `mode: 'popup'`. The person signs in to OpenKey and picks a key; `authorize(prepare)`
   * then builds the request for that key and shows its approval (in the embedded modal or the same popup window). A
   * request with `biometrics` shows the voiceprint screen there too.
   *
   * When a popup is needed and cannot open (a blocked popup or an embedded webview), `authorize` rejects with `POPUP_BLOCKED`.
   */
  beginTinyCloudSignIn(options: BeginTinyCloudSignInOptions): TinyCloudSignInContinuation {
    if (typeof options?.verify !== 'function') throw new Error('beginTinyCloudSignIn requires verify');
    const mode = this.resolveMode(options.mode);
    if (mode === 'redirect') throw new Error('beginTinyCloudSignIn does not support redirect mode');
    const isPopup = mode === 'popup';
    const embedded = isPopup ? isEmbeddedAppWebView() : false;
    const reserved = isPopup && !embedded ? this.reservePopup('connect') : null;
    let started = false;
    let cancelled = false;
    let cancelStep: (() => void) | null = null;
    const cancelledError = (): OpenKeyError => ({ code: 'USER_CANCELLED', message: 'Sign-in was cancelled' });
    const close = () => {
      if (!reserved) return;
      try { if (!reserved.window.closed) reserved.window.close(); } catch { /* the window is already gone */ }
    };
    // disconnect() and sign-out close the window or embedded modal too, including while the app prepares its request.
    const cancelFlow = () => {
      cancelled = true;
      const cancelCurrent = cancelStep;
      cancelStep = null;
      cancelCurrent?.();
      close();
    };
    const registerStepCancel = (fn: () => void) => {
      cancelStep = fn;
      if (cancelled) {
        cancelStep = null;
        fn();
      }
    };
    const run = async (prepare: (identity: TinyCloudSignInIdentity) => Promise<TinyCloudAuthorizationRequestV1>) => {
      if (isPopup && (!reserved || reserved.window.closed)) {
        if (!embedded && !reserved) showToast('Popup was blocked. Please allow popups for this site.', 'error');
        throw popupUnavailableError(embedded);
      }
      // Step 1: the person signs in and picks a key. Popup mode keeps the window open for step 2; iframe mode runs embedded.
      if (reserved) reserved.keepOpen = true;
      const auth = await this.openFlow<AuthResult>(
        'connect',
        { type: 'openkey:auth:request', appName: this.appName },
        mode,
        reserved,
        registerStepCancel,
      );
      cancelStep = null;
      this.lastAuth = auth;
      if (cancelled) throw cancelledError();
      const chainId = typeof options.chainId === 'function' ? await options.chainId() : options.chainId;
      if (cancelled) throw cancelledError();
      const identity: TinyCloudSignInIdentity = Object.freeze({
        address: auth.address,
        chainId,
        keyId: auth.keyId,
        keyType: auth.keyType,
        requestId: `ok-signin-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`,
      });
      const request = await prepare(identity);
      if (cancelled) throw cancelledError();
      if (request?.keyId !== undefined && request.keyId !== identity.keyId) {
        throw new Error('beginTinyCloudSignIn: the prepared request names a different key');
      }
      // The person closed the popup while the app prepared its request.
      if (reserved?.window.closed) throw cancelledError();
      // Step 2: the approval (in the embedded modal or the same popup; an external key signs in the person's wallet instead).
      this.lastAuth = auth;
      const step2Mode = this.resolveMode(mode);
      const next: ReservedPopup | null = reserved ? { window: reserved.window, used: false } : null;
      let result: TinyCloudAuthorizationResultV1;
      try {
        result = await this.authorizeTinyCloudFlow(
          { ...request, keyId: identity.keyId },
          { mode: step2Mode },
          next,
          registerStepCancel,
        );
      } finally {
        cancelStep = null;
        if (next && !next.used) close();
      }
      if (cancelled) throw cancelledError();
      const accepted = await options.verify({ result, identity, request, origin: window.location.origin });
      if (accepted !== true) throw new Error('beginTinyCloudSignIn: the sign-in result was not accepted');
      if (cancelled) throw cancelledError();
      return result;
    };
    return {
      authorize: async (prepare) => {
        if (started) throw new Error('beginTinyCloudSignIn: authorize can be called once');
        started = true;
        this.activeFlowCancellations.add(cancelFlow);
        try {
          return await run(prepare);
        } catch (error) {
          close();
          throw error;
        } finally {
          this.activeFlowCancellations.delete(cancelFlow);
        }
      },
      cancel: cancelFlow,
    };
  }

  private async authorizeTinyCloudFlow(
    request: TinyCloudAuthorizationRequestV1,
    opts: { mode?: OpenKeyMode } | undefined,
    reserved: ReservedPopup | null,
    registerCancel?: (cancel: () => void) => void,
  ): Promise<TinyCloudAuthorizationResultV1> {
    if (request.protocolVersion !== 1) {
      throw new Error(
        `authorizeTinyCloud only supports protocolVersion 1; got ${request.protocolVersion}`,
      );
    }
    if (typeof request.siwe !== 'string' || !request.siwe) {
      throw new Error('authorizeTinyCloud requires a non-empty SIWE');
    }
    // Sol MAJOR-3 (continuation) + Sol MAJOR-4 (final): route to the
    // external-wallet preview→sign→finalize flow whenever the ACTIVE
    // authentication session is against an EXTERNAL key. External keys
    // are held by the user's browser wallet — OpenKey does not have
    // the private material, so it cannot execute the managed-key
    // widget-signs-server-side path.
    //
    // Sol's final continuation rejection: the prior check
    // `this.lastAuth?.keyId === explicitKeyId && ... === 'EXTERNAL'`
    // let an explicitly-supplied external keyId enter the managed
    // widget path whenever the caller's `explicitKeyId` did not match
    // `lastAuth.keyId` string-for-string (for example: caller passes
    // the address; lastAuth carries the internal key record id — same
    // key, different identifier). A user cannot be authenticated with
    // two different active session keys at once — the ONE active
    // session's `keyType` is therefore authoritative for routing.
    //
    // Routing rules (revised):
    //   1. If `lastAuth?.keyType === 'EXTERNAL'`, route to external
    //      (the wallet holds the material; the widget cannot sign
    //      server-side either way).
    //   2. If `lastAuth?.keyType === 'MANAGED'`, route to managed.
    //   3. If `lastAuth` is missing (no active session), route to
    //      managed — the widget renders a connect flow first, and
    //      once the user connects the widget resolves keyType from
    //      the fresh session; if that turns out to be EXTERNAL the
    //      widget itself refuses to server-sign and asks the SDK to
    //      re-enter via the external path.
    //
    // This resolves the key type authoritatively from the ONE active
    // session rather than relying on a fragile keyId string match.
    // See `shouldRouteAuthorizeTinyCloudExternal` for the full
    // routing-decision rationale and its unit tests for every branch.
    // Sol MAJOR-4 (final continuation): resolve the target key first
    // and route by ITS type, not by lastAuth.keyType alone. When the
    // caller pins a request.keyId that differs from the active session
    // key, we fetch the caller's key list from the server so the pure
    // `resolveAuthorizeTinyCloudRouting` helper can decide by resolved
    // type (or throw on conflicting pins).
    let routing: AuthorizeTinyCloudRouting;
    try {
      const knownKeys = await this.fetchKnownKeysIfNeeded(request.keyId);
      routing = resolveAuthorizeTinyCloudRouting({
        lastAuth: this.lastAuth,
        requestKeyId: request.keyId,
        knownKeys,
      });
    } catch (e) {
      if (e instanceof KeyIdTypeMismatchError) throw e;
      throw e instanceof Error
        ? e
        : new Error('authorizeTinyCloud: failed to resolve target key type');
    }
    if (routing.route === 'external') {
      return this.authorizeTinyCloudExternal(request, opts, registerCancel);
    }
    // Sol CRITICAL-1: Send a DISTINCT versioned sign request so the widget
    // knows to route through the server-authoritative /authorize-sign
    // endpoint. protocolVersion: 1 with the extended payload triggers the
    // server-authoritative narrowing path — the widget refuses to fall
    // back to legacy exact-byte signMessage() for a versioned request
    // whose origin is real.
    const requestId = `ok-auth-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
    // Sol MAJOR-3: fall back to the connected key when the caller did not
    // pass an explicit keyId. Without this fallback the widget renders
    // 'Please connect first.' because it has no key context, and the
    // NodeUserAuthorization bridge never carries a keyId when the caller
    // only ran connect() — the widget path is otherwise unable to sign.
    const resolvedKeyId = routing.resolvedKeyId ?? request.keyId ?? this.lastAuth?.keyId;
    const raw = await this.openFlow<{
      signature: string;
      address: string;
      signedMessage?: string;
      selectedActionKeys?: string[];
      permissions?: TinyCloudAuthorizationResultV1['permissions'];
      renewalChoice?: TinyCloudAuthorizationResultV1['renewalChoice'];
      renewal?: TinyCloudSignedRenewalLeaseV1;
      biometrics?: unknown;
    }>(
      'sign',
      {
        type: 'openkey:sign:request',
        requestId,
        protocolVersion: 1,
        message: request.siwe,
        keyId: resolvedKeyId,
        // Forward JWK so the widget can pass it to /authorize-sign for
        // narrowed-SIWE regeneration.
        jwk: request.jwk,
        // Forward the TinyCloud host so the widget can bind it into the
        // /authorize-sign-prepare context (Sol MAJOR-2).
        host: request.host,
        // Sol MAJOR-2 (envelope): forward the caller-supplied presentation
        // envelope so the widget can render honest provenance and the
        // /authorize-sign-prepare route can bind it into the authorization
        // context. The envelope is display-only; the widget transport
        // validates and size-bounds it before use and NEVER treats it as
        // verified unless the server actually origin-binds a manifest.
        presentation: request.presentation,
        // TC-2272: only an SDK that accepts a different signed expiry opts in; OpenKey then lets the user change it.
        ...(request.expiryChangeable === true ? { expiryChangeable: true as const } : {}),
        ...renewalRequestField(request),
        ...biometricsRequestField(request),
      },
      opts?.mode,
      reserved,
      registerCancel,
    );
    // Sol CRITICAL-1: NO silent fallback to `request.siwe`. If the widget
    // returned an authorization response without `signedMessage`, that is
    // a protocol violation and MUST fail — silently accepting the caller's
    // original bytes as `signedMessage` while selectedActionKeys/permissions
    // reflect a narrower set is exactly the bug this rewrite prevents.
    if (typeof raw.signedMessage !== 'string' || !raw.signedMessage) {
      throw new Error(
        'authorizeTinyCloud: widget returned no signedMessage — signature would not correspond to the displayed authorization',
      );
    }
    if (!Array.isArray(raw.selectedActionKeys)) {
      throw new Error(
        'authorizeTinyCloud: widget returned no selectedActionKeys — cannot verify displayed authorization matches the signed bytes',
      );
    }
    if (!Array.isArray(raw.permissions)) {
      throw new Error(
        'authorizeTinyCloud: widget returned no permissions — cannot verify displayed authorization matches the signed bytes',
      );
    }
    return {
      protocolVersion: 1,
      address: raw.address,
      signature: raw.signature,
      signedMessage: raw.signedMessage,
      selectedActionKeys: raw.selectedActionKeys,
      permissions: raw.permissions,
      ...signInRenewalResult(raw),
      ...biometricsResult(request.biometrics !== undefined, raw),
    };
  }

  /**
   * Sol MAJOR-3 (continuation): authorizeTinyCloud path for external keys.
   * The wallet lives outside OpenKey, so the SDK opens the shared widget
   * for review + preview, then invokes the user's wallet to sign the
   * preview bytes, then finalizes server-side via /authorize-sign.
   *
   * Flow:
   *   1. Open the widget with `externalSign: true` — the widget renders
   *      the shared SigningApproval UI, calls /authorize-sign-prepare,
   *      calls /authorize-sign-preview after the user approves a
   *      selection, and hands back `{ previewApprovalToken,
   *      signedMessage, selectedActionIds, address, authorizationContextToken }`.
   *   2. SDK invokes the user's wallet on the returned signedMessage.
   *   3. SDK POSTs /authorize-sign with `externalSignature`.
   *
   * Legacy exact-byte signMessage callers are unaffected — this path is
   * only taken via authorizeTinyCloud (protocolVersion:1) when the target
   * key is EXTERNAL. Sol's rejection required this path to go through
   * the same review UI as managed keys.
   */
  private async authorizeTinyCloudExternal(
    request: TinyCloudAuthorizationRequestV1,
    opts?: { mode?: OpenKeyMode },
    registerCancel?: (cancel: () => void) => void,
  ): Promise<TinyCloudAuthorizationResultV1> {
    const keyId = request.keyId ?? this.lastAuth?.keyId;
    if (!keyId) {
      throw new Error(
        'authorizeTinyCloud (external) requires a keyId — call connect() first or pass request.keyId',
      );
    }
    const walletAddress = this.lastAuth?.address;
    if (!walletAddress) {
      throw new Error(
        'authorizeTinyCloud (external) requires a connected wallet — call connect() first',
      );
    }
    // Sol MAJOR-3 (continuation): open the shared widget UI so the user
    // sees and can narrow the review, identical to the managed-key flow.
    const requestId = `ok-ext-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
    const approval = await this.openFlow<{
      authorizationContextToken: string;
      previewApprovalToken: string;
      signedMessage: string;
      selectedActionIds: string[];
      address: string;
    }>(
      'sign',
      {
        type: 'openkey:sign:request',
        requestId,
        protocolVersion: 1,
        message: request.siwe,
        keyId,
        jwk: request.jwk,
        host: request.host,
        // Sol MAJOR-2 (envelope): forward the caller-supplied presentation
        // envelope. Same rules as the managed path — display-only, size-
        // bounded at the transport, never treated as verified without
        // server-side origin-binding.
        presentation: request.presentation,
        ...(request.expiryChangeable === true ? { expiryChangeable: true as const } : {}),
        ...renewalRequestField(request),
        // Sol MAJOR-3 (continuation): tell the widget to hand us back
        // the previewApproval instead of asking OpenKey to sign
        // server-side with a managed key. The widget will still render
        // the SAME SigningApproval component; it just diverges at the
        // "sign" step and emits `openkey:externalSign:approve` back
        // through the transport.
        externalSign: true,
      } as unknown as MessageType,
      opts?.mode,
      undefined,
      registerCancel,
    );
    if (!approval?.previewApprovalToken || !approval?.signedMessage) {
      throw new Error(
        'authorizeTinyCloud (external): widget did not return a previewApprovalToken + signedMessage',
      );
    }
    if (
      approval.address &&
      approval.address.toLowerCase() !== walletAddress.toLowerCase()
    ) {
      throw new Error(
        `authorizeTinyCloud (external): widget preview address ${approval.address} does not match connected wallet ${walletAddress}`,
      );
    }
    // Wallet signs the exact bytes the widget previewed.
    const provider = await this.findWalletProvider(walletAddress);
    const hexMessage = this.toHex(approval.signedMessage);
    const walletSignature = (await provider.request({
      method: 'personal_sign',
      params: [hexMessage, walletAddress],
    })) as string;
    // Finalize — server verifies the wallet signature against the exact
    // same bytes it emitted for the preview.
    const finalizeRes = await fetch(
      `${this.oauthHost}/api/delegate/authorize-sign`,
      {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          authorizationContextToken: approval.authorizationContextToken,
          previewApprovalToken: approval.previewApprovalToken,
          selectedActionIds: approval.selectedActionIds,
          protocolVersion: 1,
          externalSignature: walletSignature,
        }),
      },
    );
    if (!finalizeRes.ok) {
      const body = await finalizeRes.json().catch(() => ({ error: `HTTP ${finalizeRes.status}` }));
      throw new Error(body.error || `authorize-sign failed (${finalizeRes.status})`);
    }
    const finalize = await finalizeRes.json();
    if (finalize.signedMessage !== approval.signedMessage) {
      throw new Error(
        'authorizeTinyCloud (external): server signed different bytes than the preview showed',
      );
    }
    // The owner turned renewal on: the wallet signs the renewal lease too. Declining it fails the sign-in.
    const renewal = finalize.renewalSignature
      ? await this.signExternalRenewalLease(provider, walletAddress, finalize.renewalSignature)
      : signInRenewalResult(finalize);
    return {
      protocolVersion: 1,
      address: finalize.address,
      signature: finalize.signature,
      signedMessage: finalize.signedMessage,
      selectedActionKeys: finalize.selectedActionKeys ?? [],
      permissions: finalize.permissions ?? [],
      ...renewal,
      // Voiceprint grants are signed by an OpenKey-held key; a wallet sign-in gets none.
      ...(request.biometrics !== undefined ? { biometrics: { status: 'error' as const, code: 'external_key' } } : {}),
    };
  }

  /** The wallet signs the renewal lease /authorize-sign returned; OpenKey returns it signed, for the app to admit. */
  private async signExternalRenewalLease(
    provider: EIP1193Provider,
    walletAddress: string,
    lease: { message?: unknown; renewalToken?: unknown },
  ): Promise<Pick<TinyCloudAuthorizationResultV1, 'renewalChoice' | 'renewal'>> {
    if (typeof lease.message !== 'string' || typeof lease.renewalToken !== 'string') {
      throw new Error('authorizeTinyCloud (external): OpenKey returned an incomplete renewal lease');
    }
    const signature = (await provider.request({
      method: 'personal_sign',
      params: [this.toHex(lease.message), walletAddress],
    })) as string;
    const res = await fetch(`${this.oauthHost}/api/delegate/authorize-sign-renewal`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ renewalToken: lease.renewalToken, signature }),
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
      throw new Error(body.error || `authorize-sign-renewal failed (${res.status})`);
    }
    const result = signInRenewalResult(await res.json());
    if (result.renewalChoice !== 'leased') throw new Error('authorizeTinyCloud (external): OpenKey returned no renewal lease');
    return result;
  }

  /**
   * Sign typed data (EIP-712) with the user's OpenKey wallet
   * For external keys, routes directly to the user's wallet provider
   */
  async signTypedData(request: SignTypedDataRequest, opts?: { mode?: OpenKeyMode }): Promise<SignResult> {
    if (this.lastAuth?.keyType === 'EXTERNAL') {
      return this.signTypedDataWithExternalWallet(request);
    }
    return this.signTypedDataWithOpenKey(request, opts?.mode);
  }

  private providerCandidates(): EIP1193Provider[] {
    const providers: EIP1193Provider[] = [];
    if (this.config.externalProvider) {
      providers.push(this.config.externalProvider);
    }
    providers.push(...this.discoveredProviders.map(({ provider }) => provider));
    if (typeof window !== 'undefined' && (window as any).ethereum) {
      providers.push((window as any).ethereum as EIP1193Provider);
    }
    return [...new Set(providers)];
  }

  private async providerHasAccount(
    provider: EIP1193Provider,
    method: 'eth_accounts' | 'eth_requestAccounts',
    targetAddress: string
  ): Promise<boolean> {
    try {
      const accounts = await provider.request({ method }) as string[];
      return accounts.some((account) => account.toLowerCase() === targetAddress.toLowerCase());
    } catch {
      return false;
    }
  }

  /**
   * Find a wallet provider that controls the given address.
   * Checks connected accounts first, then asks the wallet to authorize the
   * app origin if the external key was linked elsewhere.
   */
  async findWalletProvider(targetAddress: string): Promise<EIP1193Provider> {
    const providers = this.providerCandidates();

    for (const provider of providers) {
      if (await this.providerHasAccount(provider, 'eth_accounts', targetAddress)) {
        return provider;
      }
    }

    for (const provider of providers) {
      if (await this.providerHasAccount(provider, 'eth_requestAccounts', targetAddress)) {
        return provider;
      }
    }

    throw new ExternalWalletError('External wallet not found. Connect the wallet that owns this key and try again.');
  }

  private async signWithExternalWallet(request: SignMessageRequest): Promise<SignResult> {
    let provider: EIP1193Provider;
    try {
      provider = await this.findWalletProvider(this.lastAuth!.address);
    } catch (e) {
      showToast((e as Error).message, 'error');
      throw e;
    }
    try {
      const hexMessage = this.toHex(request.message);
      const signature = await provider.request({
        method: 'personal_sign',
        params: [hexMessage, this.lastAuth!.address],
      });
      return { signature: signature as string, address: this.lastAuth!.address };
    } catch (e: any) {
      const msg = e?.message?.includes('not been authorized')
        ? 'Wallet rejected the request. Approve the connection in your wallet and try again.'
        : e?.message || 'Signing failed';
      showToast(msg, 'error');
      throw new Error(msg);
    }
  }

  private async signTypedDataWithExternalWallet(request: SignTypedDataRequest): Promise<SignResult> {
    let provider: EIP1193Provider;
    try {
      provider = await this.findWalletProvider(this.lastAuth!.address);
    } catch (e) {
      showToast((e as Error).message, 'error');
      throw e;
    }
    try {
      const signature = await provider.request({
        method: 'eth_signTypedData_v4',
        params: [this.lastAuth!.address, JSON.stringify(request)],
      });
      return { signature: signature as string, address: this.lastAuth!.address };
    } catch (e: any) {
      const msg = e?.message?.includes('not been authorized')
        ? 'Wallet rejected the request. Approve the connection in your wallet and try again.'
        : e?.message || 'Signing failed';
      showToast(msg, 'error');
      throw new Error(msg);
    }
  }

  private signWithOpenKey(request: SignMessageRequest, mode?: OpenKeyMode): Promise<SignResult> {
    return this.openFlow<SignResult>('sign', {
      type: 'openkey:sign:request',
      message: request.message,
      keyId: request.keyId ?? this.lastAuth?.keyId,
      ...(request.presentation ? { presentation: signMessagePresentationField(request.presentation) } : {}),
    }, mode);
  }

  private signTypedDataWithOpenKey(request: SignTypedDataRequest, mode?: OpenKeyMode): Promise<SignResult> {
    return this.openFlow<SignResult>('sign-typed-data', {
      type: 'openkey:signTypedData:request',
      data: request,
    }, mode);
  }

  private toHex(str: string): string {
    return '0x' + Array.from(new TextEncoder().encode(str)).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  /**
   * Check if user is already authenticated
   */
  async isConnected(): Promise<boolean> {
    // Check for existing session via API
    try {
      const res = await fetch(`${this.host}/api/auth/session`, {
        credentials: 'include',
      });
      if (!res.ok) return false;
      const data = await res.json();
      return !!data.user;
    } catch {
      return false;
    }
  }

  // ======= OAuth 2.1 Provider Methods =======

  /**
   * OAuth 2.1 methods for third-party app authentication
   * Use this when your app has registered OAuth client credentials with OpenKey
   */
  oauth = {
    /**
     * Start OAuth authorization flow
     * Opens popup/redirect to OpenKey authorization endpoint
     * @returns Promise that resolves with authorization code after user consent
     */
    connect: async (config: OAuthConfig): Promise<OAuthResult> => {
      // Generate PKCE values
      const verifier = generateCodeVerifier();
      const challenge = await generateCodeChallenge(verifier);
      const state = config.state || generateState();

      // Store for later token exchange
      sessionStorage.setItem(
        OAUTH_STORAGE_KEY,
        JSON.stringify({ verifier, state })
      );

      // Build authorization URL
      const authUrl = buildAuthorizationUrl({
        host: this.oauthHost,
        clientId: config.clientId,
        redirectUri: config.redirectUri,
        codeChallenge: challenge,
        state,
        scopes: ['openid'],
      });

      return this.openOAuthFlow(authUrl, state, config.redirectUri);
    },

    /**
     * Exchange authorization code for tokens
     * Call this after receiving the callback with authorization code
     * @param code - Authorization code from callback URL
     * @param config - Same config used for connect()
     * @returns Promise that resolves with access_token, id_token, etc.
     */
    exchangeCode: async (
      code: string,
      config: OAuthConfig
    ): Promise<OAuthTokenResponse> => {
      const stored = sessionStorage.getItem(OAUTH_STORAGE_KEY);
      if (!stored) {
        throw new Error('No PKCE verifier found. Start a new OAuth flow.');
      }

      const { verifier } = JSON.parse(stored);

      const response = await fetch(`${this.oauthHost}/api/auth/oauth2/token`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          redirect_uri: config.redirectUri,
          client_id: config.clientId,
          code_verifier: verifier,
        }),
      });

      // Clear stored verifier
      sessionStorage.removeItem(OAUTH_STORAGE_KEY);

      if (!response.ok) {
        const error = await response.json();
        throw new Error(error.error_description || 'Token exchange failed');
      }

      return response.json();
    },

    /**
     * Verify state parameter from callback
     * Call this before exchangeCode to prevent CSRF attacks
     * @param receivedState - State parameter from callback URL
     * @returns true if state matches, false otherwise
     */
    verifyState: (receivedState: string): boolean => {
      const stored = sessionStorage.getItem(OAUTH_STORAGE_KEY);
      if (!stored) return false;
      const { state } = JSON.parse(stored);
      return state === receivedState;
    },

    /**
     * Parse authorization response from callback URL
     * @param url - Callback URL (defaults to current window.location.href)
     * @returns Parsed code and state, or error
     */
    parseCallback: (
      url?: string
    ): { code: string; state: string } | { error: string; errorDescription?: string } => {
      const urlObj = new URL(url || window.location.href);
      const error = urlObj.searchParams.get('error');

      if (error) {
        return {
          error,
          errorDescription: urlObj.searchParams.get('error_description') || undefined,
        };
      }

      const code = urlObj.searchParams.get('code');
      const state = urlObj.searchParams.get('state');

      if (!code || !state) {
        return { error: 'missing_params', errorDescription: 'Missing code or state parameter' };
      }

      return { code, state };
    },
  };

  private openOAuthFlow(
    url: string,
    state: string,
    redirectUri: string
  ): Promise<OAuthResult> {
    return new Promise((resolve, reject) => {
      if (this.mode !== 'redirect') {
        this.openOAuthPopup(url, state, redirectUri, resolve, reject);
      } else {
        // Full page redirect - won't resolve, page navigates away
        window.location.href = url;
      }
    });
  }

  private openOAuthPopup(
    url: string,
    state: string,
    redirectUri: string,
    resolve: (value: OAuthResult) => void,
    reject: (error: OpenKeyError) => void
  ) {
    const left = window.screenX + (window.outerWidth - POPUP_WIDTH) / 2;
    const top = window.screenY + (window.outerHeight - POPUP_HEIGHT) / 2;

    const popup = window.open(
      url,
      'openkey-oauth',
      `width=${POPUP_WIDTH},height=${POPUP_HEIGHT},left=${left},top=${top},popup=true`
    );

    if (!isUsablePopup(popup)) {
      this.popup = null;
      const embedded = isEmbeddedAppWebView();
      if (!embedded) showToast('Popup was blocked. Please allow popups for this site.', 'error');
      reject(embedded
        ? popupUnavailableError(true)
        : { code: 'POPUP_BLOCKED', message: 'Popup was blocked. Please allow popups or use redirect mode.' });
      return;
    }
    this.popup = popup;

    const redirectHost = new URL(redirectUri).origin;

    // Poll for redirect back with code
    const pollInterval = setInterval(() => {
      try {
        if (this.popup?.closed) {
          clearInterval(pollInterval);
          clearTimeout(timeout);
          reject({
            code: 'USER_CANCELLED',
            message: 'User closed the popup',
          });
          return;
        }

        // Check if redirected to callback URL
        const popupUrl = this.popup?.location?.href;
        if (popupUrl && popupUrl.startsWith(redirectHost)) {
          clearInterval(pollInterval);
          clearTimeout(timeout);

          const urlObj = new URL(popupUrl);
          const code = urlObj.searchParams.get('code');
          const returnedState = urlObj.searchParams.get('state');
          const error = urlObj.searchParams.get('error');

          this.popup?.close();

          if (error) {
            reject({
              code: 'UNAUTHORIZED',
              message: urlObj.searchParams.get('error_description') || error,
            });
            return;
          }

          if (returnedState !== state) {
            reject({
              code: 'STATE_MISMATCH',
              message: 'State mismatch - possible CSRF attack',
            });
            return;
          }

          if (code) {
            resolve({ code, state: returnedState });
          } else {
            reject({
              code: 'UNAUTHORIZED',
              message: 'Authorization failed - no code returned',
            });
          }
        }
      } catch {
        // Cross-origin - popup still on OpenKey domain, continue polling
      }
    }, 100);

    // Timeout
    const timeout = setTimeout(() => {
      clearInterval(pollInterval);
      this.popup?.close();
      reject({
        code: 'TIMEOUT',
        message: 'OAuth flow timed out',
      });
    }, DEFAULT_TIMEOUT);
  }

  private resolveMode(override?: OpenKeyMode): OpenKeyMode {
    const mode = override ?? this.mode;
    return mode === 'iframe' && this.popupFlowSeen ? 'popup' : mode;
  }

  private hasDetectedEoa(): boolean {
    if (this.discoveredProviders.length > 0) return true;
    if (typeof window !== 'undefined' && (window as any).ethereum) return true;
    return false;
  }

  /**
   * Runs an unframeable OpenKey flow (`account-setup` or `space-register`) in a
   * top-level popup when a user gesture is active, or straight through the
   * embedded hand-off card when no gesture is active so `window.open()` never
   * trips a browser popup-blocked warning or flashes a popup-blocked error toast.
   */
  private async openPopupWithEmbeddedHandoff<T>(
    action: 'account-setup' | 'space-register',
    message: object,
  ): Promise<T> {
    if (isEmbeddedAppWebView()) {
      throw popupUnavailableError(true);
    }
    if (!hasTransientUserActivation()) {
      return this.openFlow<T>(action, message, 'iframe');
    }
    try {
      return await this.openFlow<T>(action, message, 'popup', null, undefined, { suppressBlockedToast: true });
    } catch (error) {
      const failure = error as OpenKeyError;
      if (failure?.code !== 'POPUP_BLOCKED' || failure.reason === 'embedded-webview') throw error;
      return this.openFlow<T>(action, message, 'iframe');
    }
  }

  private async openFlow<T>(
    action: string,
    message: object,
    modeOverride?: OpenKeyMode,
    reserved?: ReservedPopup | null,
    registerCancel?: (cancel: () => void) => void,
    popupOpts?: { suppressBlockedToast?: boolean },
  ): Promise<T> {
    // Account setup is OpenKey's own page, a popup by design with an embedded card only when the popup is blocked: it
    // neither switches the instance to popups nor follows that switch.
    const mode = (action === 'account-setup' || action === 'space-register')
      ? modeOverride ?? this.mode
      : this.resolveMode(modeOverride);
    const origin = encodeURIComponent(window.location.origin);
    const eoaFlag = action === 'connect' && this.hasDetectedEoa() ? '&hasEoa=true' : '';
    if (mode === 'popup') {
      const url = `${this.host}/widget/${action}?origin=${origin}${eoaFlag}`;
      return new Promise((resolve, reject) =>
        this.openPopup(action, url, message, resolve, reject, reserved ?? null, registerCancel, popupOpts)
      );
    }

    if (mode === 'redirect') {
      const url = `${this.host}/widget/${action}?origin=${origin}${eoaFlag}`;
      window.location.href = url;
      return new Promise(() => {}); // never resolves, page navigates
    }

    // The URL binds a fresh phase before the widget boots. A deployed older
    // widget can still answer with its legacy ready and keep the old protocol.
    // Without a selected key the existing unversioned sign flow remains in use.
    const selectedKeyId = action === 'sign' && 'keyId' in message ? message.keyId : null;
    const phase = action === 'connect' || (action === 'sign' && typeof selectedKeyId === 'string')
      ? { requestId: crypto.randomUUID(), protocolVersion: 2 as const }
      : null;
    const keyId = action === 'sign' && 'keyId' in message && typeof message.keyId === 'string'
      ? `&keyId=${encodeURIComponent(message.keyId)}` : '';
    const url = `${this.host}/widget/embed/${action}?origin=${origin}${eoaFlag}${phase ? `&requestId=${encodeURIComponent(phase.requestId)}&protocolVersion=2${keyId}` : ''}`;
    return this.openIframeModal<T>(url, action, message, origin, phase, registerCancel);
  }

  private openIframeModal<T>(
    url: string,
    action: string,
    message: object,
    origin: string,
    phase: { requestId: string; protocolVersion: 2 } | null = null,
    registerCancel?: (cancel: () => void) => void,
  ): Promise<T> {
    const outgoingRequestId = (message as { requestId?: unknown }).requestId;
    const outgoingProtocolVersion = (message as { protocolVersion?: unknown }).protocolVersion;
    const isVersionedRequest =
      typeof outgoingRequestId === 'string' &&
      typeof outgoingProtocolVersion === 'number' &&
      outgoingProtocolVersion >= 1;
    return new Promise((resolve, reject) => {
      let readyReceived = false;
      let loadingReceived = false;
      let settled = false;
      let modal: IframeModal | null = null;
      let walletPicker: WalletPicker | undefined;
      let cancel: () => void;

      const settle = (fn: () => void) => {
        if (settled) return;
        settled = true;
        fn();
      };

      const onSecurityPolicyViolation = (event: SecurityPolicyViolationEvent) => {
        if (!['frame-src', 'child-src', 'default-src'].includes(event.effectiveDirective)) return;
        try {
          if (new URL(event.blockedURI).origin !== this.host) return;
        } catch { return; /* blockedURI is not a URL (e.g. 'inline'): not this frame. */ }
        fallBackToPopup(event.effectiveDirective);
      };

      const cleanup = () => {
        clearTimeout(loadingTimeout);
        clearTimeout(overallTimeout);
        window.removeEventListener('securitypolicyviolation', onSecurityPolicyViolation);
        walletPicker?.destroy();
        walletPicker = undefined;
        modal?.destroy();
        modal = null;
        this.activeFlowCancellations.delete(cancel);
      };

      modal = new IframeModal({
        url,
        host: this.host,
        hideUntilLayout: action === 'sign' && !!phase,
        onClose: () => {
          settle(() => {
            cleanup();
            reject({ code: 'USER_CANCELLED', message: 'User cancelled the request' } as OpenKeyError);
          });
        },
        onMessage: (data: MessageType) => {
          if (settled) return;
          if (data.type === 'openkey:loading') {
            loadingReceived = true;
            return;
          }
          if (data.type === 'openkey:ready') {
            if (readyReceived) return;
            if (phase && data.protocolVersion === 2) {
              if (data.requestId !== phase.requestId) return;
              modal?.activatePhase(phase.requestId, phase.protocolVersion);
              modal?.postMessage({
                ...messageForWidget(message, data),
                ...phase,
                ...(action === 'sign' && isVersionedRequest && outgoingProtocolVersion === 1
                  ? { authorizationProtocolVersion: 1 } : {}),
              });
            } else if (phase && data.protocolVersion !== undefined && data.protocolVersion !== 1) {
              return;
            } else {
              // Pre-v2 widgets retain their existing independent modal flow.
              modal?.setExpectedCorrelation(
                isVersionedRequest ? outgoingRequestId as string : null,
                isVersionedRequest ? outgoingProtocolVersion as number : null,
              );
              modal?.revealLegacy();
              modal?.postMessage(messageForWidget(message, data));
            }
            readyReceived = true;
            modal?.withdrawNewWindowOffer();
            if (action === 'sign-out') this.signOutProgress?.get(outgoingRequestId as string)?.('ready');
            return;
          }
          if (!readyReceived) return;
          const activeRequestId = phase && modal?.isVersionedPhase()
            ? phase.requestId : isVersionedRequest ? outgoingRequestId : null;
          const activeVersion = phase && modal?.isVersionedPhase()
            ? phase.protocolVersion : isVersionedRequest ? outgoingProtocolVersion : null;
          if (activeRequestId !== null) {
            if (!('requestId' in data) || data.requestId !== activeRequestId ||
                !('protocolVersion' in data) || data.protocolVersion !== activeVersion) return;
          }

          if (action === 'sign-out' && data.type === 'openkey:sign-out:confirmed') {
            this.signOutProgress?.get(outgoingRequestId as string)?.('confirmed');
            return;
          }

          if (data.type === 'openkey:close') {
            settle(() => {
              cleanup();
              reject({ code: 'USER_CANCELLED', message: 'User cancelled the request' } as OpenKeyError);
            });
            return;
          }

          if (data.type === 'openkey:link-wallet:delegate') {
            walletPicker?.destroy();
            if (!modal) return;
            const picker = this.handleWalletLinkDelegation(modal, modal.isVersionedPhase() ? phase : null);
            if (modal) walletPicker = picker;
            else picker.destroy();
            return;
          }

          if (data.type === 'openkey:auth:use-external-wallet') {
            cleanup();
            this.handleExternalWalletConnect<T>(resolve, reject);
            return;
          }

          // Consent is gated in the widget; do not discard an authorized
          // result merely because its "Signing…" state invalidated geometry.
          if (action === 'sign' && modal?.isVersionedPhase() &&
              !modal.hasDisplayedCurrentPhase() && this.isResponseForAction(action, data) && data.success === true) return;
          if (this.isResponseForAction(action, data)) {
            settle(() => {
              cleanup();
              if (data.success) {
                if (data.type === 'openkey:auth:response') {
                  resolve({ address: data.address, keyId: data.keyId, keyType: data.keyType || 'MANAGED' } as T);
                } else if (data.type === 'openkey:link-wallet:response') {
                  resolve({ address: data.address, keyId: data.keyId } as T);
                } else if (data.type === 'openkey:account-setup:response') {
                  resolve({ outcome: data.outcome } as T);
                } else if (data.type === 'openkey:space-register:response') {
                  resolve({ outcome: data.outcome } as T);
                } else if (data.type === 'openkey:sign-out:response') {
                  resolve({ requestId: data.requestId, revoked: data.revoked === true } as T);
                } else if (data.type === 'openkey:externalSign:approve') {
                  resolve({
                    authorizationContextToken: (data as any).authorizationContextToken,
                    previewApprovalToken: (data as any).previewApprovalToken,
                    signedMessage: (data as any).signedMessage,
                    selectedActionIds: (data as any).selectedActionIds,
                    address: (data as any).address,
                  } as T);
                } else {
                  resolve({
                    signature: (data as any).signature,
                    address: (data as any).address,
                    signedMessage: (data as any).signedMessage,
                    selectedActionKeys: (data as any).selectedActionKeys,
                    permissions: (data as any).permissions,
                    renewalChoice: (data as any).renewalChoice,
                    renewal: (data as any).renewal,
                    biometrics: (data as any).biometrics,
                  } as T);
                }
              } else {
                reject(this.handleWidgetError(data.error));
              }
            });
          }
        },
      });

      // Sol final continuation contract requirement 5: bind a versioned
      // request's correlation before the iframe can deliver any message,
      // so every resize for it must carry the exact (requestId,
      // protocolVersion) pair. Unversioned flows stay unbound and accept
      // only uncorrelated resizes from this iframe (TC-647).
      if (isVersionedRequest) {
        modal.setExpectedCorrelation(
          outgoingRequestId as string,
          outgoingProtocolVersion as number,
        );
      }

      const popupUrl = `${this.host}/widget/${action}?origin=${origin}`;
      const openInPopup = () => {
        cleanup();
        this.openPopup(action, popupUrl, message, (val: any) => settle(() => resolve(val)), (err: any) => settle(() => reject(err)), null, registerCancel);
      };

      // The only automatic popup: the page reported that its CSP blocked the frame, so nothing will ever load in it.
      const fallBackToPopup = (directive: string) => {
        if (readyReceived || settled) return;
        cleanup();
        const cause = `the page's Content Security Policy blocked the OpenKey frame (${directive}). Add frame-src ${this.host} to your CSP.`;
        if (isEmbeddedAppWebView()) {
          console.warn(`OpenKey: ${cause} An embedded app WebView cannot open a popup instead.`);
          settle(() => reject(popupUnavailableError(true)));
          return;
        }
        console.warn(`OpenKey: falling back to popup: ${cause}`);
        showToast();
        openInPopup();
      };

      // A silent or slow frame never opens a popup by itself: the popup would hold a different session (TC-4438). Not
      // ready after IFRAME_LOADING_TIMEOUT, the card offers a new window and the user decides; the card stays until
      // ready, close or the overall timeout. An app WebView cannot open one, so it gets no offer.
      const loadingTimeout = setTimeout(() => {
        if (readyReceived || settled) return;
        const cause = loadingReceived
          ? `the OpenKey frame started loading but was not ready within ${IFRAME_LOADING_TIMEOUT} ms (slow network).`
          : `no message from the OpenKey frame within ${IFRAME_LOADING_TIMEOUT} ms (slow to load, or blocked without a CSP report, for example by a browser extension).`;
        if (isEmbeddedAppWebView()) {
          console.warn(`OpenKey: ${cause} Still waiting; an embedded app WebView cannot open a new window.`);
          return;
        }
        console.warn(`OpenKey: ${cause} The card offers to open it in a new window.`);
        modal?.offerNewWindow(() => {
          if (readyReceived || settled) return;
          openInPopup();
        });
      }, IFRAME_LOADING_TIMEOUT);

      // Overall 5-minute timeout
      const overallTimeout = setTimeout(() => {
        settle(() => {
          cleanup();
          reject({ code: 'TIMEOUT', message: 'Request timed out' } as OpenKeyError);
        });
      }, DEFAULT_TIMEOUT);

      cancel = () => {
        settle(() => {
          cleanup();
          reject({ code: 'USER_CANCELLED', message: 'Superseded by sign-out' } as OpenKeyError);
        });
      };
      this.activeFlowCancellations.add(cancel);
      try {
        window.addEventListener('securitypolicyviolation', onSecurityPolicyViolation);
        modal.attach();
      } catch (error) {
        settle(() => {
          cleanup();
          reject(error);
        });
        return;
      }
      registerCancel?.(cancel);
    });
  }

  private isResponseForAction(action: string, data: MessageType): data is WidgetResponseMessage {
    const type = data.type;
    if (action === 'connect') return type === 'openkey:auth:response';
    if (action === 'sign') return type === 'openkey:sign:response' || type === 'openkey:externalSign:approve';
    if (action === 'sign-typed-data') return type === 'openkey:signTypedData:response';
    if (action === 'link-wallet') return type === 'openkey:link-wallet:response';
    if (action === 'sign-out') return type === 'openkey:sign-out:response';
    if (action === 'account-setup') return type === 'openkey:account-setup:response';
    if (action === 'space-register') return type === 'openkey:space-register:response';
    return false;
  }

  private handleWalletLinkDelegation(modal: IframeModal, phase: { requestId: string; protocolVersion: 2 } | null = null) {
    const sendResult = (result: MessageType) => modal.postMessage({ ...result, ...phase });

    return new WalletPicker({
      providers: this.discoveredProviders,
      onCancel: () => {
        sendResult({ type: 'openkey:link-wallet:result', success: false, error: { code: 'USER_CANCELLED', message: 'Wallet linking cancelled' } });
      },
      onSelect: async (provider) => {
        try {
          const accounts = await provider.request({ method: 'eth_requestAccounts' }) as string[];
          const address = accounts[0];
          if (!address) throw new Error('No account returned');

          // Get challenge from API
          const challengeRes = await fetch(`${this.host}/api/keys/link/challenge`, {
            method: 'POST',
            credentials: 'include',
          });
          if (!challengeRes.ok) throw new Error('Failed to get challenge');
          const { message } = await challengeRes.json();

          // Sign challenge with wallet
          const hexMessage = this.toHex(message);
          const signature = await provider.request({
            method: 'personal_sign',
            params: [hexMessage, address],
          }) as string;

          // Submit to API
          const linkRes = await fetch(`${this.host}/api/keys/link`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'include',
            body: JSON.stringify({ address, signature, message }),
          });
          if (!linkRes.ok) {
            const err = await linkRes.json();
            throw new Error(err.error || 'Failed to link wallet');
          }
          const { key } = await linkRes.json();

          sendResult({ type: 'openkey:link-wallet:result', success: true, address: key.address, keyId: key.id });
        } catch (e: any) {
          sendResult({ type: 'openkey:link-wallet:result', success: false, error: { code: 'UNKNOWN', message: e.message || 'Wallet linking failed' } });
        }
      },
    });
  }

  private handleExternalWalletConnect<T>(
    resolve: (value: T) => void,
    reject: (error: OpenKeyError) => void
  ) {
    new WalletPicker({
      providers: this.discoveredProviders,
      onCancel: () => {
        reject({ code: 'USER_CANCELLED', message: 'User cancelled wallet selection' });
      },
      onSelect: async (provider) => {
        try {
          const accounts = await provider.request({ method: 'eth_requestAccounts' }) as string[];
          const address = accounts[0];
          if (!address) throw new Error('No account returned');
          const result = { address, keyId: `external:${address}`, keyType: 'EXTERNAL' as const };
          this.lastAuth = result;
          resolve(result as T);
        } catch (e: any) {
          reject({ code: 'UNKNOWN', message: e.message || 'Failed to connect wallet' });
        }
      },
    });
  }

  /**
   * Opens the popup window of a flow in the current tick, blank. `openPopup`
   * navigates it to the widget later. `null` when the browser did not give a
   * usable window: the flow then opens its own, as it always did.
   */
  private reservePopup(action: string): ReservedPopup | null {
    const left = window.screenX + (window.outerWidth - POPUP_WIDTH) / 2;
    const top = window.screenY + (window.outerHeight - POPUP_HEIGHT) / 2;
    const win = window.open(
      'about:blank',
      `openkey-${action}-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`,
      `width=${POPUP_WIDTH},height=${POPUP_HEIGHT},left=${left},top=${top},popup=true`,
    );
    return isUsablePopup(win) ? { window: win, used: false } : null;
  }

  private openPopup<T>(
    action: string,
    url: string,
    message: object,
    resolve: (value: T) => void,
    reject: (error: OpenKeyError) => void,
    reserved: ReservedPopup | null = null,
    registerCancel?: (cancel: () => void) => void,
    popupOpts?: { suppressBlockedToast?: boolean },
  ) {
    // Calculate popup position
    const left = window.screenX + (window.outerWidth - POPUP_WIDTH) / 2;
    const top = window.screenY + (window.outerHeight - POPUP_HEIGHT) / 2;

    let popup: Window | null;
    if (reserved && !reserved.window.closed) {
      // The window opened in the caller's gesture: send it to the widget. It
      // counts as taken over once that navigation has succeeded; a failure
      // leaves it to the caller, which closes it.
      try {
        reserved.window.location.href = url;
        reserved.used = true;
        popup = reserved.window;
      } catch {
        popup = null;
      }
    } else {
      popup = window.open(
        url,
        `openkey-${action}-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`,
        `width=${POPUP_WIDTH},height=${POPUP_HEIGHT},left=${left},top=${top},popup=true`
      );
    }

    if (!isUsablePopup(popup)) {
      this.popup = null;
      const embedded = isEmbeddedAppWebView();
      if (!embedded && !popupOpts?.suppressBlockedToast) {
        showToast('Popup was blocked. Please allow popups for this site.', 'error');
      }
      reject(popupUnavailableError(embedded));
      return;
    }
    this.popup = popup;
    if (action !== 'account-setup' && action !== 'space-register') this.popupFlowSeen = true;

    let settled = false;
    let cancel: () => void;
    const cleanup = () => {
      window.removeEventListener('message', handleMessage);
      clearInterval(pollClosed);
      clearTimeout(timeout);
      this.activeFlowCancellations.delete(cancel);
      if (this.popup === popup) this.popup = null;
    };

    const settle = (fn: () => void) => {
      if (settled) return;
      settled = true;
      cleanup();
      fn();
    };

    // Poll to detect popup close
    const pollClosed = setInterval(() => {
      if (popup.closed) {
        settle(() => reject({
          code: 'USER_CANCELLED',
          message: 'User closed the popup',
        }));
      }
    }, 500);

    // Timeout
    const timeout = setTimeout(() => {
      settle(() => {
        popup.close();
        reject({
          code: 'TIMEOUT',
          message: 'Request timed out',
        });
      });
    }, DEFAULT_TIMEOUT);

    // Sol MAJOR-3: correlation IDs for versioned popups.
    const outgoingRequestId = (message as { requestId?: unknown }).requestId;
    const outgoingProtocolVersion = (message as { protocolVersion?: unknown }).protocolVersion;
    const isVersionedRequest =
      typeof outgoingRequestId === 'string' &&
      typeof outgoingProtocolVersion === 'number' &&
      outgoingProtocolVersion >= 1;
    // Listen for messages
    const handleMessage = (event: MessageEvent) => {
      if (event.origin !== this.host) return;
      if (event.source !== popup) return;

      const data = event.data as MessageType;

      if (data.type === 'openkey:ready') {
        // Widget is ready, send our request
        popup.postMessage(messageForWidget(message, data), this.host);
        if (action === 'sign-out') this.signOutProgress?.get(outgoingRequestId as string)?.('ready');
        return;
      }

      if (action === 'sign-out' && data.type === 'openkey:sign-out:confirmed') {
        if (data.requestId === outgoingRequestId && data.protocolVersion === outgoingProtocolVersion) {
          this.signOutProgress?.get(outgoingRequestId as string)?.('confirmed');
        }
        return;
      }

      if (data.type === 'openkey:close') {
        // Sol MAJOR-4: correlate close messages to the current versioned
        // request. A same-origin, same-source stale close from a
        // previous /widget/sign window MUST NOT tear down the active
        // request. Unversioned close messages are only accepted on
        // unversioned flows (legacy signMessage callers).
        if (isVersionedRequest) {
          const closeRequestId = (data as { requestId?: unknown }).requestId;
          const closeVersion = (data as { protocolVersion?: unknown }).protocolVersion;
          if (closeRequestId !== outgoingRequestId) return;
          if (closeVersion !== outgoingProtocolVersion) return;
        }
        settle(() => {
          popup.close();
          reject({
          code: 'USER_CANCELLED',
          message: 'User cancelled the request',
          });
        });
        return;
      }

      if (data.type === 'openkey:auth:use-external-wallet') {
        settle(() => {
          popup.close();
          this.handleExternalWalletConnect<T>(resolve, reject);
        });
        return;
      }

      // Handle responses
      if (this.isResponseForAction(action, data)) {
        // Sol MAJOR-3: drop cross-correlated responses on versioned flows.
        if (isVersionedRequest) {
          const respRequestId = (data as { requestId?: unknown }).requestId;
          const respVersion = (data as { protocolVersion?: unknown }).protocolVersion;
          if (respRequestId !== outgoingRequestId) return;
          if (respVersion !== outgoingProtocolVersion) return;
        }
        settle(() => {
          // A sign-in that continues in this window keeps it after the connect step; it is closed otherwise.
          if (!(data.success && reserved?.keepOpen === true && reserved.window === popup)) popup.close();
          if (data.success) {
          if (data.type === 'openkey:auth:response') {
            resolve({ address: data.address, keyId: data.keyId, keyType: data.keyType || 'MANAGED' } as T);
          } else if (data.type === 'openkey:link-wallet:response') {
            resolve({ address: data.address, keyId: data.keyId } as T);
          } else if (data.type === 'openkey:account-setup:response') {
            resolve({ outcome: data.outcome } as T);
          } else if (data.type === 'openkey:space-register:response') {
            resolve({ outcome: data.outcome } as T);
          } else if (data.type === 'openkey:sign-out:response') {
            resolve({ requestId: data.requestId, revoked: data.revoked === true } as T);
          } else if (data.type === 'openkey:externalSign:approve') {
            // Sol MAJOR-3 (continuation): hand the preview payload back
            // to authorizeTinyCloudExternal so it can invoke the wallet.
            resolve({
              authorizationContextToken: (data as any).authorizationContextToken,
              previewApprovalToken: (data as any).previewApprovalToken,
              signedMessage: (data as any).signedMessage,
              selectedActionIds: (data as any).selectedActionIds,
              address: (data as any).address,
            } as T);
          } else {
            resolve({
              signature: (data as any).signature,
              address: (data as any).address,
              signedMessage: (data as any).signedMessage,
              selectedActionKeys: (data as any).selectedActionKeys,
              permissions: (data as any).permissions,
              renewalChoice: (data as any).renewalChoice,
              renewal: (data as any).renewal,
              biometrics: (data as any).biometrics,
            } as T);
          }
          } else {
            reject(this.handleWidgetError(data.error));
          }
        });
      }
    };

    window.addEventListener('message', handleMessage);
    cancel = () => {
      settle(() => {
        popup.close();
        reject({ code: 'USER_CANCELLED', message: 'Superseded by sign-out' });
      });
    };
    this.activeFlowCancellations.add(cancel);
    registerCancel?.(cancel);
  }

  private handleWidgetError(error: OpenKeyError): OpenKeyError {
    // A validated widget response can report that the cached key no longer
    // exists. Drop the selection; only an explicit connect chooses a new key.
    if (error?.code === 'NO_KEY') this.lastAuth = null;
    if (error?.code === 'UNKNOWN' && REFUSAL_CODES.has(error.message)) {
      return { ...error, code: error.message as OpenKeyRefusalCode };
    }
    return error;
  }

  private cancelActiveFlows() {
    for (const cancel of [...this.activeFlowCancellations].reverse()) cancel();
  }

  /**
   * Disconnect and close any open flows
   */
  disconnect() {
    this.cancelActiveFlows();
    this.popup?.close();
    this.popup = null;
  }
}

/**
 * EIP-1193 compatible provider that wraps an OpenKey instance.
 * Transparently routes signing to either OpenKey (managed keys) or the user's
 * wallet (external keys).
 */

export class OpenKeyProvider implements EIP1193Provider {
  readonly isOpenKeyProvider = true;
  private openkey: OpenKey;
  private address: string;
  private keyId: string;
  private keyType: 'MANAGED' | 'EXTERNAL';

  constructor(openkey: OpenKey, authResult: AuthResult) {
    this.openkey = openkey;
    this.address = authResult.address;
    this.keyId = authResult.keyId;
    this.keyType = authResult.keyType;
  }

  getOpenKeyClient(): OpenKey {
    return this.openkey;
  }

  getAuth(): { address: string; keyId: string; keyType: 'MANAGED' | 'EXTERNAL' } {
    return { address: this.address, keyId: this.keyId, keyType: this.keyType };
  }

  async registerSpace(opts: { spaceName: string }): Promise<SpaceRegistrationResult> {
    if (this.keyType === 'EXTERNAL' || this.keyId.startsWith('external:')) {
      throw {
        code: 'SPACE_REGISTRATION_UNAVAILABLE',
        message: "OpenKey can't register a space for a wallet key. Finish registration in TinyCloud One.",
        setupUrl: 'https://tinycloud.one/?finish-setup=registry',
      } satisfies OpenKeyError;
    }
    return this.openkey.registerSpace({ spaceName: opts.spaceName, keyId: this.keyId });
  }

  async setupAccount(): Promise<AccountSetupResult> {
    if (this.keyType === 'EXTERNAL' || this.keyId.startsWith('external:')) {
      throw {
        code: 'ACCOUNT_SETUP_UNAVAILABLE',
        message: "OpenKey can't set this up for a wallet key. Finish setup in TinyCloud One.",
        setupUrl: 'https://tinycloud.one/?finish-setup=registry',
      } satisfies OpenKeyError;
    }
    return this.openkey.setupAccount({ keyId: this.keyId });
  }

  async request({ method, params }: { method: string; params?: any[] }): Promise<any> {
    switch (method) {
      case 'eth_accounts':
      case 'eth_requestAccounts':
        return [this.address];

      case 'eth_chainId':
        return '0x1'; // mainnet

      case 'personal_sign': {
        if (this.keyType === 'EXTERNAL') {
          try {
            const provider = await this.openkey.findWalletProvider(this.address);
            return await provider.request({ method, params });
          } catch (e: any) {
            showToast(e?.message || 'External wallet signing failed', 'error');
            throw e;
          }
        }
        // Managed key: route through OpenKey
        const message = this.hexToString(params![0] as string);
        const result = await this.openkey.signMessage({ message, keyId: this.keyId });
        return result.signature;
      }

      case 'eth_signTypedData_v4': {
        if (this.keyType === 'EXTERNAL') {
          try {
            const provider = await this.openkey.findWalletProvider(this.address);
            return await provider.request({ method, params });
          } catch (e: any) {
            showToast(e?.message || 'External wallet signing failed', 'error');
            throw e;
          }
        }
        const data = JSON.parse(params![1] as string);
        const result = await this.openkey.signTypedData(data);
        return result.signature;
      }

      default:
        throw new Error(`Unsupported method: ${method}`);
    }
  }

  private hexToString(hex: string): string {
    const bytes = new Uint8Array(
      (hex.startsWith('0x') ? hex.slice(2) : hex).match(/.{1,2}/g)!.map(b => parseInt(b, 16))
    );
    return new TextDecoder().decode(bytes);
  }
}

// Default export for convenience
export default OpenKey;

// Create singleton instance
let defaultInstance: OpenKey | null = null;

export function getOpenKey(config?: OpenKeyConfig): OpenKey {
  if (!defaultInstance || config) {
    defaultInstance = new OpenKey(config);
  }
  return defaultInstance;
}
