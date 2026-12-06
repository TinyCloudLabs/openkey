// TC-3442: an approval the account's setting says needs a passkey carries an assertion bound to that request. The
// API hands out the challenge (an "offer"); this answers it with the passkey prompt and returns what the approval
// sends back as `passkeyAssertion`.
import {
  startAuthentication,
  WebAuthnError,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser';

export type PasskeyApprovalMode = 'ALWAYS' | 'SENSITIVE' | 'NEVER';

export interface PasskeyApprovalSetting {
  /** The stored choice. */
  mode: PasskeyApprovalMode;
  /** The choice in force: NEVER while the account has no passkey that can confirm approvals. */
  effectiveMode: PasskeyApprovalMode;
  stepUpPasskeys: number;
}

export interface ApprovalPasskeyOffer {
  challengeToken: string;
  options: PublicKeyCredentialRequestOptionsJSON;
}

export interface ApprovalPasskeyAssertion {
  challengeToken: string;
  response: AuthenticationResponseJSON;
}

const MODE_RANK: Record<PasskeyApprovalMode, number> = { NEVER: 0, SENSITIVE: 1, ALWAYS: 2 };

/** Moving to `to` asks for the passkey on fewer approvals, so the API wants a passkey assertion for it. */
export function lowersPasskeyApprovalMode(from: PasskeyApprovalMode, to: PasskeyApprovalMode): boolean {
  return MODE_RANK[to] < MODE_RANK[from];
}

/** Shows the passkey prompt for this offer. Call it straight from the tap: some browsers need the user gesture. */
export async function confirmWithPasskey(offer: ApprovalPasskeyOffer): Promise<ApprovalPasskeyAssertion> {
  const response = await startAuthentication({ optionsJSON: offer.options });
  return { challengeToken: offer.challengeToken, response };
}

/**
 * What an approval screen gets from the API before Approve: whether the tap needs the passkey, with its challenge.
 * `flowCover` marks an offer that asks for none because this sign flow's own passkey sign-in covers it.
 */
export type ApprovalPasskeyNeed =
  | { required: false; flowCover?: true; findable?: { intent: string } }
  | ({ required: true; findable?: ApprovalPasskeyOffer } & ApprovalPasskeyOffer);

/**
 * The "Make your TinyCloud findable" offer the API attached to a passkey offer, or null: the approval itself asks for
 * the passkey and the API said the choice can be confirmed with it (a challenge bound to the choice).
 */
export function findableOfferOf(need: ApprovalPasskeyNeed | null | undefined): ApprovalPasskeyOffer | null {
  return need?.required === true && need.findable ? need.findable : null;
}

/**
 * The one-use intent the API attached to an offer that asks for no passkey, or null: it confirms the ticked row for
 * exactly this approval, with no passkey prompt.
 */
export function findableIntentOf(need: ApprovalPasskeyNeed | null | undefined): string | null {
  return need?.required === false && need.findable ? need.findable.intent : null;
}

/** The offer the Approve tap answers: the one bound to the ticked row when ticked, else the plain one. */
export function needForFindableChoice(need: ApprovalPasskeyNeed | null, ticked: boolean): ApprovalPasskeyNeed | null {
  const findable = ticked ? findableOfferOf(need) : null;
  return findable ? { required: true, ...findable } : need;
}

/** The browser's passkey prompt was dismissed or failed. Nothing reached the API, so the same offer can be tried again. */
export class PasskeyPromptError extends Error {
  constructor(cause: unknown) {
    super(passkeyApprovalCopy.cancelled, { cause });
    this.name = 'PasskeyPromptError';
  }
}

const APPROVAL_PASSKEY_ERROR_NAMES = new Set([
  'AbortError', 'ConstraintError', 'DataError', 'Error', 'InvalidCharacterError', 'InvalidStateError',
  'NotAllowedError', 'NotReadableError', 'NotSupportedError', 'OperationError', 'SecurityError', 'TypeError', 'UnknownError',
]);

const APPROVAL_PASSKEY_ERROR_CODES = new Set([
  'ERROR_AUTHENTICATOR_GENERAL_ERROR', 'ERROR_CEREMONY_ABORTED', 'ERROR_INVALID_DOMAIN',
  'ERROR_INVALID_RP_ID', 'ERROR_PASSTHROUGH_SEE_CAUSE_PROPERTY',
]);

type PasskeyPermissionsPolicy = { allowsFeature(feature: string): boolean };

function approvalPasskeyContext() {
  const page = typeof document === 'undefined' ? undefined : document as Document & {
    permissionsPolicy?: PasskeyPermissionsPolicy;
    featurePolicy?: PasskeyPermissionsPolicy;
  };
  const policy = page?.permissionsPolicy ?? page?.featurePolicy;
  return {
    embedded: typeof window === 'undefined' ? null : window.top !== window,
    secureContext: globalThis.isSecureContext ?? null,
    userActivation: globalThis.navigator?.userActivation?.isActive ?? null,
    focused: page?.hasFocus() ?? null,
    credentialsGetAllowed: policy?.allowsFeature('publickey-credentials-get') ?? null,
  };
}

function reportApprovalPasskeyFailure(error: unknown, context: ReturnType<typeof approvalPasskeyContext>) {
  const wrapped = error instanceof WebAuthnError ? error : null;
  const cause = wrapped?.cause ?? error;
  const name = cause instanceof DOMException || cause instanceof Error ? cause.name : null;
  // Error text and request data can contain private values. Log only recognized error codes and browser state.
  console.warn('[OpenKey] Approval passkey failed', {
    errorName: name && APPROVAL_PASSKEY_ERROR_NAMES.has(name) ? name : 'Unknown',
    webAuthnCode: wrapped && APPROVAL_PASSKEY_ERROR_CODES.has(wrapped.code) ? wrapped.code : null,
    ...context,
  });
}

/**
 * The `passkeyAssertion` an approval sends: undefined when the setting doesn't ask, else the answer to the offer.
 * Call it straight from the Approve tap, before any other await, so the browser still sees the gesture.
 * A dismissed or failed prompt throws `PasskeyPromptError`, whose message is the text to show.
 */
export async function answerApprovalPasskey(
  need: ApprovalPasskeyNeed | null | undefined,
): Promise<ApprovalPasskeyAssertion | undefined> {
  if (!need?.required) return undefined;
  const context = approvalPasskeyContext();
  try {
    return await confirmWithPasskey(need);
  } catch (error) {
    reportApprovalPasskeyFailure(error, context);
    throw new PasskeyPromptError(error);
  }
}

/**
 * True when WebAuthn failed because the runtime does not support passkeys
 * (`NotSupportedError` or SimpleWebAuthn's unsupported-browser error), distinct
 * from user cancellation (`NotAllowedError` / `AbortError`).
 */
export function isPasskeyNotSupportedError(error: unknown): boolean {
  const seen = new Set<unknown>();
  let current: unknown = error;
  while (typeof current === 'object' && current !== null && !seen.has(current)) {
    seen.add(current);
    const { name, message, cause } = current as { name?: unknown; message?: unknown; cause?: unknown };
    if (name === 'NotSupportedError') return true;
    if (typeof message === 'string' && message === 'WebAuthn is not supported in this browser') return true;
    current = cause;
  }
  return false;
}

export interface ApprovalPasskeyResolution {
  passkeyAssertion?: ApprovalPasskeyAssertion;
  /**
   * Intentional behavior: true when the client runtime does not support WebAuthn
   * passkeys (such as Electron or embedded desktop webviews), so authorization
   * approvals proceed using the authenticated session without an extra passkey prompt.
   */
  passkeyUnsupported?: true;
}

/**
 * Resolves the passkey fields an authorization approval sends.
 *
 * Intentional behavior: when the client runtime does not support WebAuthn passkeys
 * (`passkeysSupported === false`, or `startAuthentication` fails with `NotSupportedError`),
 * skips the passkey prompt and returns `{ passkeyUnsupported: true }` so the API can
 * approve the request using the authenticated session. User cancellations
 * (`NotAllowedError` / `AbortError`) still throw `PasskeyPromptError` as before.
 */
export async function resolveApprovalPasskey(
  need: ApprovalPasskeyNeed | null | undefined,
  options: { passkeysSupported: boolean; answer?: typeof answerApprovalPasskey },
): Promise<ApprovalPasskeyResolution> {
  if (!options.passkeysSupported) {
    return { passkeyUnsupported: true };
  }
  const answer = options.answer ?? answerApprovalPasskey;
  try {
    const passkeyAssertion = await answer(need);
    return passkeyAssertion ? { passkeyAssertion } : {};
  } catch (error) {
    if (isPasskeyNotSupportedError(error)) {
      return { passkeyUnsupported: true };
    }
    throw error instanceof PasskeyPromptError ? error : new PasskeyPromptError(error);
  }
}

/**
 * Did the API refuse this approval over the passkey? Its message says to tap Approve again; the challenge is spent,
 * so the screen fetches a new offer before the next tap.
 */
export function isPasskeyApprovalRefusal(error: unknown): boolean {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' && PASSKEY_REFUSAL_CODES[code] === true;
}

// TC-3442 texts. Any wording change goes back to product sign-off. "(recommended)" was dropped from SENSITIVE when
// NEVER became the default for new accounts (pending Sam's sign-off on the draft PR).
export const passkeyApprovalCopy = {
  title: 'Passkey for approvals',
  help: 'When OpenKey asks for your passkey as you tap Approve. Revoking access never asks.',
  choices: [
    { mode: 'ALWAYS', label: 'Every approval' },
    { mode: 'SENSITIVE', label: 'Only for sensitive access' },
    { mode: 'NEVER', label: 'Never' },
  ] as const satisfies readonly { mode: PasskeyApprovalMode; label: string }[],
  neverWarning: 'Anyone signed in as you can approve without your passkey.',
  needsPasskey: 'Add a passkey to use this.',
  cancelled: "Your passkey didn't confirm this. Try again.",
  loadFailed: "Couldn't load this setting.",
  offerFailed: "Couldn't get your passkey ready. Try again.",
} as const;

/** The API's passkey refusals speak of an Approve button; Settings has none, so it shows its own line for them. */
const PASSKEY_REFUSAL_CODES: Record<string, true> = {
  passkey_approval_required: true,
  passkey_approval_invalid: true,
  passkey_not_step_up_capable: true,
  findable_choice_invalid: true,
};

/** What Settings shows when a change is refused: the API's words for its other refusals, else `cancelled`. */
export function passkeyApprovalSettingError(error: unknown): string {
  const { code, message } = (error ?? {}) as { code?: unknown; message?: unknown };
  if (typeof code !== 'string' || PASSKEY_REFUSAL_CODES[code] || typeof message !== 'string' || !message) {
    return passkeyApprovalCopy.cancelled;
  }
  return message;
}

/** Where a screen stands with the offer it fetches for its Approve: not started, in flight, or failed. */
export type PasskeyOfferFetch = 'idle' | 'pending' | 'failed';

/** What Approve does with the offer a screen holds: send (with that offer), wait for it, or fetch it again. */
export type ApprovalPasskeyGate =
  | { action: 'send'; need: ApprovalPasskeyNeed | null }
  | { action: 'wait' }
  | { action: 'retry' };

/**
 * Decides what an Approve tap does about the passkey offer. `input` identifies what the offer must be for (null: the
 * screen needs none, so the approval goes without an assertion); `held` is the offer that landed and the input it was
 * fetched for. An offer fetched for other input never counts. Without a matching offer nothing is sent: while the
 * fetch is in flight the tap waits, otherwise the offer is fetched again.
 */
export function approvalPasskeyGate(state: {
  input: string | null;
  held: { input: string; need: ApprovalPasskeyNeed } | null;
  fetch: PasskeyOfferFetch;
}): ApprovalPasskeyGate {
  if (state.input === null) return { action: 'send', need: null };
  if (state.held?.input === state.input) return { action: 'send', need: state.held.need };
  return { action: state.fetch === 'pending' ? 'wait' : 'retry' };
}
