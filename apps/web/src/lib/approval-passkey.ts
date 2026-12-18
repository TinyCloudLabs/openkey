// TC-3442: an approval the account's setting says needs a passkey carries an assertion bound to that request. The
// API hands out the challenge (an "offer"); this answers it with the passkey prompt and returns what the approval
// sends back as `passkeyAssertion`.
import {
  startAuthentication,
  WebAuthnError,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser';
import { isIosInAppBrowser, passkeysSupportedInRuntime } from './passkey-support';
import { ApprovalStepUpExpired, requestApprovalStepUp, STEP_UP_CHALLENGE_EXPIRED } from './approval-step-up';

export type PasskeyApprovalMode = 'ALWAYS' | 'SENSITIVE' | 'NEVER';

export interface PasskeyApprovalSetting {
  /** The stored choice. */
  mode: PasskeyApprovalMode;
  /** The choice in force: NEVER while the account has no passkey that can confirm approvals. */
  effectiveMode: PasskeyApprovalMode;
  stepUpPasskeys: number;
  /** Which of the account's passkeys can confirm approvals. Sent when the setting is read, not when it changes. */
  passkeys?: { id: string; countsForStepUp: boolean }[];
}

/** How Settings describes one passkey: one that can confirm approvals, or one that signs in only. */
export function passkeyRoleLabel(
  passkeyId: string, passkeys: PasskeyApprovalSetting['passkeys'] | null | undefined,
): string | null {
  const entry = passkeys?.find((candidate) => candidate.id === passkeyId);
  if (!entry) return null;
  return entry.countsForStepUp ? passkeyRoleCopy.approves : passkeyRoleCopy.signsInOnly;
}

export const passkeyRoleCopy = {
  approves: 'Signs in and approves',
  signsInOnly: 'Signs in only',
  signsInOnlyHelp: "A passkey that signs in only can't confirm approvals. To add one that can, tap Add Passkey and confirm with a passkey that signs in and approves.",
  signsInOnlyNoApproverHelp: "A passkey that signs in only can't confirm approvals. Tap Add Passkey and confirm with an email code to add one that can.",
  // The same words the API sends with `passkey_not_step_up_capable`.
  signsInOnlyRefusal: "This passkey can sign in but can't approve. In Settings, add a passkey and confirm it with one that can approve, then try again.",
  // Settings says the same without pointing at itself.
  signsInOnlyRefusalHere: "This passkey can sign in but can't approve. Add a passkey and confirm it with one that can approve, then try again.",
} as const;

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

/** The other ways to confirm a request in a window that can't show a passkey prompt. */
export type ApprovalStepUpMethod = 'email' | 'qr_passkey';

export interface ApprovalStepUpDescriptor {
  methods: ApprovalStepUpMethod[];
  /** True when the screen may offer "Don't ask again for {callerLabel} this session". */
  sessionSkipEligible: boolean;
  callerLabel: string | null;
  /** Message signing with an OpenKey-held key: only a passkey (on a phone) confirms it. */
  managedSigning: boolean;
}

/** This session is not asking again for the caller: Approve sends no passkey. */
export interface ApprovalSessionTrust {
  id: string;
  callerLabel: string;
  idleExpiresAt: string;
  absoluteExpiresAt: string;
}

export type RequiredApprovalPasskeyNeed = { required: true } & ApprovalPasskeyOffer & {
  stepUp?: ApprovalStepUpDescriptor;
  sessionTrust?: ApprovalSessionTrust;
};

/**
 * What an approval screen gets from the API before Approve: whether the tap needs the passkey, with its challenge.
 * `flowCover` marks an offer that asks for none because this sign flow's own passkey sign-in covers it. `stepUp` lists
 * the other ways to confirm when this window can't show a passkey prompt; `sessionTrust` means this session is not
 * asking again for the caller.
 */
export type ApprovalPasskeyNeed = { required: false; flowCover?: true } | RequiredApprovalPasskeyNeed;

/**
 * Why a passkey prompt did not finish, as far as the page can tell:
 * - `needs-tap`: the browser refused to open the prompt because the tap that asked for it no longer counted;
 * - `in-app-browser`: the page is in an iOS app's built-in browser, where passkeys may be unavailable;
 * - `blocked`: the browser would not use a passkey on this page;
 * - `cancelled`: the prompt was closed or timed out.
 */
export type PasskeyPromptFailure = 'needs-tap' | 'in-app-browser' | 'blocked' | 'cancelled';

/** The browser's passkey prompt was dismissed or failed. Nothing reached the API, so the same offer can be tried again. */
export class PasskeyPromptError extends Error {
  readonly kind: PasskeyPromptFailure;

  constructor(cause: unknown, kind: PasskeyPromptFailure = 'cancelled', message?: string) {
    super(message ?? passkeyPromptFailureMessage(kind), { cause });
    this.name = 'PasskeyPromptError';
    this.kind = kind;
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
    userActivation: currentUserActivation(),
    focused: page?.hasFocus() ?? null,
    credentialsGetAllowed: policy?.allowsFeature('publickey-credentials-get') ?? null,
    iosInAppBrowser: isIosInAppBrowser(),
  };
}

function currentUserActivation(): boolean | null {
  return globalThis.navigator?.userActivation?.isActive ?? null;
}

/** The browser's error name, looking through SimpleWebAuthn's wrapper. */
function passkeyErrorName(error: unknown): string | null {
  const wrapped = error instanceof WebAuthnError ? error : null;
  const cause = wrapped?.cause ?? error;
  if (cause instanceof DOMException || cause instanceof Error) return cause.name;
  const name = (cause as { name?: unknown } | null)?.name;
  return typeof name === 'string' ? name : null;
}

function reportApprovalPasskeyFailure(error: unknown, context: ReturnType<typeof approvalPasskeyContext>) {
  const wrapped = error instanceof WebAuthnError ? error : null;
  const name = passkeyErrorName(error);
  // Error text and request data can contain private values. Log only recognized error codes and browser state.
  console.warn('[OpenKey] Approval passkey failed', {
    errorName: name && APPROVAL_PASSKEY_ERROR_NAMES.has(name) ? name : 'Unknown',
    webAuthnCode: wrapped && APPROVAL_PASSKEY_ERROR_CODES.has(wrapped.code) ? wrapped.code : null,
    ...context,
  });
}

/**
 * Sorts a failed passkey prompt into what the screen can say about it. `activationAtPrompt` is whether the tap still
 * counted when the prompt was asked for, `activationAtError` whether it did when the prompt failed (null where the
 * browser does not say). A refusal counts as a missing tap only when both are false, so a prompt closed slowly is not
 * mistaken for one.
 */
export function passkeyPromptFailureKind(error: unknown, context: {
  activationAtPrompt: boolean | null;
  activationAtError: boolean | null;
  iosInAppBrowser: boolean;
}): PasskeyPromptFailure {
  const name = passkeyErrorName(error);
  if (context.iosInAppBrowser) return 'in-app-browser';
  if (name === 'SecurityError' || isPasskeyNotSupportedError(error)) return 'blocked';
  if (name === 'NotAllowedError' && context.activationAtPrompt === false && context.activationAtError === false) {
    return 'needs-tap';
  }
  return 'cancelled';
}

/** The words a screen shows for a passkey prompt that did not finish. */
export function passkeyPromptFailureMessage(kind: PasskeyPromptFailure): string {
  switch (kind) {
    case 'needs-tap': return passkeyPromptCopy.needsTap;
    case 'in-app-browser': return passkeyPromptCopy.inAppBrowser;
    case 'blocked': return passkeyPromptCopy.blocked;
    default: return passkeyApprovalCopy.cancelled;
  }
}

/** Plain words for a passkey prompt that did not finish, and for asking for one more tap. */
export const passkeyPromptCopy = {
  needsTap: 'Your browser needs one more tap to open your passkey. Tap again to continue.',
  inAppBrowser: "Passkeys may not work in this app's built-in browser. Open this page in Safari, then try again.",
  blocked: "Your browser couldn't use your passkey on this page. Open this page in Safari or your usual browser, then try again.",
  tapAgain: 'Your passkey is ready. Tap again to confirm.',
  copyLink: 'Copy link',
  linkCopied: 'Link copied. Paste it into Safari.',
  copyLinkFailed: "Couldn't copy automatically. Copy the link from the address bar above.",
} as const;

/**
 * After an await between a tap and the passkey prompt: true while the browser still counts that tap, so the prompt can
 * open now. Otherwise the screen asks for one more tap. A browser that cannot say counts as false.
 */
export function tapStillCounts(): boolean {
  return currentUserActivation() === true;
}

/** How long a screen trusts an offer it fetched ahead of the tap. The API keeps each challenge for five minutes. */
export const APPROVAL_PASSKEY_OFFER_MAX_AGE_MS = 4 * 60 * 1000;

/** True while an offer fetched at `fetchedAt` (ms) can still be answered without fetching a new one. */
export function approvalPasskeyOfferFresh(fetchedAt: number | null | undefined, now = Date.now()): boolean {
  if (typeof fetchedAt !== 'number' || !Number.isFinite(fetchedAt)) return false;
  const age = now - fetchedAt;
  return age >= 0 && age < APPROVAL_PASSKEY_OFFER_MAX_AGE_MS;
}

/**
 * True when an offer must be fetched again before Approve answers it: it asks for a passkey (whether the passkey prompt
 * or, in a window without passkeys, the step-up dialog answers it, as the dialog starts from the same challenge), this
 * session is not skipping checks, and the offer is no longer fresh.
 */
export function approvalPasskeyOfferStale(
  need: ApprovalPasskeyNeed | null | undefined, fetchedAt: number | null | undefined, now = Date.now(),
): boolean {
  return !!need?.required && !need.sessionTrust && !approvalPasskeyOfferFresh(fetchedAt, now);
}

/** Answers an offer from the tap, sorting a failed prompt into `PasskeyPromptError` with words to show. */
async function promptForOffer(offer: ApprovalPasskeyOffer): Promise<ApprovalPasskeyAssertion> {
  const context = approvalPasskeyContext();
  try {
    return await confirmWithPasskey(offer);
  } catch (error) {
    reportApprovalPasskeyFailure(error, context);
    throw new PasskeyPromptError(error, passkeyPromptFailureKind(error, {
      activationAtPrompt: context.userActivation,
      activationAtError: currentUserActivation(),
      iosInAppBrowser: context.iosInAppBrowser,
    }));
  }
}

/** Like `confirmWithPasskey`, but a failed prompt throws `PasskeyPromptError` whose message is the text to show. */
export function confirmApprovalPasskey(offer: ApprovalPasskeyOffer): Promise<ApprovalPasskeyAssertion> {
  return promptForOffer(offer);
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
  return await promptForOffer(need);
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
  /** The step-up this request was confirmed with, by email code or on a phone. */
  approvalStepUpId?: string;
}

/** Opens the step-up dialog for this request and resolves with the confirmed step-up's id; rejects when cancelled. */
export type ApprovalStepUpPrompt = (
  need: RequiredApprovalPasskeyNeed & { stepUp: ApprovalStepUpDescriptor },
) => Promise<string>;

/** Asks for one more tap after the step-up dialog was closed without confirming. */
export const approvalStepUpCancelledMessage = 'Not confirmed yet. Tap Approve to try again.';

/** Shown on the approval screen after the step-up dialog closed because the request's challenge expired. */
export const approvalStepUpExpiredMessage = 'This request expired. Tap Approve again.';

/**
 * The step-up dialog closed because the API no longer keeps the offer's challenge. Its `code` makes
 * `isPasskeyApprovalRefusal` true, so the approval screen fetches a new offer before the next tap.
 */
export class ApprovalStepUpExpiredError extends PasskeyPromptError {
  readonly code = STEP_UP_CHALLENGE_EXPIRED;

  constructor(cause: unknown) {
    super(cause, 'cancelled', approvalStepUpExpiredMessage);
    this.name = 'ApprovalStepUpExpiredError';
  }
}

async function confirmWithStepUp(
  need: RequiredApprovalPasskeyNeed & { stepUp: ApprovalStepUpDescriptor }, prompt: ApprovalStepUpPrompt,
): Promise<ApprovalPasskeyResolution> {
  try {
    return { approvalStepUpId: await prompt(need) };
  } catch (error) {
    if (error instanceof PasskeyPromptError) throw error;
    if (error instanceof ApprovalStepUpExpired) throw new ApprovalStepUpExpiredError(error);
    throw new PasskeyPromptError(error, 'cancelled', approvalStepUpCancelledMessage);
  }
}

/** True when Approve opens the passkey prompt itself (the request needs one, the session isn't skipping, the window can). */
export function approvalNeedsPasskeyPrompt(
  need: ApprovalPasskeyNeed | null | undefined, passkeysSupported = passkeysSupportedInRuntime(),
): boolean {
  return !!need?.required && !need.sessionTrust && passkeysSupported;
}

/**
 * Resolves what an approval sends for its passkey check: `{ passkeyAssertion }` from the passkey prompt,
 * `{ approvalStepUpId }` when the request was confirmed with an email code or a phone, or `{}` when none is needed
 * (the setting doesn't ask, or this session is not asking again for the caller).
 *
 * A window that can't show a passkey prompt (or whose prompt fails with `NotSupportedError`) opens the step-up dialog
 * when the offer lists other ways to confirm. Call it straight from the Approve tap, before any other await, so the
 * browser still sees the gesture. A dismissed prompt or dialog throws `PasskeyPromptError`.
 */
export async function resolveApprovalPasskey(
  need: ApprovalPasskeyNeed | null | undefined,
  options: { passkeysSupported?: boolean; answer?: typeof answerApprovalPasskey; stepUp?: ApprovalStepUpPrompt } = {},
): Promise<ApprovalPasskeyResolution> {
  if (need?.required && need.sessionTrust) return {};
  const prompt = options.stepUp ?? requestApprovalStepUp;
  const withStepUp = need?.required && need.stepUp ? { ...need, stepUp: need.stepUp } : null;
  const passkeysSupported = options.passkeysSupported ?? passkeysSupportedInRuntime();
  if (!passkeysSupported && withStepUp) return confirmWithStepUp(withStepUp, prompt);
  const answer = options.answer ?? answerApprovalPasskey;
  try {
    const passkeyAssertion = await answer(need);
    return passkeyAssertion ? { passkeyAssertion } : {};
  } catch (error) {
    if (isPasskeyNotSupportedError(error)) {
      if (withStepUp) return confirmWithStepUp(withStepUp, prompt);
      throw new PasskeyPromptError(error, 'blocked');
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
  needsApprovingPasskey: 'Add a passkey that can approve to use this.',
  cancelled: "Your passkey didn't confirm this. Try again.",
  loadFailed: "Couldn't load this setting.",
  offerFailed: "Couldn't get your passkey ready. Try again.",
} as const;

/** The API's passkey refusals speak of an Approve button; Settings has none, so it shows its own line for them. */
const PASSKEY_REFUSAL_CODES: Record<string, true> = {
  passkey_approval_required: true,
  passkey_approval_invalid: true,
  passkey_not_step_up_capable: true,
  approval_step_up_invalid: true,
  // The step-up dialog closed because the offer's challenge expired (`ApprovalStepUpExpiredError`).
  [STEP_UP_CHALLENGE_EXPIRED]: true,
};

/**
 * What Settings shows when a change is refused: the words for a passkey prompt that did not finish, the API's words
 * for its other refusals, else `cancelled`.
 */
export function passkeyApprovalSettingError(error: unknown): string {
  if (error instanceof PasskeyPromptError) return error.message;
  const { code, message } = (error ?? {}) as { code?: unknown; message?: unknown };
  if (code === 'passkey_not_step_up_capable') return passkeyRoleCopy.signsInOnlyRefusalHere;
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
