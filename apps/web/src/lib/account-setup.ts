// The account setup page's message protocol (/widget/account-setup and the embedded hand-off at
// /widget/embed/account-setup).
//
// Popup: the app's window opens the page and sends one `openkey:account-setup:request` after `openkey:ready`. The page
// takes it only from its opener and only from the exact `?origin=`, and answers once with the same `requestId` and
// `protocolVersion`.
// Hand-off: an OpenKey page (the embedded hand-off, or a sign widget's "Finish setup" card) opens the popup from the
// owner's tap with `?via=embed`. The popup then talks to that OpenKey window, which names the app it verified as
// `requestOrigin`, and the OpenKey window relays the answer.
//
// The answer never carries the account's address, subject or node: the app reads the registry itself.

import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/browser';
// Relative, not `$lib/`: the mounted widget-page tests stub `$lib/widget-transport` with the transport alone.
import { isPasskeyNotSupportedError, type ApprovalPasskeyAssertion } from './approval-passkey';
import { resolveWidgetOrigin } from './widget-transport';
import { getSessionToken, isEmbedContext } from './embed-passkey';

export const ACCOUNT_SETUP_REQUEST = 'openkey:account-setup:request';
export const ACCOUNT_SETUP_RESPONSE = 'openkey:account-setup:response';
export const ACCOUNT_SETUP_PROTOCOL_VERSION = 1;

/** Where an owner finishes a setup OpenKey cannot do here: a wallet key, or a location of their own. First-party. */
export const TINYCLOUD_ONE_SETUP_URL = 'https://tinycloud.one/?finish-setup=registry';

/** What the owner reads when the account's hourly limit of codes or approval attempts is spent (API code `account_setup_rate_limited`). */
export const ACCOUNT_SETUP_RATE_LIMITED_CODE = 'account_setup_rate_limited';
export const ACCOUNT_SETUP_RATE_LIMITED_MESSAGE = 'Too many attempts in the last hour. Wait an hour, then try once more.';
/** The one format hint the page gives before any request. Everything the server refuses reads alike. */
export const NODE_ADDRESS_FORMAT_ERROR = 'Use an https:// address.';

/**
 * The words of the one setup screen (TinyCloud hosting). Provisional: the copy owner signs these off, so they live
 * here and nowhere else. The own-node confirm screen keeps its own labels.
 */
export const ACCOUNT_SETUP_COPY = {
  /** The screen's heading. Most owners never see it: an account with Auto-Sign on is set up with no screen. */
  title: 'Register where your TinyCloud lives',
  /** The one sentence under the heading. */
  body: 'Continue using TinyCloud hosting so apps can find your account.',
  /** The owner goes on without setting the account up. Never traps the owner: the app gets `skipped`. */
  skipButton: 'Skip',
  /** The quiet link at the bottom: the record and the owner's own node. */
  moreOptions: 'More options',
  /**
   * Directly above the one button that sets the account up, and on the own-node confirm screen. An empty string
   * hides it everywhere. Empty until the sentence is approved; to show it, set it to
   * 'Setup publishes a public record of where your data lives.'
   */
  publicRecord: '',
  /** The one primary button: confirms with a passkey (or, with no passkey that counts, the email code below). */
  passkeyButton: 'Approve',
  /** No passkey that counts: the first tap mails a code, the second sets the account up with it. */
  emailButton: 'Email me a code',
  codeButton: 'Approve',
  /** This window can't show a passkey prompt and the account confirms with a passkey: Skip is the way on. */
  passkeysUnavailableSkip: "Passkeys can't open in this window. Choose Skip to continue.",
  /** The same, with no Skip (or on the own-node screen): setup finishes in TinyCloud One in a browser. */
  passkeysUnavailableBrowser: "Passkeys can't open in this window. Finish setup in TinyCloud One in your browser.",
  openTinyCloudOne: 'Open TinyCloud One',
  /** Under "More options", above the own-node choice: the node and the record the one button approves. */
  recordHeading: 'Your public record',
  recordNode: 'Node address',
  recordText: 'The location record you approve:',
  /** The second step of the progress list while the account is set up. */
  progressRecord: 'Publish a public record of where your data lives',
} as const;

/**
 * The owner's node address as the page sends it, or null when it isn't `https://` and a DNS name (port 443, nothing
 * after the name). The server checks again and decides the rest; this only spares a request for a typo.
 */
export function ownNodeAddress(raw: string): string | null {
  const candidate = raw.trim().replace(/\/$/, '').toLowerCase();
  if (!candidate.startsWith('https://')) return null;
  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    return null;
  }
  const labels = url.hostname.split('.');
  if (url.origin !== candidate || url.port !== '' || labels.length < 2 || /^\d+$/.test(labels.at(-1) ?? '')) return null;
  return candidate;
}

export type AccountSetupErrorCode = 'USER_CANCELLED' | 'ACCOUNT_SETUP_FAILED' | 'ACCOUNT_SETUP_UNAVAILABLE';

/**
 * How setup ended for the app. `published`: set up now (by the owner's approval, or by OpenKey's default for an account
 * with Auto-Sign on); `present`: the account was already set up; `skipped`: the owner chose Skip and went on without it.
 */
export type AccountSetupOutcome = 'published' | 'present' | 'skipped';

export interface AccountSetupRequest {
  requestId: string;
  protocolVersion: typeof ACCOUNT_SETUP_PROTOCOL_VERSION;
  /** The key the app signed in with, when it named one. */
  keyId: string | null;
  /** The requesting app's origin, read from the message channel: shown to the owner, never trusted. */
  requester: string;
}

export type AccountSetupResponse =
  | {
    type: typeof ACCOUNT_SETUP_RESPONSE;
    requestId: string;
    protocolVersion: typeof ACCOUNT_SETUP_PROTOCOL_VERSION;
    success: true;
    outcome: AccountSetupOutcome;
  }
  | {
    type: typeof ACCOUNT_SETUP_RESPONSE;
    requestId: string;
    protocolVersion: typeof ACCOUNT_SETUP_PROTOCOL_VERSION;
    success: false;
    error: { code: AccountSetupErrorCode; message: string; setupUrl?: string };
  };

const REQUEST_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const KEY_ID = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * The request in a message, or null. `counterparty` is the one window the page talks to and `counterpartyOrigin` its
 * exact origin (`?origin=` for the app's window, OpenKey's own origin for the embedded hand-off).
 *
 * The requester is the message's own origin when the app's window sent it. When the hand-off sent it (an OpenKey
 * origin, `relayed`), the requester is the origin the hand-off read from its own parent's message.
 */
export function readAccountSetupRequest(
  event: Pick<MessageEvent, 'origin' | 'source' | 'data'>,
  counterpartyOrigin: string | null,
  counterparty: MessageEventSource | null,
  relayed: boolean,
): AccountSetupRequest | null {
  const data = event.data as Record<string, unknown> | null;
  if (
    counterpartyOrigin === null || counterparty === null ||
    event.origin !== counterpartyOrigin || event.source !== counterparty ||
    !data || typeof data !== 'object' ||
    data.type !== ACCOUNT_SETUP_REQUEST ||
    typeof data.requestId !== 'string' || !REQUEST_ID.test(data.requestId) ||
    data.protocolVersion !== ACCOUNT_SETUP_PROTOCOL_VERSION ||
    (data.keyId !== undefined && data.keyId !== null && (typeof data.keyId !== 'string' || !KEY_ID.test(data.keyId)))
  ) return null;
  const requester = relayed
    ? (typeof data.requestOrigin === 'string' ? resolveWidgetOrigin(data.requestOrigin) : null)
    : event.origin;
  if (requester === null) return null;
  return {
    requestId: data.requestId,
    protocolVersion: ACCOUNT_SETUP_PROTOCOL_VERSION,
    keyId: typeof data.keyId === 'string' ? data.keyId : null,
    requester,
  };
}

const SESSION_TOKEN = /^[\x21-\x7e]{1,4096}$/;

/**
 * The session token an OpenKey hand-off put in its request, or null. Only a valid request from the hand-off window of
 * the OpenKey origin counts (`relayed`); an app's own message never carries one. The reader returns the string and
 * touches no storage: the caller holds it in memory (`setup-bearer.ts`).
 */
export function readAccountSetupBearer(
  event: Pick<MessageEvent, 'origin' | 'source' | 'data'>,
  counterpartyOrigin: string | null,
  counterparty: MessageEventSource | null,
  relayed: boolean,
): string | null {
  const data: unknown = event.data;
  if (readAccountSetupRequest(event, counterpartyOrigin, counterparty, relayed) === null || !relayed) return null;
  if (!data || typeof data !== 'object' || !('sessionToken' in data)) return null;
  const token = data.sessionToken;
  return typeof token === 'string' && SESSION_TOKEN.test(token) ? token : null;
}

export function accountSetupSuccess(request: AccountSetupRequest, outcome: AccountSetupOutcome): AccountSetupResponse {
  return {
    type: ACCOUNT_SETUP_RESPONSE,
    requestId: request.requestId,
    protocolVersion: ACCOUNT_SETUP_PROTOCOL_VERSION,
    success: true,
    outcome,
  };
}

export function accountSetupFailure(
  request: AccountSetupRequest, code: AccountSetupErrorCode, message: string,
): Extract<AccountSetupResponse, { success: false }> {
  return {
    type: ACCOUNT_SETUP_RESPONSE,
    requestId: request.requestId,
    protocolVersion: ACCOUNT_SETUP_PROTOCOL_VERSION,
    success: false,
    error: code === 'ACCOUNT_SETUP_UNAVAILABLE' ? { code, message, setupUrl: TINYCLOUD_ONE_SETUP_URL } : { code, message },
  };
}

/**
 * What `POST /api/account-setup/prepare` answers: a record to approve, or an account that is set up (`present`: it
 * already was; `published`: OpenKey's default set it up just now, with no screen).
 */
export type AccountSetupPrepared =
  | { state: 'present' | 'published' }
  | {
    state: 'ready';
    id: string;
    /** The exact record text the approval covers. Shown under "Advanced details". */
    record: string;
    nodeUrl: string;
    /** `custom`: a node the owner typed on the page. */
    placement?: 'tinycloud' | 'custom';
    /** The DID the node stated; shown under "Advanced details" for the owner's own node. */
    nodeDid?: string;
    expiresAt: string;
    stepUp: 'passkey' | 'email';
  };

/** Where an approved request stands (`/approve` and `/finish`). */
export type AccountSetupState =
  | { state: 'published' | 'present' | 'working' }
  | { state: 'failed'; code: string; error: string; retry: boolean };

/** Lifecycle phase of the account setup UI. */
export type AccountSetupPhase =
  | 'waiting' | 'ready' | 'preparing' | 'confirm' | 'approving' | 'working'
  | 'failed' | 'done' | 'unavailable';

/** Proof sent to `POST /api/account-setup/:id/approve`. */
export type AccountSetupApprovalProof =
  | { passkeyAssertion: ApprovalPasskeyAssertion }
  | { emailCode: string };

/** How the owner confirms this request: the passkey offer, or the masked email a code goes to. */
export type AccountSetupStepUp =
  | { stepUp: 'passkey'; challengeToken: string; options: PublicKeyCredentialRequestOptionsJSON }
  | { stepUp: 'email'; email: string };

export interface PasskeyTopLevelContext {
  /** True when running inside an iframe (`window.top !== window`). */
  embedded: boolean;
  /** Result of `document.permissionsPolicy?.allowsFeature('publickey-credentials-get')`, if available. */
  credentialsGetAllowed?: boolean | null;
}

const TOP_LEVEL_CONTEXT_MESSAGE_RE =
  /publickey-credentials-get|permissions?\s*policy|feature\s*policy|cross-origin|same-origin|top-level|not enabled in this document|not allowed in this document|origin is not allowed/i;

const TOP_LEVEL_WEBAUTHN_CODES = new Set([
  'ERROR_INVALID_DOMAIN',
  'ERROR_INVALID_RP_ID',
]);

/**
 * True when passkey confirmation in an embedded frame cannot run in-place and
 * needs OpenKey's top-level account setup window instead. Always returns false
 * outside an embedded frame and for unsupported-runtime errors (a new window
 * would not have passkeys either).
 */
export function passkeyNeedsTopLevelContext(
  error: unknown,
  context: PasskeyTopLevelContext,
): boolean {
  if (!context.embedded) return false;
  if (isPasskeyNotSupportedError(error)) return false;
  if (context.credentialsGetAllowed === false) return true;
  const seen = new Set<unknown>();
  let current: unknown = error;
  while (typeof current === 'object' && current !== null && !seen.has(current)) {
    seen.add(current);
    const { name, code, message, cause } = current as {
      name?: unknown; code?: unknown; message?: unknown; cause?: unknown;
    };
    if (name === 'SecurityError') return true;
    if (typeof code === 'string' && TOP_LEVEL_WEBAUTHN_CODES.has(code)) return true;
    if (name === 'NotAllowedError' && typeof message === 'string' && TOP_LEVEL_CONTEXT_MESSAGE_RE.test(message)) {
      return true;
    }
    current = cause;
  }
  return false;
}

/** Reads whether this document is framed and whether Permissions Policy allows `publickey-credentials-get`. */
export function readPasskeyTopLevelContext(): PasskeyTopLevelContext {
  const embedded = isEmbedContext();
  if (typeof document === 'undefined') return { embedded, credentialsGetAllowed: null };
  const page = document as Document & {
    permissionsPolicy?: { allowsFeature(feature: string): boolean };
    featurePolicy?: { allowsFeature(feature: string): boolean };
  };
  const policy = page.permissionsPolicy ?? page.featurePolicy;
  let credentialsGetAllowed: boolean | null = null;
  try {
    credentialsGetAllowed = policy?.allowsFeature('publickey-credentials-get') ?? null;
  } catch {
    credentialsGetAllowed = null;
  }
  return { embedded, credentialsGetAllowed };
}

export type AccountSetupHandoffResult =
  | { success: true; outcome: AccountSetupOutcome }
  | { success: false; error: { code: AccountSetupErrorCode | 'POPUP_BLOCKED'; message: string; setupUrl?: string } };

const POPUP_FEATURES = 'popup=true,width=440,height=720';

/** The token of the session this embedded frame holds, or null (a top-level page uses its cookie). */
function embedSessionToken(): string | null {
  if (!isEmbedContext()) return null;
  try {
    return getSessionToken();
  } catch {
    return null;
  }
}

/**
 * Opens OpenKey's own account setup window for an OpenKey page (the embedded hand-off, a sign widget's card), relays
 * its answer and closes the window once it answers. Call it straight from the owner's tap: the browser opens a window
 * only from a user gesture.
 *
 * The window is OpenKey's own origin. It is told the app this page verified (`requestOrigin`) and the key, and its
 * answer counts only from that window, from OpenKey's origin and for the request it was sent.
 */
export function openAccountSetupWindow(input: { keyId: string | null; requestOrigin: string }): Promise<AccountSetupHandoffResult> {
  const own = window.location.origin;
  const url = `${own}/widget/account-setup?via=embed&origin=${encodeURIComponent(own)}`;
  const popup = window.open(url, `openkey-account-setup-${Date.now()}`, POPUP_FEATURES);
  if (!popup) {
    return Promise.resolve({ success: false, error: { code: 'POPUP_BLOCKED', message: 'Allow pop-ups for OpenKey to finish setup.' } });
  }
  const requestId = crypto.randomUUID();
  return new Promise((resolve) => {
    let settled = false;
    const settle = (result: AccountSetupHandoffResult) => {
      if (settled) return;
      settled = true;
      window.removeEventListener('message', onMessage);
      clearInterval(closedPoll);
      resolve(result);
    };
    function onMessage(event: MessageEvent) {
      if (event.source !== popup || event.origin !== own) return;
      const data = event.data as Record<string, unknown> | null;
      if (!data || typeof data !== 'object') return;
      // The window asks on each load (a sign-in in between reloads it): the same request each time.
      if (data.type === 'openkey:ready') {
        const sessionToken = embedSessionToken();
        popup!.postMessage({
          type: ACCOUNT_SETUP_REQUEST,
          requestId,
          protocolVersion: ACCOUNT_SETUP_PROTOCOL_VERSION,
          keyId: input.keyId,
          requestOrigin: input.requestOrigin,
          // The embed's own session, for the setup window to call the setup routes with (never in the URL).
          ...(sessionToken ? { sessionToken } : {}),
        }, own);
        return;
      }
      if (data.type !== ACCOUNT_SETUP_RESPONSE || data.requestId !== requestId || data.protocolVersion !== ACCOUNT_SETUP_PROTOCOL_VERSION) return;
      settle(readHandoffAnswer(data));
      // The answer is in: the setup window has nothing more to do, so the owner lands back where they started.
      try {
        popup!.close();
      } catch {
        // Already closed, or a window this page can no longer close.
      }
    }
    const closedPoll = setInterval(() => {
      if (popup.closed) settle({ success: false, error: { code: 'USER_CANCELLED', message: 'The owner closed account setup.' } });
    }, 500);
    window.addEventListener('message', onMessage);
  });
}

const ERROR_CODES: ReadonlySet<string> = new Set(['USER_CANCELLED', 'ACCOUNT_SETUP_FAILED', 'ACCOUNT_SETUP_UNAVAILABLE']);

function readHandoffAnswer(data: Record<string, unknown>): AccountSetupHandoffResult {
  if (data.success === true && (data.outcome === 'published' || data.outcome === 'present' || data.outcome === 'skipped')) {
    return { success: true, outcome: data.outcome };
  }
  const error = data.error as { code?: unknown; message?: unknown } | null;
  const code = typeof error?.code === 'string' && ERROR_CODES.has(error.code) ? error.code as AccountSetupErrorCode : 'ACCOUNT_SETUP_FAILED';
  const message = typeof error?.message === 'string' ? error.message.slice(0, 300) : "Setup didn't finish.";
  return {
    success: false,
    error: code === 'ACCOUNT_SETUP_UNAVAILABLE' ? { code, message, setupUrl: TINYCLOUD_ONE_SETUP_URL } : { code, message },
  };
}

/** The hand-off's answer, as the app gets it for its own request. */
export function accountSetupAnswer(request: AccountSetupRequest, result: AccountSetupHandoffResult): AccountSetupResponse {
  if (result.success) return accountSetupSuccess(request, result.outcome);
  // A blocked window is the hand-off's own trouble; the app sees that setup did not finish.
  const code = result.error.code === 'POPUP_BLOCKED' ? 'ACCOUNT_SETUP_FAILED' : result.error.code;
  return accountSetupFailure(request, code, result.error.message);
}

/** The code of the API's refusal to sign a host message for a site that is not TinyCloud's own. */
export const HOST_SIGNING_REFUSAL_CODE = 'host_signing_first_party_only';

/**
 * What the sign widget reports to the app when the owner set the account up from its card and the API refuses the
 * request a second time: the account is set up, and the app repeats its request without hosting the account's
 * spaces. Sent as the message of an `UNKNOWN` error, as the widget's other refusal identifiers are.
 */
export const ACCOUNT_SETUP_COMPLETED = 'ACCOUNT_SETUP_COMPLETED';

/**
 * What the sign widget reports to the app when the owner chose Skip on its setup card: the account is not set up, and
 * the app repeats its request without hosting the account's spaces (or goes on without TinyCloud). Sent as the
 * message of an `UNKNOWN` error, as ACCOUNT_SETUP_COMPLETED is. The widget never shows the card again for the request.
 */
export const ACCOUNT_SETUP_SKIPPED = 'ACCOUNT_SETUP_SKIPPED';

/**
 * A host-signing refusal from prepare: `setup` when the API says the account is not set up and the widget knows the
 * app's exact origin (`widgetOrigin`, its `?origin=`) to name on the setup page; `refused` otherwise; null for any
 * other error.
 */
export function hostSigningRefusal(error: unknown, widgetOrigin: string | null): 'setup' | 'refused' | null {
  if (!(error instanceof Error) || !('code' in error) || error.code !== HOST_SIGNING_REFUSAL_CODE) return null;
  const required = 'accountSetup' in error && error.accountSetup === 'required';
  return required && resolveWidgetOrigin(widgetOrigin) !== null ? 'setup' : 'refused';
}
