// Space registration page message protocol (/widget/space-register and embedded hand-off
// /widget/embed/space-register). Mirrors /widget/account-setup counterparty & origin guards.

import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/browser';
import { type ApprovalPasskeyAssertion } from './approval-passkey';
import { TINYCLOUD_ONE_SETUP_URL } from './account-setup';
import { getSessionToken, isEmbedContext } from './embed-passkey';
import { passkeysSupportedInRuntime, withPasskeysFlag } from './passkey-support';
import { resolveWidgetOrigin } from './widget-transport';

export const SPACE_REGISTRATION_REQUEST = 'openkey:space-register:request';
export const SPACE_REGISTRATION_RESPONSE = 'openkey:space-register:response';
export const SPACE_REGISTRATION_PROTOCOL_VERSION = 1;

export const SPACE_NAME_SLUG = /^[a-z0-9][a-z0-9._-]{0,62}$/;
export const SPACE_REGISTRATION_RATE_LIMITED_CODE = 'space_registration_rate_limited';
export const SPACE_REGISTRATION_RATE_LIMITED_MESSAGE =
  'Too many attempts in the last hour. Wait an hour, then try once more.';

export const SPACE_REGISTRATION_COPY = {
  defaultHeading: (spaceName: string) => `Set up your ${spaceName} space`,
  defaultBody: (spaceName: string, hostname: string) =>
    `One-time setup to add your ${spaceName} space to ${hostname}.`,
  defaultApprove: 'Continue',
  chooseHeading: (spaceName: string) => `Set up your ${spaceName} space`,
  chooseBody: (spaceName: string) => `Choose which TinyCloud server will host your ${spaceName} space.`,
  chooseApprove: 'Approve',
  cancel: 'Cancel',
  handoffHeading: (spaceName: string) => `Set up your ${spaceName} space`,
  handoffFallbackHeading: 'Set up your TinyCloud space',
  handoffBody: (spaceName: string, requesterHost: string | null) =>
    requesterHost
      ? `Open OpenKey to add your ${spaceName} space to your TinyCloud server for ${requesterHost}.`
      : `Open OpenKey to add your ${spaceName} space to your TinyCloud server.`,
  handoffFallbackBody: 'Open OpenKey to finish one-time setup for your TinyCloud space.',
  handoffApprove: 'Continue in OpenKey',
  handoffPending: 'Waiting for OpenKey…',
} as const;

export interface SpaceRegistrationResizeMessage {
  type: 'openkey:resize';
  height: number;
  requestId: string;
  protocolVersion: typeof SPACE_REGISTRATION_PROTOCOL_VERSION;
}

export function spaceRegistrationResizeMessage(
  request: Pick<SpaceRegistrationRequest, 'requestId' | 'protocolVersion'>,
  height: number,
): SpaceRegistrationResizeMessage | null {
  if (!Number.isFinite(height) || height <= 0) return null;
  return {
    type: 'openkey:resize',
    height: Math.ceil(height),
    requestId: request.requestId,
    protocolVersion: request.protocolVersion,
  };
}

export type SpaceRegistrationErrorCode =
  | 'USER_CANCELLED'
  | 'SPACE_REGISTRATION_FAILED'
  | 'SPACE_REGISTRATION_UNAVAILABLE';

export type SpaceRegistrationOutcome = 'published' | 'present' | 'skipped';

export interface SpaceRegistrationRequest {
  requestId: string;
  protocolVersion: typeof SPACE_REGISTRATION_PROTOCOL_VERSION;
  spaceName: string;
  keyId: string | null;
  requester: string;
}

export type SpaceRegistrationResponse =
  | {
    type: typeof SPACE_REGISTRATION_RESPONSE;
    requestId: string;
    protocolVersion: typeof SPACE_REGISTRATION_PROTOCOL_VERSION;
    success: true;
    outcome: SpaceRegistrationOutcome;
  }
  | {
    type: typeof SPACE_REGISTRATION_RESPONSE;
    requestId: string;
    protocolVersion: typeof SPACE_REGISTRATION_PROTOCOL_VERSION;
    success: false;
    error: { code: SpaceRegistrationErrorCode; message: string; setupUrl?: string };
  };

const REQUEST_ID = /^[\x21-\x7e]{1,128}$/;
const KEY_ID = /^[\x21-\x7e]{1,64}$/;
const SESSION_TOKEN = /^[\x21-\x7e]{1,4096}$/;

export function isValidSpaceName(value: unknown): value is string {
  return typeof value === 'string' && SPACE_NAME_SLUG.test(value);
}

/**
 * Validates one incoming `openkey:space-register:request` message from the expected counterparty.
 */
export function readSpaceRegistrationRequest(
  event: Pick<MessageEvent, 'origin' | 'source' | 'data'>,
  counterpartyOrigin: string | null,
  counterparty: MessageEventSource | null,
  relayed: boolean,
): SpaceRegistrationRequest | null {
  const data = event.data as Record<string, unknown> | null;
  if (
    counterpartyOrigin === null
    || counterparty === null
    || event.origin !== counterpartyOrigin
    || event.source !== counterparty
    || !data
    || typeof data !== 'object'
    || data.type !== SPACE_REGISTRATION_REQUEST
    || typeof data.requestId !== 'string'
    || !REQUEST_ID.test(data.requestId)
    || data.protocolVersion !== SPACE_REGISTRATION_PROTOCOL_VERSION
    || !isValidSpaceName(data.spaceName)
    || (data.keyId !== undefined && data.keyId !== null && (typeof data.keyId !== 'string' || !KEY_ID.test(data.keyId)))
  ) {
    return null;
  }
  const requester = relayed
    ? (typeof data.requestOrigin === 'string' ? resolveWidgetOrigin(data.requestOrigin) : null)
    : event.origin;
  if (requester === null) return null;
  return {
    requestId: data.requestId,
    protocolVersion: SPACE_REGISTRATION_PROTOCOL_VERSION,
    spaceName: data.spaceName,
    keyId: typeof data.keyId === 'string' ? data.keyId : null,
    requester,
  };
}

/**
 * Reads an optional session bearer relayed inside an OpenKey same-origin `?via=embed` handoff request.
 */
export function readSpaceRegistrationBearer(
  event: Pick<MessageEvent, 'origin' | 'source' | 'data'>,
  counterpartyOrigin: string | null,
  counterparty: MessageEventSource | null,
  relayed: boolean,
): string | null {
  const data: unknown = event.data;
  if (readSpaceRegistrationRequest(event, counterpartyOrigin, counterparty, relayed) === null || !relayed) return null;
  if (!data || typeof data !== 'object' || !('sessionToken' in data)) return null;
  const token = data.sessionToken;
  return typeof token === 'string' && SESSION_TOKEN.test(token) ? token : null;
}

export function spaceRegistrationSuccess(
  request: SpaceRegistrationRequest,
  outcome: SpaceRegistrationOutcome,
): SpaceRegistrationResponse {
  return {
    type: SPACE_REGISTRATION_RESPONSE,
    requestId: request.requestId,
    protocolVersion: SPACE_REGISTRATION_PROTOCOL_VERSION,
    success: true,
    outcome,
  };
}

export function spaceRegistrationFailure(
  request: SpaceRegistrationRequest,
  code: SpaceRegistrationErrorCode,
  message: string,
): Extract<SpaceRegistrationResponse, { success: false }> {
  return {
    type: SPACE_REGISTRATION_RESPONSE,
    requestId: request.requestId,
    protocolVersion: SPACE_REGISTRATION_PROTOCOL_VERSION,
    success: false,
    error: code === 'SPACE_REGISTRATION_UNAVAILABLE'
      ? { code, message, setupUrl: TINYCLOUD_ONE_SETUP_URL }
      : { code, message },
  };
}

export interface SpaceRegistrationHostOption {
  nodeDid: string;
  nodeUrl: string;
  hostname: string;
  placement: 'tinycloud' | 'custom';
  isDefault: boolean;
}

export type SpaceRegistrationPrepared =
  | { state: 'present' }
  | { state: 'published' }
  | { state: 'working'; id: string }
  | { state: 'failed'; id?: string; code: string; error: string; retry: boolean }
  | {
    state: 'choose_host';
    defaultOnly: false;
    spaceName: string;
    targetSequence: number;
    hosts: SpaceRegistrationHostOption[];
    stepUp: 'passkey' | 'email' | 'none';
    autoSignTinyCloud?: boolean;
  }
  | {
    state: 'ready';
    defaultOnly: boolean;
    id: string;
    spaceName: string;
    placement: 'tinycloud' | 'custom';
    nodeUrl: string;
    nodeDid: string;
    targetSequence: number;
    expiresAt: string;
    stepUp: 'passkey' | 'email';
  };

export type SpaceRegistrationState =
  | { state: 'published' | 'present' | 'working' }
  | { state: 'failed'; code: string; error: string; retry: boolean };

export type SpaceRegistrationPhase =
  | 'checking'
  | 'confirm'
  | 'approving'
  | 'done'
  | 'unavailable'
  | 'start-over'
  | 'retry';

export type SpaceRegistrationApprovalProof =
  | { passkeyAssertion: ApprovalPasskeyAssertion }
  | { emailCode: string };

export type SpaceRegistrationStepUp =
  | { stepUp: 'passkey'; challengeToken: string; options: PublicKeyCredentialRequestOptionsJSON }
  | { stepUp: 'email'; email: string };

export type SpaceRegistrationHandoffResult =
  | { success: true; outcome: SpaceRegistrationOutcome }
  | { success: false; error: { code: SpaceRegistrationErrorCode | 'POPUP_BLOCKED'; message: string; setupUrl?: string } };

const POPUP_FEATURES = 'popup=true,width=440,height=720';
const ERROR_CODES: ReadonlySet<string> = new Set([
  'USER_CANCELLED',
  'SPACE_REGISTRATION_FAILED',
  'SPACE_REGISTRATION_UNAVAILABLE',
]);

function embedSessionToken(): string | null {
  if (!isEmbedContext()) return null;
  try {
    return getSessionToken();
  } catch {
    return null;
  }
}

export function openSpaceRegistrationWindow(input: {
  spaceName: string;
  keyId: string | null;
  requestOrigin: string;
}): Promise<SpaceRegistrationHandoffResult> {
  const own = window.location.origin;
  const url = withPasskeysFlag(
    `${own}/widget/space-register?via=embed&origin=${encodeURIComponent(own)}`,
    passkeysSupportedInRuntime(),
  );
  const popup = window.open(url, `openkey-space-register-${Date.now()}`, POPUP_FEATURES);
  if (!popup) {
    return Promise.resolve({
      success: false,
      error: { code: 'POPUP_BLOCKED', message: 'Allow pop-ups for OpenKey to finish space registration.' },
    });
  }
  const requestId = crypto.randomUUID();
  return new Promise((resolve) => {
    let settled = false;
    const settle = (result: SpaceRegistrationHandoffResult) => {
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
      if (data.type === 'openkey:ready') {
        const sessionToken = embedSessionToken();
        popup!.postMessage({
          type: SPACE_REGISTRATION_REQUEST,
          requestId,
          protocolVersion: SPACE_REGISTRATION_PROTOCOL_VERSION,
          spaceName: input.spaceName,
          keyId: input.keyId,
          requestOrigin: input.requestOrigin,
          ...(sessionToken ? { sessionToken } : {}),
        }, own);
        return;
      }
      if (
        data.type !== SPACE_REGISTRATION_RESPONSE
        || data.requestId !== requestId
        || data.protocolVersion !== SPACE_REGISTRATION_PROTOCOL_VERSION
      ) {
        return;
      }
      settle(readHandoffAnswer(data));
      try {
        popup!.close();
      } catch {
        // Already closed or not closeable by opener.
      }
    }
    const closedPoll = setInterval(() => {
      if (popup.closed) {
        settle({ success: false, error: { code: 'USER_CANCELLED', message: 'The owner closed space registration.' } });
      }
    }, 500);
    window.addEventListener('message', onMessage);
  });
}

function readHandoffAnswer(data: Record<string, unknown>): SpaceRegistrationHandoffResult {
  if (data.success === true && (data.outcome === 'published' || data.outcome === 'present' || data.outcome === 'skipped')) {
    return { success: true, outcome: data.outcome };
  }
  const error = data.error as { code?: unknown; message?: unknown } | null;
  const code = typeof error?.code === 'string' && ERROR_CODES.has(error.code)
    ? (error.code as SpaceRegistrationErrorCode)
    : 'SPACE_REGISTRATION_FAILED';
  const message = typeof error?.message === 'string' ? error.message.slice(0, 300) : "Space registration didn't finish.";
  return {
    success: false,
    error: code === 'SPACE_REGISTRATION_UNAVAILABLE'
      ? { code, message, setupUrl: TINYCLOUD_ONE_SETUP_URL }
      : { code, message },
  };
}

export function spaceRegistrationAnswer(
  request: SpaceRegistrationRequest,
  result: SpaceRegistrationHandoffResult,
): SpaceRegistrationResponse {
  if (result.success) return spaceRegistrationSuccess(request, result.outcome);
  const code = result.error.code === 'POPUP_BLOCKED' ? 'SPACE_REGISTRATION_FAILED' : result.error.code;
  return spaceRegistrationFailure(request, code, result.error.message);
}

export function hostOfUrl(rawUrl: string): string {
  try {
    return new URL(rawUrl).host || rawUrl;
  } catch {
    return rawUrl;
  }
}
