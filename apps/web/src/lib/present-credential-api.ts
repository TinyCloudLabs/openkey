// The widget's calls to /api/present-credential. An embedded frame sends its session token; a window sends the cookie.
import type { ApprovalPasskeyAssertion, ApprovalPasskeyNeed } from './approval-passkey';
import { getSessionToken, isEmbedContext } from './embed-passkey';
import type { PresentChallenge, PresentRequirement, SavedEmail, SavePlan } from './present-credential';

const API_URL = import.meta.env.VITE_API_URL || '';

export type ExternalAccount = { kind: 'external'; keyId: string; accountDid: string };

export type PreparedHeld = {
  kind: 'managed';
  intentId: string;
  keyId: string;
  accountDid: string;
  matches: SavedEmail[];
  savePlan: SavePlan;
  /** True only when the account's credentials space is not registered anywhere OpenKey can save to. */
  needsSetup: boolean;
  passkey: ApprovalPasskeyNeed;
};

export type PreparedOwner = {
  kind: 'managed';
  intentId: string;
  keyId: string;
  accountDid: string;
  passkey: ApprovalPasskeyNeed;
};

export type PresentResult =
  | {
      kind: 'held';
      accountDid: string;
      keyId: string;
      presentation: { sdJwt: string; siwe: { message: string; signature: string } };
      challengeId?: string;
      acquiredAndSaved?: boolean;
    }
  | { kind: 'owner'; accountDid: string; keyId: string; signature: string; challengeId: string; nonce: string };

/** A refused call: the API's words and code, and a fresh passkey offer when the refusal was about the passkey. */
export class PresentCredentialApiError extends Error {
  constructor(message: string, readonly status: number, readonly code: string | undefined, readonly passkey?: ApprovalPasskeyNeed) {
    super(message);
    this.name = 'PresentCredentialApiError';
  }
}

async function call<T>(path: string, body: unknown): Promise<T> {
  const token = isEmbedContext() ? getSessionToken() : null;
  const response = await fetch(`${API_URL}/api/present-credential${path}`, {
    method: 'POST',
    credentials: token ? 'omit' : 'include',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
  const reply = await response.json().catch(() => null) as Record<string, unknown> | null;
  if (!response.ok) {
    const message = typeof reply?.error === 'string' ? reply.error : 'OpenKey could not finish this. Try again.';
    const passkey = reply && typeof reply.passkey === 'object' && reply.passkey !== null ? reply.passkey as ApprovalPasskeyNeed : undefined;
    throw new PresentCredentialApiError(message, response.status, typeof reply?.code === 'string' ? reply.code : undefined, passkey);
  }
  return reply as T;
}

export const presentCredentialApi = {
  prepare(input: { audience: string; keyId?: string; requirement: PresentRequirement }) {
    return call<PreparedHeld | ExternalAccount>('/prepare', input);
  },
  offer(input: { audience: string; keyId?: string }) {
    return call<PreparedOwner | ExternalAccount>('/offer', input);
  },
  acquireStart(input: { intentId: string; email: string }) {
    return call<{ passkey: ApprovalPasskeyNeed; savePlan: SavePlan; needsSetup: boolean }>('/acquire-start', input);
  },
  acquireComplete(input: { intentId: string; code: string; passkeyAssertion?: ApprovalPasskeyAssertion }) {
    return call<{ acquiredAndSaved: boolean; savePromised: boolean }>('/acquire-complete', input);
  },
  sign(input: { intentId: string; challenge: PresentChallenge; recordId?: string; passkeyAssertion?: ApprovalPasskeyAssertion }) {
    return call<PresentResult>('/sign', input);
  },
};
