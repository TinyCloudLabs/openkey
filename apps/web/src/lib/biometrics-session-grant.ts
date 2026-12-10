// The second popup screen of a sign-in that also asks for voiceprint access. After the sign-in is signed, the
// person sees what the site asks for and either agrees (OpenKey records the consent and signs a voiceprint-only
// delegation to the site's session key) or declines (the sign-in still completes, without voiceprint access).
// The server validates the request again; this module only checks the shape so a malformed ask shows no screen.

import { isEmbedContext, withSessionCredential } from './embed-passkey';
import type { StorageChoices } from './biometrics-consent-link';

function sessionInit(init: RequestInit): RequestInit {
  return typeof window !== 'undefined' && isEmbedContext()
    ? withSessionCredential(init)
    : { ...init, credentials: 'include' };
}

const API_URL = import.meta.env?.VITE_API_URL || '';

export type BiometricsAction = 'match' | 'enroll';

export type BiometricsAsk = {
  modality: 'voiceprint';
  actions: BiometricsAction[];
  purpose: string;
  retention: string;
  exported: false;
  audioStored: false;
  durationSeconds?: number;
  legalEntity?: string;
};

export type BiometricsGrantResult = {
  status: 'granted';
  delegationCid: string;
  delegation: string;
  ownerDid: string;
  spaceId: string;
  expiresAt: string;
  actions: BiometricsAction[];
  invokeUrl: string;
  storageHost: string | null;
};

export type BiometricsAnswer =
  | BiometricsGrantResult
  | { status: 'declined' }
  | { status: 'error'; code: string };

const ASK_FIELDS = new Set(['modality', 'actions', 'purpose', 'retention', 'exported', 'audioStored', 'durationSeconds', 'legalEntity']);
const ACTIONS: readonly BiometricsAction[] = ['match', 'enroll'];
const MAX_TEXT = 280;

/** Control and format characters (bidi overrides and isolates, zero-width marks) and line separators. */
const CONTROL = /[\p{Cc}\p{Cf}\u2028\u2029]/u;

function shortText(value: unknown, max = MAX_TEXT): value is string {
  return typeof value === 'string' && value.trim().length > 0 && value.length <= max && !CONTROL.test(value);
}

/** The site's ask in its exact shape, or null. */
export function readBiometricsAsk(value: unknown): BiometricsAsk | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
  const ask = value as Record<string, unknown>;
  if (Object.keys(ask).some((key) => !ASK_FIELDS.has(key))) return null;
  if (ask.modality !== 'voiceprint' || ask.exported !== false || ask.audioStored !== false) return null;
  const actions = ask.actions;
  if (!Array.isArray(actions) || actions.length === 0 || new Set(actions).size !== actions.length
    || !actions.every((action) => ACTIONS.includes(action as BiometricsAction))) return null;
  if (!shortText(ask.purpose) || !shortText(ask.retention)) return null;
  if (ask.legalEntity !== undefined && !shortText(ask.legalEntity, 200)) return null;
  if (ask.durationSeconds !== undefined && (typeof ask.durationSeconds !== 'number' || !Number.isSafeInteger(ask.durationSeconds))) return null;
  return {
    modality: 'voiceprint',
    actions: ACTIONS.filter((action) => actions.includes(action)),
    purpose: ask.purpose,
    retention: ask.retention,
    exported: false,
    audioStored: false,
    ...(ask.durationSeconds === undefined ? {} : { durationSeconds: ask.durationSeconds as number }),
    ...(ask.legalEntity === undefined ? {} : { legalEntity: ask.legalEntity as string }),
  };
}

const DAY = 86_400;
const DEFAULT_SECONDS = 30 * DAY;

/** "30 days", "12 months", "1 hour" for the screen. */
export function describeDuration(seconds: number | undefined): string {
  const s = seconds ?? DEFAULT_SECONDS;
  if (s >= 365 * DAY) return '12 months';
  if (s >= 60 * DAY) return `${Math.round(s / (30 * DAY))} months`;
  if (s >= DAY) return `${Math.round(s / DAY)} day${Math.round(s / DAY) === 1 ? '' : 's'}`;
  if (s >= 3600) return `${Math.round(s / 3600)} hour${Math.round(s / 3600) === 1 ? '' : 's'}`;
  return `${Math.max(1, Math.round(s / 60))} minutes`;
}

export type BiometricsCopy = { enabled: boolean; policyVersion: string; copySha256: string; policyUrl: string; text: string };

type Fetcher = typeof fetch;

export async function loadBiometricsCopy(fetcher: Fetcher = fetch): Promise<BiometricsCopy> {
  const response = await fetcher(`${API_URL}/api/biometrics/copy`, { credentials: 'include', cache: 'no-store' });
  if (!response.ok) throw new Error(`copy_${response.status}`);
  return await response.json() as BiometricsCopy;
}

/** Records the consent and signs the voiceprint delegation. Never throws: a failure is `{status:'error'}`. */
/** Where the owner's voiceprint would be kept, for the chooser on the grant screen; null when it cannot be read. */
export async function loadBiometricsStorage(fetcher: Fetcher = fetch): Promise<StorageChoices | null> {
  const response = await fetcher(`${API_URL}/api/biometrics/session-grants/storage`, sessionInit({ cache: 'no-store' }));
  if (!response.ok) return null;
  return await response.json() as StorageChoices;
}

export async function requestBiometricsGrant(
  input: {
    siwe: string;
    signature: string;
    requestOrigin: string;
    ask: BiometricsAsk;
    copy: BiometricsCopy;
    /** The node chosen on the grant screen; absent for TinyCloud's node. */
    storageHost?: string | null;
  },
  fetcher: Fetcher = fetch,
): Promise<BiometricsAnswer> {
  try {
    const response = await fetcher(`${API_URL}/api/biometrics/session-grants`, sessionInit({
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        siwe: input.siwe,
        signature: input.signature,
        requestOrigin: input.requestOrigin,
        biometrics: input.ask,
        consent: {
          accepted: true,
          ageVerified18Plus: true,
          policyVersion: input.copy.policyVersion,
          copySha256: input.copy.copySha256,
        },
        ...(input.storageHost ? { storageHost: input.storageHost } : {}),
      }),
    }));
    const body = await response.json().catch(() => ({})) as Record<string, unknown>;
    if (!response.ok || body.status !== 'granted') {
      return { status: 'error', code: typeof body.error === 'string' ? body.error : `http_${response.status}` };
    }
    return body as BiometricsGrantResult;
  } catch {
    return { status: 'error', code: 'network_error' };
  }
}
