// TC-4608: signed outbound webhooks that tell a downstream receiver a biometric delegation was revoked or the
// account's voiceprint templates were purged.
//
// Every delivery is signed with HMAC-SHA256 over `${timestamp}.${eventId}.${rawJsonBody}` using the secret the
// receiver was given at registration. Headers:
//   X-OpenKey-Webhook-Id:        the event id (stable across retries; receivers use it as an idempotency key)
//   X-OpenKey-Webhook-Timestamp: Unix seconds of this attempt
//   X-OpenKey-Webhook-Signature: v1=<hex HMAC>
// Target URLs must be HTTPS on a public address. The address is resolved once per delivery, every answer is
// checked, and the request is sent over a socket pinned to a checked address (no redirects are followed).
// Details: TC-4608
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { promises as dns } from 'node:dns';
import { isIP } from 'node:net';
import { isLiterallyPrivateHostname, isPrivateOrReservedAddress } from './manifest-origin-fetch';
import { pinnedHttpsPost } from './pinned-https-fetch';

export const WEBHOOK_ID_HEADER = 'X-OpenKey-Webhook-Id';
export const WEBHOOK_TIMESTAMP_HEADER = 'X-OpenKey-Webhook-Timestamp';
export const WEBHOOK_SIGNATURE_HEADER = 'X-OpenKey-Webhook-Signature';
export const WEBHOOK_SIGNATURE_VERSION = 'v1';
const MAX_URL_LENGTH = 2048;
const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_BASE_DELAY_MS = 500;

export type BiometricDelegationRevokedEvent = {
  event: 'biometric.delegation.revoked';
  eventId: string;
  occurredAt: string;
  userId: string;
  delegationCid: string;
  requesterDid: string | null;
  purpose: string;
};

export type BiometricTemplatePurgedEvent = {
  event: 'biometric.template.purged';
  eventId: string;
  occurredAt: string;
  userId: string;
  reason: string;
  revokedDelegationCids: string[];
};

/**
 * A consent link was answered. Carries no delegation and no account: the requester claims the result with its own
 * credentials (GET /api/biometrics/consent-links/:id/result).
 */
export type BiometricConsentLinkAnsweredEvent = {
  event: 'biometric.consent_link.answered';
  eventId: string;
  occurredAt: string;
  linkId: string;
  status: 'approved' | 'declined';
  state: string | null;
};

export type BiometricWebhookEvent = BiometricDelegationRevokedEvent | BiometricTemplatePurgedEvent | BiometricConsentLinkAnsweredEvent;

export function consentLinkAnsweredEvent(
  input: Omit<BiometricConsentLinkAnsweredEvent, 'event' | 'eventId' | 'occurredAt'> & { occurredAt?: Date },
): BiometricConsentLinkAnsweredEvent {
  return {
    event: 'biometric.consent_link.answered',
    eventId: randomUUID(),
    occurredAt: (input.occurredAt ?? new Date()).toISOString(),
    linkId: input.linkId,
    status: input.status,
    state: input.state,
  };
}

export function delegationRevokedEvent(
  input: Omit<BiometricDelegationRevokedEvent, 'event' | 'eventId' | 'occurredAt'> & { occurredAt?: Date },
): BiometricDelegationRevokedEvent {
  return {
    event: 'biometric.delegation.revoked',
    eventId: randomUUID(),
    occurredAt: (input.occurredAt ?? new Date()).toISOString(),
    userId: input.userId,
    delegationCid: input.delegationCid,
    requesterDid: input.requesterDid,
    purpose: input.purpose,
  };
}

export function templatePurgedEvent(
  input: Omit<BiometricTemplatePurgedEvent, 'event' | 'eventId' | 'occurredAt'> & { occurredAt?: Date },
): BiometricTemplatePurgedEvent {
  return {
    event: 'biometric.template.purged',
    eventId: randomUUID(),
    occurredAt: (input.occurredAt ?? new Date()).toISOString(),
    userId: input.userId,
    reason: input.reason,
    revokedDelegationCids: [...input.revokedDelegationCids],
  };
}

/** A new signing secret for a registered target: 32 random bytes, hex. */
export function generateWebhookSecret(): string {
  return `whsec_${randomBytes(32).toString('hex')}`;
}

// ---------------------------------------------------------------------------------------------------------------
// Signing and verification
// ---------------------------------------------------------------------------------------------------------------

function hmacHex(secret: string, signedInput: string): string {
  return createHmac('sha256', secret).update(signedInput, 'utf8').digest('hex');
}

/** The headers of one signed delivery attempt. */
export function signBiometricWebhook(
  secret: string,
  eventId: string,
  body: string,
  timestamp: string = String(Math.floor(Date.now() / 1000)),
): Record<string, string> {
  return {
    [WEBHOOK_ID_HEADER]: eventId,
    [WEBHOOK_TIMESTAMP_HEADER]: timestamp,
    [WEBHOOK_SIGNATURE_HEADER]: `${WEBHOOK_SIGNATURE_VERSION}=${hmacHex(secret, `${timestamp}.${eventId}.${body}`)}`,
  };
}

type HeaderSource = Headers | Record<string, string | string[] | undefined>;

function header(headers: HeaderSource, name: string): string | null {
  if (typeof (headers as Headers).get === 'function') return (headers as Headers).get(name);
  const wanted = name.toLowerCase();
  for (const [key, value] of Object.entries(headers as Record<string, string | string[] | undefined>)) {
    if (key.toLowerCase() !== wanted) continue;
    if (Array.isArray(value)) return value[0] ?? null;
    return value ?? null;
  }
  return null;
}

/**
 * Checks a received delivery: the signature (compared in constant time) and that the timestamp is within
 * `toleranceSeconds` of `nowSeconds`. The body must be the exact bytes received, before any JSON parsing.
 */
export function verifyBiometricWebhookSignature(
  secret: string,
  headers: HeaderSource,
  body: string,
  nowSeconds: number = Math.floor(Date.now() / 1000),
  toleranceSeconds = 300,
): boolean {
  const eventId = header(headers, WEBHOOK_ID_HEADER);
  const timestamp = header(headers, WEBHOOK_TIMESTAMP_HEADER);
  const signature = header(headers, WEBHOOK_SIGNATURE_HEADER);
  if (!secret || !eventId || !timestamp || !signature) return false;
  if (!/^\d{1,12}$/.test(timestamp)) return false;
  if (Math.abs(nowSeconds - Number(timestamp)) > toleranceSeconds) return false;
  const expected = Buffer.from(`${WEBHOOK_SIGNATURE_VERSION}=${hmacHex(secret, `${timestamp}.${eventId}.${body}`)}`, 'utf8');
  // A header may carry several space-separated signatures (secret rotation); any one matching is enough.
  let matched = false;
  for (const candidate of signature.split(' ')) {
    const given = Buffer.from(candidate.trim(), 'utf8');
    if (given.length === expected.length && timingSafeEqual(given, expected)) matched = true;
  }
  return matched;
}

// ---------------------------------------------------------------------------------------------------------------
// Target URL validation
// ---------------------------------------------------------------------------------------------------------------

export type WebhookUrlOptions = {
  /** Unit tests only: allows http: and loopback or private addresses, and skips DNS. */
  allowLocalhostForTests?: boolean;
  /** Replaces DNS resolution (tests). */
  lookup?: (hostname: string) => Promise<string[]>;
};

export type WebhookUrlValidation =
  | { ok: true; url: URL; addresses: string[] }
  | { ok: false; reason: string };

/** Parses the URL and checks its shape only (no DNS). */
export function parseWebhookUrl(raw: unknown, options: Pick<WebhookUrlOptions, 'allowLocalhostForTests'> = {}):
  { ok: true; url: URL } | { ok: false; reason: string } {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_URL_LENGTH) return { ok: false, reason: 'invalid_url' };
  if (/[\u0000- \u007f]/.test(raw)) return { ok: false, reason: 'invalid_url' };
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: 'invalid_url' };
  }
  const httpAllowed = options.allowLocalhostForTests === true && url.protocol === 'http:';
  if (url.protocol !== 'https:' && !httpAllowed) return { ok: false, reason: 'https_required' };
  if (url.username || url.password) return { ok: false, reason: 'credentials_not_allowed' };
  if (raw.includes('#')) return { ok: false, reason: 'fragment_not_allowed' };
  if (!url.hostname) return { ok: false, reason: 'invalid_url' };
  if (options.allowLocalhostForTests) return { ok: true, url };
  const host = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname;
  if (isLiterallyPrivateHostname(url.hostname)) return { ok: false, reason: 'private_address' };
  if (isIP(host) && isPrivateOrReservedAddress(host)) return { ok: false, reason: 'private_address' };
  return { ok: true, url };
}

const LOOKUP_TIMEOUT_MS = 5_000;

/** A resolver that never answers must not hold the request open: after 5 seconds the lookup fails. */
async function defaultLookup(hostname: string): Promise<string[]> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error('dns_lookup_timeout')), LOOKUP_TIMEOUT_MS);
  });
  try {
    const answers = await Promise.race([dns.lookup(hostname, { all: true, verbatim: true }), timeout]);
    return answers.map((answer) => answer.address);
  } finally {
    clearTimeout(timer);
  }
}

/** Shape checks, then (outside tests) resolves the host and refuses it unless every address is public. */
export async function validateWebhookUrl(raw: unknown, options: WebhookUrlOptions = {}): Promise<WebhookUrlValidation> {
  const parsed = parseWebhookUrl(raw, options);
  if (!parsed.ok) return parsed;
  const { url } = parsed;
  const host = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname;
  if (options.allowLocalhostForTests) return { ok: true, url, addresses: isIP(host) ? [host] : [] };
  if (isIP(host)) return { ok: true, url, addresses: [host] };
  let addresses: string[];
  try {
    addresses = await (options.lookup ?? defaultLookup)(host);
  } catch {
    return { ok: false, reason: 'dns_failed' };
  }
  if (addresses.length === 0) return { ok: false, reason: 'dns_failed' };
  if (addresses.some((address) => isPrivateOrReservedAddress(address))) return { ok: false, reason: 'private_address' };
  return { ok: true, url, addresses };
}

// ---------------------------------------------------------------------------------------------------------------
// Delivery
// ---------------------------------------------------------------------------------------------------------------

export type BiometricWebhookTarget = { url: string; secret: string };

export type BiometricWebhookDeliveryOptions = WebhookUrlOptions & {
  /** Replaces the pinned HTTPS sender (tests, or a caller that does its own egress). */
  fetchImpl?: (input: string, init: RequestInit) => Promise<Response>;
  sleepImpl?: (ms: number) => Promise<void>;
  maxAttempts?: number;
  baseDelayMs?: number;
  timeoutMs?: number;
  /** Unix seconds for each attempt's timestamp (tests). */
  nowSeconds?: () => number;
};

export type BiometricWebhookDeliveryReport = {
  eventId: string;
  attempted: boolean;
  delivered: boolean;
  statusCode: number | null;
  attempts: number;
  error?: string;
};

/** Network errors, 408, 429 and 5xx are retried; any other answer is final. */
export function isRetryableWebhookStatus(status: number): boolean {
  return status === 408 || status === 429 || status >= 500;
}

const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/**
 * Delivers one event to one target with bounded retries and exponential backoff (base, 2x base, 4x base...).
 * Never throws: the report says what happened. The event id and body stay the same across attempts; each attempt
 * carries a fresh timestamp and signature.
 */
export async function deliverBiometricWebhook(
  target: BiometricWebhookTarget,
  event: BiometricWebhookEvent,
  options: BiometricWebhookDeliveryOptions = {},
): Promise<BiometricWebhookDeliveryReport> {
  const report: BiometricWebhookDeliveryReport = {
    eventId: event.eventId, attempted: false, delivered: false, statusCode: null, attempts: 0,
  };
  const validation = await validateWebhookUrl(target.url, options);
  if (!validation.ok) return { ...report, error: validation.reason };

  const maxAttempts = Math.max(1, Math.min(10, Math.floor(options.maxAttempts ?? 3)));
  const baseDelayMs = Math.max(0, options.baseDelayMs ?? DEFAULT_BASE_DELAY_MS);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const sleep = options.sleepImpl ?? defaultSleep;
  const now = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  const body = JSON.stringify(event);
  const { url, addresses: [pinnedAddress] } = validation;

  async function attempt(): Promise<{ status: number } | { error: string }> {
    const headers = {
      'Content-Type': 'application/json',
      'User-Agent': 'OpenKey-Webhooks/1',
      ...signBiometricWebhook(target.secret, event.eventId, body, String(now())),
    };
    if (options.fetchImpl || options.allowLocalhostForTests) {
      const send = options.fetchImpl ?? ((input: string, init: RequestInit) => fetch(input, init));
      try {
        const response = await send(url.href, {
          method: 'POST', headers, body, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs),
        });
        await response.body?.cancel().catch(() => undefined);
        return { status: response.status };
      } catch (error) {
        return { error: error instanceof Error && error.name === 'TimeoutError' ? 'timeout' : 'network_error' };
      }
    }
    if (!pinnedAddress) return { error: 'dns_failed' };
    const result = await pinnedHttpsPost(url, pinnedAddress, body, headers, timeoutMs);
    return result.ok ? { status: result.status } : { error: 'network_error' };
  }

  for (let n = 1; n <= maxAttempts; n++) {
    report.attempted = true;
    report.attempts = n;
    const outcome = await attempt();
    if ('status' in outcome) {
      report.statusCode = outcome.status;
      if (outcome.status >= 200 && outcome.status < 300) {
        report.delivered = true;
        delete report.error;
        return report;
      }
      report.error = `http_${outcome.status}`;
      if (!isRetryableWebhookStatus(outcome.status)) return report;
    } else {
      report.statusCode = null;
      report.error = outcome.error;
    }
    if (n < maxAttempts) await sleep(baseDelayMs * 2 ** (n - 1));
  }
  return report;
}
