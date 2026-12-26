import { randomUUID } from 'node:crypto';
import { AsyncLocalStorage } from 'node:async_hooks';
import type { Context, ErrorHandler, MiddlewareHandler } from 'hono';
import { TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS } from './services/tinycloud-hosts';

export type ApiEnv = { Variables: { requestId: string } };
type LogLevel = 'debug' | 'info' | 'warn' | 'error';
type ErrorFields = { error_name?: string; error_code?: string };
type RequestContext = { requestId: string };

const requestContext = new AsyncLocalStorage<RequestContext>();
const REQUEST_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function configuredOriginMatches(origin: string, host: string | undefined): boolean {
  if (!host) return false;
  try { return new URL(host).origin === origin; }
  catch { return false; }
}

// The pinned node SDK captures global fetch and has no transport hook for
// sign-in/hosting. Install before dependencies, like the console boundary below.
// Resolve context per call: cached SDK clients must not retain a prior request ID.
const originalFetch = globalThis.fetch;
globalThis.fetch = Object.assign(function fetchWithRequestId(input: Parameters<typeof fetch>[0], init?: RequestInit) {
  const requestId = requestContext.getStore()?.requestId;
  if (!requestId || !REQUEST_ID.test(requestId)) return originalFetch(input, init);
  let origin: string;
  try {
    origin = new URL(input instanceof Request ? input.url : input).origin;
  } catch {
    return originalFetch(input, init);
  }
  if (!TRUSTED_TINYCLOUD_BOOTSTRAP_HOSTS.has(origin) &&
      !configuredOriginMatches(origin, process.env.TINYCLOUD_URL) &&
      !configuredOriginMatches(origin, process.env.TINYCLOUD_BOOTSTRAP_HOST)) {
    return originalFetch(input, init);
  }
  const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
  headers.set('X-Request-Id', requestId);
  // Native auto-follow carries custom headers across origins. Fail closed
  // rather than replay signed requests; explicit manual/error modes still work.
  const redirect = init?.redirect ?? (input instanceof Request ? input.redirect : 'follow');
  return originalFetch(input, { ...init, headers, redirect: redirect === 'follow' ? 'error' : redirect });
}, originalFetch);

const EVENTS = {
  better_auth: true, otp_delivery_unconfigured: true, otp_delivery_failed: true, auth_key_generated: true,
  auth_key_generation_failed: true,
  auth_email_signup_confirmation_required: true, auth_email_signup_confirmed: true, auth_email_signup_refused: true,
  auth_social_continuation_cleanup_failed: true, auth_social_token_revoke_failed: true, auth_social_signup_confirmed: true,
  auth_social_notice_failed: true, auth_social_email_review_required: true, auth_apple_revoke_failed: true,
  apple_notification_processed: true, apple_notification_rejected: true, apple_notification_failed: true,
  locked_subject_guard_failed: true, auth_passkey_enrolment_failed: true,
  auth_social_email_review_refused: true, auth_social_email_review_confirmed: true,
  analytics_token_exchange_failed: true, analytics_unique_user_failed: true, analytics_token_tracking_failed: true,
  analytics_authorization_failed: true, analytics_authorization_tracking_failed: true, oauth_client_scopes_updated: true,
  oauth_client_scopes_update_failed: true, api_starting: true, request: true, api_error: true,
  delegate_session_activation_warning: true, delegate_session_activation_failed: true, delegate_session_revoke_failed: true,
  delegate_authorization_context_issue_failed: true, owner_revocation_sign_failed: true, delegate_space_setup_notice_failed: true, delegate_session_jwk: true,
  delegate_origin_bind_failed: true, delegate_own_page_authority_unconfirmed: true, tinycloud_bootstrap_failed: true, primary_key_changed: true, key_quote_failed: true,
  approval_code_allocation_failed: true, approval_code_cleanup_failed: true, approval_renewal_failed: true, signin_renewal_failed: true,
  signin_renewal_lease_signed: true,
  native_consent_peer_lookup_failed: true, native_consent_key_unseal_failed: true,
  native_consent_activation_after_host_setup_failed: true, native_consent_host_delegation_rejected: true,
  native_consent_activation_did_not_host_space: true, native_consent_host_activation_failed: true, native_consent_stale_session_revoke_failed: true,
  native_stepup_renew_failed: true, native_stepup_revoke_pending_refused: true,
  native_stepup_revoke_pending: true, native_stepup_revoke_pending_failed: true, native_stepup_revoke_pending_sweep_failed: true,
  oauth_client_create_failed: true, oauth_client_delete_failed: true, oauth_client_update_failed: true,
  oauth_client_secret_rotated: true,
  session_cap_unapplied: true,
  reviewer_sign_in: true, reviewer_admin: true, reviewer_boot_failed: true, reviewer_cleanup: true,
  resource_introspect_failed: true, resource_introspect_rate_limited: true, mcp_userinfo_guard_failed: true,
  mcp_connection_record_failed: true, mcp_connection_revoke_failed: true,
  revoked_token_record_failed: true, revoked_token_sweep_failed: true,
  tinycloud_bootstrap_background_failed: true, tinycloud_bootstrap_background_completed: true,
  tinycloud_bootstrap_sweep_tick: true, tinycloud_bootstrap_sweep_healed: true,
  tinycloud_bootstrap_sweep_still_failed: true, tinycloud_bootstrap_sweep_exhausted: true,
  tinycloud_bootstrap_sweep_reaped: true,
  tinycloud_bootstrap_sweep_failed: true,
  renewal_lease_sweep_stopped: true, renewal_lease_sweep_wallet_required: true,
  renewal_lease_sweep_not_stopped: true, renewal_lease_sweep_failed: true,
  biometric_retention_sweep_purged: true, biometric_retention_sweep_review_notices: true,
  biometric_retention_sweep_purge_failed: true, biometric_retention_sweep_failed: true,
  sweep_lease_lost: true, sweep_lease_release_failed: true,
  biometrics_space_registry_updated: true, biometrics_space_registry_failed: true,
  biometrics_storage_hosts_unavailable: true, biometrics_enrollment_cleanup_failed: true,
  tinycloud_bootstrap_space_registry_completed: true, tinycloud_bootstrap_skipped_own_node: true,
  tinycloud_bootstrap_skipped_registry_placement: true,
  tinycloud_bootstrap_registry_published: true, tinycloud_bootstrap_registry_publish_failed: true,
  tinycloud_default_account_failed: true,
  native_par_valid_request_volume_threshold_reached: true,
  native_par_request_cleanup_failed: true, native_session_proof_cleanup_failed: true,
  scoreboard_protocol_users_call: true, app_sign_in_record_failed: true, permission_entry_unknown_field: true,
  third_party_console: true, uncaught_exception: true, unhandled_rejection: true, config_invalid: true,
  account_origin_refused: true,
  legacy_reseal_done: true, legacy_reseal_failed: true, legacy_reseal_progress: true, legacy_reseal_quarantined: true,
  sign_origin_refused: true,
  approval_passkey_verified: true, approval_passkey_refused: true, approval_passkey_flow_covered: true, approval_passkey_flow_record_failed: true,
  // Approval step-up and session skips. Outcome and method only: never codes, links, secrets, emails or callers.
  approval_step_up_started: true, approval_step_up_verified: true, approval_step_up_declined: true,
  approval_step_up_consumed: true, approval_step_up_refused: true,
  approval_session_trust_created: true, approval_session_trust_used: true, approval_session_trust_ended: true,
  approval_session_trust_stopped: true,
  // TC-1441 key export. Outcome and reason code only: never keys, tokens, codes, emails or IPs.
  key_export_requested: true, key_export_2fa_failed: true, key_export_claimed: true, key_export_cancelled: true,
  key_export_panic_locked: true, key_export_expired: true, key_export_receipt_tampered: true,
  key_export_alert_failed: true, key_export_sweep_tick: true, key_export_sweep_failed: true, key_export_unlocked: true,
  key_export_webhook_rejected: true, key_export_bounce_cancelled: true, key_export_claim_failed: true,
  totp_enrolled: true, totp_removed: true,
  org_key_invite_mail_failed: true, org_key_sign_notification_failed: true,
  // presentCredential. Outcome only: never emails, codes, credentials or signatures.
  present_credential_read_failed: true, present_credential_save_failed: true, present_credential_acquire_failed: true,
  present_credential_signed_held: true, present_credential_signed_owner: true, present_credential_failed: true,
  unlisted_event: true,
} as const satisfies Record<string, true>;
type EventName = keyof typeof EVENTS;
const CONFIG_KEYS: Record<string, true> = { BETTER_AUTH_URL: true, TERMS_RELEASE: true };
const ERROR_CODES: Record<string, true> = {
  P2002: true, P2025: true, P2010: true, P2034: true, tinycloud_bootstrap_failed: true,
  tinycloud_bootstrap_crashed: true, tinycloud_bootstrap_in_progress: true,
  tinycloud_bootstrap_node_timeout: true, tinycloud_bootstrap_space_not_hosted: true,
  tinycloud_bootstrap_node_redirect: true, tinycloud_bootstrap_node_response_too_large: true,
  tinycloud_bootstrap_deadline: true, tinycloud_bootstrap_lease_expired: true, tinycloud_bootstrap_reclaim_failed: true,
  tinycloud_bootstrap_expired_request: true,
  tinycloud_bootstrap_registry_unavailable: true, tinycloud_bootstrap_registry_node_unavailable: true,
  tinycloud_bootstrap_registry_conflict: true, tinycloud_bootstrap_registry_rejected: true,
  tinycloud_bootstrap_registry_unseal_failed: true, tinycloud_bootstrap_registry_publish_failed: true,
  tinycloud_default_account_failed: true,
  BETTER_AUTH_URL: true, signup_token_invalid: true,
  signup_account_exists: true, quote_report_data_mismatch: true, quote_key_custody_mismatch: true,
  quote_format_invalid: true, TERMS_RELEASE: true,
  passkey_approval_required: true, passkey_approval_invalid: true, passkey_not_step_up_capable: true,
  approval_step_up_invalid: true, approval_update_required: true, email_code: true, cross_device_passkey: true,
  browser_changed: true, credentials_changed: true, expired: true,
  config_invalid: true, epoch_mismatch: true, response_invalid: true, signature_invalid: true, kms_refused: true,
  canary_failed: true, reseal_config: true, reseal_canary_missing: true, reseal_canary_mismatch: true,
  reseal_canary_not_pending: true, reseal_row_unreadable: true, reseal_row_mismatch: true,
  reseal_old_unseal_failed: true, reseal_swap_failed: true, reseal_verify_failed: true, reseal_quarantine_limit: true,
  key_export_timelock_not_elapsed: true, key_export_not_claimable: true, key_export_2fa_required: true,
  key_export_2fa_invalid: true, key_custody_mismatch: true, timelock_integrity_failed: true,
  notification_delivery_failed: true, alert_email_bounced: true, signature_mismatch: true, totp_invalid: true,
  totp_locked: true, own_node_unreachable: true,
};
const LEVELS: Record<string, true> = { debug: true, info: true, warn: true, error: true };
const METHODS: Record<string, true> = {
  GET: true, POST: true, PUT: true, PATCH: true, DELETE: true, HEAD: true, OPTIONS: true, CONNECT: true, TRACE: true,
};
function safeErrorFields(error: unknown): ErrorFields {
  if (typeof error !== 'object' || error === null) return {};
  try {
    const fields: ErrorFields = {};
    if (error instanceof TypeError) fields.error_name = 'TypeError';
    else if (error instanceof RangeError) fields.error_name = 'RangeError';
    else if (error instanceof ReferenceError) fields.error_name = 'ReferenceError';
    else if (error instanceof SyntaxError) fields.error_name = 'SyntaxError';
    else if (error instanceof URIError) fields.error_name = 'URIError';
    else if (error instanceof EvalError) fields.error_name = 'EvalError';
    else if (error instanceof Error) fields.error_name = 'Error';
    const descriptor = Object.getOwnPropertyDescriptor(error, 'code');
    const code = descriptor && 'value' in descriptor ? descriptor.value : undefined;
    if (typeof code === 'string' && Object.hasOwn(ERROR_CODES, code)) fields.error_code = code;
    return fields;
  } catch {
    return {};
  }
}

function emit(level: LogLevel, event: EventName, fields: Record<string, string | number | boolean | undefined> = {}): void {
  if (typeof level !== 'string' || !Object.hasOwn(LEVELS, level)) return;
  const safeEvent: EventName = typeof event === 'string' && Object.hasOwn(EVENTS, event) ? event : 'unlisted_event';
  const line: Record<string, string | number | boolean> = {
    ts: new Date().toISOString(),
    level,
    event: safeEvent,
    request_id: requestContext.getStore()?.requestId ?? 'startup',
  };
  for (const [key, value] of Object.entries(fields)) {
    if (value !== undefined) line[key] = value;
  }
  process.stdout.write(`${JSON.stringify(line)}\n`);
}

/** Is `code` one of the reviewed, payload-free error codes the log may carry? */
export function isListedErrorCode(code: unknown): code is string {
  return typeof code === 'string' && Object.hasOwn(ERROR_CODES, code);
}

export function log(level: LogLevel, event: EventName, errorCode?: string): void {
  const safeCode = typeof errorCode === 'string' && Object.hasOwn(ERROR_CODES, errorCode) ? errorCode : undefined;
  emit(level, event, { error_code: safeCode });
}

export function logManifestOriginBindFailed(reason: string): void {
  // A placeholder error may carry a manifest-supplied field name.
  const detail = reason.startsWith('{owner} placeholder is not allowed in ')
    ? '{owner} placeholder is not allowed in this field'
    : reason;
  emit('warn', 'delegate_origin_bind_failed', { reason: detail });
}

/** TC-3554: the one-time re-seal at boot. Counts only; never ids, addresses, paths or keys. */
export function logLegacyReseal(counts: { total: number; migrated: number; alreadyCurrent: number; quarantined: number }): void {
  emit('info', 'legacy_reseal_done', counts);
}

/** One line per row left untouched: table, opaque database id, reason. Bounded by the quarantine limit. */
export function logLegacyResealQuarantined(row: { source: string; id: string; reason: string }): void {
  const { source, id, reason } = row;
  const ok = (source === 'ethereum_key' || source === 'nostr_key' || source === 'reviewer_cleanup')
    && /^[A-Za-z0-9_-]{1,64}$/.test(id) && (reason === 'unreadable' || reason === 'unopenable' || reason === 'mismatch');
  if (ok) emit('warn', 'legacy_reseal_quarantined', { source, row_id: id, reason });
}

/** Rows migrated so far (counts only), logged every batch so a long first boot is visible. */
export function logLegacyResealProgress(progress: { done: number; pending: number; total: number }): void {
  emit('info', 'legacy_reseal_progress', progress);
}

/** The failed row's table and database id (an opaque cuid), so an operator can find it. Never keys or paths. */
export function logLegacyResealFailed(error: unknown): void {
  const fields: Record<string, string | undefined> = {};
  if (typeof error === 'object' && error !== null) {
    const { code, source, rowId } = error as { code?: unknown; source?: unknown; rowId?: unknown };
    if (typeof code === 'string' && Object.hasOwn(ERROR_CODES, code)) fields.error_code = code;
    if (source === 'ethereum_key' || source === 'nostr_key' || source === 'reviewer_cleanup') fields.source = source;
    if (typeof rowId === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(rowId)) fields.row_id = rowId;
  }
  emit('error', 'legacy_reseal_failed', fields);
}

/** Reviewer operations are read by the API operations team. Fields are fixed: never ids, addresses or codes. */
export function logReviewer(
  event: 'reviewer_sign_in' | 'reviewer_admin',
  result: 'failed' | 'success' | 'installed' | 'unset' | 'boot_hold' | 'boot_restored' | 'reset' | 'audience_pinned' | 'ready'
    | 'deleted' | 'delete_failed' | 'delete_intent_failed',
  store: string,
): void {
  const knownStore = ['openai', 'google', 'apple', 'all'].includes(store) ? store : 'unknown';
  emit('info', event, { store: knownStore, result });
}

/**
 * TC-4648: the `:biometrics` space registry record after a template write (`register`) or purge (`mark_deleted`).
 * Fixed fields only (operation, result, error class): never ids, addresses, keys or node responses.
 */
export function logBiometricsSpaceRegistry(
  operation: 'register' | 'mark_deleted',
  outcome: { result: 'created' | 'preserved' | 'reactivated' | 'deleted' | 'already_deleted' | 'absent' | 'malformed' } | { error: unknown },
): void {
  if ('error' in outcome) {
    emit('warn', 'biometrics_space_registry_failed', { operation, ...safeErrorFields(outcome.error) });
    return;
  }
  emit('info', 'biometrics_space_registry_updated', { operation, result: outcome.result });
}

/** The owner's own node could not be looked up for storage choices; TinyCloud's node is offered alone. Never hosts. */
export function logBiometricsStorageHostsUnavailable(error: unknown): void {
  emit('warn', 'biometrics_storage_hosts_unavailable', { ...safeErrorFields(error) });
}

/**
 * An enrollment's template, written while a purge or withdrawal was recorded, could not be erased from its node.
 * Error class only: never ids, addresses, hosts or node responses.
 */
export function logBiometricsEnrollmentCleanupFailed(error: unknown): void {
  emit('error', 'biometrics_enrollment_cleanup_failed', { ...safeErrorFields(error) });
}

/** Event with numeric fields only (status, count): never ids, addresses or tokens. */
export function logMetric(
  level: 'info' | 'warn' | 'error',
  event: EventName,
  fields: { status?: number; count?: number; error_code?: 'own_node_unreachable' },
): void {
  emit(level, event, { status: fields.status, count: fields.count, error_code: fields.error_code });
}

/** One line on a refused managed-key signing request: route template and why, never the origin value. */
export function logSignOriginRefused(route: string | undefined, reason: 'missing' | 'foreign'): void {
  emit('warn', 'sign_origin_refused', { route: routeTemplate(route), reason });
}
const PROCESS_STARTED_AT = new Date(performance.timeOrigin).toISOString();
const ORIGIN_REFUSAL_KEY_CAP = 200;
const originRefusalCounts = new Map<string, { route: string; reason: 'foreign' | 'missing' | 'other'; count: number }>();
const OTHER_ORIGIN_REFUSALS_KEY = '\0other';

/** One line per account-origin refusal; logs only a route template and refusal reason. */
export function recordAccountOriginRefused(route: string | undefined, reason: 'foreign' | 'missing'): void {
  const routeTemplateValue = routeTemplate(route);
  emit('warn', 'account_origin_refused', { route: routeTemplateValue, reason });

  const key = `${routeTemplateValue}\0${reason}`;
  const existing = originRefusalCounts.get(key);
  if (existing) {
    existing.count += 1;
    return;
  }
  if (originRefusalCounts.size < ORIGIN_REFUSAL_KEY_CAP - 1) {
    originRefusalCounts.set(key, { route: routeTemplateValue, reason, count: 1 });
    return;
  }
  const overflow = originRefusalCounts.get(OTHER_ORIGIN_REFUSALS_KEY);
  if (overflow) overflow.count += 1;
  else originRefusalCounts.set(OTHER_ORIGIN_REFUSALS_KEY, { route: 'other', reason: 'other', count: 1 });
}

/** Process-local counts; counters reset when the API process restarts. */
export function getAccountOriginRefusals(): {
  since: string;
  counts: Array<{ route: string; reason: 'foreign' | 'missing' | 'other'; count: number }>;
} {
  return { since: PROCESS_STARTED_AT, counts: [...originRefusalCounts.values()].map((entry) => ({ ...entry })) };
}


export type SessionJwkRoute =
  | '/api/delegate'
  | '/api/delegate/prepare'
  | '/api/delegate/complete'
  | '/api/delegate/authorize-sign-prepare';

/**
 * One line per delegate request that carries a session JWK: the route and
 * whether the JWK had a private member. Read to decide when private members
 * can be refused. Never the key, user, IP or any other request field.
 */
export function logSessionJwk(route: SessionJwkRoute, privateMembers: boolean): void {
  emit('info', 'delegate_session_jwk', { route, private_members: privateMembers === true });
}

/** Release operators count these events to track adoption of public session keys. */
export function countPrivateSessionJwk(route: SessionJwkRoute): void {
  process.stdout.write(`${JSON.stringify({
    ts: new Date().toISOString(),
    level: 'info',
    event: 'delegate_private_session_jwk',
    route,
    count: 1,
  })}\n`);
}

const PERMISSION_FIELD_NAME = /^[A-Za-z0-9_.-]{1,64}$/;
/** Distinct valid field names logged per request; further names are counted into one `other` line. */
const PERMISSION_FIELD_NAME_CAP = 8;

/**
 * Logs the dropped `permissions[]` entry fields of one request, given each distinct field name with
 * how many entries carried it. Field names only, never values. Per request: up to 8 valid names
 * (first seen first), one `[invalid]` line for all non-conforming names (`count` = entries carrying
 * them), and one `other` line whose `count` is the number of distinct valid names beyond the cap.
 */
export function logPermissionEntryUnknownFields(counts: ReadonlyMap<string, number>): void {
  let logged = 0;
  let overflow = 0;
  let invalid = 0;
  for (const [field, count] of counts) {
    if (!PERMISSION_FIELD_NAME.test(field)) {
      invalid += count;
    } else if (logged < PERMISSION_FIELD_NAME_CAP) {
      logged += 1;
      emit('info', 'permission_entry_unknown_field', { field, count });
    } else {
      overflow += 1;
    }
  }
  if (invalid > 0) emit('info', 'permission_entry_unknown_field', { field: '[invalid]', count: invalid });
  if (overflow > 0) emit('info', 'permission_entry_unknown_field', { field: 'other', count: overflow });
}

export type RequestedSpaceHosted = 'yes' | 'no' | 'timeout';

/**
 * Outcome of a TinyCloud bootstrap run that finished after (or apart from) the response: which
 * attempt it was, how long that attempt took, and whether the approval's requested space was
 * hosted before the response. Numbers, a closed string set and allow-listed codes only.
 */
export function logTinyCloudBootstrapBackground(
  event: 'tinycloud_bootstrap_background_failed' | 'tinycloud_bootstrap_background_completed',
  fields: { errorCode?: string; durationMs: number; attempt: number; requestedSpaceHosted?: RequestedSpaceHosted },
): void {
  emit(event === 'tinycloud_bootstrap_background_failed' ? 'error' : 'info', event, {
    error_code: typeof fields.errorCode === 'string' && Object.hasOwn(ERROR_CODES, fields.errorCode) ? fields.errorCode : undefined,
    duration_ms: Number.isFinite(fields.durationMs) ? Math.max(0, Math.round(fields.durationMs)) : undefined,
    attempt: fields.attempt,
    requested_space_hosted: fields.requestedSpaceHosted,
  });
}

export type TinyCloudBootstrapSweepEvent =
  | 'tinycloud_bootstrap_sweep_tick'
  | 'tinycloud_bootstrap_sweep_healed'
  | 'tinycloud_bootstrap_sweep_still_failed'
  | 'tinycloud_bootstrap_sweep_exhausted'
  | 'tinycloud_bootstrap_sweep_reaped';

/**
 * Background sweep outcome: counts, attempt numbers, durations and allow-listed codes only. Never a
 * row id, user, key, address, host, failure message or sealed material.
 */
export function logTinyCloudBootstrapSweep(
  event: TinyCloudBootstrapSweepEvent,
  fields: {
    errorCode?: string;
    durationMs?: number;
    sweepAttempt?: number;
    candidates?: number;
    claimed?: number;
    healed?: number;
    stillFailed?: number;
    skipped?: number;
    reaped?: number;
  },
): void {
  const level: LogLevel =
    event === 'tinycloud_bootstrap_sweep_exhausted' ? 'error'
    : event === 'tinycloud_bootstrap_sweep_still_failed' ? 'warn'
    : 'info';
  emit(level, event, {
    error_code: typeof fields.errorCode === 'string' && Object.hasOwn(ERROR_CODES, fields.errorCode) ? fields.errorCode : undefined,
    duration_ms: fields.durationMs !== undefined && Number.isFinite(fields.durationMs) ? Math.max(0, Math.round(fields.durationMs)) : undefined,
    sweep_attempt: fields.sweepAttempt,
    candidates: fields.candidates,
    claimed: fields.claimed,
    healed: fields.healed,
    still_failed: fields.stillFailed,
    skipped: fields.skipped,
    reaped: fields.reaped,
  });
}

/**
 * A renewal lease signed at an app sign-in, which OpenKey keeps no other record of: its CID, whether OpenKey's managed
 * key or the owner's wallet signed it, and its lifetime. Never the owner, the grant or the lease itself.
 */
export function logSignInLeaseSigned(leaseCid: string, signer: 'managed' | 'wallet', leaseLifetimeSeconds: number): void {
  emit('info', 'signin_renewal_lease_signed', { lease_cid: leaseCid, signer, lease_lifetime_seconds: leaseLifetimeSeconds });
}

/** Approval delivery failures expose request identifiers and error class, never code or error details. */
export function logApprovalCodeAllocationFailure(approvalRequestId: string, error: unknown): void {
  emit('warn', 'approval_code_allocation_failed', {
    approval_request_id: approvalRequestId,
    error_name: safeErrorFields(error).error_name ?? 'Unknown',
  });
}

export function logApprovalCodeCleanupFailure(approvalRequestId: string, error: unknown): void {
  emit('warn', 'approval_code_cleanup_failed', {
    approval_request_id: approvalRequestId,
    error_name: safeErrorFields(error).error_name ?? 'Unknown',
  });
}

const PROVIDER_ERROR_NAMES: Record<string, true> = {
  invalid_idempotency_key: true, validation_error: true, missing_api_key: true, restricted_api_key: true,
  invalid_api_key: true, not_found: true, method_not_allowed: true, invalid_idempotent_request: true,
  concurrent_idempotent_requests: true, invalid_attachment: true, invalid_from_address: true, invalid_access: true,
  invalid_parameter: true, invalid_region: true, missing_required_field: true, monthly_quota_exceeded: true,
  daily_quota_exceeded: true, rate_limit_exceeded: true, security_error: true, application_error: true,
  internal_server_error: true,
};

/** Email provider failure: its error name (closed set, else `other`) and HTTP status only. */
export function logOtpDeliveryFailed(error: unknown): void {
  const { name, statusCode } = (typeof error === 'object' && error !== null ? error : {}) as Record<string, unknown>;
  emit('error', 'otp_delivery_failed', {
    error_name: typeof name === 'string' && Object.hasOwn(PROVIDER_ERROR_NAMES, name) ? name : 'other',
    status: typeof statusCode === 'number' && Number.isInteger(statusCode) && statusCode >= 100 && statusCode <= 599
      ? statusCode
      : undefined,
  });
}

export function logError(level: 'warn' | 'error', event: EventName, error: unknown): void {
  emit(level, event, safeErrorFields(error));
}

export function betterAuthLog(level: LogLevel, _message: string, ...args: unknown[]): void {
  const error = args.find((arg) => arg instanceof Error);
  if (error && (level === 'error' || level === 'warn')) logError(level, 'better_auth', error);
  else log(level, 'better_auth');
}

export function withScheduledLogContext<T>(operation: () => T): T {
  return requestContext.run({ requestId: 'scheduled' }, operation);
}

function thirdPartyConsole(level: LogLevel, args: unknown[]): void {
  const error = args.find((arg) => arg instanceof Error);
  emit(level, 'third_party_console', safeErrorFields(error));
}

const NO_OUTPUT_CONSOLE_METHODS = new Set(['constructor', 'Console']);
const consoleMethods = new Set<string>();
let consolePrototype: object | null = console;
while (consolePrototype && consolePrototype !== Object.prototype) {
  for (const method of Object.getOwnPropertyNames(consolePrototype)) {
    if (NO_OUTPUT_CONSOLE_METHODS.has(method) || consoleMethods.has(method)) continue;
    const descriptor = Object.getOwnPropertyDescriptor(consolePrototype, method);
    if (typeof descriptor?.value === 'function') consoleMethods.add(method);
  }
  consolePrototype = Object.getPrototypeOf(consolePrototype) as object | null;
}
for (const method of consoleMethods) {
  const level: LogLevel = method === 'error' ? 'error' : method === 'warn' ? 'warn' :
    method === 'debug' || method === 'trace' ? 'debug' : 'info';
  (console as unknown as Record<string, (...args: unknown[]) => void>)[method] = (...args) => thirdPartyConsole(level, args);
}

export function logConfigInvalid(configKey: string): void {
  if (!Object.hasOwn(CONFIG_KEYS, configKey)) return;
  emit('error', 'config_invalid', { error_code: configKey });
}

function handleUncaughtException(error: Error): void {
  logError('error', 'uncaught_exception', error);
  process.exit(1);
}

function handleUnhandledRejection(reason: unknown): void {
  logError('error', 'unhandled_rejection', reason);
  process.exit(1);
}

export function installFatalHandlers(): void {
  process.on('uncaughtException', handleUncaughtException);
  process.on('unhandledRejection', handleUnhandledRejection);
}

function routeTemplate(route: string | undefined): string {
  return !route || route === '*' || route === '/*' ? '<unmatched>' : route;
}

function matchedRouteTemplate(c: Context<ApiEnv>): string {
  const matched = c.req.matchedRoutes ?? [];
  let fallback: string | undefined;
  for (let i = matched.length - 1; i >= 0; i -= 1) {
    const entry = matched[i];
    if (!entry || entry.method === 'ALL') continue;
    const candidate = routeTemplate(entry.path);
    if (candidate === '<unmatched>') continue;
    if (!candidate.endsWith('/*')) return candidate;
    fallback ??= candidate;
  }
  return fallback ?? '<unmatched>';
}

export const requestLogger: MiddlewareHandler<ApiEnv> = async (c, next) => {
  const incoming = c.req.header('X-Request-Id');
  const validIncoming = incoming !== undefined && REQUEST_ID.test(incoming);
  const requestId = validIncoming ? incoming.toLowerCase() : randomUUID();
  const startedAt = performance.now();
  c.set('requestId', requestId);
  c.header('X-Request-Id', requestId);
  await requestContext.run({ requestId }, async () => {
    await next();
    emit('info', 'request', {
      request_id_replaced: incoming !== undefined && !validIncoming,
      method: Object.hasOwn(METHODS, c.req.method) ? c.req.method : '<other>',
      route: matchedRouteTemplate(c),
      status: Number.isInteger(c.res.status) && c.res.status >= 100 && c.res.status <= 599 ? c.res.status : 500,
      ms: Math.max(0, Math.min(86_400_000, Math.round(performance.now() - startedAt))),
    });
  });
};

export const apiErrorHandler: ErrorHandler<ApiEnv> = (error, c) => {
  emit('error', 'api_error', {
    ...safeErrorFields(error),
    route: matchedRouteTemplate(c),
  });
  return c.json({ error: 'Internal server error' }, 500);
};

/** Operations owns retries of retired synthetic spaces; never log SDK errors. */
export function logReviewerCleanup(result: 'initial_wipe' | 'complete' | 'retry' | 'bound_exceeded' | 'parked', spaceId: string): void {
  emit(result === 'parked' ? 'warn' : result === 'retry' || result === 'bound_exceeded' ? 'error' : 'info', 'reviewer_cleanup', { result, space_id: spaceId, cleanup_dependency: 'TC-2817' });
}
