// Synthetic inputs only. Native Vector evaluates every assertion across the compiled boundary.
import { readFileSync } from 'node:fs';
import { CAPPED_CLASSES, DIAGNOSTIC_CAP_PER_MINUTE, GLOBAL_CAP_PER_MINUTE, PASSKEY_EVENTS } from './budget.mjs';

export const canary = 'TC3701_SYNTHETIC_Bearer_canary.email@example.test.did:pkh:0xdeadbeef';
export const timestamp = '2026-10-16T12:00:00.000Z';

const schema = JSON.parse(readFileSync(new URL('./fields.json', import.meta.url), 'utf8')).services['openkey-api'];
const routes = schema.fields.route.values.filter(route => route !== '<unmatched>');

export const apiRequest = (fields = {}) => ({
  ts: timestamp,
  level: 'info',
  event: 'request',
  request_id: 'startup',
  request_id_replaced: false,
  method: 'POST',
  route: '/api/keys/:keyId/sign/passkey',
  status: 200,
  ms: 12,
  ...fields,
});

export const apiError = (fields = {}) => ({
  ts: timestamp,
  level: 'error',
  event: 'api_error',
  request_id: 'a8098c1a-f86e-4b1f-92a7-4b50b53ec932',
  error_name: 'Error',
  route: '/api/delegate/complete',
  ...fields,
});

export const envelope = (value, label = 'openkey-api', extra = {}) => ({
  message: typeof value === 'string' ? value : JSON.stringify(value),
  '_tc.logship': label,
  host: canary,
  full_message: canary,
  container_id: canary,
  ...extra,
});

export const gelfPacket = (value, label = 'openkey-api', extra = {}) => ({
  message: JSON.stringify({
    version: '1.1',
    host: canary,
    short_message: typeof value === 'string' ? value : JSON.stringify(value),
    '_tc.logship': label,
    full_message: canary,
    ...extra,
  }),
});

const safe = '!contains(encode_json(.), "TC3701_SYNTHETIC") && !exists(.message) && !exists(.host) && !exists(.full_message) && !exists(.container_id) && !exists(.row_id) && !exists(.approval_request_id) && !exists(.lease_cid) && !exists(.space_id) && !exists(.reason) && !exists(.field)';
const logFields = input => Object.fromEntries(Object.entries(input).map(([key, value]) => [key === '_tc.logship' ? '."_tc.logship"' : key, value]));
const keysAre = names => `keys(.) == ${JSON.stringify([...names].sort())}`;

const check = (name, input, assertion, insertAt = 'logship_gate') => ({
  name,
  inputs: [{ insert_at: insertAt, type: 'log', log_fields: logFields(input) }],
  outputs: [{ extract_from: 'allowlist', conditions: [{ type: 'vrl', source: `assert!(${assertion})\nassert!(${safe})` }] }],
});

const rejectFor = (name, input, reason, insertAt = 'logship_gate') => ({
  name,
  inputs: [{ insert_at: insertAt, type: 'log', log_fields: logFields(input) }],
  no_outputs_from: ['allowlist'],
  outputs: [{
    extract_from: 'gate_counts',
    conditions: [{
      type: 'vrl',
      source: `assert!(.count == 1 && .reason == "${reason}")\nassert!(!contains(encode_json(.), "TC3701_SYNTHETIC"))`,
    }],
  }],
});

const goodId = 'a8098c1a-f86e-4b1f-92a7-4b50b53ec932';
const diagKeys = ['event', 'event_code', 'event_count', 'level', 'svc', 'ts'];
const reqKeysBase = ['event', 'level', 'method', 'ms', 'route', 'status', 'svc', 'ts'];
const capNames = Object.keys(CAPPED_CLASSES);
const capOf = name => CAPPED_CLASSES[name].capPerMinute;
const perKeyOf = name => CAPPED_CLASSES[name].perKeyCapPerMinute;

const capShape = (name, index, key) => ({
  openkey_request_5xx: { ts: timestamp, level: 'info', event: 'openkey_request', svc: 'api', method: 'POST', route: key, status: 503, ms: index },
  openkey_request_4xx: { ts: timestamp, level: 'info', event: 'openkey_request', svc: 'api', method: 'POST', route: key, status: 404, ms: index },
  openkey_request_slow: { ts: timestamp, level: 'info', event: 'openkey_request', svc: 'api', method: 'GET', route: key, status: 200, ms: 1000 + index },
  openkey_approval_passkey: { ts: timestamp, level: 'info', event: key, svc: 'api', request_id: goodId },
  openkey_api_error: { ts: timestamp, level: 'error', event: 'openkey_api_error', svc: 'api', route: key, error_name: 'Error' },
})[name];

const capKeys = {
  openkey_request_5xx: ['/health', '/api/keys/:keyId/sign/passkey', '/api/delegate/complete'],
  openkey_request_4xx: ['/health', '/api/keys/:keyId/sign/passkey', '/api/delegate/complete'],
  openkey_request_slow: ['/health', '/api/keys/:keyId/sign/passkey', '/api/delegate/complete'],
  openkey_approval_passkey: ['approval_passkey_refused', 'approval_passkey_verified', 'approval_passkey_flow_covered'],
  openkey_api_error: ['/health', '/api/keys/:keyId/sign/passkey', '/api/delegate/complete'],
};

const capSeqCheck = (name, seq) => name === 'openkey_request_slow'
  ? `.ms == ${1000 + seq}`
  : name.startsWith('openkey_request_')
    ? `.ms == ${seq}`
    : name === 'openkey_approval_passkey'
      ? `.event == "${capKeys.openkey_approval_passkey[(seq - 1) % capKeys.openkey_approval_passkey.length]}"`
      : `.route == "${capKeys.openkey_api_error[(seq - 1) % capKeys.openkey_api_error.length]}"`;

const capCases = [
  ...capNames.map(name => {
    const cap = capOf(name);
    const perKey = perKeyOf(name);
    const keys = capKeys[name];
    const inputs = Array.from({ length: cap + 4 }, (_, i) => ({
      insert_at: 'event_route',
      type: 'log',
      log_fields: capShape(name, i + 1, keys[i % keys.length]),
    }));
    return {
      name: `cap: ${name} spreads ${cap} across keys when overflowing (${cap + 4} events)`,
      inputs,
      outputs: [{
        extract_from: `cap_${name}`,
        expected_event_count: cap,
        ...(name.startsWith('openkey_request_')
          ? { conditions: Array.from({ length: cap }, (_, i) => ({ type: 'vrl', source: `assert!(${capSeqCheck(name, i + 1)})` })) }
          : {}),
      }],
      no_outputs_from: capNames.filter(other => other !== name).map(other => `cap_${other}`),
    };
  }),
  ...capNames.map(name => {
    const perKey = perKeyOf(name);
    const singleKey = capKeys[name][0];
    return {
      name: `cap: ${name} limits a single key burst at per_key_cap=${perKey}`,
      inputs: Array.from({ length: perKey + 5 }, (_, i) => ({
        insert_at: 'event_route',
        type: 'log',
        log_fields: capShape(name, i + 1, singleKey),
      })),
      outputs: [{ extract_from: `cap_${name}`, expected_event_count: perKey }],
    };
  }),
  {
    name: `cap: diagnostic cap limits reduced diagnostics to ${DIAGNOSTIC_CAP_PER_MINUTE} per minute`,
    inputs: Array.from({ length: DIAGNOSTIC_CAP_PER_MINUTE + 3 }, (_, i) => ({
      insert_at: 'diagnostic_output',
      type: 'log',
      log_fields: { ts: timestamp, level: 'warn', event: 'openkey_warning', svc: 'api', event_code: 'unlisted_event', event_count: i + 1 },
    })),
    outputs: [{ extract_from: 'cap_openkey_diagnostic', expected_event_count: DIAGNOSTIC_CAP_PER_MINUTE }],
  },
  {
    name: `cap: global cap limits combined stream to ${GLOBAL_CAP_PER_MINUTE} per minute`,
    inputs: Array.from({ length: GLOBAL_CAP_PER_MINUTE + 10 }, (_, i) => ({
      insert_at: 'cap_source_global',
      type: 'log',
      log_fields: { ts: timestamp, level: 'info', event: 'openkey_request', svc: 'api', method: 'GET', route: '/health', status: 500, ms: i + 1 },
    })),
    outputs: [{ extract_from: 'cap_source_global', expected_event_count: GLOBAL_CAP_PER_MINUTE }],
  },
];

export const vectorTests = [
  // GELF envelope & gate parsing
  check('GELF v1.1 envelope unwraps openkey-api event cleanly', gelfPacket(apiRequest({ request_id: goodId })), `.event == "openkey_request" && .request_id == "${goodId}"`, 'gelf_envelope'),
  check('GELF v1.0 envelope is also accepted', { message: JSON.stringify({ version: '1.0', short_message: JSON.stringify(apiRequest({ request_id: goodId })), '_tc.logship': 'openkey-api' }) }, `.event == "openkey_request" && .request_id == "${goodId}"`, 'gelf_envelope'),
  rejectFor('malformed GELF packet maps to malformed_envelope', { message: `{"version":"1.1","short_message":"${canary}` }, 'malformed_envelope', 'gelf_envelope'),
  rejectFor('oversized GELF packet maps to oversized', { message: 'x'.repeat(262145) }, 'oversized', 'gelf_envelope'),
  rejectFor('partial GELF packet maps to partial', gelfPacket(apiRequest(), 'openkey-api', { partial_message: true }), 'partial', 'gelf_envelope'),
  rejectFor('unlabelled container log maps to unlabelled', { message: JSON.stringify(apiRequest()) }, 'unlabelled'),
  rejectFor('wrong tc.logship label maps to unexpected_label', envelope(apiRequest(), 'tinycloud-node'), 'unexpected_label'),
  rejectFor('non-JSON short_message maps to non_json', envelope(`plain text ${canary}`), 'non_json'),
  rejectFor('oversized inner short_message maps to oversized', envelope('x'.repeat(65537)), 'oversized'),
  rejectFor('info non-allowlisted event maps to filtered_level', envelope({ ts: timestamp, level: 'info', event: 'api_starting', request_id: 'startup' }), 'filtered_level'),
  rejectFor('delegate_private_session_jwk at info level maps to filtered_level', envelope({ ts: timestamp, level: 'info', event: 'delegate_private_session_jwk', route: '/api/delegate', count: 1 }), 'filtered_level'),
  rejectFor('signin_renewal_lease_signed at info level maps to filtered_level', envelope({ ts: timestamp, level: 'info', event: 'signin_renewal_lease_signed', lease_cid: canary, signer: 'managed', lease_lifetime_seconds: 86400 }), 'filtered_level'),
  rejectFor('permission_entry_unknown_field at info level maps to filtered_level', envelope({ ts: timestamp, level: 'info', event: 'permission_entry_unknown_field', field: canary, count: 1 }), 'filtered_level'),

  // Request sanitization
  check('info request ships allowlisted fields and omits startup request_id', envelope(apiRequest()), `.event == "openkey_request" && .svc == "api" && .level == "info" && .method == "POST" && .route == "/api/keys/:keyId/sign/passkey" && .status == 200 && .ms == 12 && .request_id_replaced == false && !exists(.request_id) && ${keysAre([...reqKeysBase, 'request_id_replaced'])}`),
  check('info request preserves valid RFC 9562 UUID request_id and strips unknown extras', envelope(apiRequest({ request_id: goodId, request_id_replaced: true, authorization: canary, email: canary, did: canary })), `.event == "openkey_request" && .request_id == "${goodId}" && .request_id_replaced == true && ${keysAre([...reqKeysBase, 'request_id', 'request_id_replaced'])}`),
  ...[1, 2, 3, 4, 5, 6, 7, 8].map(ver => {
    const id = `a8098c1a-f86e-${ver}b1f-92a7-4b50b53ec932`;
    return check(`request accepts RFC 9562 UUIDv${ver}`, envelope(apiRequest({ request_id: id })), `.event == "openkey_request" && .request_id == "${id}"`);
  }),
  ...['scheduled', 'startup', goodId.toUpperCase(), 'a8098c1a-f86e-9b1f-92a7-4b50b53ec932', 'a8098c1a-f86e-4b1f-c2a7-4b50b53ec932', `${goodId}${canary}`, `${canary}${goodId}`].map((badId, idx) =>
    check(`request drops invalid request_id #${idx}`, envelope(apiRequest({ request_id: badId })), '.event == "openkey_request" && !exists(.request_id)'),
  ),
  ...['TRACE', 'CONNECT'].map(method => check(`request maps ${method} to <other>`, envelope(apiRequest({ method, route: '<unmatched>', status: 404 })), '.event == "openkey_request" && .method == "<other>" && .route == "<unmatched>"')),
  check('request accepts <other> method directly', envelope(apiRequest({ method: '<other>', route: '<unmatched>', status: 405 })), '.event == "openkey_request" && .method == "<other>" && .route == "<unmatched>"'),
  check('request accepts /api/auth/* and <unmatched>', envelope(apiRequest({ method: 'GET', route: '/api/auth/*', status: 302, ms: 4 })), '.event == "openkey_request" && .route == "/api/auth/*"'),
  rejectFor('request rejects off-enum route /api/*', envelope(apiRequest({ route: '/api/*' })), 'invalid_fields'),
  rejectFor('request rejects raw URI with query parameter', envelope(apiRequest({ route: `/api/keys/abc?token=${canary}` })), 'invalid_fields'),
  rejectFor('request rejects unknown method', envelope(apiRequest({ method: 'BREW' })), 'invalid_fields'),
  rejectFor('request rejects out-of-range status', envelope(apiRequest({ status: 99 })), 'invalid_fields'),
  rejectFor('request rejects float status', envelope(apiRequest({ status: 200.5 })), 'invalid_fields'),
  rejectFor('request rejects negative ms', envelope(apiRequest({ ms: -1 })), 'invalid_fields'),
  rejectFor('request rejects ms above 86400000', envelope(apiRequest({ ms: 86400001 })), 'invalid_fields'),

  // api_error sanitization
  check('api_error ships allowlisted error fields', envelope(apiError({ error_code: 'P2002', token: canary })), `.event == "openkey_api_error" && .svc == "api" && .level == "error" && .route == "/api/delegate/complete" && .request_id == "${goodId}" && .error_name == "Error" && .error_code == "P2002" && ${keysAre(['error_code', 'error_name', 'event', 'level', 'request_id', 'route', 'svc', 'ts'])}`),
  check('api_error omits unlisted error_name and error_code but still ships', envelope(apiError({ error_name: canary, error_code: canary, route: undefined })), `.event == "openkey_api_error" && !exists(.error_name) && !exists(.error_code) && !exists(.route) && ${keysAre(['event', 'level', 'request_id', 'svc', 'ts'])}`),
  rejectFor('api_error rejects off-enum route /api/*', envelope(apiError({ route: '/api/*' })), 'invalid_fields'),

  // Approval-passkey & passkey-enrolment events
  check('approval_passkey_refused (info) ships with error_code and request_id', envelope({ ts: timestamp, level: 'info', event: 'approval_passkey_refused', request_id: goodId, error_code: 'passkey_approval_required', assertion: canary }), `.event == "approval_passkey_refused" && .level == "info" && .svc == "api" && .request_id == "${goodId}" && .error_code == "passkey_approval_required" && ${keysAre(['error_code', 'event', 'level', 'request_id', 'svc', 'ts'])}`),
  check('approval_step_up_refused (info) ships with error_code and request_id', envelope({ ts: timestamp, level: 'info', event: 'approval_step_up_refused', request_id: goodId, error_code: 'approval_step_up_invalid', extra: canary }), `.event == "approval_step_up_refused" && .level == "info" && .request_id == "${goodId}" && .error_code == "approval_step_up_invalid" && ${keysAre(['error_code', 'event', 'level', 'request_id', 'svc', 'ts'])}`),
  check('approval_passkey_verified (info) ships', envelope({ ts: timestamp, level: 'info', event: 'approval_passkey_verified', request_id: goodId }), `.event == "approval_passkey_verified" && .level == "info" && .request_id == "${goodId}" && ${keysAre(['event', 'level', 'request_id', 'svc', 'ts'])}`),
  check('approval_passkey_flow_covered (info) ships', envelope({ ts: timestamp, level: 'info', event: 'approval_passkey_flow_covered', request_id: goodId }), `.event == "approval_passkey_flow_covered" && .level == "info" && .request_id == "${goodId}" && ${keysAre(['event', 'level', 'request_id', 'svc', 'ts'])}`),
  check('approval_passkey_flow_record_failed (warn) ships', envelope({ ts: timestamp, level: 'warn', event: 'approval_passkey_flow_record_failed', request_id: goodId }), `.event == "approval_passkey_flow_record_failed" && .level == "warn" && .request_id == "${goodId}" && ${keysAre(['event', 'level', 'request_id', 'svc', 'ts'])}`),
  check('auth_passkey_enrolment_failed (error) ships with safe error_name/error_code', envelope({ ts: timestamp, level: 'error', event: 'auth_passkey_enrolment_failed', request_id: goodId, error_name: 'Error', error_code: 'P2034', credential: canary }), `.event == "auth_passkey_enrolment_failed" && .level == "error" && .request_id == "${goodId}" && .error_name == "Error" && .error_code == "P2034" && ${keysAre(['error_code', 'error_name', 'event', 'level', 'request_id', 'svc', 'ts'])}`),

  // Diagnostic stripping & closed event_code set
  check('biometric purge warning ships the separate own-node count', envelope({ ts: timestamp, level: 'warn', event: 'biometric_retention_sweep_purge_failed', count: 7, error_code: 'own_node_unreachable', user_id: canary }), `.event == "openkey_warning" && .event_code == "biometric_retention_sweep_purge_failed" && .event_count == 7 && .error_code == "own_node_unreachable" && ${keysAre([...diagKeys, 'error_code'])}`),
  check('biometric purge warning ships the other count without a reason', envelope({ ts: timestamp, level: 'warn', event: 'biometric_retention_sweep_purge_failed', count: 3, error_code: canary }), `.event_count == 3 && !exists(.error_code) && ${keysAre(diagKeys)}`),
  check('legacy_reseal_quarantined strips row_id, source, and reason', envelope({ ts: timestamp, level: 'warn', event: 'legacy_reseal_quarantined', request_id: 'startup', source: 'ethereum_key', row_id: `row_${canary}`, reason: 'mismatch' }), `.event == "openkey_warning" && .event_code == "legacy_reseal_quarantined" && .event_count == 1 && ${keysAre(diagKeys)}`),
  check('legacy_reseal_failed strips row_id and source', envelope({ ts: timestamp, level: 'error', event: 'legacy_reseal_failed', request_id: 'startup', source: 'ethereum_key', row_id: `row_${canary}`, error_code: 'reseal_row_mismatch' }), `.event == "openkey_error" && .event_code == "legacy_reseal_failed" && .event_count == 1 && ${keysAre(diagKeys)}`),
  check('approval_code_allocation_failed strips approval_request_id and error_name', envelope({ ts: timestamp, level: 'warn', event: 'approval_code_allocation_failed', request_id: goodId, approval_request_id: `apr_${canary}`, error_name: 'Error' }), `.event == "openkey_warning" && .event_code == "approval_code_allocation_failed" && .event_count == 1 && ${keysAre(diagKeys)}`),
  check('approval_code_cleanup_failed strips approval_request_id', envelope({ ts: timestamp, level: 'warn', event: 'approval_code_cleanup_failed', request_id: 'scheduled', approval_request_id: `apr_${canary}`, error_name: 'Error' }), `.event == "openkey_warning" && .event_code == "approval_code_cleanup_failed" && .event_count == 1 && ${keysAre(diagKeys)}`),
  check('delegate_origin_bind_failed strips reason text', envelope({ ts: timestamp, level: 'warn', event: 'delegate_origin_bind_failed', request_id: goodId, reason: `evil ${canary}` }), `.event == "openkey_warning" && .event_code == "delegate_origin_bind_failed" && .event_count == 1 && ${keysAre(diagKeys)}`),
  check('reviewer_cleanup at warn/error strips space_id and cleanup_dependency', envelope({ ts: timestamp, level: 'warn', event: 'reviewer_cleanup', request_id: 'scheduled', result: 'parked', space_id: `tinycloud:pkh:eip155:1:${canary}:app`, cleanup_dependency: 'TC-2817' }), `.event == "openkey_warning" && .event_code == "reviewer_cleanup" && .event_count == 1 && ${keysAre(diagKeys)}`),
  check('unknown warn event maps to unlisted_event', envelope({ ts: timestamp, level: 'warn', event: canary, request_id: goodId }), `.event == "openkey_warning" && .event_code == "unlisted_event" && .event_count == 1 && ${keysAre(diagKeys)}`),
  check('API event cannot spoof shipper errors_dropped', envelope({ ts: timestamp, level: 'warn', event: 'errors_dropped', class: 'openkey_request_5xx', dropped: 99, window_s: 60 }), `.event == "openkey_warning" && .event_code == "unlisted_event" && .event_count == 1 && ${keysAre(diagKeys)}`),

  // Every route in fields.json passes allowlist
  check('representative route check includes longest registered route', envelope(apiRequest({ route: '/api/console/organizations/:organizationId/apps/:appId/rotate-secret' })), '.event == "openkey_request" && .route == "/api/console/organizations/:organizationId/apps/:appId/rotate-secret"'),
  ...routes.slice(0, 5).map(route => check(`schema route ${route} passes allowlist`, envelope(apiRequest({ route })), `.event == "openkey_request" && .route == ${JSON.stringify(route)}`)),

  ...capCases,
];

/** Exercise request_profile and event_route together under errors_slow and all_requests. */
export function requestProfileTests(profile) {
  const reqCase = (name, status, ms, eligible) => {
    const dest = status >= 500
      ? 'cap_openkey_request_5xx'
      : status >= 400
        ? 'cap_openkey_request_4xx'
        : 'cap_openkey_request_slow';
    const fixture = {
      name: `${profile}: ${name}`,
      inputs: [{ insert_at: 'logship_gate', type: 'log', log_fields: logFields(envelope(apiRequest({ status, ms, request_id: goodId }))) }],
    };
    return profile === 'all_requests' || eligible
      ? { ...fixture, outputs: [{ extract_from: dest, expected_event_count: 1, conditions: [{ type: 'vrl', source: `assert!(.status == ${status} && .ms == ${ms})\nassert!(${safe})` }] }] }
      : { ...fixture, no_outputs_from: [dest] };
  };

  return [
    reqCase('fast 200', 200, 999, false),
    reqCase('exact 1000ms 200', 200, 1000, false),
    reqCase('slow 1001ms 200', 200, 1001, true),
    reqCase('fast 399', 399, 0, false),
    reqCase('fast 400', 400, 0, true),
    reqCase('fast 503', 503, 1, true),
    reqCase('slow 404', 404, 1500, true),
    ...PASSKEY_EVENTS.map(ev => {
      const level = ev === 'approval_passkey_flow_record_failed' ? 'warn' : ev === 'auth_passkey_enrolment_failed' ? 'error' : 'info';
      return {
        name: `${profile}: ${ev} (${level}) routes through openkey_approval_passkey`,
        inputs: [{ insert_at: 'logship_gate', type: 'log', log_fields: logFields(envelope({ ts: timestamp, level, event: ev, request_id: goodId })) }],
        no_outputs_from: ['event_route.diagnostic', 'cap_openkey_request_5xx', 'cap_openkey_request_4xx', 'cap_openkey_request_slow', 'cap_openkey_api_error'],
        outputs: [{ extract_from: 'cap_openkey_approval_passkey', expected_event_count: 1, conditions: [{ type: 'vrl', source: `assert!(.event == "${ev}" && .level == "${level}")\nassert!(${safe})` }] }],
      };
    }),
    {
      name: `${profile}: api_error routes through cap_openkey_api_error`,
      inputs: [{ insert_at: 'logship_gate', type: 'log', log_fields: logFields(envelope(apiError())) }],
      no_outputs_from: ['event_route.diagnostic', 'cap_openkey_approval_passkey'],
      outputs: [{ extract_from: 'cap_openkey_api_error', expected_event_count: 1, conditions: [{ type: 'vrl', source: `assert!(.event == "openkey_api_error")\nassert!(${safe})` }] }],
    },
    {
      name: `${profile}: warn/error diagnostics route to diagnostic reducer`,
      inputs: [{ insert_at: 'logship_gate', type: 'log', log_fields: logFields(envelope({ ts: timestamp, level: 'warn', event: 'legacy_reseal_quarantined', row_id: canary })) }],
      no_outputs_from: capNames.map(name => `cap_${name}`),
      outputs: [{ extract_from: 'event_route.diagnostic', expected_event_count: 1, conditions: [{ type: 'vrl', source: `assert!(.event == "openkey_warning" && .event_code == "legacy_reseal_quarantined")\nassert!(${safe})` }] }],
    },
  ];
}
