import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const schema = JSON.parse(readFileSync(new URL('./fields.json', import.meta.url), 'utf8')).services['openkey-api'];
const longest = values => values.reduce((chosen, value) => Buffer.byteLength(value) > Buffer.byteLength(chosen) ? value : chosen, '');

export const MINUTES_PER_DAY = 24 * 60;
export const MINUTES_30_DAYS = 30 * MINUTES_PER_DAY;
export const CAP_WINDOW_SECONDS = 60;
export const DAILY_BUDGET_BYTES = 20_000_000;
export const BUDGET_30_DAYS_BYTES = 30 * DAILY_BUDGET_BYTES;

/** Approval-passkey events emitted at info level that ship individually under errors_slow. */
export const PASSKEY_INFO_EVENTS = Object.freeze([
  'approval_passkey_refused',
  'approval_passkey_unsupported_runtime',
  'approval_passkey_verified',
  'approval_passkey_flow_covered',
]);

/** All approval-passkey and passkey-enrolment events that ship individually. */
export const PASSKEY_EVENTS = Object.freeze([
  ...PASSKEY_INFO_EVENTS,
  'approval_passkey_flow_record_failed',
  'auth_passkey_enrolment_failed',
]);

/** Event codes emitted by the shipper itself; no API log line maps to them. */
export const SHIPPER_EVENT_CODES = Object.freeze(['errors_dropped']);

export const DIAGNOSTIC_EVENT_CODES = Object.freeze(
  schema.fields.event_code.values.filter(code => !SHIPPER_EVENT_CODES.includes(code)),
);

/**
 * Per-minute class and per-key caps keeping worst-case daily output <= 20 MB/day
 * (<= 600 MB/30d) while leaving headroom across distinct routes and event types.
 */
export const CAPPED_CLASSES = Object.freeze({
  openkey_request_5xx: Object.freeze({ capPerMinute: 8, perKeyCapPerMinute: 4, keyField: 'route', representative: 'request' }),
  openkey_request_4xx: Object.freeze({ capPerMinute: 4, perKeyCapPerMinute: 2, keyField: 'route', representative: 'request' }),
  openkey_request_slow: Object.freeze({ capPerMinute: 6, perKeyCapPerMinute: 3, keyField: 'route', representative: 'request' }),
  openkey_approval_passkey: Object.freeze({ capPerMinute: 8, perKeyCapPerMinute: 4, keyField: 'event', representative: 'passkey' }),
  openkey_api_error: Object.freeze({ capPerMinute: 6, perKeyCapPerMinute: 3, keyField: 'route', representative: 'apiError' }),
});

/** Per-minute cap on 60s-reduced warning/error diagnostics. */
export const DIAGNOSTIC_CAP_PER_MINUTE = 4;

/**
 * Event-agnostic per-minute global ceiling across all sink inputs (5 request/error/passkey classes,
 * diagnostic counts, and gate summaries). Sized at 40 events/min so all 32 events from the 5 primary
 * classes plus their 5 errors_dropped summaries (37 total) fit in one window while guaranteeing
 * 40 * maxEventBytes + errorsDropped <= floor(20,000,000 / 1,440) under both NDJSON and json-array.
 */
export const GLOBAL_CAP_PER_MINUTE = 40;

const common = { ts: '9999-12-31T23:59:59.999Z' };
const worstUuid = 'ffffffff-ffff-8fff-bfff-ffffffffffff';
const worstRoute = longest(schema.fields.route.values);
const worstMethod = longest(schema.fields.method.values);
const worstErrorName = longest(schema.fields.error_name.values);
const worstErrorCode = longest(schema.fields.error_code.values);

export const representativeEvents = Object.freeze({
  request: Object.freeze({
    ...common, level: 'info', event: 'openkey_request', svc: 'api',
    method: worstMethod, route: worstRoute, status: schema.fields.status.max, ms: schema.fields.ms.max,
    request_id: worstUuid, request_id_replaced: false,
  }),
  apiError: Object.freeze({
    ...common, level: 'error', event: 'openkey_api_error', svc: 'api',
    route: worstRoute, request_id: worstUuid, error_name: worstErrorName, error_code: worstErrorCode,
  }),
  // Synthetic worst-case upper bound across all PASSKEY_EVENTS with 5-char "error" level headroom.
  passkey: Object.freeze({
    ...common, level: 'error', event: longest(PASSKEY_EVENTS), svc: 'api',
    request_id: worstUuid, error_name: worstErrorName, error_code: worstErrorCode,
  }),
  diagnostic: Object.freeze({
    ...common, level: 'warn', event: 'openkey_warning', svc: 'api',
    event_code: longest(DIAGNOSTIC_EVENT_CODES), event_count: schema.fields.event_count.max,
  }),
  errorsDropped: Object.freeze({
    ...common, level: 'warn', event: 'openkey_warning', svc: 'api',
    event_code: SHIPPER_EVENT_CODES[0], class: longest(schema.fields.class.values),
    dropped: schema.fields.dropped.max, window_s: schema.fields.window_s.max,
  }),
  gate: Object.freeze({
    ...common, level: 'warn', event: 'logship_gate_summary_total', svc: 'logship',
    reason: longest(schema.fields.reason.values), count: schema.fields.count.max,
  }),
});

export function serializedEventBytes(event, framing = 'ndjson') {
  if (framing !== 'ndjson' && framing !== 'json-array') throw new RangeError('unsupported framing');
  return Buffer.byteLength(JSON.stringify(event)) + (framing === 'ndjson' ? 1 : 2);
}

export function calculateBudget({
  gateEventsPerMinute = schema.fields.reason.values.length,
  framing = 'ndjson',
} = {}) {
  if (typeof gateEventsPerMinute !== 'number' || !Number.isFinite(gateEventsPerMinute) || gateEventsPerMinute < 0) {
    throw new RangeError('gateEventsPerMinute must be finite non-negative');
  }
  const eventBytes = Object.fromEntries(
    Object.entries(representativeEvents).map(([name, event]) => [name, serializedEventBytes(event, framing)]),
  );
  const cappedClasses = Object.fromEntries(
    Object.entries(CAPPED_CLASSES).map(([name, { capPerMinute, perKeyCapPerMinute, representative }]) => {
      const perMinute = capPerMinute * eventBytes[representative];
      return [name, {
        capPerMinute,
        perKeyCapPerMinute,
        eventBytes: eventBytes[representative],
        bytesPerMinute: perMinute,
        bytesPerDay: perMinute * MINUTES_PER_DAY,
        bytes30Days: perMinute * MINUTES_30_DAYS,
      }];
    }),
  );
  const classEventsBytesPerMinute = Object.values(cappedClasses).reduce((sum, row) => sum + row.bytesPerMinute, 0);
  const diagnosticBytesPerMinute = DIAGNOSTIC_CAP_PER_MINUTE * eventBytes.diagnostic;
  const gateBytesPerMinute = gateEventsPerMinute * eventBytes.gate;
  // Worst case for class decomposition: all 5 primary classes + diagnostic class emit one errors_dropped per minute.
  const classDroppedCountPerMinute = Object.keys(CAPPED_CLASSES).length + 1;
  const classDroppedBytesPerMinute = classDroppedCountPerMinute * eventBytes.errorsDropped;
  const sumOfClassesBytesPerMinute =
    classEventsBytesPerMinute + diagnosticBytesPerMinute + gateBytesPerMinute + classDroppedBytesPerMinute;
  const sumOfClassesBytesPerDay = sumOfClassesBytesPerMinute * MINUTES_PER_DAY;
  const sumOfClassesBytes30Days = sumOfClassesBytesPerMinute * MINUTES_30_DAYS;

  const maxPrimaryEventBytes = Math.max(
    eventBytes.request,
    eventBytes.apiError,
    eventBytes.passkey,
    eventBytes.diagnostic,
    eventBytes.gate,
  );
  const globalCeilingBytesPerMinute = GLOBAL_CAP_PER_MINUTE * maxPrimaryEventBytes + eventBytes.errorsDropped;
  const globalCeilingBytesPerDay = globalCeilingBytesPerMinute * MINUTES_PER_DAY;
  const globalCeilingBytes30Days = globalCeilingBytesPerMinute * MINUTES_30_DAYS;

  return {
    sizeBasis: 'exact JSON bytes of representative worst-valid openkey-api wire events',
    framing,
    windowSeconds: CAP_WINDOW_SECONDS,
    dailyBudgetBytes: DAILY_BUDGET_BYTES,
    budget30DaysBytes: BUDGET_30_DAYS_BYTES,
    eventBytes,
    cappedClasses,
    diagnosticCapPerMinute: DIAGNOSTIC_CAP_PER_MINUTE,
    diagnosticBytesPerDay: diagnosticBytesPerMinute * MINUTES_PER_DAY,
    gateEventsPerMinute,
    gateBytesPerDay: gateBytesPerMinute * MINUTES_PER_DAY,
    classDroppedBytesPerDay: classDroppedBytesPerMinute * MINUTES_PER_DAY,
    sumOfClassesBytesPerMinute,
    sumOfClassesBytesPerDay,
    sumOfClassesBytes30Days,
    globalCapPerMinute: GLOBAL_CAP_PER_MINUTE,
    maxPrimaryEventBytes,
    globalCeilingBytesPerMinute,
    globalCeilingBytesPerDay,
    globalCeilingBytes30Days,
    withinDailyBudget: sumOfClassesBytesPerDay <= DAILY_BUDGET_BYTES && globalCeilingBytesPerDay <= DAILY_BUDGET_BYTES,
    within30DayBudget: sumOfClassesBytes30Days <= BUDGET_30_DAYS_BYTES && globalCeilingBytes30Days <= BUDGET_30_DAYS_BYTES,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify({
    ndjson: calculateBudget({ framing: 'ndjson' }),
    jsonArray: calculateBudget({ framing: 'json-array' }),
  }, null, 2));
}
