import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import {
  BUDGET_30_DAYS_BYTES,
  CAPPED_CLASSES,
  CAP_WINDOW_SECONDS,
  DAILY_BUDGET_BYTES,
  DIAGNOSTIC_CAP_PER_MINUTE,
  DIAGNOSTIC_EVENT_CODES,
  GLOBAL_CAP_PER_MINUTE,
  MINUTES_30_DAYS,
  MINUTES_PER_DAY,
  PASSKEY_EVENTS,
  SHIPPER_EVENT_CODES,
  calculateBudget,
  representativeEvents,
  serializedEventBytes,
} from './budget.mjs';

const fields = JSON.parse(await readFile(new URL('./fields.json', import.meta.url), 'utf8'));
const schema = fields.services['openkey-api'];

test('representative events match openkey-api closed schemas and maximum bounds', () => {
  const routes = schema.fields.route.values;
  const methods = schema.fields.method.values;
  assert.equal(representativeEvents.request.route.length, Math.max(...routes.map(v => v.length)));
  assert.equal(representativeEvents.request.method.length, Math.max(...methods.map(v => v.length)));
  assert.ok(routes.includes(representativeEvents.request.route));
  assert.ok(methods.includes(representativeEvents.request.method));
  assert.match(representativeEvents.request.request_id, new RegExp(schema.fields.request_id.regex));
  assert.equal(representativeEvents.request.status, schema.fields.status.max);
  assert.equal(representativeEvents.request.ms, schema.fields.ms.max);
  assert.equal(representativeEvents.request.request_id_replaced, false);
  assert.equal(representativeEvents.request.ts.length, 24);

  assert.ok(routes.includes(representativeEvents.apiError.route));
  assert.ok(schema.fields.error_name.values.includes(representativeEvents.apiError.error_name));
  assert.ok(schema.fields.error_code.values.includes(representativeEvents.apiError.error_code));
  assert.match(representativeEvents.apiError.request_id, new RegExp(schema.fields.request_id.regex));

  assert.ok(PASSKEY_EVENTS.includes(representativeEvents.passkey.event));
  assert.equal(representativeEvents.passkey.level, 'error');
  assert.equal(
    Buffer.byteLength(representativeEvents.passkey.event),
    Math.max(...PASSKEY_EVENTS.map(v => Buffer.byteLength(v))),
  );
  assert.ok(schema.fields.error_name.values.includes(representativeEvents.passkey.error_name));
  assert.ok(schema.fields.error_code.values.includes(representativeEvents.passkey.error_code));

  assert.ok(DIAGNOSTIC_EVENT_CODES.includes(representativeEvents.diagnostic.event_code));
  assert.equal(representativeEvents.diagnostic.event_count, schema.fields.event_count.max);

  assert.equal(representativeEvents.errorsDropped.event_code, 'errors_dropped');
  assert.ok(schema.fields.class.values.includes(representativeEvents.errorsDropped.class));
  assert.equal(representativeEvents.errorsDropped.dropped, schema.fields.dropped.max);
  assert.equal(representativeEvents.errorsDropped.window_s, 60);

  assert.ok(schema.fields.reason.values.includes(representativeEvents.gate.reason));
  assert.equal(representativeEvents.gate.count, schema.fields.count.max);
});

test('shipper event_code errors_dropped is listed in schema and excluded from API diagnostic codes', () => {
  assert.deepEqual(SHIPPER_EVENT_CODES, ['errors_dropped']);
  assert.ok(schema.fields.event_code.values.includes('errors_dropped'));
  assert.equal(DIAGNOSTIC_EVENT_CODES.includes('errors_dropped'), false);
});

test('worst-case daily and 30-day totals stay strictly <= 20 MB/day and <= 600 MB/30d under both framings', () => {
  assert.equal(MINUTES_PER_DAY, 1440);
  assert.equal(MINUTES_30_DAYS, 43200);
  assert.equal(CAP_WINDOW_SECONDS, 60);
  assert.equal(DAILY_BUDGET_BYTES, 20_000_000);
  assert.equal(BUDGET_30_DAYS_BYTES, 600_000_000);

  assert.deepEqual(
    [...Object.keys(CAPPED_CLASSES), 'openkey_diagnostic', 'source_global'].sort(),
    [...schema.fields.class.values].sort(),
  );

  for (const framing of ['ndjson', 'json-array']) {
    const budget = calculateBudget({ framing });
    assert.equal(budget.withinDailyBudget, true, `${framing} daily budget exceeded`);
    assert.equal(budget.within30DayBudget, true, `${framing} 30-day budget exceeded`);
    assert.ok(budget.sumOfClassesBytesPerDay <= DAILY_BUDGET_BYTES);
    assert.ok(budget.globalCeilingBytesPerDay <= DAILY_BUDGET_BYTES);
    assert.ok(budget.sumOfClassesBytes30Days <= BUDGET_30_DAYS_BYTES);
    assert.ok(budget.globalCeilingBytes30Days <= BUDGET_30_DAYS_BYTES);

    const sumPrimaryCaps = Object.values(CAPPED_CLASSES).reduce((sum, c) => sum + c.capPerMinute, 0);
    // All 5 primary classes + their 5 errors_dropped summaries fit comfortably inside GLOBAL_CAP_PER_MINUTE.
    assert.ok(sumPrimaryCaps + Object.keys(CAPPED_CLASSES).length <= GLOBAL_CAP_PER_MINUTE);
    assert.ok(DIAGNOSTIC_CAP_PER_MINUTE >= 1);
  }
});

test('exact serialized bytes account for NDJSON newline vs singleton json-array overhead', () => {
  for (const row of Object.values(representativeEvents)) {
    assert.equal(serializedEventBytes(row, 'ndjson'), Buffer.byteLength(`${JSON.stringify(row)}\n`));
    assert.equal(serializedEventBytes(row, 'json-array'), Buffer.byteLength(JSON.stringify([row])));
  }
  for (const framing of ['ndjson', 'json-array']) {
    for (const event of PASSKEY_EVENTS) {
      const level = event === 'approval_passkey_flow_record_failed'
        ? 'warn'
        : event === 'auth_passkey_enrolment_failed'
          ? 'error'
          : 'info';
      const actual = { ...representativeEvents.passkey, level, event };
      assert.ok(
        serializedEventBytes(actual, framing) <= serializedEventBytes(representativeEvents.passkey, framing),
        `${framing} representative passkey failed to bound ${event}`,
      );
    }
  }
  assert.throws(() => serializedEventBytes({}, 'raw'), /framing/);
  assert.throws(() => calculateBudget({ gateEventsPerMinute: -1 }), /finite non-negative/);
});
