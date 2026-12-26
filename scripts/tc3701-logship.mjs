import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import {
  CAPPED_CLASSES,
  CAP_WINDOW_SECONDS,
  DIAGNOSTIC_CAP_PER_MINUTE,
  DIAGNOSTIC_EVENT_CODES,
  GLOBAL_CAP_PER_MINUTE,
  PASSKEY_EVENTS,
  PASSKEY_INFO_EVENTS,
} from '../log-shipper/budget.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const load = name => JSON.parse(readFileSync(resolve(root, 'log-shipper', name), 'utf8'));

export const vectorImage = 'timberio/vector:0.59.0-alpine@sha256:0e36bc2a290039e9b6a5e92f04bd2f133223506f72d09682c1df16c015172b7a';
export const DRAFT_PLACEHOLDER_SINK_URI = 'https://s0000000.us-west-2a.betterstackdata.com/';
export const SINK_URI = 'https://s2991150.us-west-2a.betterstackdata.com/';

export const PINNED_BETTERSTACK_SINK_URI = /^https:\/\/s[1-9]\d*\.(?:[a-z0-9-]+\.)*betterstackdata\.com\/$/;
const LOCAL_TEST_SINK_URI = /^http:\/\/127\.0\.0\.1(?::\d+)?\/$/;

export const VECTOR_ENTRYPOINT = Object.freeze([
  '/bin/sh',
  '-ec',
  [
    'umask 077',
    'mkdir -p /var/lib/vector/secrets',
    'case "$$OPENKEY_LOGSHIP_PROFILE" in',
    '  errors_slow|all_requests) ;;',
    "  *) printf '%s\\n' 'logship profile invalid' >&2; exit 78 ;;",
    'esac',
    'case "$$BETTERSTACK_SOURCE_TOKEN" in',
    '  *[![:space:]]*) ;;',
    "  *) printf '%s\\n' 'logship source token missing' >&2; exit 78 ;;",
    'esac',
    'printf \'%s\' "$$BETTERSTACK_SOURCE_TOKEN" > /var/lib/vector/secrets/bs_token',
    'printf \'%s\' "$$VECTOR_CONFIG_JSON" > /var/lib/vector/runtime.json',
    'unset BETTERSTACK_SOURCE_TOKEN VECTOR_CONFIG_JSON',
    'exec vector --config /var/lib/vector/runtime.json',
    '',
  ].join('\n'),
]);

export function assertPinnedSinkUri(uri, label = 'Better Stack sink URI') {
  assert.equal(typeof uri, 'string', `${label} must be a string`);
  assert.notEqual(uri, DRAFT_PLACEHOLDER_SINK_URI, `${label} must not use Draft placeholder ${DRAFT_PLACEHOLDER_SINK_URI}`);
  assert.equal(uri.includes('${'), false, `${label} must be a literal URI without interpolation`);
  assert.match(uri, PINNED_BETTERSTACK_SINK_URI, `${label} must match ${PINNED_BETTERSTACK_SINK_URI}`);
}

const remap = (inputs, source, options = {}) => ({ type: 'remap', inputs, source, drop_on_error: true, drop_on_abort: true, ...options });
const status4xx = '((int(.status) ?? 0) >= 400 && (int(.status) ?? 0) < 500)';
const status5xx = '(int(.status) ?? 0) >= 500';
const capName = name => `cap_${name}`;

const perKeyCapTransform = (name, { capPerMinute, perKeyCapPerMinute, keyField }) => ({
  type: 'lua',
  version: '2',
  inputs: [`event_route.${name}`],
  hooks: { process: 'process' },
  timers: [{ interval_seconds: CAP_WINDOW_SECONDS, handler: 'flush' }],
  source: `local class = ${JSON.stringify(name)}
local cap = ${capPerMinute}
local per_key_cap = ${perKeyCapPerMinute}
local key_field = ${JSON.stringify(keyField)}
local passed = 0
local dropped = 0
local by_key = {}
local ticks = 0
function process(event, emit)
  local log = event.log or {}
  local key = tostring(log[key_field] or "<missing>")
  local n = by_key[key] or 0
  if passed < cap and n < per_key_cap then
    passed = passed + 1
    by_key[key] = n + 1
    emit(event)
  else
    dropped = dropped + 1
  end
end
function flush(emit)
  ticks = ticks + 1
  if ticks == 1 then return end
  if dropped > 0 then
    emit({log = {ts = os.date("!%Y-%m-%dT%H:%M:%S.000Z"), level = "warn", event = "openkey_warning", svc = "api", event_code = "errors_dropped", class = class, dropped = dropped, window_s = ${CAP_WINDOW_SECONDS}}})
  end
  passed = 0
  dropped = 0
  by_key = {}
end`,
});

const flatCapTransform = (name, inputs, capPerMinute) => ({
  type: 'lua',
  version: '2',
  inputs,
  hooks: { process: 'process' },
  timers: [{ interval_seconds: CAP_WINDOW_SECONDS, handler: 'flush' }],
  source: `local class = ${JSON.stringify(name)}
local cap = ${capPerMinute}
local passed = 0
local dropped = 0
local ticks = 0
function process(event, emit)
  if passed < cap then
    passed = passed + 1
    emit(event)
  else
    dropped = dropped + 1
  end
end
function flush(emit)
  ticks = ticks + 1
  if ticks == 1 then return end
  if dropped > 0 then
    emit({log = {ts = os.date("!%Y-%m-%dT%H:%M:%S.000Z"), level = "warn", event = "openkey_warning", svc = "api", event_code = "errors_dropped", class = class, dropped = dropped, window_s = ${CAP_WINDOW_SECONDS}}})
  end
  passed = 0
  dropped = 0
end`,
});

/** Compile one hardened Vector boundary for native tests, compose checks, and production. */
export function buildConfig({
  sinkUri = SINK_URI,
  dataDir = '/var/lib/vector',
  sourceAddress = '0.0.0.0:12201',
  token,
  profile = 'errors_slow',
  slowThresholdMs = 1000,
  runtimeProfile = false,
} = {}) {
  if (!['errors_slow', 'all_requests'].includes(profile)) throw new TypeError('invalid logship profile');
  if (!Number.isSafeInteger(slowThresholdMs) || slowThresholdMs < 0) throw new TypeError('invalid logship slow threshold');
  if (typeof runtimeProfile !== 'boolean') throw new TypeError('invalid runtime profile choice');
  if (
    typeof sinkUri !== 'string' ||
    sinkUri.includes('${') ||
    (sinkUri !== DRAFT_PLACEHOLDER_SINK_URI && !PINNED_BETTERSTACK_SINK_URI.test(sinkUri) && !LOCAL_TEST_SINK_URI.test(sinkUri))
  ) {
    throw new TypeError('invalid Better Stack sink URI');
  }

  const profileExpression = runtimeProfile ? '"${OPENKEY_LOGSHIP_PROFILE}"' : JSON.stringify(profile);
  const schema = load('fields.json').services['openkey-api'];
  const sanitize = readFileSync(resolve(root, 'log-shipper/sanitize.vrl'), 'utf8')
    .replaceAll('__METHODS__', JSON.stringify(schema.fields.method.values))
    .replaceAll('__ROUTES__', JSON.stringify(schema.fields.route.values))
    .replaceAll('__ERROR_CODES__', JSON.stringify(schema.fields.error_code.values))
    .replaceAll('__ERROR_NAMES__', JSON.stringify(schema.fields.error_name.values))
    .replaceAll('__PASSKEY_INFO_EVENTS__', JSON.stringify(PASSKEY_INFO_EVENTS))
    .replaceAll('__DIAGNOSTIC_EVENT_CODES__', JSON.stringify(DIAGNOSTIC_EVENT_CODES));

  const classCapTransforms = Object.fromEntries(
    Object.entries(CAPPED_CLASSES).map(([name, settings]) => [capName(name), perKeyCapTransform(name, settings)]),
  );

  const config = {
    data_dir: dataDir,
    sources: {
      gelf_in: {
        type: 'socket',
        mode: 'udp',
        address: sourceAddress,
        max_length: 262144,
        receive_buffer_bytes: 8388608,
        framing: { method: 'chunked_gelf', chunked_gelf: { decompression: 'Auto' } },
        decoding: { codec: 'bytes' },
      },
    },
    transforms: {
      // Parse GELF manually so malformed inputs cannot echo values through decoder error logs.
      gelf_envelope: remap(['gelf_in'], `packet = string(.message) ?? ""
if length(packet) > 262144 {
  . = {"reason": "oversized"}
} else {
  outer, err = parse_json(packet)
  if err != null || !is_object(outer) || (outer.version != "1.1" && outer.version != "1.0") {
    . = {"reason": "malformed_envelope"}
  } else if exists(outer.partial_message) || exists(outer._partial_message) {
    . = {"reason": "partial"}
  } else {
    label = get(outer, ["_tc.logship"]) ?? null
    . = {"_tc.logship": label, "message": outer.short_message}
  }
}`),
      logship_gate: remap(['gelf_envelope'], `if exists(.reason) {
  . = {"reason": .reason}
} else {
label = string(get(., ["_tc.logship"]) ?? null) ?? ""
raw = .message
reason = ""
if label == "" { reason = "unlabelled" }
else if label != "openkey-api" { reason = "unexpected_label" }
else if exists(.partial_message) { reason = "partial" }
else if !is_string(raw) { reason = "malformed_envelope" }
else if length(string!(raw)) > 65536 { reason = "oversized" }
if reason != "" {
  . = {"reason": reason}
} else {
  parsed, err = parse_json(string!(raw))
  if err != null || !is_object(parsed) { . = {"reason": "non_json"} }
  else if exists(parsed.partial_message) { . = {"reason": "partial"} }
  else {
    level = downcase(string(parsed.level) ?? "")
    gate_event = string(parsed.event) ?? ""
    if !includes(["warn", "error"], level) && !(level == "info" && includes(${JSON.stringify(['request', ...PASSKEY_INFO_EVENTS])}, gate_event)) {
      . = {"reason": "filtered_level"}
    } else {
      . = {"label": label, "parsed": parsed}
    }
  }
}
}`),
      gate_route: {
        type: 'route',
        inputs: ['logship_gate'],
        route: { candidate: 'exists(.parsed)', rejected: 'exists(.reason)' },
      },
      allowlist: remap(['gate_route.candidate'], sanitize, { reroute_dropped: true }),
      gate_counts: remap(
        ['gate_route.rejected', 'gate_route._unmatched', 'allowlist.dropped', 'event_route._unmatched'],
        `reason = .reason
if !includes(${JSON.stringify(schema.fields.reason.values)}, reason) { reason = "invalid_fields" }
. = {"reason": reason, "count": 1}`,
      ),
      gate_reduce: {
        type: 'reduce',
        inputs: ['gate_counts'],
        group_by: ['reason'],
        end_every_period_ms: 60000,
        expire_after_ms: 75000,
        flush_period_ms: 1000,
        merge_strategies: { count: 'sum' },
      },
      gate_output: remap(
        ['gate_reduce'],
        `. = {"ts": format_timestamp!(now(), format: "%Y-%m-%dT%H:%M:%S%.3fZ"), "level": "warn", "event": "logship_gate_summary_total", "svc": "logship", "reason": .reason, "count": .count}`,
      ),
      request_profile: {
        type: 'filter',
        inputs: ['allowlist'],
        condition: `${profileExpression} == "all_requests" || includes(${JSON.stringify(['openkey_api_error', ...PASSKEY_EVENTS, 'openkey_warning', 'openkey_error'])}, .event) || (int(.status) ?? 0) >= 400 || (.event == "openkey_request" && (int(.ms) ?? 0) > ${slowThresholdMs})`,
      },
      event_route: {
        type: 'route',
        inputs: ['request_profile'],
        route: {
          openkey_request_5xx: `.event == "openkey_request" && ${status5xx}`,
          openkey_request_4xx: `.event == "openkey_request" && ${status4xx}`,
          openkey_request_slow: `.event == "openkey_request" && !(${status4xx}) && !(${status5xx})`,
          openkey_approval_passkey: `includes(${JSON.stringify(PASSKEY_EVENTS)}, .event)`,
          openkey_api_error: '.event == "openkey_api_error"',
          diagnostic: '.event == "openkey_warning" || .event == "openkey_error"',
        },
      },
      ...classCapTransforms,
      diagnostic_reduce: {
        type: 'reduce',
        inputs: ['event_route.diagnostic'],
        group_by: ['event', 'event_code', 'level', 'svc', 'error_code'],
        end_every_period_ms: 60000,
        expire_after_ms: 75000,
        flush_period_ms: 1000,
        merge_strategies: { event_count: 'sum', ts: 'discard' },
      },
      diagnostic_output: remap(
        ['diagnostic_reduce'],
        `code = .error_code
. = {"ts": format_timestamp!(now(), format: "%Y-%m-%dT%H:%M:%S%.3fZ"), "level": .level, "event": .event, "svc": "api", "event_code": .event_code, "event_count": .event_count}
if code == "own_node_unreachable" { .error_code = code }`,
      ),
      cap_openkey_diagnostic: flatCapTransform('openkey_diagnostic', ['diagnostic_output'], DIAGNOSTIC_CAP_PER_MINUTE),
      cap_source_global: flatCapTransform(
        'source_global',
        [...Object.keys(CAPPED_CLASSES).map(capName), 'cap_openkey_diagnostic', 'gate_output'],
        GLOBAL_CAP_PER_MINUTE,
      ),
    },
    sinks: {
      betterstack: {
        type: 'http',
        inputs: ['cap_source_global'],
        method: 'post',
        uri: sinkUri,
        encoding: { codec: 'json' },
        framing: { method: 'newline_delimited' },
        compression: 'gzip',
        auth: { strategy: 'bearer', token: token ?? 'SECRET[bs.bs_token]' },
        batch: { max_bytes: 262144, timeout_secs: 1 },
        buffer: { type: 'memory', max_events: 1000, when_full: 'block' },
        request: { timeout_secs: 10, retry_max_duration_secs: 300 },
        healthcheck: { enabled: false },
      },
    },
  };

  if (token === undefined) {
    config.secret = { bs: { type: 'directory', path: `${dataDir}/secrets`, remove_trailing_whitespace: true } };
  }
  return config;
}

/** Validate captured shipped records strictly against log-shipper/fields.json and forbidden-value checks. */
export function assertCapture(events, fields = load('fields.json').services['openkey-api'].fields, forbiddenTokens = []) {
  assert.ok(events.length > 0, 'expected non-empty capture');
  const uuidRegex = new RegExp(fields.request_id.regex);
  for (const event of events) {
    const encoded = JSON.stringify(event);
    for (const forbidden of ['did:pkh:', 'email@example.test', 'Bearer ', ...forbiddenTokens]) {
      assert.equal(encoded.includes(forbidden), false, `forbidden token leaked: ${forbidden}`);
    }
    assert.match(event.ts, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    let allowed;
    if (event.event === 'openkey_request') {
      assert.equal(event.svc, 'api');
      assert.equal(event.level, 'info');
      assert.ok(fields.method.values.includes(event.method));
      assert.ok(fields.route.values.includes(event.route));
      assert.ok(Number.isInteger(event.status) && event.status >= fields.status.min && event.status <= fields.status.max);
      assert.ok(Number.isSafeInteger(event.ms) && event.ms >= fields.ms.min && event.ms <= fields.ms.max);
      allowed = ['ts', 'level', 'event', 'svc', 'method', 'route', 'status', 'ms'];
      if ('request_id' in event) {
        assert.equal(typeof event.request_id, 'string');
        assert.match(event.request_id, uuidRegex);
        allowed.push('request_id');
      }
      if ('request_id_replaced' in event) {
        assert.equal(typeof event.request_id_replaced, 'boolean');
        allowed.push('request_id_replaced');
      }
    } else if (event.event === 'openkey_api_error') {
      assert.equal(event.svc, 'api');
      assert.equal(event.level, 'error');
      allowed = ['ts', 'level', 'event', 'svc'];
      if ('route' in event) {
        assert.ok(fields.route.values.includes(event.route));
        allowed.push('route');
      }
      if ('request_id' in event) {
        assert.equal(typeof event.request_id, 'string');
        assert.match(event.request_id, uuidRegex);
        allowed.push('request_id');
      }
      if ('error_name' in event) {
        assert.ok(fields.error_name.values.includes(event.error_name));
        allowed.push('error_name');
      }
      if ('error_code' in event) {
        assert.ok(fields.error_code.values.includes(event.error_code));
        allowed.push('error_code');
      }
    } else if (PASSKEY_EVENTS.includes(event.event)) {
      assert.equal(event.svc, 'api');
      const expectedLevel = event.event === 'approval_passkey_flow_record_failed'
        ? 'warn'
        : event.event === 'auth_passkey_enrolment_failed'
          ? 'error'
          : 'info';
      assert.equal(event.level, expectedLevel);
      allowed = ['ts', 'level', 'event', 'svc'];
      if ('request_id' in event) {
        assert.equal(typeof event.request_id, 'string');
        assert.match(event.request_id, uuidRegex);
        allowed.push('request_id');
      }
      if ('error_name' in event) {
        assert.ok(fields.error_name.values.includes(event.error_name));
        allowed.push('error_name');
      }
      if ('error_code' in event) {
        assert.ok(fields.error_code.values.includes(event.error_code));
        allowed.push('error_code');
      }
    } else if (event.event === 'openkey_warning' || event.event === 'openkey_error') {
      assert.equal(event.svc, 'api');
      assert.equal(event.level, event.event === 'openkey_warning' ? 'warn' : 'error');
      assert.ok(fields.event_code.values.includes(event.event_code));
      if (event.event === 'openkey_warning' && event.event_code === 'errors_dropped') {
        assert.ok(fields.class.values.includes(event.class));
        assert.ok(Number.isSafeInteger(event.dropped) && event.dropped >= 1);
        assert.equal(event.window_s, 60);
        allowed = ['ts', 'level', 'event', 'svc', 'event_code', 'class', 'dropped', 'window_s'];
      } else {
        assert.ok(Number.isSafeInteger(event.event_count) && event.event_count >= 1);
        allowed = ['ts', 'level', 'event', 'svc', 'event_code', 'event_count'];
        if (event.event_code === 'biometric_retention_sweep_purge_failed' && event.error_code === 'own_node_unreachable') allowed.push('error_code');
      }
    } else if (event.event === 'logship_gate_summary_total') {
      assert.equal(event.svc, 'logship');
      assert.equal(event.level, 'warn');
      assert.ok(fields.reason.values.includes(event.reason));
      assert.ok(Number.isSafeInteger(event.count) && event.count >= 1);
      allowed = ['ts', 'level', 'event', 'svc', 'reason', 'count'];
    } else {
      assert.fail(`unexpected shipped event: ${String(event.event)}`);
    }
    assert.deepEqual(Object.keys(event).sort(), allowed.sort(), `unexpected keys on ${event.event}`);
  }
}

export function hasUdpListener(table, port) {
  const suffix = `:${port.toString(16).padStart(4, '0')}`.toUpperCase();
  return table.split('\n').some(line => {
    const fields = line.trim().split(/\s+/);
    return /^\d+:$/.test(fields[0]) && /^[0-9A-F]{8}:[0-9A-F]{4}$/i.test(fields[1] ?? '') && fields[1].toUpperCase().endsWith(suffix);
  });
}

export function composeVectorConfigJson(options = {}) {
  return JSON.stringify(buildConfig({ ...options, runtimeProfile: true })).replaceAll(
    '${OPENKEY_LOGSHIP_PROFILE}',
    () => '$${OPENKEY_LOGSHIP_PROFILE}',
  );
}

export function checkComposeParity({
  requirePinned = false,
  sinkUri = SINK_URI,
  composePath = resolve(root, 'docker-compose.prod.yml'),
} = {}) {
  if (requirePinned) {
    assertPinnedSinkUri(sinkUri, 'tc3701-logship.mjs SINK_URI');
  }

  const schema = load('fields.json').services['openkey-api'];
  assert.ok(schema.fields.event_code.values.includes('errors_dropped'));
  assert.ok(schema.fields.event_code.values.includes('unlisted_event'));
  assert.deepEqual(
    [...schema.fields.class.values].sort(),
    [...Object.keys(CAPPED_CLASSES), 'openkey_diagnostic', 'source_global'].sort(),
  );

  const result = spawnSync(
    'docker',
    ['compose', '--env-file', '/dev/null', '-f', composePath, 'config', '--no-interpolate', '--no-env-resolution', '--format', 'json'],
    { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 },
  );
  assert.equal(result.status, 0, `compose config failed: ${result.stderr}`);
  const compose = JSON.parse(result.stdout);
  const services = compose.services;

  const api = services.api;
  const apiEnvEntries = Array.isArray(api.environment)
    ? api.environment
    : Object.entries(api.environment ?? {}).map(([k, v]) => `${k}=${v ?? ''}`);
  const nodeEnvEntries = apiEnvEntries.filter(entry => typeof entry === 'string' && entry.startsWith('NODE_ENV='));
  assert.deepEqual(nodeEnvEntries, ['NODE_ENV=production'], 'api service must pin NODE_ENV=production');
  assert.equal(api.labels['tc.logship'], 'openkey-api');
  assert.equal(api.logging.driver, 'gelf');
  assert.equal(api.logging.options['gelf-address'], 'udp://127.0.0.1:12201');
  assert.equal(api.logging.options['gelf-compression-type'], 'none');
  assert.equal(api.logging.options.labels, 'tc.logship');
  assert.equal(api.logging.options.mode, 'non-blocking');
  assert.equal(api.logging.options['max-buffer-size'], '4m');
  assert.equal(api.logging.options['cache-disabled'], 'true');
  assert.equal(api.ports, undefined, 'api must not publish host ports');
  assert.deepEqual(Object.keys(api.networks ?? { default: null }).sort(), ['default']);

  const ingress = services['dstack-ingress'];
  assert.equal(ingress.logging, undefined);
  assert.deepEqual(Object.keys(ingress.networks ?? { default: null }).sort(), ['default']);

  const vector = services.vector;
  assert.equal(vector.image, vectorImage);
  assert.equal(vector.init, true);
  assert.equal(vector.user, '10001:10001');
  assert.equal(vector.read_only, true);
  assert.deepEqual(vector.cap_drop, ['ALL']);
  assert.ok(vector.security_opt.includes('no-new-privileges:true'));
  assert.ok(['64m', '67108864'].includes(String(vector.mem_limit)));
  assert.ok(['64m', '67108864'].includes(String(vector.memswap_limit)));
  assert.equal(Number(vector.cpus), 0.5);
  assert.equal(vector.privileged ?? false, false);
  assert.equal(vector.network_mode, undefined);
  assert.deepEqual(Object.keys(vector.networks), ['logship']);
  assert.equal(compose.networks?.logship?.driver, 'bridge');
  assert.equal(vector.volumes, undefined, 'vector must not mount host, docker, or dstack files');
  assert.deepEqual(vector.tmpfs, ['/var/lib/vector:rw,noexec,nosuid,size=8m,uid=10001,gid=10001,mode=0700']);
  assert.equal(vector.ports.length, 1);
  assert.equal(vector.ports[0].host_ip, '127.0.0.1');
  assert.equal(vector.ports[0].target, 12201);
  assert.equal(String(vector.ports[0].published), '12201');
  assert.equal(vector.ports[0].protocol, 'udp');
  assert.equal(vector.logging.driver, 'json-file');
  assert.equal(vector.logging.options['max-size'], '10m');
  assert.equal(String(vector.logging.options['max-file']), '3');
  assert.equal(vector.environment.OPENKEY_LOGSHIP_PROFILE, '${OPENKEY_LOGSHIP_PROFILE:-errors_slow}');
  assert.equal(vector.environment.BETTERSTACK_SOURCE_TOKEN, '${BETTERSTACK_SOURCE_TOKEN}');
  assert.deepEqual(vector.entrypoint, [...VECTOR_ENTRYPOINT], 'vector entrypoint must match VECTOR_ENTRYPOINT');
  assert.doesNotMatch(
    vector.environment.VECTOR_CONFIG_JSON,
    /(^|[^$])\$\{/,
    'embedded Vector config has unescaped ${...} that Compose would interpolate',
  );
  const embedded = vector.environment.VECTOR_CONFIG_JSON.replaceAll(
    '$${OPENKEY_LOGSHIP_PROFILE}',
    () => '${OPENKEY_LOGSHIP_PROFILE}',
  );
  const parsedEmbedded = JSON.parse(embedded);
  if (requirePinned) {
    assertPinnedSinkUri(parsedEmbedded?.sinks?.betterstack?.uri, 'docker-compose.prod.yml vector sink URI');
  }
  assert.ok(isDeepStrictEqual(parsedEmbedded, buildConfig({ sinkUri, runtimeProfile: true })), 'embedded VECTOR_CONFIG_JSON differs from tc3701-logship.mjs');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [command, ...rest] = process.argv.slice(2);
  if (command === 'print-compose-json') {
    process.stdout.write(`${composeVectorConfigJson()}\n`);
  } else if (command === 'check') {
    const unknown = rest.filter(arg => arg !== '--require-pinned');
    if (unknown.length > 0) throw new Error(`unknown option(s) for check: ${unknown.join(', ')}`);
    const requirePinned = rest.includes('--require-pinned');
    checkComposeParity({ requirePinned });
    console.log(
      requirePinned
        ? 'TC-3701 schema, compose isolation, image pins, pinned sink URI and embedded Vector parity passed'
        : 'TC-3701 schema, compose isolation, image pins and embedded Vector parity passed',
    );
  } else if (command === 'render-tests') {
    const [output, profile = 'errors_slow'] = rest;
    if (!output) throw new Error('usage: tc3701-logship.mjs render-tests OUTPUT [PROFILE]');
    const { requestProfileTests, vectorTests } = await import('../log-shipper/cases.mjs');
    const config = buildConfig({ profile });
    delete config.secret;
    config.sinks = { discard: { type: 'blackhole', inputs: [...config.sinks.betterstack.inputs] } };
    config.tests = [...vectorTests, ...requestProfileTests(profile)];
    writeFileSync(output, `${JSON.stringify(config, null, 2)}\n`);
  } else if (command === 'render-vector') {
    const [output, option, profileOption] = rest;
    if (!output) throw new Error('usage: tc3701-logship.mjs render-vector OUTPUT [LOCAL_SINK_URI|--runtime] [PROFILE] [--data-dir DIR]');
    let dataDir = '/var/lib/vector';
    const dataDirIdx = rest.indexOf('--data-dir');
    if (dataDirIdx !== -1 && rest[dataDirIdx + 1]) dataDir = rest[dataDirIdx + 1];
    if (option === '--runtime') {
      const profile = profileOption && !profileOption.startsWith('--') ? profileOption : 'errors_slow';
      const config = buildConfig({ dataDir, profile, runtimeProfile: true });
      writeFileSync(output, `${JSON.stringify(config, null, 2)}\n`);
    } else {
      const sinkUri = option && !option.startsWith('--') ? option : undefined;
      const profile = profileOption && !profileOption.startsWith('--') ? profileOption : 'errors_slow';
      const config = buildConfig({
        dataDir,
        profile,
        ...(sinkUri ? { sinkUri, token: 'tc3701-synthetic-only' } : {}),
      });
      writeFileSync(output, `${JSON.stringify(config, null, 2)}\n`);
    }
  } else {
    throw new Error('usage: tc3701-logship.mjs <check|print-compose-json|render-tests|render-vector> ...');
  }
}
