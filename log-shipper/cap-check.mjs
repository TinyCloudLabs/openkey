import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CAPPED_CLASSES,
  CAP_WINDOW_SECONDS,
  DIAGNOSTIC_CAP_PER_MINUTE,
  GLOBAL_CAP_PER_MINUTE,
  PASSKEY_EVENTS,
} from './budget.mjs';
import { apiError, apiRequest } from './cases.mjs';
import { assertCapture, buildConfig } from '../scripts/tc3701-logship.mjs';

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const capOf = name => CAPPED_CLASSES[name].capPerMinute;
const perKeyOf = name => CAPPED_CLASSES[name].perKeyCapPerMinute;
const goodId = 'a8098c1a-f86e-4b1f-92a7-4b50b53ec932';

function spawnVectorStdin(vector, config, dir, configName = 'vector.json') {
  const events = [];
  let pending = '';
  return writeFile(join(dir, configName), JSON.stringify(config)).then(() => {
    const child = spawn(vector, ['--config', join(dir, configName)], { env: {}, stdio: ['pipe', 'pipe', 'ignore'] });
    const closed = once(child, 'close');
    child.stdout.on('data', chunk => {
      pending += chunk.toString();
      const lines = pending.split('\n');
      pending = lines.pop();
      for (const line of lines.filter(Boolean)) events.push(JSON.parse(line));
    });
    const send = lines => new Promise((resolveWrite, reject) => {
      child.stdin.write(lines.join(''), error => error ? reject(error) : resolveWrite());
    });
    return { child, closed, events, send };
  });
}

const waitFor = async (predicate, seconds) => {
  for (let attempt = 0; attempt < seconds * 10; attempt++) {
    if (predicate()) return;
    await sleep(100);
  }
  assert.fail('timed out waiting for capped window events');
};

const frame = value => `${JSON.stringify({ version: '1.1', short_message: JSON.stringify(value), '_tc.logship': 'openkey-api' })}\n`;

/**
 * Sub-check A: full compiled pipeline across 3 x 60s cap windows testing per-class + per-key
 * caps and window resets across all five primary classes (sum = 32 + 5 <= GLOBAL_CAP_PER_MINUTE).
 */
async function checkPrimaryClasses(vector, schema) {
  const dir = await mkdtemp(join(tmpdir(), 'tc3701-cap-a-'));
  let proc;
  try {
    const config = buildConfig({ profile: 'errors_slow', token: 'tc3701-synthetic-only', dataDir: dir });
    delete config.secret;
    config.sources = { gelf_in: { type: 'stdin', framing: { method: 'newline_delimited' }, decoding: { codec: 'bytes' } } };
    config.sinks = { out: { type: 'console', inputs: [...config.sinks.betterstack.inputs], target: 'stdout', encoding: { codec: 'json' } } };
    proc = await spawnVectorStdin(vector, config, dir);
    const { events, send } = proc;
    const dropEvents = () => events.filter(e => e.event_code === 'errors_dropped');

    const keysFor = {
      openkey_request_5xx: ['/health', '/api/keys/:keyId/sign/passkey'],
      openkey_request_4xx: ['/health', '/api/keys/:keyId/sign/passkey'],
      openkey_request_slow: ['/health', '/api/keys/:keyId/sign/passkey'],
      openkey_approval_passkey: ['approval_passkey_refused', 'approval_passkey_verified'],
      openkey_api_error: ['/health', '/api/keys/:keyId/sign/passkey', '/api/delegate/complete'],
    };
    const makeLine = (name, keyIndex, seq) => {
      const keys = keysFor[name];
      const key = keys[keyIndex % keys.length];
      if (name === 'openkey_request_5xx') return frame(apiRequest({ route: key, status: 503, ms: seq }));
      if (name === 'openkey_request_4xx') return frame(apiRequest({ route: key, status: 404, ms: seq }));
      if (name === 'openkey_request_slow') return frame(apiRequest({ route: key, status: 200, ms: 1000 + seq }));
      if (name === 'openkey_approval_passkey') return frame({ ts: new Date().toISOString(), level: 'info', event: key, request_id: goodId });
      return frame(apiError({ route: key, error_name: 'Error' }));
    };
    const ofClass = name => events.filter(e => ({
      openkey_request_5xx: e.event === 'openkey_request' && e.status >= 500,
      openkey_request_4xx: e.event === 'openkey_request' && e.status >= 400 && e.status < 500,
      openkey_request_slow: e.event === 'openkey_request' && e.status < 400,
      openkey_approval_passkey: PASSKEY_EVENTS.includes(e.event),
      openkey_api_error: e.event === 'openkey_api_error',
    })[name]);

    // Window 1: overflow every primary class across multiple keys by distinct amounts.
    const over = { openkey_request_5xx: 3, openkey_request_4xx: 5, openkey_request_slow: 4, openkey_approval_passkey: 6, openkey_api_error: 7 };
    for (const [name, extra] of Object.entries(over)) {
      const total = capOf(name) + extra;
      await send(Array.from({ length: total }, (_, idx) => makeLine(name, idx, idx + 1)));
    }
    await waitFor(() => dropEvents().length >= 5, CAP_WINDOW_SECONDS + 30);
    await sleep(2000);
    assert.equal(dropEvents().length, 5, 'expected one errors_dropped per primary class in window 1');
    for (const [name, extra] of Object.entries(over)) {
      const row = dropEvents().filter(e => e.class === name);
      assert.equal(row.length, 1, `expected single drop event for ${name}`);
      assert.equal(row[0].dropped, extra, `window 1 dropped mismatch for ${name}`);
      assert.equal(row[0].window_s, CAP_WINDOW_SECONDS);
      assert.equal(ofClass(name).length, capOf(name), `window 1 shipped count mismatch for ${name}`);
    }

    // Window 2: high-rate single-key flood tests perKeyCapPerMinute isolation.
    const highRate = 100;
    for (const name of Object.keys(over)) {
      await send(Array.from({ length: highRate }, (_, idx) => makeLine(name, 0, 1000 + idx + 1)));
    }
    await waitFor(() => dropEvents().length >= 10, CAP_WINDOW_SECONDS + 30);
    await sleep(2000);
    assert.equal(dropEvents().length, 10, 'expected one errors_dropped per primary class in window 2');
    for (const name of Object.keys(over)) {
      const row = dropEvents().slice(5).filter(e => e.class === name);
      assert.equal(row.length, 1);
      assert.equal(row[0].dropped, highRate - perKeyOf(name), `window 2 single-key cap mismatch for ${name}`);
      assert.equal(ofClass(name).length, capOf(name) + perKeyOf(name));
    }

    // Window 3: counters reset; at-cap classes emit no drop event while overflowing 5xx reports exact extra.
    await send(Array.from({ length: capOf('openkey_request_5xx') + 2 }, (_, idx) => makeLine('openkey_request_5xx', idx, 2000 + idx + 1)));
    await send(Array.from({ length: capOf('openkey_api_error') }, (_, idx) => makeLine('openkey_api_error', idx, 2000 + idx + 1)));
    await waitFor(() => dropEvents().length >= 11, CAP_WINDOW_SECONDS + 30);
    await sleep(2000);
    assert.equal(dropEvents().length, 11);
    assert.equal(dropEvents()[10].class, 'openkey_request_5xx');
    assert.equal(dropEvents()[10].dropped, 2);

    assertCapture(events, schema.services['openkey-api'].fields);
    return { primary_windows: 3, primary_dropped_events: dropEvents().length };
  } finally {
    if (proc) {
      proc.child.stdin.end();
      proc.child.kill('SIGTERM');
      await proc.closed;
    }
    await rm(dir, { recursive: true, force: true });
  }
}

/** Sub-check B: verifies cap_openkey_diagnostic and cap_source_global Lua transforms over a 60s window. */
async function checkDiagnosticAndGlobalCaps(vector, schema) {
  const dir = await mkdtemp(join(tmpdir(), 'tc3701-cap-b-'));
  let procDiag;
  let procGlobal;
  try {
    const base = buildConfig({ profile: 'errors_slow', token: 'tc3701-synthetic-only', dataDir: dir });
    delete base.secret;

    const diagConfig = {
      data_dir: dir,
      sources: { diag_in: { type: 'stdin', decoding: { codec: 'json' } } },
      transforms: {
        strip_meta: { type: 'remap', inputs: ['diag_in'], source: '. = {"ts": .ts, "level": .level, "event": .event, "svc": .svc, "event_code": .event_code, "event_count": .event_count}' },
        cap_openkey_diagnostic: { ...base.transforms.cap_openkey_diagnostic, inputs: ['strip_meta'] },
      },
      sinks: { out: { type: 'console', inputs: ['cap_openkey_diagnostic'], target: 'stdout', encoding: { codec: 'json' } } },
    };
    const globalConfig = {
      data_dir: dir,
      sources: { global_in: { type: 'stdin', decoding: { codec: 'json' } } },
      transforms: {
        strip_meta: { type: 'remap', inputs: ['global_in'], source: '. = {"ts": .ts, "level": .level, "event": .event, "svc": .svc, "method": .method, "route": .route, "status": .status, "ms": .ms}' },
        cap_source_global: { ...base.transforms.cap_source_global, inputs: ['strip_meta'] },
      },
      sinks: { out: { type: 'console', inputs: ['cap_source_global'], target: 'stdout', encoding: { codec: 'json' } } },
    };

    [procDiag, procGlobal] = await Promise.all([
      spawnVectorStdin(vector, diagConfig, dir, 'diag.json'),
      spawnVectorStdin(vector, globalConfig, dir, 'global.json'),
    ]);

    const diagExtra = 5;
    await procDiag.send(Array.from({ length: DIAGNOSTIC_CAP_PER_MINUTE + diagExtra }, (_, i) => `${JSON.stringify({
      ts: '2026-10-16T12:00:00.000Z',
      level: 'warn',
      event: 'openkey_warning',
      svc: 'api',
      event_code: 'unlisted_event',
      event_count: i + 1,
    })}\n`));

    const globalExtra = 12;
    await procGlobal.send(Array.from({ length: GLOBAL_CAP_PER_MINUTE + globalExtra }, (_, i) => `${JSON.stringify({
      ts: '2026-10-16T12:00:00.000Z',
      level: 'info',
      event: 'openkey_request',
      svc: 'api',
      method: 'GET',
      route: '/health',
      status: 500,
      ms: i + 1,
    })}\n`));

    await Promise.all([
      waitFor(() => procDiag.events.some(e => e.event_code === 'errors_dropped'), CAP_WINDOW_SECONDS + 30),
      waitFor(() => procGlobal.events.some(e => e.event_code === 'errors_dropped'), CAP_WINDOW_SECONDS + 30),
    ]);
    await sleep(1500);

    const diagDrops = procDiag.events.filter(e => e.event_code === 'errors_dropped');
    assert.equal(diagDrops.length, 1);
    assert.equal(diagDrops[0].class, 'openkey_diagnostic');
    assert.equal(diagDrops[0].dropped, diagExtra);
    assert.equal(procDiag.events.filter(e => e.event_code !== 'errors_dropped').length, DIAGNOSTIC_CAP_PER_MINUTE);

    const globalDrops = procGlobal.events.filter(e => e.event_code === 'errors_dropped');
    assert.equal(globalDrops.length, 1);
    assert.equal(globalDrops[0].class, 'source_global');
    assert.equal(globalDrops[0].dropped, globalExtra);
    assert.equal(procGlobal.events.filter(e => e.event_code !== 'errors_dropped').length, GLOBAL_CAP_PER_MINUTE);

    assertCapture([...procDiag.events, ...procGlobal.events], schema.services['openkey-api'].fields);
    return { diagnostic_cap: DIAGNOSTIC_CAP_PER_MINUTE, global_cap: GLOBAL_CAP_PER_MINUTE };
  } finally {
    for (const proc of [procDiag, procGlobal]) {
      if (proc) {
        proc.child.stdin.end();
        proc.child.kill('SIGTERM');
        await proc.closed;
      }
    }
    await rm(dir, { recursive: true, force: true });
  }
}

export async function checkCaps(vector) {
  const schema = JSON.parse(await readFile(new URL('./fields.json', import.meta.url), 'utf8'));
  const [primary, secondary] = await Promise.all([
    checkPrimaryClasses(vector, schema),
    checkDiagnosticAndGlobalCaps(vector, schema),
  ]);
  return { status: 'passed', window_s: CAP_WINDOW_SECONDS, ...primary, ...secondary };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (!process.argv[2]) throw new Error('usage: cap-check.mjs VECTOR_BINARY');
  checkCaps(resolve(process.argv[2]))
    .then(result => console.log(JSON.stringify(result)))
    .catch(error => {
      console.log(JSON.stringify({ status: 'failed', reason: String(error?.message ?? error).slice(0, 300) }));
      process.exitCode = 1;
    });
}
