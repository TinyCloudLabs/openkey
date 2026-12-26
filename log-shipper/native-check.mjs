import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { PASSKEY_EVENTS } from './budget.mjs';
import { apiError, apiRequest, canary } from './cases.mjs';
import { assertCapture, buildConfig, hasUdpListener } from '../scripts/tc3701-logship.mjs';

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const goodId = 'a8098c1a-f86e-4b1f-92a7-4b50b53ec932';

/** Real native Vector, UDP GELF framing, gzip HTTP capture, and zero-canary console assertions. */
export async function checkNativeVector(vector) {
  const dir = await mkdtemp(join(tmpdir(), 'tc3701-native-'));
  const events = [];
  let malformedHttp = false;
  const server = createServer(async (request, response) => {
    try {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      let body = Buffer.concat(chunks);
      if (request.headers['content-encoding'] === 'gzip') body = gunzipSync(body);
      for (const line of body.toString().split('\n').filter(Boolean)) events.push(JSON.parse(line));
      response.writeHead(200).end();
    } catch {
      malformedHttp = true;
      response.writeHead(400).end();
    }
  });
  let child;
  let closed;
  let consoleText = '';
  let overflow = false;
  const udp = createSocket('udp4');
  try {
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    await new Promise(resolve => udp.bind(0, '127.0.0.1', resolve));
    const port = udp.address().port;
    await new Promise(resolve => udp.close(resolve));

    const config = buildConfig({
      profile: 'errors_slow',
      dataDir: dir,
      sourceAddress: `127.0.0.1:${port}`,
      sinkUri: `http://127.0.0.1:${server.address().port}/`,
      token: 'tc3701-synthetic-only',
    });
    delete config.secret;
    const path = join(dir, 'vector.json');
    await writeFile(path, JSON.stringify(config));

    child = spawn(vector, ['--config', path], { env: {}, stdio: ['ignore', 'pipe', 'pipe'] });
    closed = once(child, 'close');
    const collect = chunk => {
      consoleText += chunk.toString();
      if (Buffer.byteLength(consoleText) > 524288) {
        overflow = true;
        consoleText = consoleText.slice(-524288);
      }
    };
    child.stdout.on('data', collect);
    child.stderr.on('data', collect);

    let bound = false;
    for (let attempt = 0; attempt < 250; attempt++) {
      if (child.exitCode !== null) break;
      bound = hasUdpListener(await readFile('/proc/net/udp', 'utf8'), port);
      if (bound) break;
      await sleep(20);
    }
    assert.equal(bound, true, 'native UDP listener did not become ready');

    const sender = createSocket('udp4');
    const send = packet => new Promise((resolveSend, reject) => {
      sender.send(Buffer.from(packet), port, '127.0.0.1', error => error ? reject(error) : resolveSend());
    });
    const frame = (value, label = 'openkey-api', extras = {}) => JSON.stringify({
      version: '1.1',
      host: canary,
      timestamp: Date.now() / 1000,
      level: 6,
      short_message: JSON.stringify(value),
      '_tc.logship': label,
      ...extras,
    });

    try {
      await send(frame(apiRequest({ route: '/health', method: 'GET', status: 200, ms: 5, request_id: goodId, authorization: canary })));
      await send(frame(apiRequest({ route: '/api/keys/:keyId/sign/passkey', method: 'POST', status: 200, ms: 1500, request_id: goodId })));
      await send(frame(apiRequest({ route: '/api/auth/*', method: 'POST', status: 401, ms: 20, request_id: goodId })));
      await send(frame(apiError({ route: '/api/delegate/complete', error_name: 'Error', error_code: 'P2002', secret: canary })));
      for (const ev of PASSKEY_EVENTS) {
        const level = ev === 'approval_passkey_flow_record_failed' ? 'warn' : ev === 'auth_passkey_enrolment_failed' ? 'error' : 'info';
        await send(frame({ ts: new Date().toISOString(), level, event: ev, request_id: goodId, error_name: 'Error', assertion: canary }));
      }
      await send(frame({ ts: new Date().toISOString(), level: 'warn', event: 'biometric_retention_sweep_purge_failed', count: 7, error_code: 'own_node_unreachable', user_id: canary }));
      await send(frame({ ts: new Date().toISOString(), level: 'warn', event: 'biometric_retention_sweep_purge_failed', count: 3, error_code: canary }));
      // Malformed GELF packet & canary envelope extras must never leak to wire or console.
      await send(frame(apiRequest({ route: '/health', status: 503, ms: 1 }), 'openkey-api', { level: canary, full_message: canary }));
      await send(`{"version":"1.1","short_message":"${canary}`);
    } finally {
      sender.close();
    }

    const expectedMinRequests = 3; // slow 200 + 401 + 503 (fast 200 filtered by errors_slow)
    for (let attempt = 0; attempt < 300; attempt++) {
      const reqCount = events.filter(e => e.event === 'openkey_request').length;
      const errCount = events.filter(e => e.event === 'openkey_api_error').length;
      const pkCount = events.filter(e => PASSKEY_EVENTS.includes(e.event)).length;
      if (reqCount >= expectedMinRequests && errCount >= 1 && pkCount >= PASSKEY_EVENTS.length) break;
      await sleep(30);
    }

    child.kill('SIGTERM');
    await closed;
    child = undefined;

    const schema = JSON.parse(await readFile(new URL('./fields.json', import.meta.url), 'utf8'));
    assertCapture(events, schema.services['openkey-api'].fields, [canary, 'TC3701_SYNTHETIC', 'tc3701-synthetic-only']);
    assert.equal(malformedHttp, false);
    assert.equal(overflow, false);
    assert.equal(consoleText.split(canary).length - 1, 0, 'canary leaked to Vector console');

    const requests = events.filter(e => e.event === 'openkey_request').length;
    const apiErrors = events.filter(e => e.event === 'openkey_api_error').length;
    const passkeys = events.filter(e => PASSKEY_EVENTS.includes(e.event)).length;
    assert.equal(requests, expectedMinRequests);
    assert.equal(apiErrors, 1);
    assert.equal(passkeys, PASSKEY_EVENTS.length);
    const purges = events.filter(e => e.event_code === 'biometric_retention_sweep_purge_failed');
    assert.equal(purges.length, 2);
    assert.equal(purges.find(e => e.error_code === 'own_node_unreachable')?.event_count, 7);
    assert.equal(purges.find(e => !('error_code' in e))?.event_count, 3);

    return {
      status: 'passed',
      request_events: requests,
      api_error_events: apiErrors,
      passkey_events: passkeys,
      console_canary_hits: 0,
    };
  } finally {
    if (child) {
      child.kill('SIGTERM');
      await closed;
    }
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (!process.argv[2]) throw new Error('usage: native-check.mjs VECTOR_BINARY');
  checkNativeVector(resolve(process.argv[2]))
    .then(result => console.log(JSON.stringify(result)))
    .catch(error => {
      console.log(JSON.stringify({ status: 'failed', reason: String(error?.message ?? error).slice(0, 300) }));
      process.exitCode = 1;
    });
}
