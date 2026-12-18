import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { CAPPED_CLASSES, CAP_WINDOW_SECONDS, GLOBAL_CAP_PER_MINUTE } from './budget.mjs';
import { buildConfig, checkComposeParity } from '../scripts/tc3701-logship.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

test('invalid profile, threshold, runtimeProfile, and sinkUri fail closed', () => {
  for (const profile of [null, '', 'error_slow', 'WARN', true, 42, {}]) {
    assert.throws(() => buildConfig({ profile }));
  }
  for (const slowThresholdMs of ['1000', null, -1, 0.5, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => buildConfig({ slowThresholdMs }));
  }
  for (const runtimeProfile of [null, 'true', 1, {}]) {
    assert.throws(() => buildConfig({ runtimeProfile }));
  }
  for (const sinkUri of [
    '',
    'https://${BETTERSTACK_HOST}/',
    'https://evil.example/',
    'http://s2795437.us-west-2a.betterstackdata.com/',
    'https://s12345.us-west-2a.betterstackdata.com/extra',
  ]) {
    assert.throws(() => buildConfig({ sinkUri }));
  }
});

test('sink receives only cap_source_global, and every class uses Lua v2 60s window caps', () => {
  for (const profile of ['errors_slow', 'all_requests']) {
    const { sinks, transforms } = buildConfig({ profile });
    assert.deepEqual(sinks.betterstack.inputs, ['cap_source_global']);
    assert.deepEqual(
      Object.keys(transforms.event_route.route),
      ['openkey_request_5xx', 'openkey_request_4xx', 'openkey_request_slow', 'openkey_approval_passkey', 'openkey_api_error', 'diagnostic'],
    );
    assert.equal(CAP_WINDOW_SECONDS, 60);
    for (const [name, { capPerMinute, perKeyCapPerMinute, keyField }] of Object.entries(CAPPED_CLASSES)) {
      const cap = transforms[`cap_${name}`];
      assert.equal(cap.type, 'lua');
      assert.equal(cap.version, '2');
      assert.deepEqual(cap.inputs, [`event_route.${name}`]);
      assert.deepEqual(cap.hooks, { process: 'process' });
      assert.deepEqual(cap.timers, [{ interval_seconds: 60, handler: 'flush' }]);
      assert.match(cap.source, new RegExp(`^local class = "${name}"$`, 'm'));
      assert.match(cap.source, new RegExp(`^local cap = ${capPerMinute}$`, 'm'));
      assert.match(cap.source, new RegExp(`^local per_key_cap = ${perKeyCapPerMinute}$`, 'm'));
      assert.match(cap.source, new RegExp(`^local key_field = "${keyField}"$`, 'm'));
      assert.equal(sinks.betterstack.inputs.includes(`event_route.${name}`), false);
    }

    const globalCap = transforms.cap_source_global;
    assert.equal(globalCap.type, 'lua');
    assert.equal(globalCap.version, '2');
    assert.match(globalCap.source, new RegExp(`^local cap = ${GLOBAL_CAP_PER_MINUTE}$`, 'm'));
    assert.deepEqual(globalCap.inputs, [
      ...Object.keys(CAPPED_CLASSES).map(name => `cap_${name}`),
      'cap_openkey_diagnostic',
      'gate_output',
    ]);

    const types = Object.values(transforms).map(node => node.type);
    assert.equal(types.filter(type => type === 'lua').length, 7);
    for (const forbidden of ['throttle', 'sample', 'dedupe']) assert.equal(types.includes(forbidden), false);
  }
});

test('compose parity passes without env interpolation', () => {
  checkComposeParity();
});

test('vector compose entrypoint fails closed (exit 78) on bad profile or missing token and scrubs env before exec', async () => {
  const rendered = spawnSync(
    'docker',
    ['compose', '--env-file', '/dev/null', '-f', resolve(root, 'docker-compose.prod.yml'), 'config', '--no-interpolate', '--no-env-resolution', '--format', 'json'],
    { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 },
  );
  assert.equal(rendered.status, 0, rendered.stderr);
  const compose = JSON.parse(rendered.stdout);
  const rawEntrypoint = compose.services.vector.entrypoint;
  assert.deepEqual(rawEntrypoint.slice(0, 2), ['/bin/sh', '-ec']);

  const dir = await mkdtemp(join(tmpdir(), 'tc3701-entrypoint-'));
  try {
    const binDir = join(dir, 'bin');
    const dataDir = join(dir, 'var-lib-vector');
    const envDump = join(dir, 'env.txt');
    const argsDump = join(dir, 'args.txt');
    await spawnSync('mkdir', ['-p', binDir]);
    const stubVector = join(binDir, 'vector');
    await writeFile(stubVector, `#!/bin/sh\nprintf '%s\n' "$@" > ${JSON.stringify(argsDump)}\nenv > ${JSON.stringify(envDump)}\n`);
    await chmod(stubVector, 0o755);

    const script = rawEntrypoint[2].replaceAll('$$', '$').replaceAll('/var/lib/vector', dataDir);
    const run = env => spawnSync('/bin/sh', ['-ec', script], {
      env: { PATH: `${binDir}:${process.env.PATH ?? '/usr/bin:/bin'}`, ...env },
      encoding: 'utf8',
    });

    const badProfile = run({ OPENKEY_LOGSHIP_PROFILE: 'invalid', BETTERSTACK_SOURCE_TOKEN: 'tok', VECTOR_CONFIG_JSON: '{}' });
    assert.equal(badProfile.status, 78);

    const emptyToken = run({ OPENKEY_LOGSHIP_PROFILE: 'errors_slow', BETTERSTACK_SOURCE_TOKEN: '', VECTOR_CONFIG_JSON: '{}' });
    assert.equal(emptyToken.status, 78);

    const unsetToken = run({ OPENKEY_LOGSHIP_PROFILE: 'errors_slow', VECTOR_CONFIG_JSON: '{}' });
    assert.equal(unsetToken.status, 78);

    const valid = run({ OPENKEY_LOGSHIP_PROFILE: 'errors_slow', BETTERSTACK_SOURCE_TOKEN: 'tc3701-test-token', VECTOR_CONFIG_JSON: '{"ok":true}' });
    assert.equal(valid.status, 0, valid.stderr);
    assert.equal(await readFile(join(dataDir, 'secrets/bs_token'), 'utf8'), 'tc3701-test-token');
    assert.equal(await readFile(join(dataDir, 'runtime.json'), 'utf8'), '{"ok":true}');
    assert.equal((await stat(join(dataDir, 'secrets'))).mode & 0o777, 0o700);
    assert.equal((await stat(join(dataDir, 'secrets/bs_token'))).mode & 0o777, 0o600);
    assert.equal(await readFile(argsDump, 'utf8'), `--config\n${dataDir}/runtime.json\n`);
    const capturedEnv = await readFile(envDump, 'utf8');
    assert.equal(capturedEnv.includes('BETTERSTACK_SOURCE_TOKEN='), false);
    assert.equal(capturedEnv.includes('VECTOR_CONFIG_JSON='), false);
    assert.equal(capturedEnv.includes('OPENKEY_LOGSHIP_PROFILE=errors_slow'), true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
