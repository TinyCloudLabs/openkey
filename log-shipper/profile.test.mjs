import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { CAPPED_CLASSES, CAP_WINDOW_SECONDS, GLOBAL_CAP_PER_MINUTE } from './budget.mjs';
import {
  DRAFT_PLACEHOLDER_SINK_URI,
  SINK_URI,
  assertPinnedSinkUri,
  buildConfig,
  checkComposeParity,
  composeVectorConfigJson,
} from '../scripts/tc3701-logship.mjs';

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

test('assertPinnedSinkUri and checkComposeParity --require-pinned enforce a real non-placeholder Better Stack URI', async () => {
  for (const bad of [
    '',
    null,
    123,
    DRAFT_PLACEHOLDER_SINK_URI,
    'https://s0.us-west-2a.betterstackdata.com/',
    'https://s0123.us-west-2a.betterstackdata.com/',
    'https://${BETTERSTACK_HOST}/',
    'http://s2795437.us-west-2a.betterstackdata.com/',
    'https://s2795437.us-west-2a.betterstackdata.com/ingest',
    'https://s2795437.evil.example/',
  ]) {
    assert.throws(() => assertPinnedSinkUri(bad));
  }
  for (const good of [
    'https://s2795437.us-west-2a.betterstackdata.com/',
    'https://s42.eu-nbg-2.betterstackdata.com/',
    'https://s9.betterstackdata.com/',
  ]) {
    assert.doesNotThrow(() => assertPinnedSinkUri(good));
  }

  const cliDefault = spawnSync('node', [resolve(root, 'scripts/tc3701-logship.mjs'), 'check'], { encoding: 'utf8' });
  assert.equal(cliDefault.status, 0, cliDefault.stderr);

  const cliBadFlag = spawnSync('node', [resolve(root, 'scripts/tc3701-logship.mjs'), 'check', '--bogus'], { encoding: 'utf8' });
  assert.notEqual(cliBadFlag.status, 0);

  const cliPinned = spawnSync('node', [resolve(root, 'scripts/tc3701-logship.mjs'), 'check', '--require-pinned'], { encoding: 'utf8' });
  if (SINK_URI === DRAFT_PLACEHOLDER_SINK_URI) {
    assert.notEqual(cliPinned.status, 0);
  } else {
    assert.equal(cliPinned.status, 0, cliPinned.stderr);
  }

  const dir = await mkdtemp(join(tmpdir(), 'tc3701-pinned-compose-'));
  try {
    const composeSrc = await readFile(resolve(root, 'docker-compose.prod.yml'), 'utf8');
    const draftPath = join(dir, 'docker-compose.draft.yml');
    const draftJson = JSON.stringify(composeVectorConfigJson({ sinkUri: DRAFT_PLACEHOLDER_SINK_URI }));
    const currentJson = JSON.stringify(composeVectorConfigJson());
    assert.equal(composeSrc.includes(currentJson), true);
    await writeFile(draftPath, composeSrc.replace(currentJson, () => draftJson));
    assert.throws(() => checkComposeParity({ requirePinned: true, sinkUri: DRAFT_PLACEHOLDER_SINK_URI, composePath: draftPath }));

    const realUri = 'https://s2795437.us-west-2a.betterstackdata.com/';
    const pinnedPath = join(dir, 'docker-compose.pinned.yml');
    const pinnedJson = JSON.stringify(composeVectorConfigJson({ sinkUri: realUri }));
    await writeFile(pinnedPath, composeSrc.replace(currentJson, () => pinnedJson));
    assert.throws(() => checkComposeParity({ requirePinned: true, sinkUri: DRAFT_PLACEHOLDER_SINK_URI, composePath: pinnedPath }));
    assert.throws(() => checkComposeParity({ requirePinned: true, sinkUri: realUri, composePath: draftPath }));
    assert.doesNotThrow(() => checkComposeParity({ requirePinned: true, sinkUri: realUri, composePath: pinnedPath }));

    for (const badNodeEnv of ['NODE_ENV=test', 'NODE_ENV=${NODE_ENV}']) {
      const badEnvPath = join(dir, 'docker-compose.bad-env.yml');
      assert.equal(composeSrc.includes('NODE_ENV=production'), true);
      await writeFile(badEnvPath, composeSrc.replace('NODE_ENV=production', badNodeEnv));
      assert.throws(() => checkComposeParity({ composePath: badEnvPath }));
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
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

    for (const blankToken of [' ', '   ', '\t\n\r ']) {
      const blank = run({ OPENKEY_LOGSHIP_PROFILE: 'errors_slow', BETTERSTACK_SOURCE_TOKEN: blankToken, VECTOR_CONFIG_JSON: '{}' });
      assert.equal(blank.status, 78);
    }
    await assert.rejects(() => stat(join(dataDir, 'secrets/bs_token')));
    await assert.rejects(() => stat(argsDump));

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
