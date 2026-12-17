import { describe, expect, test } from 'bun:test';
import {
  DEFAULT_PHALA_APP_ID,
  ETHEREUM_KEYS_ROW_THRESHOLD,
  checkFleetStability,
  classifyCvmOs,
  ethereumKeysRowReport,
  inspectProductionFleet,
  parsePreLaunchScriptMetadata,
  publicAudience,
  resolveAppId,
  selectActiveFleet,
} from './inspect-api-production';

describe('ethereumKeysRowReport', () => {
  test('the stop line is one million rows', () => {
    expect(ETHEREUM_KEYS_ROW_THRESHOLD).toBe(1_000_000);
  });

  test('reports the count and a false flag at and below the stop line', () => {
    expect(ethereumKeysRowReport(0)).toEqual({ ethereum_keys_rows: 0, ethereum_keys_rows_over_threshold: false });
    expect(ethereumKeysRowReport(1_000_000)).toEqual({ ethereum_keys_rows: 1_000_000, ethereum_keys_rows_over_threshold: false });
  });

  test('flags a table over the stop line', () => {
    expect(ethereumKeysRowReport(1_000_001)).toEqual({ ethereum_keys_rows: 1_000_001, ethereum_keys_rows_over_threshold: true });
  });

  test('reports nothing but the count and the flag', () => {
    expect(Object.keys(ethereumKeysRowReport(5)).sort()).toEqual(['ethereum_keys_rows', 'ethereum_keys_rows_over_threshold']);
  });
});

import { createHash } from 'node:crypto';

const APP_ID = DEFAULT_PHALA_APP_ID;
const PINNED_NAME = 'dstack-0.6.6';
const PINNED_HASH = '5aa762ee7cddc62174c13e1081d56f7ab2a9aebc513973a1d63b3775fda250ec';
const SWITCH_NAME = 'dstack-0.5.15';
const SWITCH_HASH = '4597735f1a38ad8ec9f781356b88737fc052062deb7c9aaa4be89bf1b35643ca';

const UUID_1 = '11111111-1111-4111-8111-111111111111';
const UUID_2 = '22222222-2222-4222-8222-222222222222';
const UUID_3 = '33333333-3333-4333-8333-333333333333';

const SCRIPT_V21 = '#!/bin/bash\necho "Running Phala Cloud Pre-Launch Script v0.0.21"\n';
const SCRIPT_V21_HASH = createHash('sha256').update(SCRIPT_V21, 'utf8').digest('hex');
const SCRIPT_V12 = '#!/bin/bash\necho "Running Phala Cloud Pre-Launch Script v0.0.12"\n# SECRET_MARKER_NEVER_LOG\n';
const SCRIPT_V12_HASH = createHash('sha256').update(SCRIPT_V12, 'utf8').digest('hex');

const IMAGE_A = 'skgbafa/openkey-api@sha256:' + 'aa'.repeat(32);
const IMAGE_B = 'skgbafa/openkey-api@sha256:' + 'bb'.repeat(32);

function composeYaml(image: string, extraEnv: string[] = []): string {
  const envs = ['NODE_ENV=production', 'OAUTH_VALID_AUDIENCES=https://openkey.so', ...extraEnv];
  return [
    'services:',
    '  api:',
    `    image: ${image}`,
    '    environment:',
    ...envs.map((entry) => `      - ${entry}`),
    '',
  ].join('\n');
}

function makeCvm(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    name: 'openkey-api',
    vm_uuid: UUID_1,
    app_id: APP_ID,
    instance_id: 'a'.repeat(40),
    status: 'running',
    in_progress: false,
    deleted_at: null,
    compose_hash: 'c'.repeat(64),
    docker_compose_hash: 'd'.repeat(64),
    pre_launch_script_hash: 'e'.repeat(64),
    encrypted_env_hash: null,
    os: {
      name: PINNED_NAME,
      is_dev: false,
      os_image_hash: PINNED_HASH,
    },
    gateway: {
      base_domain: 'dstack-pha1-prod5.phala.network',
    },
    ...overrides,
  };
}

function baseEnv(extra: Record<string, string | undefined> = {}): Record<string, string | undefined> {
  return {
    PHALA_APP_ID: APP_ID,
    PHALA_OS_IMAGE: PINNED_NAME,
    PHALA_OS_IMAGE_HASH: PINNED_HASH,
    PHALA_OS_SWITCH_FROM: SWITCH_NAME,
    PHALA_OS_SWITCH_FROM_HASH: SWITCH_HASH,
    ...extra,
  };
}

describe('scripts/inspect-api-production (multi-CVM)', () => {
  test('inspects a single pinned CVM and checks pre-launch script hash', async () => {
    const logs: string[] = [];
    const cvm = makeCvm();
    const report = await inspectProductionFleet({
      phalaGet: (path) => {
        if (path === `/apps/${APP_ID}/cvms`) return [cvm];
        if (path === `/cvms/${UUID_1}/compose_file`) {
          return { docker_compose_file: composeYaml(IMAGE_A), pre_launch_script: SCRIPT_V21 };
        }
        throw new Error(`unexpected path: ${path}`);
      },
      inspectImageDigest: () => `sha256:${'aa'.repeat(32)}`,
      readCandidateCompose: async () => composeYaml('${DOCKER_IMAGE}'),
      readExpectedPreLaunchSha256: async () => `${SCRIPT_V21_HASH}  prelaunch.sh\n`,
      env: baseEnv(),
      log: (line) => logs.push(line),
    });

    expect(report.instance_count).toBe(1);
    expect(report.fleet_consistent).toBe(true);
    expect(report.switch_required_vm_uuids).toEqual([]);
    expect(report.image).toBe(IMAGE_A);
    expect(report.rollback_image).toBe(IMAGE_A);
    expect(report.rollback_images).toEqual([IMAGE_A]);
    expect(report.instances[0]?.pre_launch_script).toEqual({
      sha256: SCRIPT_V21_HASH,
      version: 'v0.0.21',
      matches_repo: true,
    });
  });

  test('inspects multi-CVM mixed OS fleet, deduplicates image digest lookups, and never logs script body', async () => {
    const logs: string[] = [];
    let inspectCalls = 0;
    const cvm2 = makeCvm({
      vm_uuid: UUID_2,
      instance_id: 'b'.repeat(40),
      os: { name: SWITCH_NAME, is_dev: false, os_image_hash: SWITCH_HASH },
      gateway: { base_domain: 'dstack-pha2-prod5.phala.network' },
    });
    const cvm1 = makeCvm({ vm_uuid: UUID_1 });
    const deleted = makeCvm({ vm_uuid: UUID_3, deleted_at: '2026-12-01T00:00:00Z', status: 'stopped' });

    const report = await inspectProductionFleet({
      phalaGet: (path) => {
        if (path === `/apps/${APP_ID}/cvms`) return [cvm2, deleted, cvm1];
        if (path === `/cvms/${UUID_1}/compose_file`) {
          return { docker_compose_file: composeYaml(IMAGE_A), pre_launch_script: SCRIPT_V21 };
        }
        if (path === `/cvms/${UUID_2}/compose_file`) {
          return { docker_compose_file: composeYaml(IMAGE_A), pre_launch_script: SCRIPT_V12 };
        }
        throw new Error(`unexpected path: ${path}`);
      },
      inspectImageDigest: () => {
        inspectCalls += 1;
        return `sha256:${'aa'.repeat(32)}`;
      },
      readCandidateCompose: async () => composeYaml('${DOCKER_IMAGE}'),
      readExpectedPreLaunchSha256: async () => `${SCRIPT_V21_HASH}  prelaunch.sh\n`,
      env: baseEnv(),
      log: (line) => logs.push(line),
    });

    expect(inspectCalls).toBe(1);
    expect(report.instance_count).toBe(2);
    expect(report.instances.map((i) => i.vm_uuid)).toEqual([UUID_1, UUID_2]);
    expect(report.switch_required_vm_uuids).toEqual([UUID_2]);
    expect(report.fleet_consistent).toBe(false);
    expect(report.image).toBe(IMAGE_A);
    expect(report.instances[1]?.os_state).toBe('switch_from');
    expect(report.instances[1]?.pre_launch_script).toEqual({
      sha256: SCRIPT_V12_HASH,
      version: 'v0.0.12',
      matches_repo: false,
    });
    const combinedLogs = logs.join('\n');
    expect(combinedLogs).toContain('WARNING: Active CVMs diverge');
    expect(combinedLogs).not.toContain('SECRET_MARKER_NEVER_LOG');
  });

  test('detects multi-CVM image skew across 3 homogeneous-OS CVMs', async () => {
    const logs: string[] = [];
    const fleet = [
      makeCvm({ vm_uuid: UUID_1 }),
      makeCvm({ vm_uuid: UUID_2, instance_id: 'b'.repeat(40) }),
      makeCvm({ vm_uuid: UUID_3, instance_id: 'c'.repeat(40) }),
    ];

    const report = await inspectProductionFleet({
      phalaGet: (path) => {
        if (path === `/apps/${APP_ID}/cvms`) return fleet;
        if (path === `/cvms/${UUID_1}/compose_file` || path === `/cvms/${UUID_2}/compose_file`) {
          return { docker_compose_file: composeYaml(IMAGE_A), pre_launch_script: SCRIPT_V21 };
        }
        if (path === `/cvms/${UUID_3}/compose_file`) {
          return { docker_compose_file: composeYaml(IMAGE_B, ['EXTRA_FLAG=1']), pre_launch_script: SCRIPT_V21 };
        }
        throw new Error(`unexpected path: ${path}`);
      },
      inspectImageDigest: (img) => `sha256:${img.split('sha256:')[1]}`,
      readCandidateCompose: async () => composeYaml('${DOCKER_IMAGE}'),
      readExpectedPreLaunchSha256: async () => `${SCRIPT_V21_HASH}  prelaunch.sh\n`,
      env: baseEnv(),
      log: (line) => logs.push(line),
    });

    expect(report.instance_count).toBe(3);
    expect(report.fleet_consistent).toBe(false);
    expect(report.image).toBeNull();
    expect(report.rollback_image).toBeNull();
    expect(report.rollback_images).toEqual([IMAGE_A, IMAGE_B]);
    expect(report.instances[2]?.changed_environment_keys).toEqual(['EXTRA_FLAG']);
  });

  test('fails closed on invalid fleet states', () => {
    expect(() => resolveAppId({ PHALA_APP_ID: 'not-an-app-id' })).toThrow();
    expect(() => selectActiveFleet({}, APP_ID)).toThrow();
    expect(() => selectActiveFleet([], APP_ID)).toThrow();
    expect(() => selectActiveFleet([makeCvm({ deleted_at: '2026-12-01T00:00:00Z' })], APP_ID)).toThrow();
    expect(() => selectActiveFleet([makeCvm({ app_id: '0'.repeat(40) })], APP_ID)).toThrow();
    expect(() => selectActiveFleet([makeCvm({ vm_uuid: 'bad-uuid' })], APP_ID)).toThrow();
    expect(() => selectActiveFleet([makeCvm(), makeCvm()], APP_ID)).toThrow();
    expect(() => selectActiveFleet([makeCvm({ status: 'stopped' })], APP_ID)).toThrow();
    expect(() => selectActiveFleet([makeCvm({ in_progress: true })], APP_ID)).toThrow();
  });

  test('fails closed on dev OS, wrong OS hash, fleet mutation, and non-public audience', () => {
    expect(() =>
      classifyCvmOs(makeCvm({ os: { name: PINNED_NAME, is_dev: true, os_image_hash: PINNED_HASH } }), baseEnv()),
    ).toThrow();
    expect(() =>
      classifyCvmOs(makeCvm({ os: { name: PINNED_NAME, is_dev: false, os_image_hash: 'bad' } }), baseEnv()),
    ).toThrow();
    expect(() =>
      classifyCvmOs(makeCvm({ os: { name: SWITCH_NAME, is_dev: false, os_image_hash: SWITCH_HASH } }), {
        PHALA_OS_IMAGE: PINNED_NAME,
        PHALA_OS_IMAGE_HASH: PINNED_HASH,
      }),
    ).toThrow();

    expect(() => checkFleetStability([makeCvm()], [makeCvm({ compose_hash: 'f'.repeat(64) })])).toThrow();
    expect(() => checkFleetStability([makeCvm()], [makeCvm({ in_progress: true })])).toThrow();
    expect(() =>
      checkFleetStability(
        [makeCvm()],
        [makeCvm({ os: { name: SWITCH_NAME, is_dev: false, os_image_hash: SWITCH_HASH } })],
      ),
    ).toThrow();

    expect(() => publicAudience('http://openkey.so')).toThrow();
    expect(() => publicAudience('https://user:pass@openkey.so')).toThrow();
    expect(publicAudience('${OAUTH_VALID_AUDIENCES:-https://openkey.so}')).toBe(
      '${OAUTH_VALID_AUDIENCES:-https://openkey.so}',
    );
  });

  test('parsePreLaunchScriptMetadata handles missing or unversioned scripts safely', () => {
    expect(parsePreLaunchScriptMetadata(null, SCRIPT_V21_HASH)).toEqual({
      sha256: null,
      version: null,
      matches_repo: false,
    });
    expect(parsePreLaunchScriptMetadata('echo custom', SCRIPT_V21_HASH).version).toBeNull();
  });
});
