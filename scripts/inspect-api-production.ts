#!/usr/bin/env bun

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createPrismaClient } from '../packages/db/src/index';
import {
  partitionPreTc488Migrations,
  selectProductionMigrationMode,
  type MigrationRow,
} from './deploy-production-migrations';

const repoRoot = resolve(import.meta.dir, '..');

// Naomi's stop line for the ethereum_keys table size before the organisation-custody migrations run
// (their CHECK scans the whole table under an exclusive lock). More rows than this: stop and ask.
export const ETHEREUM_KEYS_ROW_THRESHOLD = 1_000_000;

// The fixed, count-only report: no identifier or value of any row is ever read or printed.
export function ethereumKeysRowReport(rows: number) {
  return {
    ethereum_keys_rows: rows,
    ethereum_keys_rows_over_threshold: rows > ETHEREUM_KEYS_ROW_THRESHOLD,
  };
}

export const DEFAULT_PHALA_APP_ID = 'b7d6e87778f73904a8f5fd26e4d0f1d1310234be';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const APP_ID_REGEX = /^[0-9a-f]{40}$/;

export type OsMatchState = 'pinned' | 'switch_from';

export interface PreLaunchScriptMetadata {
  sha256: string | null;
  version: string | null;
  matches_repo: boolean;
}

export interface InspectedCvm {
  name: string | null;
  vm_uuid: string;
  app_id: string;
  instance_id: string | null;
  status: string;
  os_name: string | null;
  os_image_hash: string | null;
  os_state: OsMatchState;
  gateway_base_domain: string | null;
  image: string;
  rollback_image: string;
  compose_sha256: string;
  changed_environment_keys: string[];
  live_audience_expression: string | null;
  pre_launch_script: PreLaunchScriptMetadata;
}

export interface FleetInspectionReport {
  observed_at: string;
  app_id: string;
  instance_count: number;
  fleet_consistent: boolean;
  switch_required_vm_uuids: string[];
  rollback_images: string[];
  image: string | null;
  rollback_image: string | null;
  compose_sha256: string | null;
  changed_environment_keys: string[] | null;
  live_audience_expression: string | null;
  candidate_audience_expression: string | null;
  instances: InspectedCvm[];
}

export interface InspectFleetDeps {
  phalaGet: (path: string) => unknown;
  inspectImageDigest: (image: string) => string;
  readCandidateCompose: () => Promise<string>;
  readExpectedPreLaunchSha256: () => Promise<string>;
  env: Record<string, string | undefined>;
  log: (line: string) => void;
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Expected an object in production metadata');
  }
  return value as Record<string, unknown>;
}

function text(value: unknown): string {
  if (typeof value !== 'string') throw new Error('Expected a string in production metadata');
  return value;
}

function optionalText(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function command(binary: string, args: string[]): string {
  const result = spawnSync(binary, args, { encoding: 'utf8', timeout: 60_000 });
  // Provider errors can include credentials or compose contents. Never echo them.
  if (result.status !== 0) throw new Error(`${binary} read-only inspection failed`);
  return result.stdout;
}

function defaultPhalaGet(path: string): unknown {
  return JSON.parse(command('phala', ['api', path, '--api-version', '2026-11-11']));
}

function defaultInspectImageDigest(image: string): string {
  const inspection = command('docker', ['buildx', 'imagetools', 'inspect', image]);
  const digest = /^Digest:\s+(sha256:[a-f0-9]{64})\s*$/m.exec(inspection)?.[1];
  if (!digest) throw new Error('Could not resolve the immutable rollback image digest');
  return digest;
}

function apiService(compose: unknown): Record<string, unknown> {
  return record(record(record(compose).services).api);
}

function environment(service: Record<string, unknown>): Map<string, string> {
  if (!Array.isArray(service.environment)) throw new Error('Expected compose environment list');
  return new Map(
    service.environment.map((entry: unknown) => {
      const value = text(entry);
      const separator = value.indexOf('=');
      const key = value.slice(0, separator);
      if (separator < 1 || !/^[A-Z][A-Z0-9_]*$/.test(key)) throw new Error('Invalid environment key');
      return [key, value.slice(separator + 1)];
    }),
  );
}

export function publicAudience(expression: string | undefined): string | null {
  if (expression === undefined) return null;
  const literal = expression.replace(/^\$\{OAUTH_VALID_AUDIENCES(?::-([^{}]*))?\}/, '$1');
  for (const audience of literal.split(',').filter(Boolean)) {
    const url = new URL(audience);
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
      throw new Error('Refusing to print a non-public audience expression');
    }
  }
  return expression;
}

export function resolveAppId(env: Record<string, string | undefined>): string {
  const appId = env.PHALA_APP_ID ?? DEFAULT_PHALA_APP_ID;
  if (!APP_ID_REGEX.test(appId)) {
    throw new Error('PHALA_APP_ID must be a 40-character lowercase hex app ID');
  }
  return appId;
}

export function selectActiveFleet(fleetRaw: unknown, expectedAppId: string): Array<Record<string, unknown>> {
  if (!Array.isArray(fleetRaw)) throw new Error('Expected the complete app CVM array');
  const active: Array<Record<string, unknown>> = [];
  const seenUuids = new Set<string>();
  for (const value of fleetRaw) {
    const cvm = record(value);
    if (cvm.deleted_at !== null && cvm.deleted_at !== undefined) continue;
    if (cvm.status === 'deleted') continue;
    const vmUuid = text(cvm.vm_uuid);
    if (!UUID_REGEX.test(vmUuid)) throw new Error('Invalid vm_uuid in app fleet entry');
    const normalizedUuid = vmUuid.toLowerCase();
    if (seenUuids.has(normalizedUuid)) throw new Error('Duplicate vm_uuid in app fleet');
    seenUuids.add(normalizedUuid);
    if (text(cvm.app_id) !== expectedAppId) {
      throw new Error('App fleet contains a CVM with an unexpected app_id');
    }
    if (cvm.status !== 'running' || cvm.in_progress === true) {
      throw new Error('All active app instances must be in a stable running state');
    }
    active.push(cvm);
  }
  if (active.length === 0) {
    throw new Error('Expected at least one active running app instance');
  }
  return active.sort((a, b) => text(a.vm_uuid).localeCompare(text(b.vm_uuid)));
}

export function classifyCvmOs(
  cvm: Record<string, unknown>,
  env: Record<string, string | undefined>,
): OsMatchState {
  const os = record(cvm.os);
  const matches = (name: string | undefined, hash: string | undefined) =>
    Boolean(name) && Boolean(hash) && os.is_dev === false && os.name === name && os.os_image_hash === hash;
  if (matches(env.PHALA_OS_IMAGE, env.PHALA_OS_IMAGE_HASH)) {
    return 'pinned';
  }
  if (matches(env.PHALA_OS_SWITCH_FROM, env.PHALA_OS_SWITCH_FROM_HASH)) {
    return 'switch_from';
  }
  throw new Error('A serving CVM is not on the pinned production OS');
}

export function parsePreLaunchScriptMetadata(
  preLaunchScript: unknown,
  expectedRepoSha256: string,
): PreLaunchScriptMetadata {
  if (typeof preLaunchScript !== 'string' || preLaunchScript.length === 0) {
    return { sha256: null, version: null, matches_repo: false };
  }
  const sha256 = createHash('sha256').update(preLaunchScript, 'utf8').digest('hex');
  const versionMatch = /Running Phala Cloud Pre-Launch Script\s+(v[0-9]+(?:\.[0-9]+)*)/i.exec(preLaunchScript);
  return {
    sha256,
    version: versionMatch?.[1] ?? null,
    matches_repo: sha256 === expectedRepoSha256,
  };
}

export function checkFleetStability(
  beforeFleet: Array<Record<string, unknown>>,
  afterFleet: Array<Record<string, unknown>>,
): void {
  if (beforeFleet.length !== afterFleet.length) {
    throw new Error('Production fleet size changed during the read-only inventory');
  }
  const keys = [
    'vm_uuid',
    'app_id',
    'status',
    'compose_hash',
    'docker_compose_hash',
    'pre_launch_script_hash',
    'encrypted_env_hash',
  ] as const;
  for (let i = 0; i < beforeFleet.length; i += 1) {
    const before = beforeFleet[i]!;
    const after = afterFleet[i]!;
    for (const key of keys) {
      if (before[key] !== after[key]) {
        throw new Error('Production changed during the read-only inventory');
      }
    }
    const beforeOs = record(before.os);
    const afterOs = record(after.os);
    if (
      beforeOs.is_dev !== afterOs.is_dev ||
      beforeOs.name !== afterOs.name ||
      beforeOs.os_image_hash !== afterOs.os_image_hash
    ) {
      throw new Error('Production OS metadata changed during the read-only inventory');
    }
    if (after.in_progress === true) {
      throw new Error('Production is changing during the read-only inventory');
    }
  }
}

function sharedOrNull<T>(values: T[], equal: (a: T, b: T) => boolean = (a, b) => a === b): T | null {
  if (values.length === 0) return null;
  const first = values[0]!;
  return values.every((value) => equal(value, first)) ? first : null;
}

export async function inspectProductionFleet(deps: InspectFleetDeps): Promise<FleetInspectionReport> {
  const appId = resolveAppId(deps.env);
  const fleetPath = `/apps/${encodeURIComponent(appId)}/cvms`;
  const activeBefore = selectActiveFleet(deps.phalaGet(fleetPath), appId);

  const inventorySummary = activeBefore.map((cvm) => ({
    name: optionalText(cvm.name),
    vm_uuid: text(cvm.vm_uuid),
    app_id: text(cvm.app_id),
    instance_id: optionalText(cvm.instance_id),
    status: text(cvm.status),
    os: cvm.os,
  }));
  deps.log(JSON.stringify({ app_id: appId, instances: inventorySummary }, null, 2));

  const candidateCompose = apiService(Bun.YAML.parse(await deps.readCandidateCompose()));
  const candidateEnvironment = environment(candidateCompose);
  const candidateAudienceExpression = publicAudience(candidateEnvironment.get('OAUTH_VALID_AUDIENCES'));
  const expectedPreLaunchSha256 = (await deps.readExpectedPreLaunchSha256()).trim().split(/\s+/)[0] ?? '';
  if (!/^[a-f0-9]{64}$/.test(expectedPreLaunchSha256)) {
    throw new Error('Expected pre-launch script sha256 checksum is invalid');
  }

  const imageDigestCache = new Map<string, string>();
  const instances: InspectedCvm[] = [];

  for (const cvm of activeBefore) {
    const vmUuid = text(cvm.vm_uuid);
    const osState = classifyCvmOs(cvm, deps.env);
    if (osState === 'switch_from') {
      deps.log(
        `CVM ${vmUuid} runs ${deps.env.PHALA_OS_SWITCH_FROM}; the next deploy moves it to ${deps.env.PHALA_OS_IMAGE}`,
      );
    }
    const manifest = record(deps.phalaGet(`/cvms/${encodeURIComponent(vmUuid)}/compose_file`));
    const composeText = text(manifest.docker_compose_file);
    const live = apiService(Bun.YAML.parse(composeText));
    const image = text(live.image);
    if (!/^skgbafa\/openkey-api(?::[A-Za-z0-9_.-]+|@sha256:[a-f0-9]{64})$/.test(image)) {
      throw new Error('Unexpected production API image repository');
    }
    let digest = imageDigestCache.get(image);
    if (!digest) {
      digest = deps.inspectImageDigest(image);
      imageDigestCache.set(image, digest);
    }
    const liveEnvironment = environment(live);
    const changedEnvironmentKeys = [...new Set([...liveEnvironment.keys(), ...candidateEnvironment.keys()])]
      .filter((key) => liveEnvironment.get(key) !== candidateEnvironment.get(key))
      .sort();
    const os = record(cvm.os);
    const gateway = cvm.gateway && typeof cvm.gateway === 'object' && !Array.isArray(cvm.gateway)
      ? (cvm.gateway as Record<string, unknown>)
      : null;

    instances.push({
      name: optionalText(cvm.name),
      vm_uuid: vmUuid,
      app_id: appId,
      instance_id: optionalText(cvm.instance_id),
      status: text(cvm.status),
      os_name: optionalText(os.name),
      os_image_hash: optionalText(os.os_image_hash),
      os_state: osState,
      gateway_base_domain: gateway ? optionalText(gateway.base_domain) : null,
      image,
      rollback_image: `skgbafa/openkey-api@${digest}`,
      compose_sha256: createHash('sha256').update(composeText).digest('hex'),
      changed_environment_keys: changedEnvironmentKeys,
      live_audience_expression: publicAudience(liveEnvironment.get('OAUTH_VALID_AUDIENCES')),
      pre_launch_script: parsePreLaunchScriptMetadata(manifest.pre_launch_script, expectedPreLaunchSha256),
    });
  }

  const activeAfter = selectActiveFleet(deps.phalaGet(fleetPath), appId);
  checkFleetStability(activeBefore, activeAfter);

  const fleetConsistent =
    sharedOrNull(instances.map((item) => item.image)) !== null &&
    sharedOrNull(instances.map((item) => item.compose_sha256)) !== null &&
    instances.every((item) => item.pre_launch_script.sha256 === instances[0]?.pre_launch_script.sha256) &&
    sharedOrNull(instances.map((item) => item.os_name)) !== null &&
    sharedOrNull(instances.map((item) => item.os_image_hash)) !== null;

  if (!fleetConsistent) {
    deps.log('WARNING: Active CVMs diverge in image, compose, pre-launch script, or OS version');
  }

  const report: FleetInspectionReport = {
    observed_at: new Date().toISOString(),
    app_id: appId,
    instance_count: instances.length,
    fleet_consistent: fleetConsistent,
    switch_required_vm_uuids: instances.filter((item) => item.os_state === 'switch_from').map((item) => item.vm_uuid),
    rollback_images: [...new Set(instances.map((item) => item.rollback_image))].sort(),
    image: sharedOrNull(instances.map((item) => item.image)),
    rollback_image: sharedOrNull(instances.map((item) => item.rollback_image)),
    compose_sha256: sharedOrNull(instances.map((item) => item.compose_sha256)),
    changed_environment_keys: sharedOrNull(
      instances.map((item) => item.changed_environment_keys),
      (a, b) => a.length === b.length && a.every((key, index) => key === b[index]),
    ),
    live_audience_expression: sharedOrNull(instances.map((item) => item.live_audience_expression)),
    candidate_audience_expression: candidateAudienceExpression,
    instances,
  };

  deps.log(JSON.stringify(report, null, 2));
  return report;
}

async function main() {
  if (!process.env.PHALA_CLOUD_API_KEY || !/^postgres(ql)?:\/\//.test(process.env.DATABASE_URL ?? '')) {
    throw new Error('PHALA_CLOUD_API_KEY and PostgreSQL DATABASE_URL are required');
  }

  await inspectProductionFleet({
    phalaGet: defaultPhalaGet,
    inspectImageDigest: defaultInspectImageDigest,
    readCandidateCompose: () => readFile(resolve(repoRoot, 'docker-compose.prod.yml'), 'utf8'),
    readExpectedPreLaunchSha256: () => readFile(resolve(repoRoot, 'ops/phala-prelaunch/prelaunch.sh.sha256'), 'utf8'),
    env: process.env,
    log: (line) => console.log(line),
  });

  const database = createPrismaClient({ connectionString: process.env.DATABASE_URL, log: [] });
  try {
    const metadata = await database.$transaction(async (transaction) => {
      await transaction.$executeRawUnsafe('SET TRANSACTION READ ONLY');
      const migrations = await transaction.$queryRawUnsafe<MigrationRow[]>(
        'SELECT migration_name, checksum, finished_at, rolled_back_at FROM "_prisma_migrations" ORDER BY migration_name',
      );
      const custody = await transaction.$queryRawUnsafe<Array<{ exists: boolean }>>(
        "SELECT to_regclass('public.managed_account') IS NOT NULL AS \"exists\"",
      );
      const migrationDirectories = (
        await readdir(resolve(repoRoot, 'packages/db/prisma/migrations'), { withFileTypes: true })
      )
        .filter((entry) => entry.isDirectory())
        .map((entry) => entry.name)
        .sort();
      const mode = selectProductionMigrationMode({
        migrations,
        migrationDirectories,
        managedAccountTableExists: custody[0]?.exists === true,
      });
      const applied = new Set(
        migrations.filter((row) => row.finished_at && !row.rolled_back_at).map((row) => row.migration_name),
      );
      const pending = migrationDirectories.filter((name) => !applied.has(name));
      const passkeyProvenanceApplied = applied.has('20261110_0002_passkey_enrolment_provenance');
      const unclassified = passkeyProvenanceApplied
        ? await transaction.$queryRawUnsafe<Array<{ count: number }>>(
            'SELECT count(*)::int AS count FROM "passkey" WHERE "enrolledVia" IS NULL',
          )
        : null;
      const keyCount = await transaction.$queryRawUnsafe<Array<{ count: number }>>('SELECT count(*)::int AS count FROM "ethereum_keys"');
      const keyRows = keyCount[0]?.count;
      if (typeof keyRows !== 'number') throw new Error('ethereum_keys count unavailable');
      return {
        migration_mode: mode,
        pending: mode === 'pre-tc488-additive' ? partitionPreTc488Migrations(pending) : { apply: pending, park: [] },
        passkey_provenance_applied: passkeyProvenanceApplied,
        unclassified_passkeys: unclassified?.[0]?.count ?? null,
        ...ethereumKeysRowReport(keyRows),
      };
    });
    console.log(JSON.stringify(metadata, null, 2));
  } finally {
    await database.$disconnect();
  }
}

if (import.meta.main) {
  main().catch(() => {
    // Do not print database/provider exceptions: they may contain secret values.
    console.error('Read-only production preflight failed; no migrations or deployment were performed.');
    process.exitCode = 1;
  });
}
