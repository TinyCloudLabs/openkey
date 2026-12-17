import { expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  checkRuntimeSchemaContract,
  allowedPendingDestructiveMigrations,
  requiredRuntimeMigrationChecksums,
  type MigrationRecord,
} from './schema-contract';

const validRows: MigrationRecord[] = [...requiredRuntimeMigrationChecksums].map(([migration_name, checksum]) => ({
  migration_name,
  checksum,
  finished_at: new Date('2026-08-22T00:00:00.000Z'),
  rolled_back_at: null,
}));

function database(rows: MigrationRecord[]) {
  return { $queryRawUnsafe: async <T>() => rows as T };
}

test('fails for a missing migration required by the candidate Prisma client', async () => {
  expect(await checkRuntimeSchemaContract(database(validRows.slice(1)))).toEqual({
    ready: false,
    reason: 'migration-missing',
  });
});

test('fails for unfinished, rolled-back, and checksum-mismatched required migrations', async () => {
  expect(await checkRuntimeSchemaContract(database([{ ...validRows[0], finished_at: null }, ...validRows.slice(1)]))).toEqual({
    ready: false,
    reason: 'migration-unfinished',
  });
  expect(await checkRuntimeSchemaContract(database([{ ...validRows[0], rolled_back_at: new Date() }, ...validRows.slice(1)]))).toEqual({
    ready: false,
    reason: 'migration-rolled-back',
  });
  expect(await checkRuntimeSchemaContract(database([{ ...validRows[0], checksum: 'mismatch' }, ...validRows.slice(1)]))).toEqual({
    ready: false,
    reason: 'migration-checksum-mismatch',
  });
});

test('fails when a required migration retains an unresolved earlier attempt', async () => {
  expect(await checkRuntimeSchemaContract(database([...validRows, { ...validRows[0], finished_at: null }]))).toEqual({
    ready: false,
    reason: 'migration-unfinished',
  });
});

test('fails closed when the migration query cannot run', async () => {
  const unavailable = { $queryRawUnsafe: async <T>() => { throw new Error('database unavailable') as T; } };
  expect(await checkRuntimeSchemaContract(unavailable)).toEqual({ ready: false, reason: 'migration-query-failed' });
});

test('accepts the required contract while destructive TC-488 remains pending', async () => {
  expect(await checkRuntimeSchemaContract(database(validRows))).toEqual({ ready: true });
});

test('requires the prepared handoff table migration before serving approval traffic', async () => {
  const handoff = '20261016_0001_prepared_siwe_handoff';
  expect(await checkRuntimeSchemaContract(database(validRows.filter(row => row.migration_name !== handoff)))).toEqual({
    ready: false,
    reason: 'migration-missing',
  });
  expect(await checkRuntimeSchemaContract(database(validRows.map(row =>
    row.migration_name === handoff ? { ...row, finished_at: null } : row)))).toEqual({
    ready: false,
    reason: 'migration-unfinished',
  });
  expect(await checkRuntimeSchemaContract(database(validRows.map(row =>
    row.migration_name === handoff ? { ...row, checksum: 'wrong' } : row)))).toEqual({
    ready: false,
    reason: 'migration-checksum-mismatch',
  });
});

test('covers every committed post-baseline migration except the explicit TC-488 gate', async () => {
  const migrationDirectory = join(import.meta.dir, '../prisma/migrations');
  const committed = (await readdir(migrationDirectory, { withFileTypes: true }))
    .filter((entry) => entry.isDirectory() && entry.name >= '20260714_origin_main_schema_catchup')
    .map((entry) => entry.name)
    .filter((name) => !allowedPendingDestructiveMigrations.has(name))
    .sort();

  expect([...requiredRuntimeMigrationChecksums.keys()].sort()).toEqual(committed);
});

test('pins the SHA-256 of each committed migration file', async () => {
  const migrationDirectory = join(import.meta.dir, '../prisma/migrations');
  for (const [name, checksum] of requiredRuntimeMigrationChecksums) {
    const sql = await readFile(join(migrationDirectory, name, 'migration.sql'));
    expect({ name, checksum: createHash('sha256').update(sql).digest('hex') }).toEqual({ name, checksum });
  }
});

test('requires the append-only biometric consent ledger migration (TC-4605)', async () => {
  const ledger = '20261206_0004_biometric_consent_record';
  expect(requiredRuntimeMigrationChecksums.has(ledger)).toBe(true);
  expect(await checkRuntimeSchemaContract(database(validRows.filter(row => row.migration_name !== ledger)))).toEqual({
    ready: false,
    reason: 'migration-missing',
  });
  const sql = await readFile(join(import.meta.dir, '../prisma/migrations', ledger, 'migration.sql'), 'utf8');
  expect(sql).toContain('BEFORE UPDATE OR DELETE ON "biometric_consent_record"');
  expect(sql).toContain('ON DELETE CASCADE');
});
