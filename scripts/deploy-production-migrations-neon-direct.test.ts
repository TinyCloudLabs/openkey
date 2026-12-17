import { describe, expect, spyOn, test } from 'bun:test';
import {
  migrationChildEnv,
  toDirectNeonMigrationUrl,
  withMigrationSessionLimits,
} from './deploy-production-migrations';

const limitOptions =
  'options=-c%20lock_timeout%3D5000%20-c%20statement_timeout%3D60000%20-c%20idle_in_transaction_session_timeout%3D10000';

describe('toDirectNeonMigrationUrl', () => {
  test('strips -pooler from Neon pooler hosts while preserving credentials, port, path, and query', () => {
    const pooled =
      'postgresql://deploy:s3cret%40pw@ep-cool-cell-aed0ou0q-pooler.c-2.us-east-2.aws.neon.tech:5432/neondb?sslmode=require&channel_binding=require';
    const expectedDirect =
      'postgresql://deploy:s3cret%40pw@ep-cool-cell-aed0ou0q.c-2.us-east-2.aws.neon.tech:5432/neondb?sslmode=require&channel_binding=require';

    expect(toDirectNeonMigrationUrl(pooled)).toBe(expectedDirect);
    expect(migrationChildEnv({ DATABASE_URL: pooled } as NodeJS.ProcessEnv).DATABASE_URL).toBe(
      `${expectedDirect}&${limitOptions}`,
    );
  });

  test('leaves already-direct Neon hosts unchanged and is idempotent', () => {
    const direct = 'postgresql://deploy:s3cret@ep-cool-cell-aed0ou0q.c-2.us-east-2.aws.neon.tech:5432/neondb?sslmode=require';
    expect(toDirectNeonMigrationUrl(direct)).toBe(direct);
    expect(withMigrationSessionLimits(withMigrationSessionLimits(direct))).toBe(withMigrationSessionLimits(direct));
  });

  test('never rewrites password substrings or non-Neon / lookalike hosts', () => {
    const passwordMatch =
      'postgresql://deploy:pw-ep-foo-pooler.c-2.us-east-2.aws.neon.tech@db.internal:5432/openkey?sslmode=require';
    expect(toDirectNeonMigrationUrl(passwordMatch)).toBe(passwordMatch);

    for (const host of [
      'db.internal',
      'ep-foo-pooler.c-2.neon.tech.evil.com',
      'my-pooler.example.com',
    ]) {
      const candidate = `postgresql://deploy:s3cret@${host}:5432/openkey`;
      expect(toDirectNeonMigrationUrl(candidate)).toBe(candidate);
    }
  });

  test('preserves the fixed # error without echoing credentials and logs nothing', () => {
    const spies = [spyOn(console, 'log'), spyOn(console, 'error'), spyOn(console, 'warn'), spyOn(console, 'info')];
    try {
      const withHash = 'postgresql://deploy:pa#ss-secret@ep-cool-cell-aed0ou0q-pooler.c-2.us-east-2.aws.neon.tech:5432/neondb';
      let message = '';
      try {
        withMigrationSessionLimits(withHash);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message).toBe('DATABASE_URL contains "#"; percent-encode it as %23 so the migration lock timeout can be added');
      expect(message).not.toContain('secret');
      for (const spy of spies) expect(spy).not.toHaveBeenCalled();
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
  });
});
