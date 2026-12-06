import { expect, test } from 'bun:test';
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';

// The reviewed-unreachable better-auth advisory CVE-2026-114607 needs the Magic Link plugin, and
// .trivyignore.yaml suppresses it only on that basis. Adding either plugin below invalidates the review.
const forbidden = ['magic-link', 'generic-oauth'];

test('the configured Better Auth plugins include neither magic-link nor generic-oauth', async () => {
  const root = resolve(import.meta.dir, '../../../..');
  // A fresh process: other API tests replace Better Auth and @openkey/db globally.
  const child = Bun.spawn([
    process.execPath,
    '-e',
    "const { auth } = await import('./apps/api/src/auth');" +
      "process.stdout.write('IDS=' + JSON.stringify((auth.options.plugins ?? []).map((plugin) => plugin.id)));" +
      'process.exit(0);',
  ], {
    cwd: root,
    env: {
      ...process.env,
      NODE_ENV: 'test',
      TEE_MODE: 'development',
      BETTER_AUTH_URL: 'https://api.openkey.test',
      BETTER_AUTH_SECRET: randomBytes(32).toString('base64url'),
      WEBAUTHN_RP_ID: 'openkey.test',
      WEBAUTHN_ORIGIN: 'https://openkey.test',
      CORS_ORIGIN: 'https://openkey.test',
    },
    stdout: 'pipe',
    stderr: 'pipe',
  });
  const [stdout, stderr, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  expect(code, stderr).toBe(0);
  const ids = JSON.parse(stdout.slice(stdout.indexOf('IDS=') + 4)) as string[];
  expect(ids).toContain('oauth-provider');
  const present = ids.filter((id) => forbidden.includes(id));
  expect(
    present,
    `Better Auth plugin ${present.join(', ')} is configured. The reviewed-unreachable CVE-2026-114607 ignore entry in .trivyignore.yaml no longer holds: remove that entry and take better-auth 1.7.7 first.`,
  ).toEqual([]);
}, 60_000);
