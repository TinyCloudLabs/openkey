import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, test } from 'bun:test';

const apiRoot = resolve(import.meta.dir, '..', '..');
const repoRoot = resolve(apiRoot, '..', '..');

type FieldEnumSpec = { type: 'enum'; values: string[] };
type OpenKeySchema = {
  events: string[];
  fields: {
    route: FieldEnumSpec;
    event_code: FieldEnumSpec;
    error_code: FieldEnumSpec;
    error_name: FieldEnumSpec;
  };
};

function stripComments(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n]*/g, '');
}

function extractObjectKeys(source: string, startMarker: string, endMarker: string): string[] {
  const start = source.indexOf(startMarker);
  expect(start).toBeGreaterThanOrEqual(0);
  const bodyStart = start + startMarker.length;
  const end = source.indexOf(endMarker, bodyStart);
  expect(end).toBeGreaterThan(bodyStart);
  const block = stripComments(source.slice(bodyStart, end));
  const keys = [...block.matchAll(/\b([A-Za-z0-9_]+)\s*:\s*true\b/g)]
    .map((m) => m[1])
    .filter((k): k is string => k !== undefined);
  expect(keys.length).toBeGreaterThan(0);
  return [...new Set(keys)].sort();
}

function extractSafeErrorNames(source: string): string[] {
  const start = source.indexOf('function safeErrorFields(');
  expect(start).toBeGreaterThanOrEqual(0);
  const end = source.indexOf('function emit(', start);
  expect(end).toBeGreaterThan(start);
  const block = stripComments(source.slice(start, end));
  const names = [...block.matchAll(/fields\.error_name\s*=\s*'([^']+)'/g)]
    .map((m) => m[1])
    .filter((n): n is string => n !== undefined);
  expect(names.length).toBeGreaterThan(0);
  return names;
}

describe('openkey-api log-shipper closed-set schema parity', () => {
  test('live Hono app.routes match log-shipper/fields.json route enum with zero boot side effects under NODE_ENV=test', () => {
    const schema = JSON.parse(readFileSync(resolve(repoRoot, 'log-shipper/fields.json'), 'utf8'))
      .services['openkey-api'] as OpenKeySchema;

    const evalScript = `
      const before = {
        uncaughtException: process.listenerCount('uncaughtException'),
        unhandledRejection: process.listenerCount('unhandledRejection'),
      };
      const { app } = await import('./src/index.ts');
      const after = {
        uncaughtException: process.listenerCount('uncaughtException'),
        unhandledRejection: process.listenerCount('unhandledRejection'),
      };
      const routes = [...new Set(
        app.routes
          .filter((route) => route.method !== 'ALL')
          .map((route) => (route.path === '*' || route.path === '/*' ? '<unmatched>' : route.path))
          .concat(['<unmatched>'])
      )].sort();
      process.stdout.write('__TC3701_LISTENERS__=' + JSON.stringify({ before, after }) + '\\n');
      process.stdout.write('__TC3701_ROUTES__=' + JSON.stringify(routes) + '\\n');
    `;

    const child = Bun.spawnSync([process.execPath, '-e', evalScript], {
      cwd: apiRoot,
      env: {
        ...process.env,
        NODE_ENV: 'test',
        TEE_MODE: process.env.TEE_MODE ?? 'development',
        BETTER_AUTH_URL: process.env.BETTER_AUTH_URL ?? 'http://127.0.0.1:3001',
        BETTER_AUTH_SECRET: process.env.BETTER_AUTH_SECRET ?? 'openkey-test-better-auth-secret-0000',
        DATABASE_URL: 'postgresql://openkey:openkey@127.0.0.1:1/openkey',
      },
      stdout: 'pipe',
      stderr: 'pipe',
    });

    const stdout = new TextDecoder().decode(child.stdout);
    const stderr = new TextDecoder().decode(child.stderr);
    expect(child.exitCode, `child failed:\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`).toBe(0);

    const lines = stdout.split('\n').filter(Boolean);
    const listenerLine = lines.find((line) => line.startsWith('__TC3701_LISTENERS__='));
    expect(listenerLine).toBeDefined();
    const listeners = JSON.parse(listenerLine!.slice('__TC3701_LISTENERS__='.length)) as {
      before: { uncaughtException: number; unhandledRejection: number };
      after: { uncaughtException: number; unhandledRejection: number };
    };
    expect(listeners.after).toEqual(listeners.before);

    const markerLine = lines.find((line) => line.startsWith('__TC3701_ROUTES__='));
    expect(markerLine).toBeDefined();

    const preMarkerLines = lines.filter((line) => line !== markerLine && line !== listenerLine);
    for (const line of preMarkerLines) {
      let parsed: Record<string, unknown> | null = null;
      try {
        parsed = JSON.parse(line) as Record<string, unknown>;
      } catch {
        parsed = null;
      }
      if (parsed) {
        expect(parsed.event).not.toBe('api_starting');
        expect(parsed.event).not.toBe('oauth_client_scopes_updated');
      }
    }

    const liveRoutes = JSON.parse(markerLine!.slice('__TC3701_ROUTES__='.length)) as string[];
    const schemaRoutes = [...schema.fields.route.values].sort();
    expect(liveRoutes).toEqual(schemaRoutes);
    expect(liveRoutes).toContain('/api/auth/*');
    expect(liveRoutes).toContain('/api/keys/:keyId/sign/passkey');
    expect(liveRoutes).toContain('<unmatched>');
  }, 15_000);

  test('log-shipper/fields.json event_code, error_code, and error_name match apps/api/src/log.ts bidirectionally', () => {
    const schema = JSON.parse(readFileSync(resolve(repoRoot, 'log-shipper/fields.json'), 'utf8'))
      .services['openkey-api'] as OpenKeySchema;
    const logSource = readFileSync(resolve(apiRoot, 'src/log.ts'), 'utf8');

    const codeEvents = extractObjectKeys(logSource, 'const EVENTS = {', '} as const satisfies Record<string, true>;');
    const expectedEventCodes = [...new Set([...codeEvents, 'errors_dropped'])].sort();
    expect(expectedEventCodes).toEqual([...schema.fields.event_code.values].sort());

    const expectedErrorCodes = extractObjectKeys(logSource, 'const ERROR_CODES: Record<string, true> = {', '};');
    expect(expectedErrorCodes).toEqual([...schema.fields.error_code.values].sort());

    const providerErrorNames = extractObjectKeys(logSource, 'const PROVIDER_ERROR_NAMES: Record<string, true> = {', '};');
    const runtimeErrorNames = extractSafeErrorNames(logSource);
    const expectedErrorNames = [...new Set([...runtimeErrorNames, 'Unknown', 'other', ...providerErrorNames])].sort();
    expect(expectedErrorNames).toEqual([...schema.fields.error_name.values].sort());
  });

  test('install-process-handlers installs fatal handlers in production and skips them in test mode', () => {
    const script = `
      const before = {
        uncaughtException: process.listenerCount('uncaughtException'),
        unhandledRejection: process.listenerCount('unhandledRejection'),
      };
      await import('./src/install-process-handlers.ts');
      const after = {
        uncaughtException: process.listenerCount('uncaughtException'),
        unhandledRejection: process.listenerCount('unhandledRejection'),
      };
      process.stdout.write(JSON.stringify({
        deltaUncaught: after.uncaughtException - before.uncaughtException,
        deltaUnhandled: after.unhandledRejection - before.unhandledRejection,
      }) + '\\n');
    `;

    for (const [nodeEnv, expectedDelta] of [['test', 0], ['production', 1]] as const) {
      const child = Bun.spawnSync([process.execPath, '-e', script], {
        cwd: apiRoot,
        env: { ...process.env, NODE_ENV: nodeEnv },
        stdout: 'pipe',
        stderr: 'pipe',
      });
      const stdout = new TextDecoder().decode(child.stdout).trim();
      const stderr = new TextDecoder().decode(child.stderr).trim();
      expect(child.exitCode, `NODE_ENV=${nodeEnv} failed: ${stderr}`).toBe(0);
      const result = JSON.parse(stdout) as { deltaUncaught: number; deltaUnhandled: number };
      expect(result).toEqual({ deltaUncaught: expectedDelta, deltaUnhandled: expectedDelta });
    }
  });
});
