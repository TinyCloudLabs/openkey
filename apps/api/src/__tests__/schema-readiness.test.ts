import { expect, test } from 'bun:test';
import { Hono } from 'hono';
import { requiredRuntimeMigrationChecksums, type MigrationRecord } from '@openkey/db';

import { checkApiReadiness, createCachedReadinessCheck, readinessHandler } from '../readiness';

const validRows: MigrationRecord[] = [...requiredRuntimeMigrationChecksums].map(([migration_name, checksum]) => ({
  migration_name,
  checksum,
  finished_at: new Date('2026-08-22T00:00:00.000Z'),
  rolled_back_at: null,
}));

function healthApp(rows: MigrationRecord[]) {
  const app = new Hono();
  app.get('/health', readinessHandler(() => checkApiReadiness({
    $queryRawUnsafe: async <T>() => rows as T,
  })));
  return app;
}

async function requestHealthOverHttp(rows: MigrationRecord[], path = '/health', headers?: HeadersInit) {
  const server = Bun.serve({
    hostname: '127.0.0.1',
    port: 0,
    fetch: healthApp(rows).fetch,
  });

  try {
    return await fetch(`http://127.0.0.1:${server.port}${path}`, { headers });
  } finally {
    server.stop(true);
  }
}

test('readiness HTTP path returns non-2xx for a controlled required migration mismatch without secrets', async () => {
  const response = await requestHealthOverHttp([{ ...validRows[0]!, checksum: 'controlled-mismatch' }, ...validRows.slice(1)]);
  expect(response.status).toBe(503);
  expect(await response.json()).toEqual({ status: 'not_ready' });
});

for (const mode of ['development', 'production'] as const) {
  test(`readiness HTTP path reports ${mode} client mode without claiming an OS image`, async () => {
    const savedMode = process.env.TEE_MODE;
    const savedNodeEnv = process.env.NODE_ENV;
    process.env.TEE_MODE = mode;
    process.env.NODE_ENV = mode === 'production' ? 'production' : 'test';
    try {
      const response = await requestHealthOverHttp(
        validRows,
        '/health?tee_mode=development&os_image=dstack-0.5.5',
        { 'X-OS-Image': 'dstack-0.5.5', 'X-TEE-Mode': 'development' },
      );
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ status: 'ok', tee_mode: mode, os_image: 'unknown' });
    } finally {
      if (savedMode === undefined) delete process.env.TEE_MODE;
      else process.env.TEE_MODE = savedMode;
      if (savedNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = savedNodeEnv;
    }
  });
}

test('createCachedReadinessCheck latches ready: true after first verified pass', async () => {
  let calls = 0;
  const cached = createCachedReadinessCheck(async () => {
    calls += 1;
    if (calls > 1) {
      throw new Error('database unreachable after boot verification');
    }
    return { ready: true };
  });

  const app = new Hono();
  app.get('/health', readinessHandler(cached.check));

  for (let i = 0; i < 3; i += 1) {
    const response = await app.request('/health');
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ status: 'ok' });
  }
  expect(calls).toBe(1);
});

test('createCachedReadinessCheck fails closed without caching ready: false', async () => {
  let calls = 0;
  const cached = createCachedReadinessCheck(async () => {
    calls += 1;
    return { ready: calls >= 2 };
  });

  const app = new Hono();
  app.get('/health', readinessHandler(cached.check));

  const first = await app.request('/health');
  expect(first.status).toBe(503);
  expect(await first.json()).toEqual({ status: 'not_ready' });

  const second = await app.request('/health');
  expect(second.status).toBe(200);

  const third = await app.request('/health');
  expect(third.status).toBe(200);

  const fourth = await app.request('/health');
  expect(fourth.status).toBe(200);

  expect(calls).toBe(2);
});

test('createCachedReadinessCheck handles thrown errors without leaking details and retries', async () => {
  let calls = 0;
  const cached = createCachedReadinessCheck(async () => {
    calls += 1;
    if (calls === 1) {
      throw new Error('secret-db-connection-string');
    }
    return { ready: true };
  });

  const app = new Hono();
  app.get('/health', readinessHandler(cached.check));

  const first = await app.request('/health');
  expect(first.status).toBe(503);
  const firstBody = await first.text();
  expect(firstBody).toBe('{"status":"not_ready"}');
  expect(firstBody).not.toContain('secret-db-connection-string');

  const second = await app.request('/health');
  expect(second.status).toBe(200);

  const third = await app.request('/health');
  expect(third.status).toBe(200);
  expect(calls).toBe(2);
});

test('createCachedReadinessCheck coalesces concurrent calls and warmup primes cache', async () => {
  let calls = 0;
  let releaseCheck!: () => void;
  const gate = new Promise<void>((resolve) => {
    releaseCheck = resolve;
  });

  const cached = createCachedReadinessCheck(async () => {
    calls += 1;
    await gate;
    return { ready: true };
  });

  const app = new Hono();
  app.get('/health', readinessHandler(cached.check));

  const warmupPromise = cached.warmup();
  const req1 = app.request('/health');
  const req2 = app.request('/health');

  releaseCheck();
  const [warmupResult, res1, res2] = await Promise.all([warmupPromise, req1, req2]);

  expect(warmupResult).toEqual({ ready: true });
  expect(res1.status).toBe(200);
  expect(res2.status).toBe(200);
  expect(calls).toBe(1);

  const res3 = await app.request('/health');
  expect(res3.status).toBe(200);
  expect(calls).toBe(1);
});

test('createCachedReadinessCheck warmup primes cache before first /health probe', async () => {
  let calls = 0;
  const cached = createCachedReadinessCheck(async () => {
    calls += 1;
    return { ready: true };
  });

  const app = new Hono();
  app.get('/health', readinessHandler(cached.check));

  expect(await cached.warmup()).toEqual({ ready: true });
  const response = await app.request('/health');
  expect(response.status).toBe(200);
  expect(calls).toBe(1);
});
