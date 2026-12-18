// GET /api/delegate/activation-hosts: the read-write nodes the space owner's signed location record lists for a space,
// where the delegate page activates a new delegation. Empty (the requested host, as before) when there is no record,
// the record does not place the space, or the registry gives no answer.

import { afterEach, beforeAll, expect, mock, test } from 'bun:test';
import { createMiddleware } from 'hono/factory';
import { mockModules, replaceModules } from './mock-module';

const ADDRESS = '0xFCAd0B19bB29D4674531d6f115237E16AfCE377c';
const SPACE = `tinycloud:pkh:eip155:1:${ADDRESS}:default`;
const user = { id: 'user_activation_hosts', email: 'activation@example.test' };
const prisma = {
  ethereumKey: { findFirst: mock(async () => null), findMany: mock(async () => []), findUnique: mock(async () => null) },
  user: { findUnique: mock(async () => ({ autoSignEnabled: true })) },
};

replaceModules({
  '../middleware/session': () => ({
    requireSession: createMiddleware(async (c, next) => {
      c.set('user', user);
      c.set('session', { id: 'session_activation_hosts', userId: user.id, expiresAt: new Date(Date.now() + 60_000) });
      await next();
    }),
  }),
});
await mockModules({
  '@openkey/db': () => ({ createPrismaClient: () => prisma }),
  '@openkey/tee': () => ({
    createTeeClient: () => ({ deriveKey: mock(async () => new Uint8Array(32)), getQuote: mock(async () => 'quote'), isInTee: () => false }),
    unseal: mock(async () => '0x00'),
  }),
});

let router: typeof import('../routes/delegate')['delegateRouter'];
let placement: typeof import('../services/tinycloud-registry-placement');
beforeAll(async () => {
  ({ delegateRouter: router } = await import('../routes/delegate?activation-hosts-route' as string));
  placement = await import('../services/tinycloud-registry-placement');
});
afterEach(() => {
  placement.setSpaceWriteHostsLookupForTests();
  delete process.env.TINYCLOUD_REGISTRY_PLACEMENT;
});

async function get(query: string): Promise<{ status: number; body: Record<string, unknown> }> {
  const response = await router.request(`/activation-hosts${query}`);
  return { status: response.status, body: await response.json() as Record<string, unknown> };
}

test('answers the read-write nodes of the owner\'s record for the space', async () => {
  const asked: string[] = [];
  placement.setSpaceWriteHostsLookupForTests(async (spaceId) => {
    asked.push(spaceId);
    return ['https://node.tinycloud.xyz', 'https://tc.owner.example'];
  });
  expect(await get(`?space=${encodeURIComponent(SPACE)}`)).toEqual({
    status: 200,
    body: { hosts: ['https://node.tinycloud.xyz', 'https://tc.owner.example'] },
  });
  expect(asked).toEqual([SPACE]);
});

test('no record, no place for the space, or no answer: no hosts', async () => {
  placement.setSpaceWriteHostsLookupForTests(async () => null);
  expect(await get(`?space=${encodeURIComponent(SPACE)}`)).toEqual({ status: 200, body: { hosts: [] } });
  placement.setSpaceWriteHostsLookupForTests(async () => {
    throw new Error('registry down');
  });
  expect(await get(`?space=${encodeURIComponent(SPACE)}`)).toEqual({ status: 200, body: { hosts: [] } });
});

test('the switch turns the lookup off', async () => {
  const lookup = mock(async () => ['https://tc.owner.example']);
  placement.setSpaceWriteHostsLookupForTests(lookup);
  process.env.TINYCLOUD_REGISTRY_PLACEMENT = 'off';
  expect(await get(`?space=${encodeURIComponent(SPACE)}`)).toEqual({ status: 200, body: { hosts: [] } });
  expect(lookup).not.toHaveBeenCalled();
});

test('refuses anything but a TinyCloud space id, without a lookup', async () => {
  const lookup = mock(async () => ['https://tc.owner.example']);
  placement.setSpaceWriteHostsLookupForTests(lookup);
  for (const query of ['', '?space=', '?space=default', `?space=${encodeURIComponent(`${SPACE}/kv`)}`]) {
    const { status, body } = await get(query);
    expect(status).toBe(400);
    expect(body.code).toBe('invalid_space');
  }
  expect(lookup).not.toHaveBeenCalled();
});
