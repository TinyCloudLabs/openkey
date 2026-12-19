import { test, expect, type Page, type Route } from '@playwright/test';
import { makeRecapResource } from '../../../../packages/capability-review/test/fixtures/index';
import { ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

const REQUEST_ID = 'req-embed-12345678';
const APPROVAL_ID = 'abcdefghijklmnopqrstuvwxyz';
const APPROVAL_FRAGMENT = `#v=4&k=${'A'.repeat(43)}&c=bafkreia${'a'.repeat(52)}`;
const ADDRESS = '0xd559ccd9eb87c530a9a349262669386de93cf412';
const OWNER = `did:pkh:eip155:1:${ADDRESS}`;
const SPACE = `tinycloud:pkh:eip155:1:${ADDRESS}:default`;
const SESSION_DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const SESSION_JWK = { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) };
const SESSION_JWK_B64 = Buffer.from(JSON.stringify(SESSION_JWK)).toString('base64url');
const KV_GET = 'tinycloud.kv/get';
const DAY = 86_400;
const NOW = '2026-12-18T17:00:00.000Z';
const BEARER_TOKEN = 'tok_embed_test_session_123';
const SHORT_CODE = 'SF23-22CS';
const APPROVAL_CODE = { code: SHORT_CODE, expiresAt: '2026-12-18T17:05:00.000Z' };
const DELEGATE_RESULT = {
  hostActivated: true,
  delegationHeader: { Authorization: 'Bearer delegated' },
  delegationCid: 'bafy-delegation',
  did: SESSION_DID,
};

const json = (route: Route, body: unknown, status = 200, extraHeaders: Record<string, string> = {}) =>
  route.fulfill({
    status,
    contentType: 'application/json',
    headers: { date: new Date(NOW).toUTCString(), ...extraHeaders },
    body: JSON.stringify(body),
  });

function preparedPayload() {
  const siwe = [
    'cli.tinycloud.xyz wants you to sign in with your Ethereum account:',
    ADDRESS,
    '',
    '',
    `URI: ${SESSION_DID}#${SESSION_DID.slice('did:key:'.length)}`,
    'Version: 1',
    'Chain ID: 1',
    'Nonce: abcdef123456',
    `Issued At: ${NOW}`,
    'Expiration Time: 2027-01-17T17:00:00.000Z',
    'Resources:',
    `- ${makeRecapResource({ [`${SPACE}/kv/notes/`]: { [KV_GET]: [{}] } })}`,
  ].join('\n');
  const key = `tinycloud.kv\0${SPACE}\0notes/`;
  return {
    prepared: { siwe, spaceId: SPACE, jwk: SESSION_JWK },
    spaceId: SPACE,
    ownerDid: OWNER,
    address: ADDRESS,
    chainId: 1,
    host: 'https://node.tinycloud.xyz',
    permissions: [
      {
        key,
        service: 'kv',
        path: 'notes/',
        label: 'kv',
        resourcePath: 'kv/notes/',
        actions: [{ key: `${key}\0${KV_GET}`, action: 'get', ability: KV_GET, required: false }],
      },
    ],
    selectedActionKeys: [`${key}\0${KV_GET}`],
    edited: false,
    authorizationContext: { token: 'ctx-token', expiresAt: Date.parse(NOW) + 600_000, baselineAbilitiesDigest: 'digest' },
  };
}

interface RecordedCall {
  path: string;
  auth: string | undefined;
}

async function setupApiMocks(
  page: Page,
  opts: {
    signedIn: boolean;
    delivery?: 'code';
    denyOk?: boolean;
  },
) {
  let signedIn = opts.signedIn;
  const calls: RecordedCall[] = [];
  await page.route('**/api/**', async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    const auth = req.headers()['authorization'];
    calls.push({ path, auth });

    if (path === '/api/auth/social-providers') return json(route, { providers: [] });
    if (path === '/api/auth/session-token') return json(route, { token: null }, 200);
    if (path === '/api/auth/get-session') {
      return json(route, null, 200);
    }
    if (path === '/api/auth/email-otp/send-verification-otp') return json(route, { success: true });
    if (path === '/api/auth/sign-in/email-otp') {
      signedIn = true;
      return json(
        route,
        { session: { id: 's', userId: 'u', expiresAt: '2026-12-19T17:00:00.000Z' }, user: { id: 'u', email: 'owner@example.test' } },
        200,
        { 'set-auth-token': BEARER_TOKEN, 'access-control-expose-headers': 'set-auth-token' },
      );
    }
    if (path === '/api/account/bootstrap') {
      if (!signedIn || auth !== `Bearer ${BEARER_TOKEN}`) {
        return json(route, { authenticated: false, session: null, terms: null, keys: null });
      }
      return json(route, {
        authenticated: true,
        session: {
          session: { id: 's', userId: 'u', expiresAt: '2026-12-19T17:00:00.000Z' },
          user: { id: 'u', email: 'owner@example.test' },
        },
        terms: TERMS_ACCEPTED,
        keys: [
          {
            id: 'key_0',
            address: ADDRESS,
            publicKey: '0x',
            keyIndex: 0,
            label: null,
            keyType: 'MANAGED',
            isPrimary: true,
            createdAt: NOW,
          },
        ],
      });
    }
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
    if (path === '/api/keys') {
      return json(route, {
        keys: [{ id: 'key_0', address: ADDRESS, publicKey: '0x', keyIndex: 0, label: null, keyType: 'MANAGED', isPrimary: true, createdAt: NOW }],
      });
    }
    if (path === `/api/approval-requests/${APPROVAL_ID}/load`) {
      return json(route, {
        requestId: APPROVAL_ID,
        expiresAt: '2026-12-19T17:00:00.000Z',
        approved: false,
        denied: false,
        renewalAvailable: true,
        request: {
          targetDid: SESSION_DID,
          targetPublicJwk: SESSION_JWK,
          nodeOrigin: 'https://node.tinycloud.xyz',
          permissions: [{ service: 'tinycloud.kv', space: SPACE, path: 'notes/', actions: [KV_GET] }],
          grantLifetimeSeconds: 30 * DAY,
          purpose: 'standing',
          ...(opts.delivery ? { resultDelivery: opts.delivery } : {}),
        },
      });
    }
    if (path === `/api/approval-requests/${APPROVAL_ID}/deny`) {
      return json(route, { denied: opts.denyOk !== false });
    }
    if (path === '/api/delegate/prepare') return json(route, preparedPayload());
    if (path === '/api/delegate') {
      return json(route, opts.delivery === 'code' ? { ...DELEGATE_RESULT, approvalCode: APPROVAL_CODE } : DELEGATE_RESULT);
    }
    if (path === '/api/delegation-codes') {
      return json(route, APPROVAL_CODE);
    }
    return json(route, { error: `unmocked ${path}` }, 404);
  });
  return calls;
}

async function mountParentHost(page: Page, iframeSrc: string, seedBearerToken = false) {
  await page.route(`${ORIGIN}/__test-embed-host`, (route) => {
    route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: `<!doctype html>
<html>
  <head><meta charset="utf-8"><title>Embed Host</title></head>
  <body>
    <script>
      window.__embedMessages = [];
      window.addEventListener('message', (event) => {
        if (event.data && typeof event.data === 'object' && String(event.data.type || '').startsWith('openkey:approval:')) {
          window.__embedMessages.push(event.data);
        }
      });
    </script>
    <iframe
      id="openkey-frame"
      src="${iframeSrc.replaceAll('&', '&amp;').replaceAll('"', '&quot;')}"
      style="width:440px;height:680px;border:0;"
      allow="clipboard-write *; publickey-credentials-get *; publickey-credentials-create *"
    ></iframe>
  </body>
</html>`,
    });
  });

  if (seedBearerToken) {
    await page.addInitScript((token: string) => {
      try {
        localStorage.setItem('openkey_session_token', token);
      } catch {
        // Ignore storage errors outside frame.
      }
    }, BEARER_TOKEN);
  } else {
    await page.addInitScript(() => {
      try {
        localStorage.removeItem('openkey_session_token');
      } catch {
        // Ignore storage errors outside frame.
      }
    });
  }

  await page.goto(`${ORIGIN}/__test-embed-host`);
  return page.frameLocator('#openkey-frame');
}

const getMessages = (page: Page) =>
  page.evaluate(() => Reflect.get(window, '__embedMessages') as Array<Record<string, unknown>>);

test('stateless --paste /delegate embed uses bearer auth and posts ready, resize, and code result', async ({ page }) => {
  await page.clock.install({ time: new Date(NOW) });
  const calls = await setupApiMocks(page, { signedIn: true });
  const src = `${ORIGIN}/delegate?did=${encodeURIComponent(SESSION_DID)}&jwk=${encodeURIComponent(SESSION_JWK_B64)}&host=${encodeURIComponent('https://node.tinycloud.xyz')}&embed=1&origin=${encodeURIComponent(ORIGIN)}&requestId=${REQUEST_ID}`;
  const frame = await mountParentHost(page, src, true);

  await expect.poll(() => getMessages(page).then((msgs) => msgs.some((m) => m.type === 'openkey:approval:ready'))).toBe(true);
  await expect.poll(() => getMessages(page).then((msgs) => msgs.some((m) => m.type === 'openkey:approval:resize'))).toBe(true);

  const approveBtn = frame.getByRole('button', { name: 'Approve', exact: true });
  await expect(approveBtn).toBeEnabled();
  await approveBtn.click();

  await expect.poll(async () => {
    const msgs = await getMessages(page);
    return msgs.find((m) => m.type === 'openkey:approval:result');
  }).toMatchObject({
    type: 'openkey:approval:result',
    protocolVersion: 1,
    requestId: REQUEST_ID,
    outcome: 'approved',
    code: SHORT_CODE,
    shortCode: SHORT_CODE,
  });

  const resultMsg = (await getMessages(page)).find((m) => m.type === 'openkey:approval:result');
  expect(typeof resultMsg?.fullCode).toBe('string');
  expect((resultMsg?.fullCode as string).length).toBeGreaterThan(10);

  for (const targetPath of ['/api/account/bootstrap', '/api/delegate/prepare', '/api/delegate', '/api/delegation-codes']) {
    const matching = calls.filter((c) => c.path === targetPath);
    expect(matching.length, targetPath).toBeGreaterThan(0);
    expect(matching.every((c) => c.auth === `Bearer ${BEARER_TOKEN}`), targetPath).toBe(true);
  }
});

test('signed /a/[id] embed with resultDelivery=code loads cleanly and hands back the short code', async ({ page }) => {
  await page.clock.install({ time: new Date(NOW) });
  await setupApiMocks(page, { signedIn: true, delivery: 'code' });
  const src = `${ORIGIN}/a/${APPROVAL_ID}?embed=1&origin=${encodeURIComponent(ORIGIN)}&requestId=${REQUEST_ID}${APPROVAL_FRAGMENT}`;
  const frame = await mountParentHost(page, src, true);

  const approveBtn = frame.getByRole('button', { name: 'Approve', exact: true });
  await expect(approveBtn).toBeEnabled();
  await approveBtn.click();

  await expect.poll(async () => (await getMessages(page)).find((m) => m.type === 'openkey:approval:result')).toEqual({
    type: 'openkey:approval:result',
    protocolVersion: 1,
    requestId: REQUEST_ID,
    outcome: 'approved',
    code: SHORT_CODE,
    shortCode: SHORT_CODE,
  });
});

test('signed /a/[id] one-tap embed posts approved with no code', async ({ page }) => {
  await page.clock.install({ time: new Date(NOW) });
  await setupApiMocks(page, { signedIn: true });
  const src = `${ORIGIN}/a/${APPROVAL_ID}?embed=1&origin=${encodeURIComponent(ORIGIN)}&requestId=${REQUEST_ID}${APPROVAL_FRAGMENT}`;
  const frame = await mountParentHost(page, src, true);

  const approveBtn = frame.getByRole('button', { name: 'Approve', exact: true });
  await expect(approveBtn).toBeEnabled();
  await approveBtn.click();

  await expect.poll(async () => (await getMessages(page)).find((m) => m.type === 'openkey:approval:result')).toEqual({
    type: 'openkey:approval:result',
    protocolVersion: 1,
    requestId: REQUEST_ID,
    outcome: 'approved',
  });
});

test('signed /a/[id] embed posts declined when the user clicks Decline', async ({ page }) => {
  await page.clock.install({ time: new Date(NOW) });
  await setupApiMocks(page, { signedIn: true, denyOk: true });
  const src = `${ORIGIN}/a/${APPROVAL_ID}?embed=1&origin=${encodeURIComponent(ORIGIN)}&requestId=${REQUEST_ID}${APPROVAL_FRAGMENT}`;
  const frame = await mountParentHost(page, src, true);

  const declineBtn = frame.getByRole('button', { name: 'Decline', exact: true });
  await expect(declineBtn).toBeEnabled();
  await declineBtn.click();

  await expect.poll(async () => (await getMessages(page)).find((m) => m.type === 'openkey:approval:result')).toEqual({
    type: 'openkey:approval:result',
    protocolVersion: 1,
    requestId: REQUEST_ID,
    outcome: 'declined',
  });
});

test('signed-out embedded frame shows EmbeddedSignIn, signs in via email OTP, and completes approval', async ({ page }) => {
  await setupApiMocks(page, { signedIn: false, delivery: 'code' });
  const src = `${ORIGIN}/a/${APPROVAL_ID}?embed=1&origin=${encodeURIComponent(ORIGIN)}&requestId=${REQUEST_ID}${APPROVAL_FRAGMENT}`;
  const frame = await mountParentHost(page, src, false);

  await frame.getByRole('button', { name: 'Continue with email' }).click();
  await frame.getByLabel('Email address').fill('owner@example.test');
  await frame.getByRole('button', { name: 'Send code' }).click();
  await frame.getByLabel('Verification code').fill('123456');
  await frame.getByRole('button', { name: 'Verify and continue' }).click();

  const approveBtn = frame.getByRole('button', { name: 'Approve', exact: true });
  await expect(approveBtn).toBeEnabled();
  await approveBtn.click();

  await expect.poll(async () => (await getMessages(page)).find((m) => m.type === 'openkey:approval:result')).toEqual({
    type: 'openkey:approval:result',
    protocolVersion: 1,
    requestId: REQUEST_ID,
    outcome: 'approved',
    code: SHORT_CODE,
    shortCode: SHORT_CODE,
  });
});

for (const [label, extraQuery] of [
  ['untrusted origin', `embed=1&origin=${encodeURIComponent('https://evil.example')}&requestId=${REQUEST_ID}`],
  ['extra query parameter', `embed=1&origin=${encodeURIComponent(ORIGIN)}&requestId=${REQUEST_ID}&extra=1`],
] as const) {
  test(`signed /a/[id] rejects ${label} with S1 and posts zero messages`, async ({ page }) => {
    await setupApiMocks(page, { signedIn: true });
    const src = `${ORIGIN}/a/${APPROVAL_ID}?${extraQuery}${APPROVAL_FRAGMENT}`;
    const frame = await mountParentHost(page, src, true);

    await expect(frame.getByRole('heading')).toBeVisible();
    await expect(frame.getByRole('button', { name: 'Approve', exact: true })).toHaveCount(0);
    expect(await getMessages(page)).toEqual([]);
  });
}
