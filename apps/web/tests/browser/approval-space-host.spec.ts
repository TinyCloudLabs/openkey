// TC-4651: the review page for a command's request to host one space on one server. Every API call is answered by
// `page.route`; no API server and no storage node runs.
import { test, expect, type Page, type Route } from '@playwright/test';
import { makeRecapResource } from '../../../../packages/capability-review/test/fixtures/index';
import { TERMS_ACCEPTED } from './terms-fixtures';

const id = 'abcdefghijklmnopqrstuvwxyz';
const fragment = `#v=4&k=${'A'.repeat(43)}&c=bafkreia${'a'.repeat(52)}`;
const path = `/a/${id}`;
const address = '0xD559CCd9eb87C530A9a349262669386dE93cf412';
const OTHER_ADDRESS = '0x1111111111111111111111111111111111111111';
const NODE_DID = 'did:key:z6Mkj8ZndSavdU1RqiTepC1hj4jcKHC5qELaBUxBKrPteD25';
const OTHER_DID = 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH';
const OWN_SERVER = 'https://node.example.com';
const TINYCLOUD = 'https://node.tinycloud.xyz';
const spaceOf = (name: string, owner = address) => `tinycloud:pkh:eip155:1:${owner}:${name}`;
const json = (route: Route, status: number, body: unknown) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

function hostMessage(space: string, did: string) {
  return [
    'cli.tinycloud.xyz wants you to sign in with your Ethereum account:', address, '', '',
    `URI: ${did}`, 'Version: 1', 'Chain ID: 1', 'Nonce: abcdef1234567890', 'Issued At: 2026-12-14T00:00:00.000Z',
    'Expiration Time: 2027-12-14T00:00:00.000Z', 'Resources:',
    `- ${makeRecapResource({ [`${space}/space`]: { 'tinycloud.space/host': [{}] } })}`,
  ].join('\n');
}

interface Options {
  space?: string;
  server?: string;
  /** The space and key the message names, when they are not the request's. */
  messageSpace?: string;
  messageDid?: string;
  /** The key the named TinyCloud node gives for the space. */
  nodeAnswer?: string;
  keyAddress?: string;
  offer?: { status: number; body: unknown };
  approve?: { status: number; body: unknown };
  approved?: boolean;
  /** Serve this request context instead of the space-host one. */
  context?: unknown;
}

async function open(page: Page, options: Options = {}) {
  const calls: Array<{ path: string; body: any; url: string }> = [];
  const nodeCalls: string[] = [];
  const space = options.space ?? spaceOf('notes');
  const nodeOrigin = options.server ?? OWN_SERVER;
  for (const origin of [TINYCLOUD, 'https://tee.node.tinycloud.xyz', OWN_SERVER]) {
    await page.route(`${origin}/**`, (route) => {
      nodeCalls.push(route.request().url());
      return route.fulfill({ status: 200, body: options.nodeAnswer ?? NODE_DID, headers: { 'access-control-allow-origin': '*' } });
    });
  }
  await page.route('**/api/**', async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    calls.push({ path: url.pathname, body: request.postDataJSON?.() ?? null, url: request.url() });
    if (url.pathname === '/api/auth/get-session') {
      return json(route, 200, { session: { id: 's', userId: 'u', expiresAt: new Date(Date.now() + 3_600_000).toISOString() }, user: { id: 'u', email: 'owner@example.test' } });
    }
    if (url.pathname === '/api/keys') {
      return json(route, 200, { keys: [{ id: 'key_0', address: options.keyAddress ?? address, publicKey: '0x', keyIndex: 0, label: null, keyType: 'MANAGED', isPrimary: true, createdAt: new Date().toISOString() }] });
    }
    if (url.pathname === `/api/approval-requests/${id}/load`) {
      return json(route, 200, {
        requestId: id, expiresAt: new Date(Date.now() + 3_600_000).toISOString(), approved: options.approved ?? false, denied: false,
        request: {
          issuer: OTHER_DID, targetDid: OTHER_DID, targetPublicJwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) }, nodeOrigin, permissions: [],
          grantLifetimeSeconds: 600, context: options.context ?? { kind: 'space-host', version: 1, payload: { spaceId: space, nodeOrigin, nodeDid: NODE_DID } },
        },
        spaceHost: { message: hostMessage(options.messageSpace ?? space, options.messageDid ?? NODE_DID) },
      });
    }
    if (url.pathname === `/api/approval-requests/${id}/space-host/passkey`) return json(route, options.offer?.status ?? 200, options.offer?.body ?? { required: false });
    if (url.pathname === `/api/approval-requests/${id}/space-host/approve`) return json(route, options.approve?.status ?? 200, options.approve?.body ?? { approved: true, ownerDid: `did:pkh:eip155:1:${address}` });
    if (url.pathname === `/api/approval-requests/${id}/deny`) return json(route, 200, { status: 'denied' });
    return json(route, 404, { error: `unmocked ${url.pathname}` });
  });
  await page.route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));
  await page.goto(path + fragment);
  return { calls, nodeCalls };
}

const approve = (page: Page) => page.getByRole('button', { name: 'Approve', exact: true });
const decline = (page: Page) => page.getByTestId('signing-decline');
const to = (calls: Array<{ path: string; body: any }>, action: string) => calls.filter((call) => call.path === `/api/approval-requests/${id}/${action}`);

test('shows the space, the server and its key, and one press of Approve approves the request', async ({ page }) => {
  const { calls, nodeCalls } = await open(page);
  await expect(page.getByTestId('space-host-server')).toContainText(OWN_SERVER);
  await expect(page.locator('.host-facts code').first()).toHaveAttribute('title', spaceOf('notes'));
  await expect(page.locator('.host-facts')).toContainText('notes');
  await expect(page.locator('.host-facts code').last()).toHaveAttribute('title', NODE_DID);
  await expect(page.locator('.host-node-status')).toContainText('Not confirmed as a known TinyCloud node');
  await approve(page).click();
  await expect(page.getByTestId('approved')).toContainText('Return to your terminal');
  await expect(page.getByTestId('approved')).toContainText(OWN_SERVER);
  expect(to(calls, 'space-host/approve').map((call) => call.body)).toEqual([{ keyId: 'key_0' }]);
  expect(calls.filter((call) => call.path.startsWith('/api/delegate'))).toEqual([]);
  // A server OpenKey does not know is never contacted, and the link's key never travels in a URL.
  expect(nodeCalls).toEqual([]);
  for (const call of calls) expect(call.url).not.toContain(fragment.slice(1));
});

test('names a TinyCloud node once that node gives the same key for the space', async ({ page }) => {
  const { nodeCalls } = await open(page, { server: TINYCLOUD });
  await expect(page.locator('.host-node-status[data-node-state="known"]')).toContainText(TINYCLOUD);
  await expect(approve(page)).toBeEnabled();
  expect(nodeCalls).toEqual([`${TINYCLOUD}/peer/generate/${encodeURIComponent(spaceOf('notes'))}`]);
});

test('a request that names a TinyCloud node but not its key cannot be approved', async ({ page }) => {
  const { calls } = await open(page, { server: TINYCLOUD, nodeAnswer: OTHER_DID });
  await expect(page.getByText(`OpenKey could not confirm that this request is for ${TINYCLOUD}.`)).toBeVisible();
  await expect(approve(page)).toBeDisabled();
  await decline(page).click();
  await expect(page.getByTestId('declined')).toBeVisible();
  expect(to(calls, 'space-host/approve')).toEqual([]);
});

for (const [name, options] of [
  ['space', { messageSpace: spaceOf('default') }],
  ['server key', { messageDid: OTHER_DID }],
] as const) {
  test(`a message for another ${name} than the request is not offered for approval`, async ({ page }) => {
    await open(page, options);
    await expect(page.getByRole('alert')).toContainText('This request could not be read. Nothing was signed.');
    await expect(approve(page)).toHaveCount(0);
  });
}

test('Decline sends one /deny with the link in the body and ends on the declined page', async ({ page }) => {
  const { calls } = await open(page);
  await decline(page).dblclick();
  await expect(page.getByTestId('declined')).toContainText('Nothing was signed.');
  expect(to(calls, 'deny').map((call) => call.body)).toEqual([{ reference: path + fragment }]);
  expect(to(calls, 'space-host/approve')).toEqual([]);
});

test('an account that does not own the space is asked to switch, and can decline', async ({ page }) => {
  const { calls } = await open(page, { keyAddress: OTHER_ADDRESS });
  await expect(page.getByTestId('space-host-other-account')).toBeVisible();
  await expect(approve(page)).toHaveCount(0);
  expect(to(calls, 'space-host/passkey')).toEqual([]);
  await page.getByRole('button', { name: 'Decline', exact: true }).click();
  await expect(page.getByTestId('declined')).toBeVisible();
});

test('an account OpenKey does not sign host messages for sees why, with Approve off', async ({ page }) => {
  const words = "OpenKey can't approve hosting for this account, because you chose your own node when you set it up, or OpenKey couldn't check that choice.";
  await open(page, { offer: { status: 403, body: { code: 'host_signing_first_party_only', error: words } } });
  await expect(page.getByRole('alert')).toContainText(words);
  await expect(approve(page)).toBeDisabled();
  await expect(decline(page)).toBeEnabled();
});

test('a request that ended before Approve says so and cannot be approved again', async ({ page }) => {
  const { calls } = await open(page, { approve: { status: 410, body: { code: 'expired_request', error: 'Approval request is no longer pending' } } });
  await approve(page).click();
  await expect(page.getByRole('alert')).toContainText('Approval request is no longer pending');
  await expect(approve(page)).toBeDisabled();
  expect(to(calls, 'space-host/approve')).toHaveLength(1);
});

test('reopening an approved link shows the approved page', async ({ page }) => {
  await open(page, { approved: true });
  await expect(page.getByTestId('approved')).toBeVisible();
  await expect(approve(page)).toHaveCount(0);
});

test('a registry-publish request opens its own page the same way', async ({ page }) => {
  const payload = {
    version: 2, subject: `did:pkh:eip155:1:${address}`, nodes: [{ did: NODE_DID, url: OWN_SERVER }],
    spaces: [{ space: spaceOf('default'), nodes: [{ did: NODE_DID, mode: 'read-write' }] }],
    encryptionNode: NODE_DID, updated_at: '2026-12-14T00:00:00.000Z', sequence: 1,
  };
  await open(page, { context: { kind: 'registry-publish', version: 1, payload } });
  await expect(page.getByTestId('registry-record-servers')).toContainText(OWN_SERVER);
  await expect(page.getByRole('button', { name: 'Approve and sign', exact: true })).toBeEnabled();
});

for (const [name, viewport] of [['390', { width: 390, height: 844 }], ['1280', { width: 1280, height: 900 }]] as const) {
  for (const [label, options] of [['own-server', {}], ['tinycloud', { server: TINYCLOUD, space: spaceOf('secrets') }]] as const) {
    test(`screenshots at ${name}, ${label}: the review fits the width, then the approved page`, async ({ page }) => {
      await page.setViewportSize(viewport);
      const shots = process.env.SHOT_DIR;
      await open(page, options);
      await expect(approve(page)).toBeEnabled();
      expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
      if (shots) await page.screenshot({ path: `${shots}/space-host-${label}-${name}.png`, fullPage: true });
      await approve(page).click();
      await expect(page.getByTestId('approved')).toBeVisible();
      if (shots) await page.screenshot({ path: `${shots}/space-host-${label}-approved-${name}.png`, fullPage: true });
    });
  }
}
