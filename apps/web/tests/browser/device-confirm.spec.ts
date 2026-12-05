// TC-3441 T5: /device asks whether your terminal shows this code. Signed out, it confirms and sends you to sign in;
// signed in, it merges the code tiles into the approval screen so the owner verifies and approves in one click.
// "No" answers nothing; the typed code is one input drawn as eight tiles.
import { generateKeyPairSync } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { makeRecapResource } from '../../../../packages/capability-review/test/fixtures/index';
import { TERMS_ACCEPTED } from './terms-fixtures';

test.use({ viewport: { width: 390, height: 844 } });

const address = '0x1111111111111111111111111111111111111111';
const space = `tinycloud:pkh:eip155:1:${address}:default`;
const permissions = [
  { service: 'tinycloud.kv', space, path: 'notes/', actions: ['tinycloud.kv/get'] },
];

/** Answers the API for /device; returns every API path the page called. */
async function deviceApi(page: Page, options: { signedIn?: boolean; lookupStatus?: number } = {}) {
  const calls: string[] = [];
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const relayPublicJwk = publicKey.export({ format: 'jwk' });
  const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
  const groupKey = `tinycloud.kv\0${space}\0notes/`;
  const actionKey = `${groupKey}\0tinycloud.kv/get`;
  const siwe = [
    'cli.tinycloud.xyz wants you to sign in with your Ethereum account:', address, '', '',
    'URI: did:key:z6MkFixture', 'Version: 1', 'Chain ID: 1', 'Nonce: abcdef123456',
    `Issued At: ${new Date().toISOString()}`, `Expiration Time: ${expiresAt}`,
    'Resources:', `- ${makeRecapResource({ [`${space}/kv/notes/`]: { 'tinycloud.kv/get': [{}] } })}`,
  ].join('\n');
  await page.route('**/api/**', (route) => {
    const path = new URL(route.request().url()).pathname;
    calls.push(path);
    if (path === '/api/auth/get-session') {
      return route.fulfill({ json: options.signedIn ? {
        session: { id: 'session-fixture', userId: 'owner-fixture', expiresAt: new Date(Date.now() + 3_600_000).toISOString() },
        user: { id: 'owner-fixture', name: 'QA owner', email: 'owner@example.test' },
      } : null });
    }
    if (path === '/api/keys') {
      return route.fulfill({ json: { keys: [{
        id: 'key-fixture', address, publicKey: address, keyIndex: 0, label: null, keyType: 'MANAGED',
        isPrimary: true, createdAt: new Date().toISOString(),
      }] } });
    }
    if (path === '/api/device-authorizations/lookup') {
      if (options.lookupStatus) return route.fulfill({ status: options.lookupStatus, json: { error: 'not_found' } });
      return route.fulfill({ json: {
        id: 'device-fixture', userCode: 'WDJBMJHT', sessionDid: 'did:key:z6MkFixture',
        publicJwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) }, relayPublicJwk,
        permissions, reason: 'Sync my notes',
        nodeOrigin: 'https://node.example.test', shareOrigin: 'https://share.example.test',
        delegationTtlSeconds: 3_600,
        transactionExpiresAt: new Date(Date.now() + 600_000).toISOString(),
        delegationExpiresAt: new Date(Date.now() + 4_200_000).toISOString(),
      } });
    }
    if (path === '/api/delegate/prepare') {
      return route.fulfill({ json: {
        prepared: { siwe, spaceId: space, jwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) } },
        spaceId: space, ownerDid: `did:pkh:eip155:1:${address}`, address, chainId: 1,
        host: 'https://node.example.test',
        permissions: [{ key: groupKey, service: 'kv', path: 'notes/', label: 'kv', resourcePath: 'kv/notes/',
          actions: [{ key: actionKey, action: 'get', ability: 'tinycloud.kv/get', required: false }] }],
        selectedActionKeys: [actionKey], authorizationContext: { token: 'bound-preview' },
      } });
    }
    if (path === '/api/delegate') {
      return route.fulfill({ json: { hostActivated: true, expiresAt, permissions, delegationCid: 'grant-cid' } });
    }
    if (path === '/api/device-authorizations/device-fixture/approve') {
      return route.fulfill({ json: { approved: true } });
    }
    return route.fulfill({ json: {} });
  });
  await page.route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));
  return calls;
}

const tilesLabel = 'Code W D J B, M J H T';
const tiles = [...'WDJBMJHT'];

test('a code in the link asks whether the terminal shows it, as tiles, with both answers', async ({ page }) => {
  await deviceApi(page);
  await page.goto('/device?user_code=WDJB-MJHT');
  await expect(page.getByRole('heading', { level: 1, name: 'Does your terminal show this code?' })).toBeVisible();
  await expect(page.getByText('Sign-in request from a device')).toBeVisible();
  await expect(page.getByRole('img', { name: tilesLabel }).locator('span')).toHaveText(tiles);
  await expect(page.getByRole('textbox')).toHaveCount(0);
  await expect(page.getByRole('list', { name: 'Requested access' }).getByRole('listitem')).toHaveCount(1);
  const yes = page.getByRole('link', { name: 'Yes, it matches. Sign in to review' });
  await expect(yes).toHaveAttribute('href', /^\/delegate\?/);
  await expect(page.getByRole('button', { name: 'No, it’s different' })).toBeVisible();
});

test('signed in, /device merges the code tiles into the approval screen and approves in one click', async ({ page }) => {
  const calls = await deviceApi(page, { signedIn: true });
  await page.goto('/device?user_code=WDJB-MJHT');
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByRole('img', { name: tilesLabel }).locator('span')).toHaveText(tiles);
  await expect(page.getByRole('link', { name: /Yes, it matches/ })).toHaveCount(0);
  const approve = page.getByRole('button', { name: 'Code matches — Approve', exact: true });
  await expect(approve).toBeEnabled();
  await expect(page.getByRole('button', { name: 'No, it’s different', exact: true })).toBeVisible();
  await approve.click();
  await expect(page.getByRole('heading', { name: 'Approved. Go back to your agent.' })).toBeVisible();
  expect(calls.filter((path) => path === '/api/device-authorizations/lookup')).toHaveLength(1);
  expect(calls).toContain('/api/delegate/prepare');
  expect(calls).toContain('/api/device-authorizations/device-fixture/approve');
});

test('signed in, "No, it’s different" stops without approving and "I misread it" returns to the merged review', async ({ page }) => {
  const calls = await deviceApi(page, { signedIn: true });
  await page.goto('/device?user_code=WDJB-MJHT');
  await expect(page.getByRole('button', { name: 'Code matches — Approve', exact: true })).toBeEnabled();
  const before = calls.length;
  await page.getByRole('button', { name: 'No, it’s different', exact: true }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Stopped. Nothing was approved.' })).toBeVisible();
  const after = calls.slice(before);
  expect(after.filter((path) => /\/approve|\/deny|\/api\/delegate$/.test(path))).toEqual([]);
  await page.getByRole('button', { name: 'I misread it, show the code again' }).click();
  await expect(page.getByRole('button', { name: 'Code matches — Approve', exact: true })).toBeEnabled();
});

test('"No, it’s different" stops without calling the API, and "I misread it" brings the code back', async ({ page }) => {
  const calls = await deviceApi(page);
  await page.goto('/device?user_code=WDJB-MJHT');
  await expect(page.getByRole('img', { name: tilesLabel })).toBeVisible();
  const before = calls.length;
  await page.getByRole('button', { name: 'No, it’s different' }).click();
  const heading = page.getByRole('heading', { level: 1, name: 'Stopped. Nothing was approved.' });
  await expect(heading).toBeVisible();
  await expect(heading).toBeFocused();
  await expect(page.getByText('It has been left unanswered and will expire by itself.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Close this tab' })).toBeVisible();
  await page.waitForTimeout(300);
  const after = calls.slice(before);
  expect(after.filter((path) => /\/approve|\/deny|\/api\/delegate/.test(path))).toEqual([]);
  expect(after.filter((path) => path !== '/api/auth/get-session')).toEqual([]);
  await page.getByRole('button', { name: 'I misread it, show the code again' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Does your terminal show this code?' })).toBeVisible();
  await expect(page.getByRole('img', { name: tilesLabel })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Yes, it matches. Sign in to review' })).toBeVisible();
});

test('without a code, a pasted lower-case code fills the tiles and is looked up once', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  const calls = await deviceApi(page);
  await page.goto('/device');
  await expect(page.getByRole('heading', { level: 1, name: 'Enter the code from your terminal' })).toBeVisible();
  const input = page.getByRole('textbox', { name: 'Enter the code from your terminal' });
  await expect(input).toHaveAttribute('autocomplete', 'one-time-code');
  const find = page.getByRole('button', { name: 'Find the request' });
  await expect(find).toBeDisabled();
  await page.evaluate(() => navigator.clipboard.writeText('wdjb mjht'));
  await input.focus();
  await page.keyboard.press('ControlOrMeta+V');
  await expect(input).toHaveValue('WDJB-MJHT');
  await expect(page.locator('form [aria-hidden="true"]').first().locator('span')).toHaveText(tiles);
  await expect(find).toBeEnabled();
  await find.click();
  await expect(page.getByRole('img', { name: tilesLabel })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Yes, it matches. Sign in to review' })).toBeVisible();
  expect(calls.filter((path) => path === '/api/device-authorizations/lookup')).toHaveLength(1);
});

test('a code no request has keeps the input open to fix it, with no "Try again"', async ({ page }) => {
  await deviceApi(page, { lookupStatus: 404 });
  await page.goto('/device');
  const input = page.getByRole('textbox', { name: 'Enter the code from your terminal' });
  await input.fill('WDJB-MJHT');
  await page.getByRole('button', { name: 'Find the request' }).click();
  await expect(page.getByRole('alert')).toHaveText('No request has that code. Check the terminal, or run the command again for a new one.');
  await expect(page.getByRole('button', { name: 'Try again' })).toHaveCount(0);
  await expect(input).toBeEditable();
  await input.fill('WDJB-MJHA');
  await expect(input).toHaveValue('WDJB-MJHA');
  await expect(page.getByRole('alert')).toHaveCount(0);
});
