// TC-4774: an approval request that collects its answer with a code (`resultDelivery: "code"`). After Approve the page
// shows the request's own 8-character code; when the code runs out the approval is still saved, so the page offers
// nothing that cannot work. Any other approval link still ends with nothing to copy. Every API call is answered by
// `page.route`; no API server runs.
import { test, expect, type Page, type Route } from '@playwright/test';
import { makeRecapResource } from '../../../../packages/capability-review/test/fixtures/index';
import { lastCopied, recordClipboard } from './approval-code-fixtures';
import { TERMS_ACCEPTED } from './terms-fixtures';

const id = 'abcdefghijklmnopqrstuvwxyz';
const link = `/a/${id}#v=4&k=${'A'.repeat(43)}&c=bafkreia${'a'.repeat(52)}`;
const address = '0xd559ccd9eb87c530a9a349262669386de93cf412';
const owner = `did:pkh:eip155:1:${address}`;
const space = `tinycloud:pkh:eip155:1:${address}:default`;
const DAY = 86_400;
const KV_GET = 'tinycloud.kv/get';
const NOW = '2026-12-18T17:00:00.000Z';
const EXPIRED = 'Code expired. Your approval is still saved. Re-run the command in your terminal to pick it up.';
const SAVED = 'Your approval is saved. If your terminal is still waiting, re-run the command there to pick it up.';
const approvalCode = { code: 'SF23-22CS', expiresAt: '2026-12-18T17:05:00.000Z' };
const result = { hostActivated: true, delegationHeader: { Authorization: 'x' }, delegationCid: 'bafy-delegation' };

type Options = {
  delivery?: 'code';
  approvalCode?: unknown;
  approved?: boolean;
  keyType?: 'MANAGED' | 'EXTERNAL';
  renewal?: boolean;
};

const json = (route: Route, body: unknown, status = 200) => route.fulfill({
  status, contentType: 'application/json', headers: { date: new Date(NOW).toUTCString() }, body: JSON.stringify(body),
});

function prepared() {
  const siwe = [
    'cli.tinycloud.xyz wants you to sign in with your Ethereum account:', address, '', '',
    'URI: did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
    'Version: 1', 'Chain ID: 1', 'Nonce: abcdef123456', `Issued At: ${NOW}`, 'Expiration Time: 2027-01-17T17:00:00.000Z',
    'Resources:', `- ${makeRecapResource({ [`${space}/kv/notes/`]: { [KV_GET]: [{}] } })}`,
  ].join('\n');
  const key = `tinycloud.kv\0${space}\0notes/`;
  return {
    prepared: { siwe, spaceId: space, jwk: {} }, spaceId: space, ownerDid: owner, address, chainId: 1, host: 'https://node.tinycloud.xyz',
    permissions: [{ key, service: 'kv', path: 'notes/', label: 'kv', resourcePath: 'kv/notes/', actions: [{ key: `${key}\0${KV_GET}`, action: 'get', ability: KV_GET, required: false }] }],
    selectedActionKeys: [`${key}\0${KV_GET}`], edited: false,
    authorizationContext: { token: 't', expiresAt: Date.parse(NOW) + 600_000, baselineAbilitiesDigest: 'd' },
  };
}

async function serve(page: Page, options: Options) {
  const calls: string[] = [];
  const saved = { ...result, ...('approvalCode' in options ? { approvalCode: options.approvalCode } : { approvalCode }) };
  await page.route('**/api/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    calls.push(path);
    if (path === '/api/auth/get-session') return json(route, { session: { id: 's', userId: 'u', expiresAt: '2026-12-19T17:00:00.000Z' }, user: { id: 'u', email: 'owner@example.test' } });
    if (path === '/api/keys') return json(route, { keys: [{ id: 'key_0', address, publicKey: '0x', keyIndex: 0, label: null, keyType: options.keyType ?? 'MANAGED', isPrimary: true, createdAt: NOW }] });
    if (path === `/api/approval-requests/${id}/load`) {
      return json(route, {
        requestId: id, expiresAt: '2026-12-19T17:00:00.000Z', approved: options.approved ?? false, denied: false, renewalAvailable: true,
        request: {
          targetDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK', targetPublicJwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) },
          nodeOrigin: 'https://node.tinycloud.xyz', permissions: [{ service: 'tinycloud.kv', space, path: 'notes/', actions: [KV_GET] }],
          grantLifetimeSeconds: 30 * DAY, purpose: 'standing',
          ...(options.renewal ? { renewal: { version: 1, leaseLifetimeSeconds: 365 * DAY } } : {}),
          ...(options.delivery ? { resultDelivery: options.delivery } : {}),
        },
      });
    }
    if (path === '/api/delegate/prepare') return json(route, prepared());
    if (path === '/api/delegate') return json(route, saved);
    if (path === '/api/delegate/complete') return json(route, options.renewal ? { renewalSignature: { message: 'renewal lease message', leaseLifetimeSeconds: 90 * DAY } } : saved);
    if (path === `/api/approval-requests/${id}/renewal-signature`) return json(route, saved);
    return json(route, { error: `unmocked ${path}` }, 404);
  });
  await page.route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));
  return calls;
}

const box = (page: Page) => page.locator('[data-code-box]');

async function approve(page: Page, options: Options) {
  await page.clock.install({ time: new Date(NOW) });
  await recordClipboard(page);
  const calls = await serve(page, options);
  await page.goto(link);
  const button = page.getByRole('button', { name: 'Approve', exact: true });
  await expect(button).toBeEnabled();
  await button.click();
  return calls;
}

async function expectNoDeadEnds(page: Page) {
  await expect(page.getByRole('button', { name: 'Use the full delegation code instead' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Get a new code' })).toHaveCount(0);
  await expect(page.getByText('Nobody from OpenKey or TinyCloud will ask for it', { exact: false })).toHaveCount(0);
  await expect(page.getByText('started yourself', { exact: false })).toHaveCount(0);
}

for (const [name, viewport] of [['390', { width: 390, height: 844 }], ['1280', { width: 1280, height: 900 }]] as const) {
  test(`a code request ends on its code, copied from the box or the button, then runs out with the approval saved (${name})`, async ({ page }) => {
    const shot = async (label: string) => { if (process.env.SHOT_DIR) await page.screenshot({ path: `${process.env.SHOT_DIR}/code-handoff-${label}-${name}.png` }); };
    await page.setViewportSize(viewport);
    const calls = await approve(page, { delivery: 'code' });
    await expect(page.getByRole('heading', { name: 'Paste this code into your terminal' })).toBeVisible();
    await expect(page.getByText('Your terminal is waiting for it.')).toBeVisible();
    await expect(page.getByRole('timer')).toContainText(/Valid for (5:00|4:5\d)/);
    await expectNoDeadEnds(page);
    await shot('1-code');

    await box(page).click();
    await expect.poll(() => lastCopied(page)).toBe('SF23-22CS');
    await page.evaluate(() => (Reflect.get(window, '__copied') as string[]).splice(0));
    await page.getByRole('button', { name: /^(Copy code|Copied)$/ }).click();
    await expect.poll(() => lastCopied(page)).toBe('SF23-22CS');
    // The code is the request's own; the page never mints one through the delegation code route.
    expect(calls).not.toContain('/api/delegation-codes');

    await page.clock.runFor(5 * 60_000 + 1_000);
    await expect(page.getByRole('heading', { name: 'This code ran out of time' })).toBeVisible();
    await expect(page.getByRole('timer')).toHaveText(EXPIRED);
    await expect(page.getByRole('status').filter({ hasText: EXPIRED })).toHaveCount(1);
    await expect(page.getByText('Approved, but not delivered')).toHaveCount(0);
    await expect(page.locator('button[data-code-box]')).toHaveCount(0);
    await expect(page.getByRole('button', { name: /Copy/ })).toHaveCount(0);
    await expectNoDeadEnds(page);
    expect(calls).not.toContain('/api/delegation-codes');
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(viewport.width);
    await shot('2-expired');
  });
}

test('any other approval link still ends with nothing to copy, even though the reply carries a code', async ({ page }) => {
  await approve(page, {});
  await expect(page.getByRole('heading', { name: 'Approved. Go back to your agent.' })).toBeVisible();
  await expect(box(page)).toHaveCount(0);
  await expect(page.getByRole('button', { name: /Copy/ })).toHaveCount(0);
  await expect(page.locator('body')).not.toContainText('SF23-22CS');
  await expect(page.getByText(SAVED)).toHaveCount(0);
});

for (const [name, code] of [['no code', null], ['a malformed code', { code: 'nope', expiresAt: approvalCode.expiresAt }]] as const) {
  test(`a code request approved with ${name} says the approval is saved and how to pick it up`, async ({ page }) => {
    await approve(page, { delivery: 'code', approvalCode: code });
    await expect(page.getByText(SAVED)).toBeVisible();
    await expect(box(page)).toHaveCount(0);
    await expectNoDeadEnds(page);
  });
}

test('a code request opened again after it was approved says the same', async ({ page }) => {
  await serve(page, { delivery: 'code', approved: true });
  await page.goto(link);
  await expect(page.getByText(SAVED)).toBeVisible();
  await expect(box(page)).toHaveCount(0);
});

for (const renewal of [false, true]) {
  test(`an external wallet's approval ends on the code too${renewal ? ', after it signs the renewal' : ''}`, async ({ page }) => {
    await page.addInitScript((account) => {
      Object.assign(window, { ethereum: {
        on() {}, removeListener() {},
        async request({ method }: { method: string }) {
          if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [account];
          if (method === 'eth_chainId') return '0x1';
          return method === 'personal_sign' ? 'qa-signature' : null;
        },
      } });
    }, address);
    const calls = await approve(page, { delivery: 'code', keyType: 'EXTERNAL', renewal });
    await expect(box(page)).toContainText('SF23-22CS');
    await expect(page.getByRole('timer')).toContainText(/Valid for (5:00|4:5\d)/);
    expect(calls.includes(`/api/approval-requests/${id}/renewal-signature`)).toBe(renewal);
  });
}
