import { expect, test, type Page } from '@playwright/test';
import { makeRecapResource } from '../../../../packages/capability-review/test/fixtures/index';
import { ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

const DAY = 86_400;
const ID = 'abcdefghijklmnopqrstuvwxyz';
const ADDRESS = '0xd559ccd9eb87c530a9a349262669386de93cf412';
const OWNER = `did:pkh:eip155:1:${ADDRESS}`;
const SPACE = `tinycloud:pkh:eip155:1:${ADDRESS}`;
const TARGET = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const NETWORK = `urn:tinycloud:encryption:${OWNER}:default`;

async function open(page: Page, { max = 3 * DAY, suggested, loaded = suggested ?? Math.min(max, 7 * DAY), broad = false, renewal = false }:
  { max?: number; suggested?: number; loaded?: number; broad?: boolean; renewal?: boolean } = {}) {
  const permissions = [
    { service: 'tinycloud.kv', space: `${SPACE}:secrets`, path: 'vault/secrets/DEMO_TOKEN', actions: ['tinycloud.kv/get'] },
    { service: 'tinycloud.encryption', space: 'encryption', path: broad ? NETWORK : `${NETWORK}/secrets/demo_token`, actions: ['tinycloud.encryption/decrypt'] },
  ];
  const terms = (seconds: number) => {
    const now = Date.now();
    const end = new Date(now + seconds * 1000).toISOString();
    const siwe = [
      'app.example.test wants you to sign in with your Ethereum account:', ADDRESS, '', '',
      `URI: ${TARGET}#${TARGET.slice(8)}`, 'Version: 1', 'Chain ID: 1', 'Nonce: abcdef123456',
      `Issued At: ${new Date(now).toISOString()}`, `Expiration Time: ${end}`, 'Resources:',
      `- ${makeRecapResource({
        [`${permissions[0]!.space}/kv/${permissions[0]!.path}`]: { 'tinycloud.kv/get': [{}] },
        [permissions[1]!.path]: { 'tinycloud.encryption/decrypt': [{}] },
      })}`,
    ].join('\n');
    const options = permissions.map(({ service, space, path, actions: [ability] }) => {
      const key = `${service}\0${space}\0${path}`;
      return { key, label: service, resourcePath: path, actions: [{ key: `${key}\0${ability}`, action: ability!.split('/')[1], ability, required: false }] };
    });
    return {
      prepared: { siwe, spaceId: `${SPACE}:default`, jwk: {} }, permissions: options,
      selectedActionKeys: options.flatMap((p) => p.actions.map((a) => a.key)),
      authorizationContext: { token: `prepare-${seconds}`, expiresAt: now + 600_000, baselineAbilitiesDigest: 'digest' },
    };
  };
  let prepared = terms(loaded);
  const prepares: { expiry: string; expiryChosen?: boolean }[] = [];
  const submits: Record<string, unknown>[] = [];
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route('**/*', async (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== ORIGIN) return route.abort();
    if (!url.pathname.startsWith('/api/')) return route.continue();
    const now = Date.now();
    const session = {
      session: { id: 's', userId: 'owner', expiresAt: new Date(now + DAY * 1000).toISOString() },
      user: { id: 'owner', email: 'owner@example.test' },
    };
    if (url.pathname === '/api/auth/get-session') return route.fulfill({ json: session });
    if (url.pathname === `/api/approval-requests/${ID}/load`) {
      return route.fulfill({ json: {
        requestId: ID, expiresAt: new Date(now + DAY * 1000).toISOString(), approved: false,
        request: {
          issuer: TARGET, targetDid: TARGET, targetPublicJwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) },
          nodeOrigin: ORIGIN, permissions, grantLifetimeSeconds: max, suggestedLifetimeSeconds: suggested,
          ...(renewal ? { renewal: { leaseLifetimeSeconds: 30 * DAY } } : {}),
        },
        bootstrap: {
          session,
          terms: TERMS_ACCEPTED,
          keys: [{ id: 'key', address: ADDRESS, keyIndex: 0, keyType: 'MANAGED', isPrimary: true }],
          preparedKeyId: 'key', prepared,
        },
      } });
    }
    if (url.pathname === '/api/account/terms') return route.fulfill({ json: TERMS_ACCEPTED });
    if (url.pathname === '/api/delegate/prepare') {
      const payload = route.request().postDataJSON();
      prepares.push({ expiry: payload.expiry, expiryChosen: payload.expiryChosen });
      prepared = terms(Math.min(Number(payload.expiry.slice(0, -1)), 7 * DAY));
      return route.fulfill({ json: prepared });
    }
    if (url.pathname === '/api/delegate') {
      submits.push(route.request().postDataJSON());
      return route.fulfill({ json: { hostActivated: true } });
    }
    return route.fulfill({ status: 404, json: { error: `Unmocked ${url.pathname}` } });
  });
  await page.goto(`/a/${ID}#v=4&k=${'A'.repeat(43)}&c=bafkreia${'a'.repeat(52)}`);
  return { prepares, submits, preparedSiwe: () => prepared.prepared.siwe };
}

const approve = (page: Page) => page.getByRole('button', { name: 'Approve', exact: true });

test('standalone named-secret link opens on the prepared 72 hours with its chooser in the main review', async ({ page }) => {
  const { prepares, submits, preparedSiwe } = await open(page);
  await expect(approve(page)).toBeEnabled();
  await expect(page.getByTestId('approval-expiry-length-line')).toContainText('Access lasts 3 days');
  await expect(page.locator('.summary').getByText('How long it lasts', { exact: true })).toBeVisible();
  expect(prepares).toEqual([]);
  expect(submits).toEqual([]);
  if (process.env.HOSTED_DURATION_SHOTS) {
    await page.locator('main').screenshot({ path: `${process.env.HOSTED_DURATION_SHOTS}/named-secret-72h-phone.png` });
  }
  await approve(page).click();
  expect(submits).toHaveLength(1);
  expect(submits[0]).toMatchObject({
    expiry: `${3 * DAY}s`, authorizationContextToken: `prepare-${3 * DAY}`, prepared: { siwe: preparedSiwe() },
  });
});

test('a different load preview is replaced using the signed suggestion, then the owner can shorten it', async ({ page }) => {
  const { prepares, submits, preparedSiwe } = await open(page, { max: 5 * DAY, suggested: 3 * DAY, loaded: 3600 });
  const line = page.getByTestId('approval-expiry-length-line');
  await expect(line).toContainText('Access lasts 3 days');
  expect(prepares).toEqual([{ expiry: `${3 * DAY}s`, expiryChosen: undefined }]);
  await page.locator('.summary').getByText('How long it lasts', { exact: true }).click();
  await page.getByRole('button', { name: '24 hours', exact: true }).click();
  await expect(line).toContainText('Access lasts 1 day');
  expect(prepares[1]).toEqual({ expiry: `${DAY}s`, expiryChosen: true });
  expect(submits).toEqual([]);
  await approve(page).click();
  expect(submits[0]).toMatchObject({
    expiry: `${DAY}s`, authorizationContextToken: `prepare-${DAY}`, prepared: { siwe: preparedSiwe() },
  });
});

test('a longer signed maximum still stops at the seven-day cap', async ({ page }) => {
  const { prepares, submits } = await open(page, { max: 30 * DAY, suggested: 10 * DAY, loaded: 7 * DAY });
  await expect(page.getByTestId('approval-expiry-length-line')).toContainText('Access lasts 7 days');
  await page.locator('.summary').getByText('How long it lasts', { exact: true }).click();
  await page.getByLabel('Or type a time').fill('8d');
  await page.getByRole('button', { name: 'Set', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('7 days');
  expect(prepares).toEqual([]);
  expect(submits).toEqual([]);
});

for (const [label, options] of [['whole network', { broad: true }], ['renewal not offered', { renewal: true }]] as const) {
  test(`${label} keeps the existing one-hour default and chooser placement`, async ({ page }) => {
    const { prepares } = await open(page, options);
    await expect.poll(() => prepares).toEqual([{ expiry: '3600s', expiryChosen: true }]);
    await expect(approve(page)).toBeEnabled();
    await expect(page.locator('.summary .expiry-fold')).toHaveCount(0);
  });
}
