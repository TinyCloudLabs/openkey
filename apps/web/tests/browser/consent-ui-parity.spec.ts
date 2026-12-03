// TC-659 / TC-660: the real /delegate and /device routes with every API
// call answered by `page.route`; no API server runs.

import { test, expect, type Page, type Route } from '@playwright/test';
import { encodeBase64UrlJson } from '../../src/lib/device-authorization';
import { makeRecapResource } from '../../../../packages/capability-review/test/fixtures/index';
import { generateKeyPairSync } from 'node:crypto';
import { PUBLIC_DELEGATION_FIELDS } from '@openkey/delegation-code-fields';
import { setTimeout as sleep } from 'node:timers/promises';
import { fullCodeFromBox, recordClipboard } from './approval-code-fixtures';
import { TERMS_ACCEPTED } from './terms-fixtures';

const address = '0xd559ccd9eb87c530a9a349262669386de93cf412';
const space = `tinycloud:pkh:eip155:1:${address}:default`;
const KV_GET = 'tinycloud.kv/get', KV_PUT = 'tinycloud.kv/put', CAPS_READ = 'tinycloud.capabilities/read';
const request = [
  { service: 'tinycloud.kv', space, path: 'notes/', actions: [KV_GET, KV_PUT] },
  { service: 'tinycloud.capabilities', space, path: '', actions: [CAPS_READ] },
];
const siwe = [
  'cli.tinycloud.xyz wants you to sign in with your Ethereum account:', address, '',
  '',
  'URI: did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
  'Version: 1', 'Chain ID: 1', 'Nonce: abcdef123456', 'Issued At: 2026-10-03T00:00:00.000Z', 'Expiration Time: 2026-11-03T01:00:00.000Z',
  'Resources:',
  `- ${makeRecapResource({ [`${space}/capabilities`]: { [CAPS_READ]: [{}] }, [`${space}/kv/notes/`]: { [KV_GET]: [{}], [KV_PUT]: [{}] } })}`,
].join('\n');
const option = (service: string, short: string, path: string, abilities: [string, boolean][]) => {
  const key = `${service}\0${space}\0${path}`;
  return { key, service: short, path, label: short, resourcePath: path ? `${short}/${path}` : short,
    actions: abilities.map(([ability, required]) => ({ key: `${key}\0${ability}`, action: ability.split('/')[1], ability, required })) };
};
const permissionOptions = [option('tinycloud.capabilities', 'capabilities', '', [[CAPS_READ, true]]), option('tinycloud.kv', 'kv', 'notes/', [[KV_GET, false], [KV_PUT, false]])];
const prepared = { prepared: { siwe, spaceId: space, jwk: {} }, spaceId: space, ownerDid: `did:pkh:eip155:1:${address}`, address, chainId: 1,
  host: 'https://node.tinycloud.xyz', permissions: permissionOptions,
  selectedActionKeys: permissionOptions.flatMap((p) => p.actions.map((a) => a.key)), edited: false,
  authorizationContext: { token: 't', expiresAt: Date.now() + 600_000, baselineAbilitiesDigest: 'd' } };
const json = (route: Route, status: number, body: unknown) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
const key = (id: string, keyIndex: number, keyAddress: string) => ({ id, address: keyAddress, publicKey: '0x', keyIndex, label: null, keyType: 'MANAGED', createdAt: new Date().toISOString() });
const oneKey = [key('key_1', 0, address)];

async function mock(page: Page, keys: unknown[] = oneKey, lookupOk = true) {
  await page.route('**/api/**', (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/auth/get-session') return json(route, 200, { session: { id: 's', userId: 'u', expiresAt: new Date(Date.now() + 3_600_000).toISOString() }, user: { id: 'u', email: 'sam@example.test', name: 'Sam' } });
    if (url.pathname === '/api/keys') return json(route, 200, { keys });
    if (url.pathname === '/api/delegate/prepare') {
      const body = route.request().postDataJSON() as { actionKeys?: unknown };
      return body.actionKeys === undefined ? json(route, 200, prepared) : json(route, 503, { error: 'Service unavailable' });
    }
    if (url.pathname === '/api/device-authorizations/lookup') return lookupOk ? json(route, 200, { id: 'tx_1', userCode: 'ABCDEFGH', sessionDid: 'did:key:z6Mk', publicJwk: {}, relayPublicJwk: {}, permissions: request, nodeOrigin: 'https://node.tinycloud.xyz', shareOrigin: 'https://share.tinycloud.xyz', delegationExpiresAt: new Date(Date.now() + 86_400_000 * 30).toISOString(), transactionExpiresAt: new Date(Date.now() + 600_000).toISOString(), reason: 'Publish notes from my laptop', delegationTtlSeconds: 2_592_000 }) : json(route, 404, { error: 'not found' });
    return json(route, 404, { error: `unmocked ${url.pathname}` });
  });
  await page.route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));
}
const jwk = encodeBase64UrlJson({ kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' });

async function openEditor(page: Page) {
  const details = page.locator('details.advanced-details');
  await details.locator(':scope > summary').click();
  await details.getByRole('button', { name: 'Edit' }).click();
  const closed = details.locator('details.severity-bucket:not([open]) > summary');
  if (await closed.count()) await closed.first().click();
  return details;
}

test.describe('TC-659 CLI /delegate consent parity', () => {
  test('a user with one key skips the key picker and sees no signing-key card', async ({ page }) => {
    await mock(page);
    // No `permissions` parameter: the request names no wallet.
    await page.goto(`/delegate?did=did:key:z6Mk&jwk=${jwk}`);
    await expect(page.getByRole('button', { name: 'Approve', exact: true })).toBeEnabled();
    await expect(page.getByText('Select a key to authorize')).toHaveCount(0);
    await expect(page.getByLabel('Signing key')).toHaveCount(0);
    // Header, requester and CLI context come from the shared component.
    const dialog = page.getByRole('dialog');
    await expect(dialog.getByRole('heading', { name: 'Sign in to TinyCloud CLI' })).toBeVisible();
    await expect(dialog).toContainText('Requested by TinyCloud CLI');
    await expect(dialog.getByRole('region', { name: 'Delegation destination' })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Authorize CLI Access' })).toHaveCount(0);
  });

  test('a user with several keys picks one and sees it as a static line', async ({ page }) => {
    await mock(page, [key('key_1', 0, address), key('key_2', 1, '0x2222222222222222222222222222222222222222')]);
    await page.goto(`/delegate?did=did:key:z6Mk&jwk=${jwk}`);
    // Unnamed keys use their address ending, not a generated index label.
    await page.getByRole('button', { name: 'Key ending f412', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Approve', exact: true })).toBeEnabled();
    await expect(page.getByLabel('Signing key')).toContainText('Key 0');
    await expect(page.getByLabel('Signing key')).toContainText('0xd559...f412');
  });

  test('an error is shown once, above the buttons', async ({ page }) => {
    await mock(page);
    await page.goto(`/delegate?did=did:key:z6Mk&jwk=${jwk}&permissions=${encodeBase64UrlJson({ permissions: request, reason: 'Sync my notes' })}`);
    await expect(page.getByRole('button', { name: 'Approve', exact: true })).toBeEnabled();
    // The reason renders once, in the shared view.
    await expect(page.getByText('Sync my notes', { exact: true })).toHaveCount(1);
    const details = await openEditor(page);
    await details.getByRole('checkbox').last().uncheck();
    await expect(page.getByRole('alert')).toHaveText("Couldn't approve this request. Try again. (Error 503)");
  });
});

test('manual OpenKey login mints a short code from public fields and keeps the full delegation', async ({ page }) => {
  await recordClipboard(page);
  await mock(page);
  const delegation = {
    delegationHeader: { Authorization: 'Bearer signed' },
    delegationCid: 'bafy-signed',
    spaceId: space,
    verificationMethod: 'did:key:z6Mk',
    jwk: { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', kid: 'delegate-key', alg: 'EdDSA', ext: true, key_ops: ['verify'] },
    expirationTime: '2026-11-03T01:00:00.000Z',
    hostActivated: true,
    spaceReady: true,
    requestedSpaces: ['tinycloud:pkh:eip155:1:0x123:default'],
  };
  const publicKeys: readonly string[] = PUBLIC_DELEGATION_FIELDS;
  await page.route('**/api/delegate', (route) => json(route, 200, delegation));
  await page.route('**/api/delegation-codes', (route) => {
    const body = route.request().postDataJSON() as { delegation: Record<string, unknown> };
    const publicDelegation: Record<string, unknown> = Object.fromEntries(Object.entries(delegation).filter(([key]) => publicKeys.includes(key)));
    publicDelegation.jwk = { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', kid: 'delegate-key' };
    expect(body.delegation).toEqual(publicDelegation);
    return json(route, 201, { code: 'sf23-22cs', expiresAt: '2026-10-05T00:10:00.000Z' });
  });
  await page.goto(`/delegate?did=did:key:z6Mk&jwk=${jwk}`);
  await page.getByRole('button', { name: 'Approve', exact: true }).click();
  await expect(page.getByText('SF23-22CS')).toBeVisible();
  await page.getByRole('button', { name: 'Use the full delegation code instead' }).click();
  const fullCode = await fullCodeFromBox(page);
  expect(JSON.parse(Buffer.from(fullCode, 'base64').toString('utf8'))).toEqual(delegation);
});

test.describe('TC-660 /device prefilled code', () => {
  test('a code from the link is read-only and signed-in /device opens the merged review directly', async ({ page }) => {
    await mock(page);
    await page.goto('/device?user_code=ABCD-EFGH');
    await expect(page.getByRole('img', { name: 'Code A B C D, E F G H' })).toBeVisible();
    await expect(page.getByRole('textbox')).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Code matches — Approve', exact: true })).toBeEnabled();
    await expect(page.getByRole('button', { name: 'No, it’s different', exact: true })).toBeVisible();
    await expect(page.locator('a[href^="/delegate?"]')).toHaveCount(0);
  });

  test('typing a code looks it up only on submit, with no error mid-entry', async ({ page }) => {
    await mock(page, oneKey, false);
    const lookups: string[] = [];
    page.on('request', (req) => { if (req.url().includes('/device-authorizations/lookup')) lookups.push(req.url()); });
    await page.goto('/device');
    const input = page.getByRole('textbox', { name: 'Enter the code from your terminal' });
    await input.pressSequentially('ABCDEFG', { delay: 30 });
    await page.waitForTimeout(500);
    await expect(page.getByRole('alert')).toHaveCount(0);
    expect(lookups).toEqual([]);
    await input.pressSequentially('H');
    await page.getByRole('button', { name: 'Find the request' }).click();
    await expect(page.getByRole('alert')).toBeVisible();
    expect(lookups).toHaveLength(1);
  });

  test('a typed or pasted lower-case code is shown and looked up in upper case', async ({ page }) => {
    await mock(page, oneKey, false);
    const lookups: string[] = [];
    page.on('request', (req) => { if (req.url().includes('/device-authorizations/lookup')) lookups.push(new URL(req.url()).searchParams.get('user_code') ?? ''); });
    await page.goto('/device');
    const input = page.getByRole('textbox', { name: 'Enter the code from your terminal' });
    await input.pressSequentially('abcd', { delay: 30 });
    await expect(input).toHaveValue('ABCD');
    await input.fill('abcd-efgh');
    await expect(input).toHaveValue('ABCD-EFGH');
    await page.getByRole('button', { name: 'Find the request' }).click();
    await expect(page.getByRole('alert')).toBeVisible();
    expect(lookups).toEqual(['ABCD-EFGH']);
  });

  test('without a code the editable form stays', async ({ page }) => {
    await mock(page);
    await page.goto('/device');
    await expect(page.getByRole('textbox', { name: 'Enter the code from your terminal' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Find the request' })).toBeVisible();
  });

  test('a prefilled code that fails reopens the editable form', async ({ page }) => {
    await mock(page, oneKey, false);
    await page.goto('/device?user_code=ABCD-EFGH');
    await expect(page.getByRole('alert')).toBeVisible();
    await expect(page.getByRole('textbox', { name: 'Enter the code from your terminal' })).toHaveValue('ABCD-EFGH');
  });
});

async function openDeviceRelayReview(
  page: Page,
  options: {
    relayStatus: number | 'network';
    relayBody?: unknown;
    secondDelegateStatus?: number;
  },
) {
  const deviceJwk = { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) };
  const relayPublicJwk = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ format: 'jwk' });
  const expiresAt = new Date(Date.now() + 30 * 86_400_000).toISOString();
  let delegateCalls = 0;

  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/auth/get-session') return json(route, 200, { session: { id: 's', userId: 'u', expiresAt: new Date(Date.now() + 3_600_000).toISOString() }, user: { id: 'u', email: 'owner@example.test' } });
    if (url.pathname === '/api/keys') return json(route, 200, { keys: oneKey });
    if (url.pathname === '/api/device-authorizations/lookup') {
      return json(route, 200, {
        id: 'tx_1', userCode: 'ABCDEFGH', sessionDid: 'did:key:z6Mk', publicJwk: deviceJwk, relayPublicJwk,
        permissions: request, nodeOrigin: 'https://node.tinycloud.xyz', shareOrigin: 'https://share.tinycloud.xyz',
        delegationExpiresAt: expiresAt, transactionExpiresAt: new Date(Date.now() + 600_000).toISOString(),
        delegationTtlSeconds: 2_592_000,
      });
    }
    if (url.pathname === '/api/delegate/prepare') return json(route, 200, prepared);
    if (url.pathname === '/api/delegate' && route.request().method() === 'POST') {
      delegateCalls += 1;
      if (delegateCalls > 1 && options.secondDelegateStatus) {
        return json(route, options.secondDelegateStatus, { error: 'expired_request', code: 'handoff_expired' });
      }
      return json(route, 200, {
        hostActivated: true, delegationHeader: { Authorization: 'Bearer signed' }, delegationCid: 'bafy-signed',
        spaceId: space, verificationMethod: 'did:key:z6Mk', jwk: deviceJwk, expirationTime: expiresAt,
        address, chainId: 1, permissions: request,
      });
    }
    if (url.pathname === '/api/device-authorizations/tx_1/approve' && route.request().method() === 'POST') {
      if (options.relayStatus === 'network') return route.abort('failed');
      return json(route, options.relayStatus, options.relayBody ?? {});
    }
    return json(route, 404, { error: `unmocked ${url.pathname}` });
  });
  await page.route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));

  const params = new URLSearchParams({
    did: 'did:key:z6Mk',
    jwk: encodeBase64UrlJson(deviceJwk),
    host: 'https://node.tinycloud.xyz',
    deviceTransactionId: 'tx_1',
    deviceShareOrigin: 'https://share.tinycloud.xyz',
    deviceUserCode: 'ABCDEFGH',
    relayJwk: encodeBase64UrlJson(relayPublicJwk),
    expiry: '2592000s',
    permissions: encodeBase64UrlJson({ permissions: request }),
  });
  await page.goto(`/delegate?${params}`);
  await expect(page.getByRole('button', { name: 'Code matches — Approve', exact: true })).toBeEnabled();
}

test('a prepare fetch failure uses fixed text, not the browser error message', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mock(page);
  await page.route('**/api/delegate/prepare', (route) => route.abort('failed'));
  await page.goto(`/delegate?did=did:key:z6Mk&jwk=${jwk}&permissions=${encodeBase64UrlJson({ permissions: request, reason: 'Sync my notes' })}`);
  const stop = page.getByTestId('stop-page');
  await expect(stop.getByRole('heading', { name: 'The approval didn’t go through' })).toBeVisible();
  await expect(stop).not.toContainText('Failed to fetch');
  const shots = process.env.DELEGATE_FAILURE_SHOT_DIR;
  if (shots) await page.screenshot({ path: `${shots}/g-generic.png`, fullPage: false });
});
test('expiry failure uses the editable expiry wording', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mock(page);
  await page.route('**/api/delegate', (route) => json(route, 400, { code: 'invalid_expiry', error: 'private expiry detail' }));
  await page.goto(`/delegate?did=did:key:z6Mk&jwk=${jwk}&permissions=${encodeBase64UrlJson({ permissions: request })}&expiryChangeable=true`);
  const approve = page.getByRole('button', { name: 'Approve', exact: true });
  await expect(approve).toBeEnabled();
  await expect(page.getByTestId('approval-expiry-line')).toBeVisible();
  await approve.click();
  await expect(page.getByRole('alert')).toHaveText("This access length can’t be used. Choose a different one, or start again from the app or command.");
  await expect(approve).toBeEnabled();
  const shots = process.env.DELEGATE_FAILURE_SHOT_DIR;
  if (shots) await page.screenshot({ path: `${shots}/e.png`, fullPage: false });
});

test('a terminal key failure replaces the review controls', async ({ page }) => {
  await mock(page);
  await page.route('**/api/delegate/prepare', (route) => json(route, 200, prepared));
  await page.route('**/api/delegate', (route) => json(route, 400, { code: 'key-mismatch', error: 'private mismatch detail' }));
  await page.goto(`/delegate?did=did:key:z6Mk&jwk=${jwk}&permissions=${encodeBase64UrlJson({ permissions: request })}`);
  const approve = page.getByRole('button', { name: 'Approve', exact: true });
  await expect(approve).toBeEnabled();
  await approve.click();
  await expect(page.getByRole('heading', { name: 'The key changed partway through' })).toBeVisible();
  await expect(approve).toHaveCount(0);
  await expect(page.getByTestId('approval-expiry-line')).toHaveCount(0);
  await expect(page.getByText('Advanced details', { exact: true })).toHaveCount(0);
});


test('short-code API failure shows safe status and code', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mock(page);
  const delegation = {
    delegationHeader: { Authorization: 'Bearer signed' },
    delegationCid: 'bafy-signed',
    spaceId: space,
    verificationMethod: 'did:key:z6Mk',
    jwk: { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' },
    expirationTime: '2026-11-03T01:00:00.000Z',
    hostActivated: true,
  };
  await page.route('**/api/delegate', (route) => json(route, 200, delegation));
  await page.route('**/api/delegation-codes', (route) => json(route, 503, { code: 'short_code_failed', error: 'private broker detail' }));
  await page.goto(`/delegate?did=did:key:z6Mk&jwk=${jwk}`);
  await page.getByRole('button', { name: 'Approve', exact: true }).click();
  await expect(page.getByText('OpenKey couldn’t make a short code, so here is the full one. It works the same way.', { exact: true })).toBeVisible();
  await expect(page.locator('[data-support-line]')).toHaveText('HTTP 503 · short_code_failed');
  const shots = process.env.DELEGATE_FAILURE_SHOT_DIR;
  if (shots) await page.screenshot({ path: `${shots}/shortcode.png`, fullPage: false });
});
test('device relay failure shows only safe status and code and keeps Approve available', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await openDeviceRelayReview(page, {
    relayStatus: 503,
    relayBody: { code: 'some_code', errorDescription: 'private relay detail' },
  });
  await page.getByRole('button', { name: 'Code matches — Approve', exact: true }).click();
  const alert = page.getByRole('alert');
  await expect(alert).toHaveText("You approved this, but OpenKey couldn't send it to the app or command. Press Approve to try again. (Error 503 · some_code)");
  await expect(alert).not.toContainText('private relay detail');
  await expect(page.getByRole('button', { name: 'Code matches — Approve', exact: true })).toBeEnabled();
  const shots = process.env.DELEGATE_FAILURE_SHOT_DIR;
  if (shots) await page.screenshot({ path: `${shots}/f-device-delivery.png`, fullPage: false });
});

test('device relay shows the safe API code and a later 410 stops approval', async ({ page }) => {
  await openDeviceRelayReview(page, {
    relayStatus: 500,
    relayBody: { error: 'invalid_result', errorDescription: 'private route message' },
    secondDelegateStatus: 410,
  });
  const approve = page.getByRole('button', { name: 'Code matches — Approve', exact: true });
  await approve.click();
  await expect(page.getByRole('alert')).toHaveText("You approved this, but OpenKey couldn't send it to the app or command. Press Approve to try again. (Error 500 · invalid_result)");
  await expect(page.getByRole('alert')).not.toContainText('private route message');
  await expect(approve).toBeEnabled();
  await approve.click();
  await expect(page.getByRole('heading', { name: 'This request was already answered' })).toBeVisible();
});

test('device relay network failure has no status suffix', async ({ page }) => {
  await openDeviceRelayReview(page, { relayStatus: 'network' });
  await page.getByRole('button', { name: 'Code matches — Approve', exact: true }).click();
  await expect(page.getByRole('alert')).toHaveText("You approved this, but OpenKey couldn't send it to the app or command. Press Approve to try again.");
});

test('the device-link review has no self-started notice or checkbox, and Approve sends without either', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await openDeviceRelayReview(page, { relayStatus: 200 });
  const approve = page.getByRole('button', { name: 'Code matches — Approve', exact: true });
  await expect(approve).toBeEnabled();
  await expect(page.getByRole('region', { name: 'Device request' })).toContainText('https://node.tinycloud.xyz');
  await expect(page.getByText('Only approve if you started this on your own device.')).toHaveCount(0);
  await expect(page.getByText('Approving hands this access to the terminal that showed you the code.')).toHaveCount(0);
  await expect(page.getByText('I started this request myself, on a device I control.')).toHaveCount(0);
  await expect(page.getByRole('checkbox', { name: /I started this request myself/ })).toHaveCount(0);
  const approved = page.waitForRequest((req) => req.url().includes('/api/device-authorizations/tx_1/approve') && req.method() === 'POST');
  await approve.click();
  await approved;
  await expect(page.getByRole('alert')).toHaveCount(0);
});

// TC-2984: a device link's lifetime default comes from the verified server
// request, and nothing is prepared until that verification has finished.
async function openDeviceLinkDelegate(page: Page, options: { linkExpiry: string; lookupDelayMs?: number; lookupStatus?: number }) {
  const deviceJwk = { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) };
  const relayPublicJwk = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ format: 'jwk' });
  const events: string[] = [];
  const prepares: Record<string, unknown>[] = [];
  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/auth/get-session') return json(route, 200, { session: { id: 's', userId: 'u', expiresAt: new Date(Date.now() + 3_600_000).toISOString() }, user: { id: 'u', email: 'owner@example.test' } });
    if (url.pathname === '/api/keys') return json(route, 200, { keys: oneKey });
    if (url.pathname === '/api/device-authorizations/lookup') {
      if (options.lookupDelayMs) await sleep(options.lookupDelayMs);
      events.push('lookup');
      if (options.lookupStatus) return json(route, options.lookupStatus, { error: 'unavailable' });
      return json(route, 200, {
        id: 'tx_1', userCode: 'ABCDEFGH', sessionDid: 'did:key:z6Mk', publicJwk: deviceJwk, relayPublicJwk,
        permissions: request, nodeOrigin: 'https://node.tinycloud.xyz', shareOrigin: 'https://share.tinycloud.xyz',
        delegationExpiresAt: new Date(Date.now() + (604_800 + 600) * 1000).toISOString(),
        transactionExpiresAt: new Date(Date.now() + 600_000).toISOString(),
        delegationTtlSeconds: 604_800,
      });
    }
    if (url.pathname === '/api/delegate/prepare') {
      events.push('prepare');
      prepares.push(route.request().postDataJSON() as Record<string, unknown>);
      return json(route, 200, prepared);
    }
    return json(route, 404, { error: `unmocked ${url.pathname}` });
  });
  await page.route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));
  const params = new URLSearchParams({
    did: 'did:key:z6Mk',
    jwk: encodeBase64UrlJson(deviceJwk),
    host: 'https://node.tinycloud.xyz',
    deviceTransactionId: 'tx_1',
    deviceShareOrigin: 'https://share.tinycloud.xyz',
    deviceUserCode: 'ABCDEFGH',
    relayJwk: encodeBase64UrlJson(relayPublicJwk),
    expiry: options.linkExpiry,
    permissions: encodeBase64UrlJson({ permissions: request }),
  });
  await page.goto(`/delegate?${params}`);
  return { events, prepares };
}

async function expectNoApproval(page: Page, prepares: unknown[], heading: string, action: string) {
  const stop = page.getByTestId('stop-page');
  await expect(stop.getByRole('heading', { name: heading })).toBeVisible();
  await expect(stop.getByText(action, { exact: true })).toBeVisible();
  await page.waitForTimeout(500);
  expect(prepares).toEqual([]);
  const approve = page.getByRole('button', { name: /Approve$/, exact: false });
  if (await approve.count()) await expect(approve).toBeDisabled();
}

test.describe('TC-2984 device-link lifetime on /delegate', () => {
  test('the shortest default applies only after the server request is verified', async ({ page }) => {
    const { events, prepares } = await openDeviceLinkDelegate(page, { linkExpiry: '604800s', lookupDelayMs: 1_500 });
    await expect(page.getByRole('button', { name: 'Code matches — Approve', exact: true })).toBeEnabled();
    expect(events[0]).toBe('lookup');
    expect(prepares.length).toBeGreaterThan(0);
    for (const body of prepares) {
      expect(body.expiry).toBe('3600s');
      expect(body.expiryChosen).toBeUndefined();
      expect(body.deviceTransactionId).toBe('tx_1');
    }
  });

  test('a link longer than the request maximum never reaches prepare', async ({ page }) => {
    const { prepares } = await openDeviceLinkDelegate(page, { linkExpiry: '604801s' });
    await expectNoApproval(page, prepares, 'This link doesn’t match the code request', 'Enter the code');
  });

  test('a failed verification never reaches prepare', async ({ page }) => {
    const { prepares } = await openDeviceLinkDelegate(page, { linkExpiry: '604800s', lookupStatus: 503 });
    await expectNoApproval(page, prepares, 'The approval didn’t go through', 'Try again');
  });
});
