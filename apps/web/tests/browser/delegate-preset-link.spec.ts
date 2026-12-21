// Preset approval links (`/delegate?preset=<id>&did=<did:key>`): the real /delegate page with API fixtures only.
// The /prepare fixture builds its SIWE from the request body the way the API does, expanding a `preset` from the
// shared preset table, so a preset link and the equivalent full link can be compared on screen.
import { test, expect, type Page, type Route } from '@playwright/test';
import { PERMISSION_PRESETS, encodeBase58btc, presetPermissionEntries } from '../../../../packages/capability-review/src/index';
import { makeRecapResource } from '../../../../packages/capability-review/test/fixtures/index';
import { encodeBase64UrlJson } from '../../src/lib/device-authorization';
import { ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

const PRESET = 'courier-manager.1';
const DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const DID_JWK = { kty: 'OKP', crv: 'Ed25519', x: 'Lm_M42cB3HkUiODQsXRcweM6TByfzEHGO9ND274JcOY' };
const ADDRESS = '0x1111111111111111111111111111111111111111';
const AGENTS = `tinycloud:pkh:eip155:1:${ADDRESS}:agents`;
const DAY_MS = 86_400_000;
const STOP_TITLE = 'This approval link can’t be used';
const UNKNOWN_BODY = 'This approval link is from a different version of the app that sent it. Ask it for a fresh link.';
const GARBLED_BODY = 'This link looks garbled. Get a fresh link from the app or agent that sent it.';
const REQUEST_ID = 'req-preset-12345678';
const BEARER_TOKEN = 'tok_preset_embed_session';

interface Permission { service: string; space: string; path: string; actions: string[] }
interface Call { path: string; body: Record<string, unknown> | null }

const json = (route: Route, body: unknown, status = 200) =>
  route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

function expiryMs(expiry: unknown): number {
  const match = typeof expiry === 'string' ? /^(\d+)([smhdw])$/.exec(expiry) : null;
  if (!match) return 30 * DAY_MS;
  return Number(match[1]) * { s: 1000, m: 60_000, h: 3_600_000, d: DAY_MS, w: 7 * DAY_MS }[match[2] as 's' | 'm' | 'h' | 'd' | 'w'];
}

/** What /prepare returns for this request body: a preset is expanded from the shared table, as the API does. */
function prepareResponse(body: Record<string, unknown>) {
  const preset = typeof body.preset === 'string' ? PERMISSION_PRESETS[body.preset] : undefined;
  const requested = (preset ? presetPermissionEntries(preset) : body.permissions) as Permission[];
  const permissions = requested.map((entry) => {
    const short = entry.service.replace('tinycloud.', '');
    const key = `${entry.service}\0${AGENTS}\0${entry.path}`;
    return {
      key, service: short, path: entry.path, label: short,
      resourcePath: entry.path ? `${short}/${entry.path}` : short,
      actions: entry.actions.map((ability) => ({ key: `${key}\0${ability}`, ability, action: ability.split('/')[1], required: false })),
    };
  });
  const issuedAt = new Date();
  const siwe = [
    'cli.tinycloud.xyz wants you to sign in with your Ethereum account:', ADDRESS, '',
    '',
    `URI: ${DID}#${DID.slice('did:key:'.length)}`,
    'Version: 1', 'Chain ID: 1', 'Nonce: abcdef123456',
    `Issued At: ${issuedAt.toISOString()}`,
    `Expiration Time: ${new Date(issuedAt.getTime() + expiryMs(body.expiry)).toISOString()}`,
    'Resources:',
    `- ${makeRecapResource(Object.fromEntries(permissions.map((permission) => [
      `${AGENTS}/${permission.resourcePath}`,
      Object.fromEntries(permission.actions.map((action) => [action.ability, [{}]])),
    ])))}`,
  ].join('\n');
  return {
    prepared: { siwe, spaceId: AGENTS, jwk: body.jwk }, spaceId: AGENTS, ownerDid: `did:pkh:eip155:1:${ADDRESS}`, address: ADDRESS, chainId: 1,
    host: 'https://node.tinycloud.xyz', permissions,
    selectedActionKeys: permissions.flatMap((permission) => permission.actions.map((action) => action.key)),
    edited: false,
    authorizationContext: { token: 'context-1', expiresAt: Date.now() + 600_000, baselineAbilitiesDigest: 'fixture-digest' },
  };
}

const KEY = { id: 'key_1', address: ADDRESS, publicKey: '0x', keyIndex: 0, label: 'Main', keyType: 'MANAGED', isPrimary: true, createdAt: '2026-12-01T00:00:00.000Z' };

async function mockApi(page: Page, options: { bearer?: boolean; external?: boolean } = {}) {
  const key = options.external ? { ...KEY, keyType: 'EXTERNAL' } : KEY;
  const calls: Call[] = [];
  await page.route('**/api/**', (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    let body: Record<string, unknown> | null = null;
    try { body = request.postDataJSON() as Record<string, unknown> | null; } catch { body = null; }
    calls.push({ path, body });
    if (path === '/api/auth/get-session') {
      if (options.bearer) return json(route, null);
      return json(route, { session: { id: 's', userId: 'u', expiresAt: new Date(Date.now() + 3_600_000).toISOString() }, user: { id: 'u', email: 'owner@example.test', name: 'Owner' } });
    }
    if (path === '/api/auth/social-providers') return json(route, { providers: [] });
    if (path === '/api/auth/session-token') return json(route, { token: null });
    if (path === '/api/account/bootstrap') {
      return json(route, {
        authenticated: true,
        session: { session: { id: 's', userId: 'u', expiresAt: new Date(Date.now() + 3_600_000).toISOString() }, user: { id: 'u', email: 'owner@example.test' } },
        terms: TERMS_ACCEPTED,
        keys: [key],
      });
    }
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
    if (path === '/api/keys') return json(route, { keys: [key] });
    if (path === '/api/delegate/prepare' && body) return json(route, prepareResponse(body));
    if (path === '/api/delegate' || path === '/api/delegate/complete') return json(route, { hostActivated: true, delegationHeader: { Authorization: 'Bearer delegated' }, delegationCid: 'bafy-delegation', did: DID });
    return json(route, { error: `Unmocked API: ${path}` }, 404);
  });
  return calls;
}

const presetLink = (extra = '') => `/delegate?preset=${PRESET}&did=${encodeURIComponent(DID)}${extra}`;
const fullLink = () => {
  const preset = PERMISSION_PRESETS[PRESET];
  const payload = encodeBase64UrlJson({ permissions: presetPermissionEntries(preset), reason: preset.reason });
  return `/delegate?did=${encodeURIComponent(DID)}&jwk=${encodeBase64UrlJson(DID_JWK)}&permissions=${payload}&expiry=30d`;
};

async function openReview(page: Page, url: string, options: { external?: boolean } = {}) {
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  const calls = await mockApi(page, options);
  await page.goto(url);
  await expect(page.getByRole('button', { name: 'Approve', exact: true })).toBeEnabled();
  await expect(page.locator('.summary-statement').first()).toBeVisible();
  return { calls, errors };
}

const prepareBodies = (calls: Call[]) => calls.filter((call) => call.path === '/api/delegate/prepare').map((call) => call.body!);

test.use({ viewport: { width: 390, height: 844 } });

test('a preset link shows the same plain-words list as the full link', async ({ page, context }) => {
  const viaPreset = await openReview(page, presetLink());
  const presetRows = await page.locator('.summary-statement').allInnerTexts();
  const presetReason = PERMISSION_PRESETS[PRESET].reason;
  await expect(page.getByText(presetReason)).toBeVisible();
  expect(presetRows.length).toBeGreaterThanOrEqual(5);
  for (const row of presetRows) expect(row).not.toMatch(/unknown|unrecognized/i);

  const [body] = prepareBodies(viaPreset.calls);
  expect(body).toMatchObject({ preset: PRESET, did: DID, jwk: DID_JWK, expiry: '30d' });
  expect(body).not.toHaveProperty('permissions');
  expect(body).not.toHaveProperty('reason');

  const other = await context.newPage();
  const viaFull = await openReview(other, fullLink());
  expect(await other.locator('.summary-statement').allInnerTexts()).toEqual(presetRows);
  await expect(other.getByText(presetReason)).toBeVisible();
  const [fullBody] = prepareBodies(viaFull.calls);
  expect(fullBody.permissions).toEqual(presetPermissionEntries(PERMISSION_PRESETS[PRESET]));

  expect(viaPreset.errors).toEqual([]);
  expect(viaFull.errors).toEqual([]);
});

test('a preset link with no expiry asks for the preset default of 30 days, and keeps a shorter link expiry', async ({ page, context }) => {
  const noExpiry = await openReview(page, presetLink());
  expect(prepareBodies(noExpiry.calls)[0]).toMatchObject({ expiry: '30d' });

  const other = await context.newPage();
  const shorter = await openReview(other, presetLink('&expiry=14d'));
  expect(prepareBodies(shorter.calls)[0]).toMatchObject({ preset: PRESET, did: DID, expiry: '14d' });
});

test('approving a preset link sends the preset and did, not permissions', async ({ page }) => {
  const { calls } = await openReview(page, presetLink());
  await page.getByRole('button', { name: 'Approve', exact: true }).click();
  await expect.poll(() => calls.some((call) => call.path === '/api/delegate')).toBe(true);
  const approve = calls.find((call) => call.path === '/api/delegate')!.body!;
  expect(approve).toMatchObject({ preset: PRESET, did: DID, jwk: DID_JWK });
  expect(approve).not.toHaveProperty('permissions');
  expect(approve).not.toHaveProperty('reason');
});

test('picking 14 days on a preset link with no expiry prepares and approves 14 days', async ({ page }) => {
  const { calls } = await openReview(page, presetLink());
  await page.getByText('Advanced details', { exact: true }).click();
  await page.locator('.expiry-fold > summary').click();
  await page.getByRole('textbox', { name: 'Or type a time' }).fill('14d');
  await page.getByRole('button', { name: 'Set', exact: true }).click();
  const picked = { preset: PRESET, did: DID, expiry: '1209600s', expiryChosen: true, linkExpiry: '30d' };
  await expect.poll(() => prepareBodies(calls).at(-1)).toMatchObject(picked);
  const approve = page.getByRole('button', { name: 'Approve', exact: true });
  await expect(approve).toBeEnabled();
  await approve.click();
  await expect.poll(() => calls.some((call) => call.path === '/api/delegate')).toBe(true);
  expect(calls.find((call) => call.path === '/api/delegate')!.body).toMatchObject(picked);
});

test('approving a preset link with an external wallet completes with the preset and did', async ({ page }) => {
  await page.addInitScript((account) => {
    Object.assign(window, { ethereum: {
      on() {}, removeListener() {},
      async request({ method }: { method: string }) {
        if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [account];
        if (method === 'eth_chainId') return '0x1';
        return method === 'personal_sign' ? 'qa-signature' : null;
      },
    } });
  }, ADDRESS);
  const { calls } = await openReview(page, presetLink(), { external: true });
  await page.getByRole('button', { name: 'Approve', exact: true }).click();
  await expect.poll(() => calls.some((call) => call.path === '/api/delegate/complete')).toBe(true);
  const complete = calls.find((call) => call.path === '/api/delegate/complete')!.body!;
  expect(complete).toMatchObject({ preset: PRESET, did: DID, jwk: DID_JWK, signature: 'qa-signature', authorizationContextToken: 'context-1' });
  expect(complete).not.toHaveProperty('permissions');
  expect(complete).not.toHaveProperty('reason');
});

const STOP_CASES: Array<[string, string, string]> = [
  ['an unknown extra parameter', presetLink('&utm_source=chat'), GARBLED_BODY],
  ['a jwk parameter', presetLink(`&jwk=${encodeBase64UrlJson(DID_JWK)}`), GARBLED_BODY],
  ['a permissions parameter', presetLink(`&permissions=${encodeBase64UrlJson({ permissions: [] })}`), GARBLED_BODY],
  ['a reason parameter', presetLink('&reason=hello'), GARBLED_BODY],
  ['a callback parameter', presetLink('&callback=http%3A%2F%2F127.0.0.1%3A9999%2Fcb'), GARBLED_BODY],
  ['an expiryChangeable parameter', presetLink('&expiryChangeable=true'), GARBLED_BODY],
  ['a relayJwk parameter', presetLink('&relayJwk=e30'), GARBLED_BODY],
  ['transportVersion=1', presetLink('&transportVersion=1'), GARBLED_BODY],
  ['transportVersion=2', presetLink('&transportVersion=2'), GARBLED_BODY],
  ['transportVersion=storage-error', presetLink('&transportVersion=storage-error'), GARBLED_BODY],
  ['a device transaction', presetLink('&deviceTransactionId=dev_12345678&deviceUserCode=ABCD-EFGH'), GARBLED_BODY],
  ['an approval request ID', presetLink('&approvalRequestId=req_1'), GARBLED_BODY],
  ['embed parameters outside a frame', presetLink(`&embed=1&origin=${encodeURIComponent(ORIGIN)}&requestId=${REQUEST_ID}`), GARBLED_BODY],
  ['a repeated did', presetLink(`&did=${encodeURIComponent(DID)}`), GARBLED_BODY],
  ['an empty preset', `/delegate?preset=&did=${encodeURIComponent(DID)}`, GARBLED_BODY],
  ['an unknown preset', `/delegate?preset=made-up.1&did=${encodeURIComponent(DID)}`, UNKNOWN_BODY],
  ['a retired preset', `/delegate?preset=courier-manager.0&did=${encodeURIComponent(DID)}`, UNKNOWN_BODY],
  ['no did', `/delegate?preset=${PRESET}`, GARBLED_BODY],
  ['a garbled did', `/delegate?preset=${PRESET}&did=${encodeURIComponent(DID.slice(0, -3))}`, GARBLED_BODY],
  ['a secp256k1 did', `/delegate?preset=${PRESET}&did=${encodeURIComponent(`did:key:z${encodeBase58btc(new Uint8Array([0xe7, 0x01, ...new Array(33).fill(2)]))}`)}`, GARBLED_BODY],
  ['a did:pkh', `/delegate?preset=${PRESET}&did=${encodeURIComponent(`did:pkh:eip155:1:${ADDRESS}`)}`, GARBLED_BODY],
  ['an expiry past the preset limit', presetLink('&expiry=31d'), UNKNOWN_BODY],
  ['an unreadable expiry', presetLink('&expiry=soon'), GARBLED_BODY],
];

for (const [name, url, body] of STOP_CASES) {
  test(`a preset link with ${name} stops before keys or preparation`, async ({ page }) => {
    const calls = await mockApi(page);
    await page.goto(url);
    const stop = page.getByTestId('stop-page');
    await expect(stop.getByRole('heading', { name: STOP_TITLE })).toBeVisible();
    await expect(stop).toContainText(body);
    await expect(stop).not.toContainText('\u2014');
    await expect(page.getByRole('button', { name: 'Approve', exact: true })).toHaveCount(0);
    expect(calls.filter((call) => call.path === '/api/keys' || call.path.startsWith('/api/delegate') || call.path.includes('device'))).toEqual([]);
  });
}

const PREPARED_FRAGMENT = `#tv2=${encodeBase64UrlJson({
  transportVersion: 2,
  request: { protocolVersion: 1, siwe: 'prepared message', jwk: DID_JWK, host: 'https://node.tinycloud.xyz', sessionDid: DID },
  delivery: { handoffId: 'A'.repeat(43), state: 'B'.repeat(43), cancelSecret: 'C'.repeat(43) },
})}`;
const PENDING_KEY = 'openkey.delegate.tv2.pending';
const requestCalls = (calls: Call[]) => calls.filter((call) => call.path === '/api/keys' || call.path.startsWith('/api/delegate') || call.path.includes('device'));

async function expectPresetStop(page: Page, body = GARBLED_BODY) {
  const stop = page.getByTestId('stop-page');
  await expect(stop.getByRole('heading', { name: STOP_TITLE })).toBeVisible();
  await expect(stop).toContainText(body);
  await expect(page.getByRole('button', { name: 'Approve', exact: true })).toHaveCount(0);
  expect(await page.evaluate((key) => sessionStorage.getItem(key), PENDING_KEY)).toBeNull();
}

const FRAGMENT_CASES: Array<[string, string]> = [
  ['a preset link with a #tv2 fragment', `${presetLink()}${PREPARED_FRAGMENT}`],
  ['a preset link with a #tv1 fragment', `${presetLink()}#tv1.reference`],
  ['an empty preset with a #tv2 fragment', `/delegate?preset=${PREPARED_FRAGMENT}`],
  ['a repeated preset with a #tv2 fragment', `${presetLink(`&preset=${PRESET}`)}${PREPARED_FRAGMENT}`],
];

for (const [name, url] of FRAGMENT_CASES) {
  test(`${name} stops before any prepare or transaction request`, async ({ page }) => {
    const calls = await mockApi(page);
    await page.goto(url);
    await expectPresetStop(page);
    // A reload of the same address stops the same way.
    await page.reload();
    await expectPresetStop(page);
    expect(requestCalls(calls)).toEqual([]);
  });
}

test('a #tv2 fragment added to an open preset link stops it in place', async ({ page }) => {
  const { calls } = await openReview(page, presetLink());
  const before = requestCalls(calls).length;
  await page.evaluate((fragment) => { location.hash = fragment; }, PREPARED_FRAGMENT);
  await expectPresetStop(page);
  expect(requestCalls(calls)).toHaveLength(before);
});

test('a #tv2 fragment on a link without a preset still opens the prepared request', async ({ page }) => {
  await mockApi(page);
  await page.goto(`/delegate?did=${encodeURIComponent(DID)}${PREPARED_FRAGMENT}`);
  await expect.poll(() => new URL(page.url()).search).toBe('?transportVersion=2');
  expect(new URL(page.url()).hash).toBe('');
  await expect(page.getByRole('heading', { name: STOP_TITLE })).toHaveCount(0);
});

async function mountEmbedHost(page: Page, src: string) {
  await page.route(`${ORIGIN}/__test-embed-host`, (route) => route.fulfill({
    status: 200,
    contentType: 'text/html',
    body: `<!doctype html><html><head><meta charset="utf-8"><title>Embed Host</title></head><body>
<script>window.__embedMessages = []; window.addEventListener('message', (event) => {
  if (event.data && typeof event.data === 'object' && String(event.data.type || '').startsWith('openkey:approval:')) window.__embedMessages.push(event.data);
});</script>
<iframe id="openkey-frame" src="${src.replaceAll('&', '&amp;').replaceAll('"', '&quot;')}" style="width:440px;height:680px;border:0;"></iframe>
</body></html>`,
  }));
  await page.addInitScript((token: string) => {
    try { localStorage.setItem('openkey_session_token', token); } catch { /* storage may be unavailable */ }
  }, BEARER_TOKEN);
  await page.goto(`${ORIGIN}/__test-embed-host`);
  return page.frameLocator('#openkey-frame');
}

const embedParams = `&embed=1&origin=${encodeURIComponent(ORIGIN)}&requestId=${REQUEST_ID}`;

test('an embedded preset link is reviewed and approved with the preset and did', async ({ page }) => {
  const calls = await mockApi(page, { bearer: true });
  const frame = await mountEmbedHost(page, `${ORIGIN}${presetLink(embedParams)}`);
  const approve = frame.getByRole('button', { name: 'Approve', exact: true });
  await expect(approve).toBeEnabled();
  await expect(frame.locator('.summary-statement').first()).toBeVisible();
  const [prepare] = prepareBodies(calls);
  expect(prepare).toMatchObject({ preset: PRESET, did: DID, jwk: DID_JWK, expiry: '30d' });
  expect(prepare).not.toHaveProperty('permissions');
  await approve.click();
  await expect.poll(() => calls.some((call) => call.path === '/api/delegate')).toBe(true);
  expect(calls.find((call) => call.path === '/api/delegate')!.body).toMatchObject({ preset: PRESET, did: DID });
});

test('an embedded preset link with an extra parameter stops', async ({ page }) => {
  const calls = await mockApi(page, { bearer: true });
  const frame = await mountEmbedHost(page, `${ORIGIN}${presetLink(`${embedParams}&jwk=${encodeBase64UrlJson(DID_JWK)}`)}`);
  const stop = frame.getByTestId('stop-page');
  await expect(stop.getByRole('heading', { name: STOP_TITLE })).toBeVisible();
  await expect(stop).toContainText(GARBLED_BODY);
  expect(calls.filter((call) => call.path === '/api/keys' || call.path.startsWith('/api/delegate'))).toEqual([]);
});
