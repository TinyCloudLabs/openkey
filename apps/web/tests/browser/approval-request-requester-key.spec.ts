// The approval page shows the key that signed the request, under the "Requested by" lines, whether or not OpenKey
// names the requester. The key line is shown short with the whole key inside; the name rule is not changed.
// Every API call is answered by `page.route`; no API server runs.

import { expect, test, type Page, type Route } from '@playwright/test';
import { makeRecapResource } from '../../../../packages/capability-review/test/fixtures/index';
import { TINYCLOUD_MCP_REQUESTER_DIDS } from '../../src/lib/delegate-link-policy';
import { ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

const DAY = 86_400;
const ID = 'abcdefghijklmnopqrstuvwxyz';
const ADDRESS = '0xd559ccd9eb87c530a9a349262669386de93cf412';
const OWNER = `did:pkh:eip155:1:${ADDRESS}`;
const SPACE_BASE = `tinycloud:pkh:eip155:1:${ADDRESS}`;
const TARGET = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const UNLISTED_SIGNER = 'did:key:z6Mkm7pWmPt7DDUanxuPcqVpxjfQwbL4z5FYNJQc7UG85YbU';
const LISTED_SIGNER = TINYCLOUD_MCP_REQUESTER_DIDS.claude;
const KV_READ = ['tinycloud.kv/get', 'tinycloud.kv/list'];

// The two index listings a listed MCP address may ask for (the account space, 30 days).
const listings = ['spaces/', 'applications/'].map((path) => ({ service: 'tinycloud.kv', space: 'account', path, actions: KV_READ }));

function respond(route: Route, body: unknown, status = 200) {
  return route.fulfill({ status, json: body });
}

async function openReview(page: Page, signer: string) {
  await page.route('**/*', async (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== ORIGIN) return route.abort();
    if (!url.pathname.startsWith('/api/')) return route.continue();

    const now = Date.now();
    if (url.pathname === '/api/auth/get-session') {
      return respond(route, {
        session: { id: 'session', userId: 'owner', expiresAt: new Date(now + 3_600_000).toISOString() },
        user: { id: 'owner', email: 'owner@example.test' },
      });
    }
    if (url.pathname === '/api/keys') {
      return respond(route, { keys: [{
        id: 'key', address: ADDRESS, publicKey: '0x', keyIndex: 0, label: null,
        keyType: 'MANAGED', isPrimary: true, createdAt: new Date(now).toISOString(),
      }] });
    }
    if (url.pathname === `/api/approval-requests/${ID}/load`) {
      return respond(route, {
        requestId: ID, expiresAt: new Date(now + 3_600_000).toISOString(), approved: false,
        request: {
          issuer: signer, targetDid: TARGET, targetPublicJwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) },
          nodeOrigin: ORIGIN, reason: 'Read app data', grantLifetimeSeconds: 30 * DAY,
          permissions: listings,
        },
      });
    }
    if (url.pathname === '/api/delegate/prepare') {
      const { expiry } = route.request().postDataJSON() as { expiry: string };
      const att = Object.fromEntries(listings.map(({ space, path }) => [
        `${SPACE_BASE}:${space}/kv/${path}`, Object.fromEntries(KV_READ.map((action) => [action, [{}]])),
      ]));
      const expiration = new Date(now + Number(expiry.slice(0, -1)) * 1000);
      const siwe = [
        'app.example.test wants you to sign in with your Ethereum account:', ADDRESS, '',
        '',
        `URI: ${TARGET}#${TARGET.slice('did:key:'.length)}`,
        'Version: 1', 'Chain ID: 1', 'Nonce: abcdef123456', `Issued At: ${new Date(now).toISOString()}`,
        `Expiration Time: ${expiration.toISOString()}`, 'Resources:', `- ${makeRecapResource(att)}`,
      ].join('\n');
      const permissions = listings.map(({ path }) => {
        const key = `tinycloud.kv\0${SPACE_BASE}:account\0${path}`;
        return {
          key, service: 'kv', path, label: 'kv', resourcePath: `kv/${path}`,
          actions: KV_READ.map((ability) => ({ key: `${key}\0${ability}`, action: ability.split('/')[1], ability, required: false })),
        };
      });
      return respond(route, {
        prepared: { siwe, spaceId: `${SPACE_BASE}:default`, jwk: {} }, spaceId: `${SPACE_BASE}:default`, ownerDid: OWNER,
        address: ADDRESS, chainId: 1, permissions,
        selectedActionKeys: permissions.flatMap((permission) => permission.actions.map((action) => action.key)),
        authorizationContext: { token: 'preview', expiresAt: now + 600_000, baselineAbilitiesDigest: 'digest' },
      });
    }
    return respond(route, { error: `Unmocked ${url.pathname}` }, 404);
  });
  await page.route('**/api/account/terms', (route) => route.fulfill({ json: TERMS_ACCEPTED }));

  await page.goto(`/a/${ID}#v=4&k=${'A'.repeat(43)}&c=bafkreia${'a'.repeat(52)}`);
}

test('an unlisted signer: both unverified lines, then its short key with the whole key inside', async ({ page }) => {
  await openReview(page, UNLISTED_SIGNER);
  const dialog = page.getByRole('dialog');
  await expect(page.getByRole('button', { name: 'Approve', exact: true })).toBeEnabled();
  await expect(dialog).toContainText('Requested by Not verified');
  await expect(dialog).toContainText('OpenKey can’t confirm who made this link.');
  const requesterKey = dialog.getByTestId('requester-key');
  await expect(requesterKey.locator('summary')).toHaveText('Requester key m7pWmP…5YbU');
  await expect(requesterKey.getByTestId('requester-key-full')).toBeHidden();
  await requesterKey.locator('summary').click();
  await expect(requesterKey.getByTestId('requester-key-full')).toHaveText(UNLISTED_SIGNER);
  await expect(dialog.getByTestId('recipient-key-full')).toBeHidden();
});

test('a signer named by a reviewed entry: its name and its key', async ({ page }) => {
  await openReview(page, LISTED_SIGNER);
  const dialog = page.getByRole('dialog');
  await expect(page.getByRole('button', { name: 'Approve', exact: true })).toBeEnabled();
  await expect(dialog).toContainText('Claude via TinyCloud');
  await expect(dialog).not.toContainText('Requested by Not verified');
  const requesterKey = dialog.getByTestId('requester-key');
  await expect(requesterKey.locator('summary')).toHaveText(`Requester key ${LISTED_SIGNER.slice('did:key:z6Mk'.length, 'did:key:z6Mk'.length + 6)}…${LISTED_SIGNER.slice(-4)}`);
  await requesterKey.locator('summary').click();
  await expect(requesterKey.getByTestId('requester-key-full')).toHaveText(LISTED_SIGNER);
});
