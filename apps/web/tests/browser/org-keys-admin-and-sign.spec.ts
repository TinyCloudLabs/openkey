import { test, expect, type Page, type Route } from '@playwright/test';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

const credentialId = randomBytes(16);
const credentialIdB64Url = credentialId.toString('base64url');
const orgAddress = '0xAbCdEf0123456789AbCdEf0123456789AbCdEf01';
const orgId = 'oaaaaaaaaaaaaaaaaaaaaaaaaaa';

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
}

async function addVirtualPasskey(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  });
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  await cdp.send('WebAuthn.addCredential', {
    authenticatorId,
    credential: {
      credentialId: credentialId.toString('base64'),
      isResidentCredential: true,
      rpId: 'localhost',
      privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      userHandle: Buffer.from('user-1').toString('base64'),
      signCount: 0,
    },
  });
}

test('admin invite fragment capture survives login redirect and accepts with passkey', async ({ page }) => {
  await addVirtualPasskey(page);

  let signedIn = false;
  const captured: {
    acceptPayload?: Record<string, unknown>;
    signRequestBody?: Record<string, unknown>;
  } = {};
  const challengeB64 = createHash('sha256').update('invite-challenge').digest().toString('base64url');

  await page.context().route('**/api/**', async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;

    if (path === '/api/auth/get-session') {
      if (!signedIn) return json(route, null);
      return json(route, { session: { id: 'sess-admin' }, user: { id: 'user-admin', email: 'alice@acme.test' } });
    }
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);

    if (path === '/api/org-keys/invites/accept-challenge') {
      return json(route, {
        nonce: 'invite-nonce-1',
        challenge: challengeB64,
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
        allowCredentials: [{ id: credentialIdB64Url, type: 'public-key' }],
        acceptChallenge: {
          nonce: 'invite-nonce-1',
          challenge: challengeB64,
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
        },
        invite: {
          id: 'invite-1',
          grantId: 'grant-pending-1',
          keyId: 'org-key-1',
          orgId,
          orgName: 'Acme Credentials Corp',
          handle: 'acme',
          role: 'ADMIN',
          invitedEmail: 'alice@acme.test',
          expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
        },
        terms: {
          version: '2026-12-22',
          url: 'https://tinycloud.xyz/terms#running-a-group',
        },
      });
    }

    if (path === '/api/org-keys/invites/accept') {
      captured.acceptPayload = req.postDataJSON() as Record<string, unknown>;
      return json(route, {
        grant: {
          id: 'grant-pending-1',
          keyId: 'org-key-1',
          role: 'ADMIN',
          granteeUserId: 'user-admin',
          invitedEmail: 'alice@acme.test',
          invitedAt: '2026-12-17T10:00:00.000Z',
          acceptedAt: '2026-12-17T12:00:00.000Z',
        },
        key: {
          keyId: 'org-key-1',
          orgId,
          orgName: 'Acme Credentials Corp',
          handle: 'acme',
        },
      });
    }

    return json(route, {});
  });

  await page.goto(`${ORIGIN}/org/invites/accept#token=invite_token_playwright_aaaaa`);
  await expect(page.getByRole('link', { name: 'Sign in to accept' })).toHaveAttribute(
    'href',
    '/auth/login?redirect=%2Forg%2Finvites%2Faccept',
  );
  expect(page.url()).toBe(`${ORIGIN}/org/invites/accept`);

  signedIn = true;
  await page.context().addCookies([{ name: 'better-auth.session_token', value: 'cookie-admin', url: ORIGIN }]);
  await page.goto(`${ORIGIN}/org/invites/accept`);

  await expect(page.getByText('Acme Credentials Corp')).toBeVisible();
  const termsNotice = page.getByTestId('org-invite-group-terms-notice');
  await expect(termsNotice).toBeVisible();
  const termsLink = termsNotice.getByRole('link', { name: 'Group Terms' });
  await expect(termsLink).toHaveAttribute('href', 'https://tinycloud.xyz/terms#running-a-group');
  await expect(termsLink).toHaveAttribute('target', '_blank');
  await expect(termsLink).toHaveAttribute('rel', 'noopener noreferrer');
  await page.getByRole('button', { name: 'Accept admin invite with passkey' }).click();

  await expect(page.getByText('Admin access is now active for Acme Credentials Corp.')).toBeVisible();
  await expect(page.getByRole('link', { name: 'Open organization key' })).toHaveAttribute('href', '/org-keys/org-key-1');
  expect(captured.acceptPayload?.token).toBe('invite_token_playwright_aaaaa');
  expect(captured.acceptPayload?.challengeNonce).toBe('invite-nonce-1');
  expect(captured.acceptPayload?.acceptedTermsVersion).toBe('2026-12-22');
  expect((captured.acceptPayload?.assertion as { id?: string } | undefined)?.id).toBeTruthy();
});

test('admin invite 409 terms_version_mismatch reloads challenge when ready and preserves fatal reload errors', async ({ page }) => {
  await addVirtualPasskey(page);
  let challengeCalls = 0;
  let expireOnReload = false;
  const challengeB64 = createHash('sha256').update('invite-terms-mismatch').digest().toString('base64url');

  await page.context().addCookies([{ name: 'better-auth.session_token', value: 'cookie-admin', url: ORIGIN }]);
  await page.context().route('**/api/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/auth/get-session') {
      return json(route, { session: { id: 'sess-admin' }, user: { id: 'user-admin', email: 'alice@acme.test' } });
    }
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
    if (path === '/api/org-keys/invites/accept-challenge') {
      challengeCalls += 1;
      if (expireOnReload && challengeCalls >= 3) {
        return json(route, { code: 'invite_expired', error: 'This invite has expired.' }, 410);
      }
      return json(route, {
        nonce: `invite-nonce-${challengeCalls}`,
        challenge: challengeB64,
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
        allowCredentials: [{ id: credentialIdB64Url, type: 'public-key' }],
        acceptChallenge: {
          nonce: `invite-nonce-${challengeCalls}`,
          challenge: challengeB64,
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
        },
        invite: {
          id: 'invite-1',
          grantId: 'grant-pending-1',
          keyId: 'org-key-1',
          orgId,
          orgName: 'Acme Credentials Corp',
          handle: 'acme',
          role: 'ADMIN',
          invitedEmail: 'alice@acme.test',
          expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
        },
        terms: {
          version: '2026-12-22',
          url: 'https://tinycloud.xyz/terms#running-a-group',
        },
      });
    }
    if (path === '/api/org-keys/invites/accept') {
      return json(route, { code: 'terms_version_mismatch', error: 'Terms updated.', version: '2026-12-22' }, 409);
    }
    return json(route, {});
  });

  await page.goto(`${ORIGIN}/org/invites/accept#token=invite_token_playwright_bbbbb`);
  await expect(page.getByTestId('org-invite-group-terms-notice')).toBeVisible();
  await page.getByRole('button', { name: 'Accept admin invite with passkey' }).click();
  await expect(page.getByText('The Terms were updated. Review the latest terms and try again.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Accept admin invite with passkey' })).toBeVisible();
  expect(challengeCalls).toBe(2);

  expireOnReload = true;
  await page.getByRole('button', { name: 'Accept admin invite with passkey' }).click();
  await expect(page.getByText('This admin invite link has expired. Ask an organization owner for a new invite.')).toBeVisible();
  await expect(page.getByText('The Terms were updated. Review the latest terms and try again.')).toHaveCount(0);
  expect(challengeCalls).toBe(3);
});

test('dashboard lists org keys and org key page manages admins and plain-words signing', async ({ page }) => {
  await addVirtualPasskey(page);

  let grants: Array<{
    id: string;
    keyId: string;
    role: 'OWNER' | 'ADMIN';
    status: 'active' | 'pending';
    userId: string | null;
    email: string | null;
    invitedEmail: string | null;
    invitedAt: string;
    acceptedAt: string | null;
  }> = [
    {
      id: 'grant-owner',
      keyId: 'org-key-1',
      role: 'OWNER',
      status: 'active',
      userId: 'user-owner',
      email: 'owner@acme.test',
      invitedEmail: null,
      invitedAt: '2026-12-10T10:00:00.000Z',
      acceptedAt: '2026-12-10T10:00:00.000Z',
    },
  ];
  const captured: { signRequestBody?: Record<string, unknown> } = {};
  const signChallengeB64 = createHash('sha256').update('org-sign-challenge').digest().toString('base64url');

  await page.context().addCookies([{ name: 'better-auth.session_token', value: 'cookie-owner', url: ORIGIN }]);
  await page.context().route('**/api/**', async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;

    if (path === '/api/auth/get-session') {
      return json(route, { session: { id: 'sess-owner' }, user: { id: 'user-owner', email: 'owner@acme.test' } });
    }
    if (path === '/api/account/terms') return json(route, TERMS_ACCEPTED);
    if (path === '/api/keys') {
      return json(route, {
        keys: [
          {
            id: 'personal-1',
            address: '0x1111111111111111111111111111111111111111',
            publicKey: '0x02',
            keyIndex: 0,
            label: 'Primary',
            keyType: 'MANAGED',
            createdAt: '2026-12-01T00:00:00.000Z',
            isPrimary: true,
          },
        ],
      });
    }
    if (path === '/api/account/apps') return json(route, { apps: [] });
    if (path === '/api/account/renewal-leases') return json(route, { leases: [] });
    if (path === '/api/org-keys') {
      return json(route, {
        keys: [
          {
            keyId: 'org-key-1',
            orgId,
            address: orgAddress,
            label: 'Acme Credentials Corp',
            orgName: 'Acme Credentials Corp',
            handle: 'acme',
            tier: 'paid',
            role: 'OWNER',
            usage: 'org-controller',
            badge: { kind: 'org', text: 'Org key · acme' },
          },
        ],
      });
    }
    if (path === '/api/org-keys/org-key-1') {
      return json(route, {
        key: {
          keyId: 'org-key-1',
          orgId,
          address: orgAddress,
          label: 'Acme Credentials Corp',
          orgName: 'Acme Credentials Corp',
          handle: 'acme',
          tier: 'paid',
          role: 'OWNER',
          usage: 'org-controller',
          badge: { kind: 'org', text: 'Org key · acme' },
        },
      });
    }
    if (path === '/api/org-keys/org-key-1/grants') {
      return json(route, { grants });
    }
    if (path === '/api/org-keys/org-key-1/invites' && req.method() === 'POST') {
      const body = req.postDataJSON() as { email: string };
      grants = [
        ...grants,
        {
          id: 'grant-admin-new',
          keyId: 'org-key-1',
          role: 'ADMIN',
          status: 'pending',
          userId: null,
          email: body.email,
          invitedEmail: body.email,
          invitedAt: '2026-12-17T12:00:00.000Z',
          acceptedAt: null,
        },
      ];
      return json(route, {
        grant: grants[1],
        invite: { id: 'inv-new', grantId: 'grant-admin-new', expiresAt: '2026-12-24T12:00:00.000Z' },
      }, 201);
    }
    if (path === '/api/org-keys/org-key-1/grants/grant-admin-new/revoke' && req.method() === 'POST') {
      grants = grants.filter((g) => g.id !== 'grant-admin-new');
      return json(route, { grant: { id: 'grant-admin-new', keyId: 'org-key-1', role: 'ADMIN', revokedAt: '2026-12-17T12:05:00.000Z' } });
    }
    if (path === '/api/org-keys/org-key-1/sign-challenge' && req.method() === 'POST') {
      return json(route, {
        nonce: 'sign-nonce-1',
        challenge: signChallengeB64,
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
        allowCredentials: [{ id: credentialIdB64Url, type: 'public-key' }],
        messageKind: 'issuer_authorization',
        action: 'authorize',
        summary: 'Authorize issuer did:web:issuer.example for Acme Credentials Corp',
        consentDigest: 'digest-abc-123',
        consent: {
          kind: 'issuer_authorization',
          action: 'authorize',
          headline: 'AUTHORISE',
          summary: 'Authorize issuer did:web:issuer.example for Acme Credentials Corp',
          org: { orgId, slug: 'acme', orgName: 'Acme Credentials Corp' },
          controller: `did:pkh:eip155:1:${orgAddress}`,
          issuerDid: 'did:web:issuer.example',
          kid: 'did:web:issuer.example#key-1',
          verifiedOrigin: 'https://acme.credentials.org',
          seq: 2,
          validity: { notBefore: '2026-12-17T12:00:00.000Z' },
          ownerConfirmationRequired: true,
        },
      });
    }
    if (path === '/api/org-keys/org-key-1/sign' && req.method() === 'POST') {
      captured.signRequestBody = req.postDataJSON() as Record<string, unknown>;
      return json(route, {
        signature: `0x${'ab'.repeat(65)}`,
        address: orgAddress,
        messageKind: 'issuer_authorization',
        action: 'authorize',
      });
    }

    return json(route, {});
  });

  await page.goto(`${ORIGIN}/dashboard`);
  await expect(page.getByRole('heading', { name: 'Organization Keys' })).toBeVisible();
  await page.getByRole('link', { name: 'Manage & Sign' }).click();
  await page.waitForURL(`${ORIGIN}/org-keys/org-key-1`);

  await expect(page.getByText('owner@acme.test')).toBeVisible();
  await page.getByLabel('Admin email address').fill('bob@acme.test');
  await page.getByRole('button', { name: 'Send admin invite' }).click();
  await expect(page.getByText('bob@acme.test', { exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'Cancel invite' }).click();
  await expect(page.getByText('bob@acme.test', { exact: true })).toHaveCount(0);

  await page.getByLabel('Requesting site').selectOption('https://acme.credentials.org');
  await page.getByLabel('Statement from credentials.org').fill('credentials.org asks your org key to AUTHORISE did:web:issuer.example');
  await page.getByRole('button', { name: 'Review request' }).click();

  await expect(page.getByRole('heading', { name: 'Authorize organization issuer' })).toBeVisible();
  await expect(page.getByText('did:web:issuer.example#key-1')).toBeVisible();

  await page.getByRole('button', { name: 'Sign with passkey' }).click();
  await expect(page.getByText(`0x${'ab'.repeat(65)}`)).toBeVisible();
  expect(captured.signRequestBody?.approvedConsentDigest).toBe('digest-abc-123');
  expect(captured.signRequestBody?.requestOrigin).toBe('https://acme.credentials.org');
});
