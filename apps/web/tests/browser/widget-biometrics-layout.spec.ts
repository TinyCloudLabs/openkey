import { test, expect, type Page } from '@playwright/test';
import { makeRecapResource, siweWithResources } from '../../../../packages/capability-review/test/fixtures/index';
import { HOST, ORIGIN } from './e2e-port';
import { TERMS_ACCEPTED } from './terms-fixtures';

const ADDRESS = '0xd559CCd9EB87c530A9a349262669386dE93cf412';
const KEY = {
  id: 'selected-key',
  address: ADDRESS,
  publicKey: '0x02',
  keyIndex: 0,
  label: 'Primary Key',
  keyType: 'MANAGED',
  isPrimary: true,
  createdAt: '2026-01-01T00:00:00Z',
};
const SPACE = `tinycloud:pkh:eip155:1:${ADDRESS}:applications`;
const SIWE = siweWithResources(
  [
    makeRecapResource({
      [`${SPACE}/xyz.tinycloud.voiceprints/profile`]: {
        'tinycloud.kv/get': [{}],
        'tinycloud.kv/put': [{}],
        'tinycloud.kv/del': [{}],
      },
    }),
  ],
  { domain: HOST, uri: ORIGIN, address: ADDRESS },
);

const ASK = {
  modality: 'voiceprint',
  actions: ['enroll', 'match'],
  purpose: 'Enroll and verify your voiceprint on voiceprints.tinycloud.xyz.',
  retention: 'Until you delete it in OpenKey Settings.',
  exported: false,
  audioStored: false,
  durationSeconds: 30 * 86_400,
};

const HARD_WRAPPED_COPY = {
  enabled: true,
  policyVersion: '2026-12-v3',
  copySha256: 'a'.repeat(64),
  policyUrl: 'https://tinycloud.xyz/biometrics',
  text: [
    'Voice recognition consent and written release',
    'Voice recognition is optional and off until you turn it on.',
    'What is made: a voiceprint, a list of numbers made from a short sample of your own speech. It is not a\nrecording. We use it only for the voice recognition and speaker labeling you authorize.',
    'How it is made: the site you are using makes your voiceprint on your device, in your browser. TinyCloud\nreceives only a voiceprint, never audio.',
    'Where it is kept: encrypted in your :biometrics space, on the storage node shown on this screen.',
    'When it is deleted: right away when you withdraw consent or delete it in your OpenKey Settings.',
  ].join('\n\n'),
};

const STORAGE_ONE = {
  defaultHost: 'https://node.tinycloud.xyz',
  hosts: [{ host: 'https://node.tinycloud.xyz', hostname: 'node.tinycloud.xyz', tinycloud: true }],
  choose: false,
  fixed: false,
};

const STORAGE_TWO = {
  defaultHost: 'https://node.tinycloud.xyz',
  hosts: [
    { host: 'https://node.tinycloud.xyz', hostname: 'node.tinycloud.xyz', tinycloud: true },
    { host: 'https://home.example.org', hostname: 'home.example.org', tinycloud: false },
  ],
  choose: true,
  fixed: false,
};

async function setupApiMocks(page: Page, storage: typeof STORAGE_ONE | typeof STORAGE_TWO) {
  await page.context().addInitScript(() => sessionStorage.setItem('openkey_session_token', 'test-session'));
  await page.context().route('**/api/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/auth/get-session') {
      return route.fulfill({ json: { session: { id: 'test-session' }, user: { id: 'test-user', email: 'qa@qa.tinycloud.xyz' } } });
    }
    if (path === '/api/account/terms') return route.fulfill({ json: TERMS_ACCEPTED });
    if (path === '/api/account-setup/prepare') return route.fulfill({ json: { state: 'present' } });
    if (path === `/api/keys/${KEY.id}`) return route.fulfill({ json: { key: KEY } });
    if (path === '/api/keys') return route.fulfill({ json: { keys: [KEY] } });
    if (path === '/api/delegate/authorize-sign-prepare') {
      return route.fulfill({ json: { authorizationContextToken: 'ctx-1', expiresAt: new Date(Date.now() + 300_000).toISOString() } });
    }
    if (path === '/api/delegate/authorize-sign-preview') {
      const body = route.request().postDataJSON() as { selectedActionIds?: string[] } | null;
      const ids = body?.selectedActionIds ?? [];
      const permissions = ids.map((id) => {
        const [service, space, pathName, ability] = id.split('\0');
        return { service, space, path: pathName, actions: [ability] };
      });
      return route.fulfill({
        json: {
          signedMessage: SIWE,
          previewApprovalToken: 'pat-1',
          previewApprovalExpiresAt: new Date(Date.now() + 60_000).toISOString(),
          authorizationContextToken: 'ctx-1',
          selectedActionKeys: ids,
          permissions,
        },
      });
    }
    if (path === '/api/delegate/authorize-sign') {
      return route.fulfill({
        json: {
          signature: `0x${'11'.repeat(65)}`,
          address: ADDRESS,
          signedMessage: SIWE,
          selectedActionKeys: ['tinycloud.kv\0applications\0profile\0get'],
          permissions: [{ service: 'tinycloud.kv', space: 'applications', path: 'profile', actions: ['get', 'put', 'del'] }],
        },
      });
    }
    if (path === '/api/biometrics/session-grants' && route.request().method() === 'POST') {
      return route.fulfill({
        status: 201,
        json: {
          status: 'granted',
          delegationCid: 'bafkreitestgrant',
          delegation: 'eyJ0ZXN0IjoxfQ',
          ownerDid: `did:pkh:eip155:1:${ADDRESS}`,
          spaceId: `tinycloud:pkh:eip155:1:${ADDRESS}:biometrics`,
          expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
          actions: ['enroll', 'match'],
          invokeUrl: 'https://api.openkey.so/v1/biometrics/voiceprint',
          storageHost: storage.defaultHost,
        },
      });
    }
    if (path === '/api/biometrics/copy') return route.fulfill({ json: HARD_WRAPPED_COPY });
    if (path === '/api/biometrics/session-grants/storage') return route.fulfill({ json: storage });
    return route.fulfill({ status: 404, json: { error: 'unmocked' } });
  });
}

async function hasNestedWhiteCard(target: Page | import('@playwright/test').Frame): Promise<boolean> {
  return target.evaluate(() => {
    const approval = document.querySelector('.signing-approval');
    if (!approval) throw new Error('missing .signing-approval');
    let parent = approval.parentElement;
    while (parent && parent !== document.body) {
      const style = getComputedStyle(parent);
      const hasBorder = parseFloat(style.borderTopWidth) > 0 && style.borderTopStyle !== 'none';
      const hasWhiteBg = style.backgroundColor === 'rgb(255, 255, 255)';
      if (hasBorder && hasWhiteBg) return true;
      parent = parent.parentElement;
    }
    return false;
  });
}

for (const [label, storage] of [['1-node', STORAGE_ONE], ['2-nodes', STORAGE_TWO]] as const) {
  test(`popup /widget/sign (${label}) avoids double card and fits 400x600 cleanly`, async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(String(err)));
    await setupApiMocks(page, storage);
    await page.goto('/__parity_harness');
    await page.evaluate(() => {
      (window as any).popupEvents = [];
      window.addEventListener('message', (event) => {
        if (event.origin === location.origin) (window as any).popupEvents.push(event.data);
      });
    });

    const popupPromise = page.waitForEvent('popup');
    await page.evaluate(() => {
      (window as any).signWin = window.open(
        `/widget/sign?origin=${encodeURIComponent(location.origin)}`,
        'ok-sign-layout',
        'popup=true,width=400,height=600',
      );
    });
    const popup = await popupPromise;
    const popupErrors: string[] = [];
    popup.on('pageerror', (err) => popupErrors.push(String(err)));
    await popup.setViewportSize({ width: 400, height: 600 });

    await expect.poll(() => page.evaluate(() => (window as any).popupEvents.some((m: any) => m.type === 'openkey:ready'))).toBe(true);
    await page.evaluate(({ siwe, keyId, ask }) => {
      (window as any).signWin.postMessage({
        type: 'openkey:sign:request',
        requestId: 'pop-bio-1',
        protocolVersion: 1,
        authorizationProtocolVersion: 1,
        message: siwe,
        keyId,
        jwk: { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' },
        host: 'https://node.tinycloud.xyz',
        biometrics: ask,
      }, location.origin);
    }, { siwe: SIWE, keyId: KEY.id, ask: ASK });

    const approve = popup.getByRole('button', { name: 'Approve', exact: true });
    await expect(approve).toBeEnabled();
    expect(await hasNestedWhiteCard(popup)).toBe(false);

    await approve.click();
    await expect(popup.getByTestId('biometric-session-grant')).toBeVisible();
    const storageTestId = label === '1-node' ? 'storage-host' : 'storage-host-chooser';
    await expect(popup.getByTestId(storageTestId)).toBeVisible();

    const check = popup.getByTestId('biometric-session-grant-check');
    const decline = popup.getByRole('button', { name: 'Decline', exact: true });
    const agree = popup.getByRole('button', { name: 'Agree', exact: true });
    await expect(check).toBeVisible();
    await expect(decline).toBeVisible();
    await expect(agree).toBeVisible();

    const layout = await popup.evaluate(() => ({
      scrollHeight: document.documentElement.scrollHeight,
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }));
    expect(layout.scrollWidth).toBeLessThanOrEqual(layout.innerWidth);
    expect(layout.scrollHeight).toBeLessThanOrEqual(600);

    const declineBox = (await decline.boundingBox())!;
    const agreeBox = (await agree.boundingBox())!;
    expect(declineBox.y + declineBox.height).toBeLessThanOrEqual(600);
    expect(agreeBox.y + agreeBox.height).toBeLessThanOrEqual(600);

    await popup.locator('summary', { hasText: 'Biometric consent terms' }).click();
    const termsBody = popup.getByTestId('biometric-consent-terms-body');
    await expect(termsBody).toBeVisible();
    const termsBox = (await termsBody.boundingBox())!;
    expect(termsBox.height).toBeLessThanOrEqual(160);
    const paraText = await termsBody.locator('p').nth(2).textContent();
    expect(paraText).not.toContain('\n');
    expect(paraText).toContain('It is not a recording.');

    await popup.locator('summary', { hasText: 'Biometric consent terms' }).click();
    if (label === '1-node') {
      await check.check();
      await expect(agree).toBeEnabled();
      await agree.click();
    } else {
      await decline.click();
    }
    await expect.poll(() => page.evaluate(() => (window as any).popupEvents.some((m: any) => m.type === 'openkey:sign:response'))).toBe(true);
    await expect.poll(() => page.evaluate(() => (window as any).popupEvents.some((m: any) => m.type === 'openkey:close'))).toBe(true);
    const signReply = await page.evaluate(() => (window as any).popupEvents.find((m: any) => m.type === 'openkey:sign:response'));
    expect(signReply.success).toBe(true);
    expect(signReply.permissions[0]?.service).toBe('tinycloud.kv');
    expect(signReply.biometrics?.status).toBe(label === '1-node' ? 'granted' : 'declined');
    expect(pageErrors).toEqual([]);
    expect(popupErrors).toEqual([]);
  });

  test(`embed /widget/embed/sign (${label}) avoids double card, resizes for biometrics, and keeps controls visible`, async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(String(err)));
    await page.setViewportSize({ width: 1280, height: 900 });
    await setupApiMocks(page, storage);
    await page.goto('/__parity_harness');

    await page.evaluate(({ siwe, keyId, ask }) => {
      const reqId = 'embed-bio-1';
      (window as any).embedResizes = [];
      (window as any).embedEvents = [];
      const card = document.createElement('div');
      card.style.cssText = 'position:fixed;top:40px;left:50%;transform:translateX(-50%);width:400px;background:#fafafa;border-radius:16px;overflow:hidden;max-height:90vh';
      const strip = document.createElement('div');
      strip.style.cssText = 'height:32px';
      card.append(strip);
      const frame = document.createElement('iframe');
      frame.id = 'sign-embed';
      frame.style.cssText = 'border:none;width:100%;height:400px;display:block';
      frame.src = `/widget/embed/sign?origin=${encodeURIComponent(location.origin)}&requestId=${reqId}&protocolVersion=2&keyId=${keyId}`;
      card.append(frame);
      document.body.append(card);

      let hasDisplayed = false;
      let displayedHeight = 0;
      window.addEventListener('message', (event) => {
        if (event.source !== frame.contentWindow || event.origin !== location.origin) return;
        const d = event.data ?? {};
        (window as any).embedEvents.push(d);
        if (d.type === 'openkey:ready') {
          frame.contentWindow!.postMessage({
            type: 'openkey:sign:request',
            requestId: reqId,
            protocolVersion: 2,
            authorizationProtocolVersion: 1,
            message: siwe,
            keyId,
            jwk: { kty: 'OKP', crv: 'Ed25519', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' },
            host: 'https://node.tinycloud.xyz',
            biometrics: ask,
          }, location.origin);
        } else if (d.type === 'openkey:resize') {
          (window as any).embedResizes.push({ height: d.height, step: d.step ?? null, layoutId: d.layoutId });
          const h = Math.min(d.height, Math.floor(window.innerHeight * 0.85));
          if (!hasDisplayed || d.step === 'biometrics') {
            frame.style.height = `${h}px`;
            displayedHeight = h;
          }
          frame.contentWindow!.postMessage({
            type: 'openkey:layout-applied',
            requestId: reqId,
            protocolVersion: 2,
            layoutId: d.layoutId,
            height: hasDisplayed ? displayedHeight : h,
          }, location.origin);
        } else if (d.type === 'openkey:layout-ready') {
          hasDisplayed = true;
        }
      });
    }, { siwe: SIWE, keyId: KEY.id, ask: ASK });

    await expect.poll(() => page.frames().find((f) => f.url().includes('/widget/embed/sign')) ?? null).not.toBeNull();
    const frame = page.frames().find((f) => f.url().includes('/widget/embed/sign'))!;
    const approve = frame.getByRole('button', { name: 'Approve', exact: true });
    await expect(approve).toBeEnabled();
    expect(await hasNestedWhiteCard(frame)).toBe(false);

    await approve.click();
    await expect(frame.getByTestId('biometric-session-grant')).toBeVisible();
    const storageTestId = label === '1-node' ? 'storage-host' : 'storage-host-chooser';
    await expect(frame.getByTestId(storageTestId)).toBeVisible();
    const termsSummary = frame.locator('summary', { hasText: 'Biometric consent terms' });
    await expect(termsSummary).toBeVisible();
    await expect.poll(() => page.evaluate(() => (window as any).embedResizes.some((r: any) => r.step === 'biometrics'))).toBe(true);

    await expect.poll(async () => {
      const m = await frame.evaluate(() => ({
        scrollHeight: document.documentElement.scrollHeight,
        innerHeight: window.innerHeight,
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      }));
      return m.scrollWidth <= m.innerWidth && m.scrollHeight <= m.innerHeight + 2;
    }).toBe(true);

    const decline = frame.getByRole('button', { name: 'Decline', exact: true });
    const agree = frame.getByRole('button', { name: 'Agree', exact: true });
    const declineBox = (await decline.boundingBox())!;
    const agreeBox = (await agree.boundingBox())!;
    expect(declineBox.y + declineBox.height).toBeLessThanOrEqual(900);
    expect(agreeBox.y + agreeBox.height).toBeLessThanOrEqual(900);

    await termsSummary.click();
    const termsBody = frame.getByTestId('biometric-consent-terms-body');
    await expect(termsBody).toBeVisible();
    const termsBox = (await termsBody.boundingBox())!;
    expect(termsBox.height).toBeLessThanOrEqual(160);
    const paraText = await termsBody.locator('p').nth(2).textContent();
    expect(paraText).not.toContain('\n');

    await expect(decline).toBeVisible();
    await expect(agree).toBeVisible();
    await expect.poll(async () => {
      const box = await agree.boundingBox();
      return box ? box.y + box.height : Infinity;
    }).toBeLessThanOrEqual(900);

    await termsSummary.click();
    if (label === '1-node') {
      await frame.getByTestId('biometric-session-grant-check').check();
      await expect(agree).toBeEnabled();
      await agree.click();
    } else {
      await decline.click();
    }
    await expect.poll(() => page.evaluate(() => (window as any).embedEvents.some((m: any) => m.type === 'openkey:sign:response'))).toBe(true);
    await expect.poll(() => page.evaluate(() => (window as any).embedEvents.some((m: any) => m.type === 'openkey:close'))).toBe(true);
    const signReply = await page.evaluate(() => (window as any).embedEvents.find((m: any) => m.type === 'openkey:sign:response'));
    expect(signReply.success).toBe(true);
    expect(signReply.permissions[0]?.service).toBe('tinycloud.kv');
    expect(signReply.biometrics?.status).toBe(label === '1-node' ? 'granted' : 'declined');
    expect(pageErrors).toEqual([]);
  });
}
