import { fileURLToPath } from 'node:url';
import { test, expect, type Page } from '@playwright/test';
import { ORIGIN as app, LOOPBACK_ORIGIN as widget } from './e2e-port';

const sdk = fileURLToPath(new URL('../../../../packages/sdk/dist/index.mjs', import.meta.url));
const address = '0x1111111111111111111111111111111111111111';
type WalletProbe = { open: boolean; promoted: boolean; cta: { x: number; y: number } | null; text: string; hit: boolean; box: number[] | null };

async function walletFixture(page: Page, options: { modal: boolean; providers: boolean }) {
  await page.route('**/*', (route) => {
    const url = new URL(route.request().url());
    if (url.origin === app && url.pathname === '/sdk.mjs') {
      return route.fulfill({ path: sdk, contentType: 'text/javascript' });
    }
    if (url.origin === widget && url.pathname === '/widget/embed/connect') {
      return route.fulfill({ contentType: 'text/html', body: `
        <!doctype html><style>body{display:grid;place-content:center;height:90vh}</style>
        <button disabled id="link">Link wallet</button><button disabled id="external">Use external wallet</button>
        <button id="finish">Finish</button><output id="link-result"></output>
        <script>
          const app = ${JSON.stringify(app)};
          const send = (type, fields) => parent.postMessage({ type, ...fields }, app);
          addEventListener('message', ({ origin, source, data }) => {
            if (origin !== app || source !== parent) return;
            if (data.type === 'openkey:auth:request') document.querySelectorAll('button').forEach(button => button.disabled = false);
            if (data.type === 'openkey:link-wallet:result') document.querySelector('#link-result').textContent = data.success ? data.keyId : data.error.code;
          });
          send('openkey:ready');
          document.querySelector('#link').onclick = () => send('openkey:link-wallet:delegate');
          document.querySelector('#external').onclick = () => send('openkey:auth:use-external-wallet');
          document.querySelector('#finish').onclick = () => send('openkey:auth:response', { success: true, keyId: 'managed-fixture' });
        </script>` });
    }
    if (url.origin === widget && url.pathname.startsWith('/api/keys/link')) {
      const headers = { 'access-control-allow-origin': app, 'access-control-allow-credentials': 'true', 'access-control-allow-methods': 'POST', 'access-control-allow-headers': 'content-type' };
      if (route.request().method() === 'OPTIONS') return route.fulfill({ status: 204, headers });
      return route.fulfill({ headers, json: url.pathname.endsWith('/challenge') ? { message: 'Fixture challenge' } : { key: { address, id: 'linked-fixture' } } });
    }
    if (url.origin === app && url.pathname === '/') {
      return route.fulfill({ contentType: 'text/html', body: `
        <!doctype html><meta name="viewport" content="width=device-width, initial-scale=1">
        <style>dialog{box-sizing:border-box;width:min(95vw,650px);height:75vh;background:#bfdbfe}</style>
        <main></main><output id="outcome"></output>
        <script type="module">
          import { OpenKey } from '/sdk.mjs';
          const original = Element.prototype.attachShadow;
          const shadows = new WeakMap();
          Element.prototype.attachShadow = function (options) {
            const shadow = original.call(this, options);
            shadows.set(this, shadow);
            return shadow;
          };
          if (${options.providers}) addEventListener('eip6963:requestProvider', () => {
            dispatchEvent(new CustomEvent('eip6963:announceProvider', { detail: {
              info: { uuid: 'local-wallet', name: 'Fixture wallet', rdns: 'example.test' },
              provider: { request: async ({ method }) => method === 'eth_requestAccounts' ? [${JSON.stringify(address)}] : '0x1234' }
            }}));
          });
          const client = new OpenKey({ host: ${JSON.stringify(widget)}, mode: 'iframe' });
          const shell = document.querySelector('main').appendChild(document.createElement(${options.modal} ? 'dialog' : 'section'));
          shell.innerHTML = '<button>Open OpenKey</button><button id="usable">App action</button>';
          shell.firstElementChild.onclick = () => client.connect().then(
            ({ keyId }) => document.querySelector('#outcome').textContent = keyId,
            ({ code }) => document.querySelector('#outcome').textContent = code,
          );
          shell.querySelector('#usable').onclick = () => document.querySelector('#outcome').textContent = 'app usable';
          window.disconnectWalletFixture = () => client.disconnect();
          window.walletProbe = (name) => {
            const roots = [...document.body.children].map(element => [element, shadows.get(element)]);
            const [root, shadow] = roots.find(([, shadow]) => shadow?.querySelector('.wp-card')) ?? [];
            const card = shadow?.querySelector('.wp-card');
            const button = [...(card?.querySelectorAll('button') ?? [])].find(e => e.textContent.trim() === name);
            const b = button?.getBoundingClientRect();
            const cta = b ? { x: b.x+b.width/2, y: b.y+b.height/2 } : null;
            const r = card?.getBoundingClientRect();
            return { open: !!card, promoted: !!shadow?.querySelector('dialog[open]'), cta, text: card?.textContent ?? '',
              hit: cta ? document.elementFromPoint(cta.x, cta.y) === root : false, box: r ? [r.x,r.y,r.width,r.height] : null };
          };
          if (shell instanceof HTMLDialogElement) shell.showModal();
        </script>` });
    }
    return route.abort();
  });
}

function probeWallet(page: Page, name: string) {
  return page.evaluate((name) => {
    const fixture: Window & { walletProbe?: (name: string) => WalletProbe } = window;
    return fixture.walletProbe?.(name);
  }, name);
}

test('wallet selection works over an OpenKey modal and after it hands off to the wallet picker', async ({ page }) => {
  await walletFixture(page, { modal: true, providers: true });
  for (const action of ['Link wallet', 'Use external wallet']) {
    await page.goto(app);
    await page.getByRole('button', { name: 'Open OpenKey' }).click();
    const frame = page.frames().find(frame => frame.url().startsWith(widget)) ??
      await page.waitForEvent('framenavigated', frame => frame.url().startsWith(widget));
    await frame.getByRole('button', { name: action }).click();
    await expect.poll(async () => (await probeWallet(page, 'Fixture wallet'))?.hit).toBe(true);
    const wallet = await probeWallet(page, 'Fixture wallet');
    if (!wallet?.cta) throw new Error('Wallet button disappeared');
    await page.mouse.click(wallet.cta.x, wallet.cta.y);
    if (action === 'Link wallet') {
      await expect(frame.locator('#link-result')).toHaveText('linked-fixture');
      await frame.getByRole('button', { name: 'Finish' }).click();
    }
    await expect(page.locator('#outcome')).toHaveText(action === 'Link wallet' ? 'managed-fixture' : `external:${address}`);
    await page.getByRole('button', { name: 'App action' }).click();
    await expect(page.locator('#outcome')).toHaveText('app usable');
  }
});
