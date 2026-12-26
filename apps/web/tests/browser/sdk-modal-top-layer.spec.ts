import { fileURLToPath } from 'node:url';
import { test, expect } from '@playwright/test';

const app = 'http://localhost:5779';
const widget = 'http://127.0.0.1:5779';
const sdk = process.env.OPENKEY_TEST_BUNDLE ?? fileURLToPath(new URL('../../../../packages/sdk/dist/index.mjs', import.meta.url));

for (const width of [1440, 390]) {
  for (const surface of ['plain', 'popover', 'dialog', 'shadow dialog']) {
    test(`OpenKey can be used from ${surface} at ${width}px`, async ({ page }, testInfo) => {
      await page.setViewportSize({ width, height: 800 });
      let attachments = 0;
      let requests = 0;
      page.on('frameattached', () => attachments++);
      await page.route('**/*', (route) => {
        const url = new URL(route.request().url());
        if (url.origin === app && url.pathname === '/sdk.mjs') {
          return route.fulfill({ contentType: 'text/javascript', path: sdk });
        }
        if (url.origin === widget && url.pathname === '/widget/embed/connect') {
          requests++;
          return route.fulfill({ contentType: 'text/html', body: `
            <!doctype html><style>body{display:grid;place-content:center;height:95vh;font:18px system-ui}</style>
            <h1>OpenKey</h1><button disabled>Approve</button>
            <script>
              const app = ${JSON.stringify(app)};
              const button = document.querySelector('button');
              window.requests = 0;
              addEventListener('message', ({ origin, source, data }) => {
                if (origin !== app || source !== parent || data.type !== 'openkey:auth:request') return;
                window.requests++;
                button.disabled = false;
              });
              parent.postMessage({ type: 'openkey:ready' }, app);
              parent.postMessage({ type: 'openkey:ready' }, app);
              button.onclick = () => parent.postMessage({ type: 'openkey:auth:response', success: true, keyId: 'fixture-key' }, app);
            </script>` });
        }
        if (url.origin === app && url.pathname === '/') {
          return route.fulfill({ contentType: 'text/html', body: `
            <!doctype html><meta name="viewport" content="width=device-width, initial-scale=1">
            <title>OpenKey app fixture</title>
            <body style="background:#e2e8f0;font:18px system-ui"><h1>Example app: ${surface}</h1>
            <output id="outcome"></output>
            <script type="module">
              import { OpenKey } from '/sdk.mjs';
              const client = new OpenKey({ host: ${JSON.stringify(widget)}, mode: 'iframe' });
              const surface = ${JSON.stringify(surface)};
              const container = document.createElement(surface.endsWith('dialog') ? 'dialog' : 'div');
              if (surface === 'popover') {
                container.popover = 'auto';
                container.style.cssText = 'height:60vh;width:75vw;max-width:640px';
              }
              const host = document.body.appendChild(document.createElement('main'));
              (surface === 'shadow dialog' ? host.attachShadow({ mode: 'closed' }) : host).appendChild(container);
              const launch = container.appendChild(document.createElement('button'));
              launch.textContent = 'Open OpenKey';
              window.launchBox = () => launch.getBoundingClientRect().toJSON();
              launch.onclick = async () => {
                try { document.querySelector('#outcome').textContent = (await client.connect()).keyId; }
                catch (error) { document.querySelector('#outcome').textContent = error.code; }
              };
              if (surface.endsWith('dialog')) container.showModal();
              if (surface === 'popover') container.showPopover();
            </script>` });
        }
        return route.abort();
      });
      const launch = page.getByRole('button', { name: 'Open OpenKey' });
      await page.goto(app, { waitUntil: 'domcontentloaded' });
      if (surface === 'shadow dialog') {
        const fixture = await page.waitForFunction(() => {
          const appWindow: Window & { launchBox?: () => DOMRect } = window;
          return appWindow.launchBox?.();
        });
        const box = await fixture.jsonValue();
        await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
      } else {
        await launch.click();
      }
      const frame = page.frames().find((frame) => frame.url().startsWith(widget)) ??
        await page.waitForEvent('framenavigated', (frame) => frame.url().startsWith(widget));
      const approve = frame.getByRole('button', { name: 'Approve' });
      await expect(approve).toBeEnabled();
      expect(attachments).toBe(1);
      expect(requests).toBe(1);
      const iframe = await frame.frameElement();
      const browsingContext = await iframe.evaluateHandle(el => (el as HTMLIFrameElement).contentWindow);
      if (surface === 'plain') {
        const box = width === 390
          ? { x: 0, y: 400, width: 390, height: 400 }
          : { x: 520, y: 200, width: 400, height: 400 };
        await expect.poll(() => iframe.boundingBox()).toEqual(box);
        await page.addStyleTag({ content: 'dialog, [popover] { opacity: .2 !important; transform: translate(60px, 30px) !important }' });
        expect(await iframe.boundingBox()).toEqual(box);
        expect(await iframe.evaluate((el) => {
          const shadow = el.getRootNode();
          return shadow instanceof ShadowRoot ? getComputedStyle(shadow.host).opacity : null;
        })).toBe('1');
      }
      const directory = process.env.OPENKEY_MODAL_SCREENSHOTS;
      if (directory) {
        // Playwright's animation control cannot reach the SDK's closed shadow root.
        await page.waitForTimeout(300);
        await page.screenshot({ path: `${directory}/${testInfo.project.name}-${width}-${surface.replace(' ', '-')}.png` });
      }
      expect(await iframe.evaluate((el, original) => (el as HTMLIFrameElement).contentWindow === original, browsingContext)).toBe(true);
      expect(await frame.evaluate(() => (window as Window & { requests?: number }).requests)).toBe(1);
      await approve.click({ timeout: 1500 });
      await expect(page.locator('#outcome')).toHaveText('fixture-key');
      if (surface === 'dialog') {
        await expect(launch).toBeFocused();
        await launch.press('Enter');
        await expect.poll(() => page.frames().some((frame) => frame.url().startsWith(widget))).toBe(true);
        await page.keyboard.press('Escape');
        await expect(page.locator('#outcome')).toHaveText('USER_CANCELLED');
        await expect(launch).toBeFocused();
      }
    });
  }
}
