import { fileURLToPath } from 'node:url';
import { test, expect, type Page } from '@playwright/test';

// Both origins are intercepted; no app or widget server is needed.
const app = 'https://app.test';
const widget = 'https://widget.test';
const sdk = process.env.OPENKEY_TEST_BUNDLE ?? fileURLToPath(new URL('../../../../packages/sdk/dist/index.mjs', import.meta.url));
const address = '0x1111111111111111111111111111111111111111';
type Kind = 'connect' | 'sign' | 'versioned-sign' | 'sign-typed-data' | 'link-wallet' | 'sign-out' | 'account-setup' | 'space-register';
type Stage = 'loading' | 'iframe' | 'popup' | 'wallet' | 'popup-wallet' | 'closing' | 'fallback' | 'replacement';
type Exit = 'answer' | 'second answer' | 'disconnect' | 'close button' | 'widget Escape' | 'host Escape' | 'focus' | 'blur' | 'late answer' | 'slow wallet' | 'popup' | 'iframe';
type Cell = [kind: Kind, stage: Stage, exit: Exit, result: string];
const cancel = 'USER_CANCELLED';
const common: Kind[] = ['connect', 'sign', 'versioned-sign', 'sign-typed-data', 'link-wallet', 'sign-out'];
const cells: Cell[] = [
  ...common.flatMap((kind): Cell[] => [[kind, 'iframe', 'second answer', 'ok'], [kind, 'iframe', 'disconnect', cancel], [kind, 'popup', 'answer', 'ok']]),
  ['account-setup', 'popup', 'second answer', 'ok'], ['space-register', 'popup', 'disconnect', cancel],
  ['connect', 'loading', 'disconnect', cancel], ['connect', 'loading', 'close button', cancel],
  ['connect', 'iframe', 'widget Escape', cancel], ['connect', 'iframe', 'host Escape', 'ok'],
  ['connect', 'popup', 'widget Escape', cancel], ['connect', 'popup', 'disconnect', cancel],
  ['connect', 'closing', 'close button', cancel], ['connect', 'closing', 'host Escape', cancel],
  ['connect', 'loading', 'blur', cancel], ['connect', 'fallback', 'focus', cancel],
  ['connect', 'replacement', 'popup', cancel], ['connect', 'replacement', 'iframe', cancel],
  ['connect', 'wallet', 'answer', 'ok'], ['connect', 'wallet', 'disconnect', cancel],
  ['connect', 'wallet', 'close button', cancel], ['connect', 'wallet', 'host Escape', cancel],
  ['connect', 'wallet', 'late answer', cancel], ['connect', 'wallet', 'slow wallet', 'ok'],
  ['connect', 'popup-wallet', 'disconnect', cancel],
  ['connect', 'popup-wallet', 'late answer', cancel], ['connect', 'popup-wallet', 'slow wallet', 'ok'],
];

type Point = { x: number; y: number };
type Fixture = {
  disconnect(): void;
  releaseWallet(): void;
  walletAsked?: boolean;
  snapshot(): { answers: string[]; roots: number; listeners: number; popups: number; focus: number; appClicks: number };
  sdkButton(selector: string): Point | null;
  armReply(): void;
};

async function scenario(page: Page, [kind, stage, exit]: Cell, browser: string) {
  const replacement = stage === 'replacement';
  const covered = replacement || exit === 'blur' || exit === 'focus' ||
    (stage !== 'iframe' && exit === 'host Escape') ||
    ((stage === 'wallet' || stage === 'popup-wallet') && (exit === 'disconnect' || exit === 'late answer'));
  const popup = stage === 'popup' || stage === 'popup-wallet';
  const wallet = stage === 'wallet' || stage === 'popup-wallet';
  const blocked = stage === 'fallback';
  await page.context().route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin === app && url.pathname === '/sdk.mjs') return route.fulfill({ contentType: 'text/javascript', path: sdk });
    if (url.origin === app && url.pathname === '/') return route.fulfill({
      contentType: 'text/html', headers: blocked ? { 'content-security-policy': "frame-src 'none'" } : {},
      body: `<!doctype html><meta name=viewport content="width=device-width, initial-scale=1"><style>dialog{width:min(80vw,620px);height:60vh}</style>
      <${covered ? 'dialog' : 'main'}><button id="launch">Launch</button><button id="app-action">App action</button></${covered ? 'dialog' : 'main'}>
      <script type=module>
      import {OpenKey} from '/sdk.mjs';
      const shadows=[];
      const attach=Element.prototype.attachShadow;
      Element.prototype.attachShadow=function(options){const root=attach.call(this,options); shadows.push(root); return root;};
      const listeners=new Set();
      for(const [method,update] of [['addEventListener','add'],['removeEventListener','delete']]){
        const original=window[method];
        window[method]=function(type,listener,...args){if(type==='message')listeners[update](listener);return original.call(this,type,listener,...args);};
      }
      let popups=0, focus=0, appClicks=0;
      const open=window.open;
      window.open=function(...args){popups++;return open.apply(this,args);};
      const launch=document.querySelector('#launch');
      const answers=[];
      const fixture=window.fixture={};
      const pending=Promise.withResolvers();
      const connect=mode=>sdk.connect({mode}).then(()=>answers.push('ok'),error=>answers.push(error.code??error.name));
      addEventListener('eip6963:requestProvider',()=>dispatchEvent(new CustomEvent('eip6963:announceProvider',{detail:{
        info:{uuid:'local-wallet',name:'Fixture wallet',rdns:'example.test'},provider:{request:()=>{fixture.walletAsked=true;return pending.promise;}}
      }})));
      const sdk=new OpenKey({host:${JSON.stringify(widget)},mode:${JSON.stringify(popup ? 'popup' : 'iframe')}});
      fixture.disconnect=()=>sdk.disconnect();
      fixture.releaseWallet=()=>pending.resolve([${JSON.stringify(address)}]);
      fixture.snapshot=()=>({answers:answers.slice(),roots:shadows.filter(root=>root.host.isConnected).length,listeners:listeners.size,popups,focus,appClicks});
      fixture.sdkButton=(selector)=>{
        const root=shadows.findLast(r=>r.host.isConnected&&r.querySelector(selector));
        if(!root)return null;
        const button=root.querySelector(selector);
        if(button.closest('.ok-card,.wp-card')?.getAnimations().some(a=>a.playState==='running'))return null;
        const b=button.getBoundingClientRect(), x=b.x+b.width/2, y=b.y+b.height/2;
        return button.contains(root.elementFromPoint(x,y))?{x,y}:null;
      };
      fixture.armReply=()=>{
        const root=shadows.findLast(r=>r.host.isConnected&&r.querySelector('iframe'));
        const backdrop=root.querySelector('.ok-backdrop');
        const observer=new MutationObserver(()=>{
          if(backdrop.classList.contains('ok-exit')){
            observer.disconnect();root.querySelector('iframe').contentWindow.postMessage('fixture-answer',${JSON.stringify(widget)});
          }
        });
        observer.observe(backdrop,{attributes:true,attributeFilter:['class']});
      };
      launch.onclick=async()=>{
        if(${exit === 'blur'})launch.addEventListener('blur',()=>{focus++;sdk.disconnect();},{once:true});
        if(${exit === 'focus'})launch.addEventListener('focus',()=>{focus++;sdk.disconnect();},{once:true});
        if(${replacement})launch.addEventListener('focus',()=>{focus++;connect(${JSON.stringify(exit)});},{once:true});
        try{
          const kind=${JSON.stringify(kind)};
          if(kind==='connect')await sdk.connect();
          if(kind==='sign')await sdk.signMessage({message:'fixture'});
          if(kind==='versioned-sign')await sdk.signMessage({message:'fixture',keyId:'fixture-key'});
          if(kind==='sign-typed-data')await sdk.signTypedData({domain:{},types:{Note:[{name:'body',type:'string'}]},primaryType:'Note',message:{body:'fixture'}});
          if(kind==='link-wallet')await sdk.linkWallet();
          if(kind==='sign-out')await sdk.signOut();
          if(kind==='account-setup')await sdk.setupAccount();
          if(kind==='space-register')await sdk.registerSpace({spaceName:'fixture'});
          answers.push('ok');
        }catch(error){answers.push(error.code??error.name);}
      };
      document.querySelector('#app-action').onclick=()=>appClicks++;
      document.querySelector('dialog')?.showModal();
      </script>`,
    });
    if (url.origin !== widget || !url.pathname.startsWith('/widget/')) return route.abort();
    return route.fulfill({ contentType: 'text/html', body: `<!doctype html><button disabled id="approve">Approve</button><button disabled id="wallet">Use external wallet</button><script>
      const host=window.opener??parent, origin=${JSON.stringify(app)};
      const params=new URLSearchParams(location.search);
      const phase=${kind === 'versioned-sign'}&&params.has('requestId')?{requestId:params.get('requestId'),protocolVersion:2}:{};
      const send=data=>host.postMessage(data,origin);
      let request;
      const approve=document.querySelector('#approve');
      const wallet=document.querySelector('#wallet');
      const reveal=()=>{approve.disabled=false;wallet.disabled=false;};
      window.reply=(twice=false)=>{
        const data={type:request.type.replace(':request',':response'),success:true,keyId:'fixture-key',address:${JSON.stringify(address)},signature:'0x1234',revoked:true,outcome:'published',requestId:request.requestId,protocolVersion:request.protocolVersion};
        send(data); if(twice)send({...data,success:false,error:{code:'UNKNOWN',message:'second answer'}});
      };
      approve.onclick=()=>window.reply();
      addEventListener('keydown',e=>{if(e.key==='Escape')send({type:'openkey:close',requestId:request.requestId,protocolVersion:request.protocolVersion});});
      addEventListener('message',e=>{
        if(e.origin!==origin||e.source!==host)return;
        if(e.data==='fixture-answer'){window.reply();return;}
        if(e.data.type?.endsWith(':request')){
          request=e.data;
          if(phase.requestId){send({type:'openkey:resize',...phase,layoutId:1,height:360});return;}
          reveal();
        }
        if(e.data.type==='openkey:layout-applied'){send({type:'openkey:layout-ready',...phase,layoutId:1});reveal();}
      });
      wallet.onclick=()=>send({type:'openkey:auth:use-external-wallet'});
      if(${stage !== 'loading'})send({type:'openkey:ready',...phase});
      </script>` });
  });
  if (blocked || exit === 'slow wallet') await page.clock.install();
  await page.goto(app);
  const launch = page.getByRole('button', { name: 'Launch' });
  const popupEvent = popup ? page.waitForEvent('popup') : undefined;
  await (covered ? launch.press('Enter') : launch.click());
  const appClick = page.getByRole('button', { name: 'App action' });
  const fixture = await page.evaluateHandle(() => (window as Window & { fixture: Fixture }).fixture);
  const snapshot = () => fixture.evaluate(f => f.snapshot());
  const clickSdk = async (selector: string) => {
    await expect.poll(() => fixture.evaluate((f, s) => f.sdkButton(s), selector)).not.toBeNull();
    const pos = await fixture.evaluate((f, s) => f.sdkButton(s), selector);
    if (!pos) throw new Error(`Missing SDK control ${selector}`);
    await page.mouse.click(pos.x, pos.y);
  };
  const widgetFrame = () => page.frames().find(frame => frame.url().startsWith(widget));
  const firstFrame = () => widgetFrame() ?? page.waitForEvent('framenavigated', frame => frame.url().startsWith(widget));
  const answer = async (twice = false) => {
    const now = popupEvent ? await popupEvent : await firstFrame();
    await expect(now.locator('#approve')).toBeEnabled();
    if (stage === 'closing') await fixture.evaluate(f => f.armReply());
    if (wallet) {
      await now.getByRole('button', { name: 'Use external wallet' }).click();
      await expect.poll(() => fixture.evaluate(f => f.sdkButton('.wp-item'))).not.toBeNull();
      if (exit === 'disconnect') return fixture.evaluate(f => f.disconnect());
      if (exit === 'close button') return clickSdk('.wp-cancel');
      if (exit === 'host Escape') return page.keyboard.press('Escape');
      await clickSdk('.wp-item');
      await expect.poll(() => fixture.evaluate(f => f.walletAsked)).toBe(true);
      if (exit === 'slow wallet') await page.clock.fastForward(301_000);
      if (exit === 'late answer') await fixture.evaluate(f => f.disconnect());
      return fixture.evaluate(f => f.releaseWallet());
    }
    if (exit === 'widget Escape') {
      try { await now.locator('#approve').press('Escape'); }
      catch (error) { if (!popupEvent || !(await popupEvent).isClosed()) throw error; }
      return;
    }
    if (exit === 'close button') return clickSdk('.ok-close');
    if (exit === 'host Escape') {
      await page.keyboard.press('Escape');
      if (covered) return;
    }
    if (exit === 'disconnect') return fixture.evaluate(f => f.disconnect());
    return now.evaluate(twice => (window as Window & { reply(twice: boolean): void }).reply(twice), twice);
  };
  if (exit === 'blur') { /* Launch triggers disconnect synchronously. */ }
  else if (exit === 'focus') {
    await page.clock.fastForward(3_200);
    // The broken WebKit opener can close on popup creation. Don't treat that as a result.
    if (page.isClosed()) throw new Error(`${browser} closed the opener during fallback`);
    if ((await snapshot()).popups) {
      const reopened = page.context().pages().find(p => p !== page) ?? await page.waitForEvent('popup', { timeout: 2_500 });
      await expect(reopened.locator('#approve')).toBeEnabled();
      await reopened.evaluate('window.reply()');
    }
  } else if (replacement) {
    await expect((await firstFrame()).locator('#approve')).toBeEnabled();
    await fixture.evaluate(f => f.disconnect());
    const next = () => exit === 'popup' ? page.context().pages().find(p => p !== page && !p.isClosed()) : widgetFrame();
    await expect.poll(async () => (await snapshot()).answers.length === 2 ||
      Boolean(await next()?.locator('#approve:enabled').count())).toBe(true);
    if ((await snapshot()).answers.length === 1) await next()!.locator('#approve').click();
  } else if (stage === 'loading') {
    if (exit === 'disconnect') await fixture.evaluate(f => f.disconnect());
    else await clickSdk('.ok-close');
  } else await answer(exit === 'second answer');
  // Wait for settlement and any exit animation, but keep the failed observation for the old bundles.
  try { await expect.poll(async () => (await snapshot()).answers.length, { timeout: 1_600 }).toBe(replacement ? 2 : 1); } catch { /* asserted below */ }
  try { await expect.poll(async () => (await snapshot()).roots, { timeout: 1_600 }).toBe(0); } catch { /* asserted below */ }
  try { await expect.poll(() => page.context().pages().length, { timeout: 1_600 }).toBe(1); } catch { /* asserted below */ }
  const state = await snapshot();
  if (!state.roots) {
    await appClick.click({ timeout: 2_500 });
    state.appClicks = (await snapshot()).appClicks;
  }
  return { ...state, windows: page.context().pages().length };
}

for (const width of process.env.OPENKEY_MATRIX_WIDTHS ? [390, 1440] : [390]) {
  for (const cell of cells) {
    const [kind, stage, exit, expected] = cell;
    const line = process.env.OPENKEY_TEST_LINE ?? 'main';
    if (line !== 'main' && (kind === 'account-setup' || kind === 'space-register')) continue;
    if (line === 'npm' && (stage === 'replacement' || exit === 'focus' || exit === 'blur' ||
      exit === 'disconnect' && (stage === 'wallet' || stage === 'popup-wallet') || (stage !== 'iframe' && exit === 'host Escape'))) continue;
    test(`${kind} / ${stage} / ${exit} at ${width}px`, async ({ page, browserName }) => {
      await page.setViewportSize({ width, height: 800 });
      const state = await scenario(page, cell, browserName);
      if (process.env.OPENKEY_MATRIX_WIDTHS) console.log(`MATRIX ${JSON.stringify({ engine: browserName, width, kind, stage, exit, ...state })}`);
      expect(state).toMatchObject({ answers: stage === 'replacement' ? [expected, 'ok'] : [expected], roots: 0, listeners: 0, windows: 1, appClicks: 1,
        ...((exit === 'focus' || exit === 'blur' || stage === 'replacement') ? { focus: 1, popups: exit === 'popup' ? 1 : 0 } : {}),
      });
    });
  }
}
