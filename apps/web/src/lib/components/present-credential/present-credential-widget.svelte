<script lang="ts">
  // One presentCredential request, in the SDK's frame (`embed`) or in a window it opened (`window`). The site's host
  // comes from the origin the browser reports for the request message, never from the request. Until the user acts the
  // widget tells the site nothing about the account: it posts the same ready message and keeps one fixed height in
  // every state, and the account and key go to the site only with the challenge request that follows a click.
  import { onDestroy, untrack } from 'svelte';
  import { page } from '$app/stores';
  import { authClient } from '$lib/auth-client';
  import { api, type EthereumKey } from '$lib/api';
  import { clearSessionToken, getSessionToken } from '$lib/embed-passkey';
  import { clearEmbedBootstrap, embedBootstrapCheck, takeEmbedBootstrapKeys } from '$lib/embed-connect-bootstrap';
  import EmbeddedSignIn from '$lib/components/auth/embedded-sign-in.svelte';
  import TermsGate from '$lib/components/auth/terms-gate.svelte';
  import { termsGate } from '$lib/terms-gate';
  import { SIGN_IN_AGAIN_TO_AGREE } from '$lib/terms';
  import { passkeysSupportedInRuntime, withPasskeysFlag } from '$lib/passkey-support';
  import { createApproveVisibility } from '$lib/approve-visibility';
  import { answerApprovalPasskey, PasskeyPromptError, type ApprovalPasskeyAssertion, type ApprovalPasskeyNeed } from '$lib/approval-passkey';
  import { resolveWidgetOrigin } from '$lib/widget-transport';
  import {
    PRESENT_CREDENTIAL_FRAME_HEIGHT,
    PRESENT_CREDENTIAL_PROTOCOL_VERSION,
    TINYCLOUD_ONE_SETUP_URL,
    accountDidOf,
    answeringKey,
    checkEmail,
    checkedPresentRequest,
    cleanCode,
    codeComplete,
    consentLine,
    fromCounterparty,
    heldScreen,
    ownsSite,
    presentCredentialCopy as copy,
    savesToTinyCloud,
    sharingLabel,
    verifiedHost,
    type PresentChallenge,
    type PresentRequest,
    type SavedEmail,
    type SavePlan,
  } from '$lib/present-credential';
  import { presentCredentialApi, PresentCredentialApiError, type PresentResult } from '$lib/present-credential-api';

  let { surface }: { surface: 'embed' | 'window' } = $props();

  // The surface is fixed for the page's life.
  const inFrame = untrack(() => surface === 'embed');
  const session = authClient.useSession();
  const origin = resolveWidgetOrigin($page.url.searchParams.get('origin'));
  const requestId = $page.url.searchParams.get('requestId');
  const versionOk = $page.url.searchParams.get('protocolVersion') === String(PRESENT_CREDENTIAL_PROTOCOL_VERSION);
  const passkeysSupported = passkeysSupportedInRuntime($page.url.searchParams);
  const counterparty: Window | null = typeof window === 'undefined'
    ? null
    : inFrame ? (window.parent !== window ? window.parent : null) : window.opener ?? null;
  const envelope = { requestId, protocolVersion: PRESENT_CREDENTIAL_PROTOCOL_VERSION };
  const visibility = createApproveVisibility();

  type Screen =
    | 'waiting' | 'loading' | 'owner' | 'not-owner' | 'external' | 'confirm' | 'verify' | 'code' | 'none'
    | 'working' | 'no-key' | 'failed';

  let screen = $state<Screen>('waiting');
  let host = $state<string | null>(null);
  let request = $state<PresentRequest | null>(null);
  let key = $state<EthereumKey | null>(null);
  let intentId = $state<string | null>(null);
  let signPasskey = $state<ApprovalPasskeyNeed | null>(null);
  let acquirePasskey = $state<ApprovalPasskeyNeed | null>(null);
  let savePlan = $state<SavePlan>('present-once');
  let choices = $state<SavedEmail[]>([]);
  let chosenId = $state<string | null>(null);
  let email = $state('');
  let code = $state('');
  let note = $state('');
  let problem = $state('');
  let notSaved = $state(false);
  let busy = $state(false);
  let armed = $state(!inFrame);
  let gated = $state<HTMLButtonElement | null>(null);
  let started = false;
  let finished = false;
  let challenge: PresentChallenge | null = null;
  let challengeWaiter: ((challenge: PresentChallenge) => void) | null = null;

  // Signing in inside the frame: the token it holds, read and checked against the Terms before any key is listed.
  let embedAuthenticated = $state(inFrame && typeof window !== 'undefined' && !!getSessionToken());
  let signInNote = $state<string | null>(null);
  const signedIn = $derived(inFrame ? embedAuthenticated : !!$session.data);
  const accountReady = $derived(signedIn && $termsGate.phase === 'open');

  const chosen = $derived(choices.find((choice) => choice.recordId === chosenId) ?? null);
  const gatedScreen = $derived(screen === 'owner' || screen === 'external' || screen === 'confirm' || screen === 'verify');

  function post(message: Record<string, unknown>) {
    if (origin && counterparty) counterparty.postMessage({ ...message, ...envelope }, origin);
  }

  function respond(outcome: { result: PresentResult } | { error: Record<string, unknown> }) {
    if (finished) return;
    finished = true;
    post('result' in outcome
      ? { type: 'openkey:present-credential:response', success: true, result: outcome.result }
      : { type: 'openkey:present-credential:response', success: false, error: outcome.error });
  }

  function refuse(code: 'INVALID_ORIGIN' | 'INVALID_REQUEST') {
    problem = copy.invalidRequest;
    screen = 'failed';
    respond({ error: { code } });
  }

  /** Cancel, Close and the no-match screens all end the same way. */
  let closed = false;
  function cancel() {
    if (closed) return;
    closed = true;
    finished = true;
    post({ type: 'openkey:close' });
    if (!inFrame) window.close();
  }

  $effect(() => {
    if (inFrame) {
      const token = embedAuthenticated ? getSessionToken() : null;
      termsGate.follow(token, () => signedOut(false), token ? embedBootstrapCheck(token) : undefined);
    }
  });

  function signedOut(again: boolean) {
    clearEmbedBootstrap();
    clearSessionToken();
    embedAuthenticated = false;
    signInNote = again ? SIGN_IN_AGAIN_TO_AGREE : null;
  }

  // The same first messages in every state: ready, and in the frame one fixed height.
  $effect(() => {
    if (started || typeof window === 'undefined') return;
    started = true;
    window.addEventListener('message', onMessage);
    if (!requestId || !versionOk) return;
    post({ type: 'openkey:ready' });
    if (inFrame) {
      post({ type: 'openkey:resize', height: PRESENT_CREDENTIAL_FRAME_HEIGHT });
      // A frame that cannot tell whether its buttons are in plain view can't enable them: the SDK offers a window.
      if (!visibility.coverUsable) post({ type: 'openkey:present-credential:reopen' });
    }
  });

  onDestroy(() => {
    if (typeof window !== 'undefined') window.removeEventListener('message', onMessage);
  });

  function onMessage(event: MessageEvent) {
    if (!fromCounterparty(event, origin, counterparty)) return;
    const data = event.data as Record<string, unknown> | null;
    if (!data || data.requestId !== requestId || data.protocolVersion !== PRESENT_CREDENTIAL_PROTOCOL_VERSION) return;
    if (data.type === 'openkey:present-credential:request') {
      if (request || finished) return;
      const verified = verifiedHost(event.origin);
      if (!verified) return refuse('INVALID_ORIGIN');
      const checked = checkedPresentRequest(data.request);
      if (!checked) return refuse('INVALID_REQUEST');
      host = verified;
      request = checked;
      screen = 'loading';
      return;
    }
    if (data.type === 'openkey:present-credential:challenge-response' && challengeWaiter) {
      const issued = data.challenge as PresentChallenge | null;
      if (!issued || (issued.kind !== 'held' && issued.kind !== 'owner')) return;
      challenge = issued;
      const resolve = challengeWaiter;
      challengeWaiter = null;
      resolve(issued);
    }
  }

  /** Asks the site for its challenge, naming the account: only ever after a click. Asked once per request. */
  function siteChallenge(accountDid: string, keyId: string): Promise<PresentChallenge> {
    if (challenge) return Promise.resolve(challenge);
    return new Promise((resolve) => {
      challengeWaiter = resolve;
      post({ type: 'openkey:present-credential:challenge-request', accountDid, keyId });
    });
  }

  // Once the request and the account are both known, decide what to show.
  let deciding = false;
  $effect(() => {
    if (!request || !host || !accountReady || deciding || screen !== 'loading') return;
    deciding = true;
    void decide(request, host);
  });

  async function listKeys(): Promise<EthereumKey[]> {
    const preloaded = inFrame ? takeEmbedBootstrapKeys(embedAuthenticated ? getSessionToken() : null) : null;
    return preloaded ?? (await api.listKeys()).keys;
  }

  async function decide(current: PresentRequest, site: string) {
    try {
      const chosenKey = answeringKey(await listKeys(), current.keyId);
      key = chosenKey;
      if (!chosenKey) {
        screen = 'no-key';
        return;
      }
      if (chosenKey.keyType === 'EXTERNAL') {
        screen = 'external';
        return;
      }
      const keyId = current.keyId === chosenKey.id ? chosenKey.id : undefined;
      if (await ownsSite(site, chosenKey.address, current.ownerHint)) {
        const offer = await presentCredentialApi.offer({ audience: site, ...(keyId ? { keyId } : {}) });
        if (offer.kind === 'external') {
          screen = 'external';
          return;
        }
        intentId = offer.intentId;
        signPasskey = offer.passkey;
        screen = 'owner';
        return;
      }
      if (!current.requirement) {
        screen = 'not-owner';
        return;
      }
      const prepared = await presentCredentialApi.prepare({ audience: site, requirement: current.requirement, ...(keyId ? { keyId } : {}) });
      if (prepared.kind === 'external') {
        screen = 'external';
        return;
      }
      intentId = prepared.intentId;
      signPasskey = prepared.passkey;
      savePlan = prepared.savePlan;
      const next = heldScreen(current, prepared.matches);
      if (next.screen === 'confirm') {
        choices = next.choices;
        chosenId = next.chosen.recordId;
        screen = 'confirm';
      } else if (next.screen === 'verify') {
        email = next.email;
        screen = 'verify';
      } else {
        screen = 'none';
      }
    } catch (error) {
      if (inFrame && (error as { status?: number })?.status === 401) {
        signedOut(false);
        deciding = false;
        return;
      }
      problem = error instanceof PresentCredentialApiError ? error.message : copy.failed;
      screen = 'failed';
    }
  }

  // The gated button: watched while its screen shows, enabled once it has been in plain view long enough.
  $effect(() => {
    visibility.watch(gatedScreen ? gated : null);
  });
  $effect(() => {
    if (!inFrame) return;
    const timer = setInterval(() => { armed = visibility.honoursCover(); }, 100);
    return () => clearInterval(timer);
  });

  function mayAct(): boolean {
    return !busy && !finished && visibility.honoursCover();
  }

  async function passkeyFor(need: ApprovalPasskeyNeed | null): Promise<ApprovalPasskeyAssertion | undefined | null> {
    if (!passkeysSupported && need?.required) {
      problem = copy.failed;
      return null;
    }
    try {
      return await answerApprovalPasskey(need);
    } catch (error) {
      problem = error instanceof PasskeyPromptError ? error.message : copy.failed;
      return null;
    }
  }

  /** Signs for the site with the challenge it issues after this click. A passkey refusal keeps the screen. */
  async function present(options: { recordId?: string; assertion?: ApprovalPasskeyAssertion; back: Screen }) {
    if (!key || !intentId) return;
    const before = screen;
    screen = 'working';
    try {
      const issued = await siteChallenge(accountDidOf(key.address), key.id);
      const result = await presentCredentialApi.sign({
        intentId,
        challenge: issued,
        ...(options.recordId && issued.kind === 'held' ? { recordId: options.recordId } : {}),
        ...(options.assertion ? { passkeyAssertion: options.assertion } : {}),
      });
      if (notSaved) await new Promise((resolve) => setTimeout(resolve, 1500));
      respond({ result });
    } catch (error) {
      if (error instanceof PresentCredentialApiError && error.passkey) signPasskey = error.passkey;
      problem = error instanceof PresentCredentialApiError ? error.message : copy.failed;
      screen = options.back === 'working' ? before : options.back;
      visibility.restart();
    }
  }

  async function confirmShare() {
    if (!mayAct() || !chosen) return;
    busy = true;
    problem = '';
    const assertion = await passkeyFor(signPasskey);
    if (assertion !== null) await present({ recordId: chosen.recordId, ...(assertion ? { assertion } : {}), back: 'confirm' });
    busy = false;
  }

  async function openAsOwner() {
    if (!mayAct()) return;
    busy = true;
    problem = '';
    const assertion = await passkeyFor(signPasskey);
    if (assertion !== null) await present({ ...(assertion ? { assertion } : {}), back: 'owner' });
    busy = false;
  }

  function continueWithWallet() {
    if (!mayAct() || !key) return;
    respond({ error: { code: 'EXTERNAL_WALLET_UNSUPPORTED', accountDid: accountDidOf(key.address), keyId: key.id } });
  }

  async function sendCode(again = false) {
    if (busy || finished || !intentId || !request?.requirement) return;
    if (!again && !visibility.honoursCover()) return;
    const checked = checkEmail(email, request.requirement);
    if (!checked.ok) {
      problem = checked.message;
      return;
    }
    busy = true;
    problem = '';
    note = '';
    try {
      const started = await presentCredentialApi.acquireStart({ intentId, email: checked.email });
      email = checked.email;
      acquirePasskey = started.passkey;
      savePlan = started.savePlan;
      code = '';
      screen = 'code';
      if (again) note = copy.newCodeSent;
    } catch (error) {
      problem = error instanceof PresentCredentialApiError ? error.message : copy.failed;
    } finally {
      busy = false;
    }
  }

  async function submitCode() {
    if (busy || finished || !intentId || !codeComplete(code)) return;
    busy = true;
    problem = '';
    note = '';
    const assertion = await passkeyFor(acquirePasskey);
    if (assertion === null) {
      busy = false;
      return;
    }
    try {
      const done = await presentCredentialApi.acquireComplete({ intentId, code, ...(assertion ? { passkeyAssertion: assertion } : {}) });
      notSaved = done.savePromised && !done.acquiredAndSaved;
      await present({ back: 'code' });
    } catch (error) {
      if (error instanceof PresentCredentialApiError && error.passkey) acquirePasskey = error.passkey;
      problem = error instanceof PresentCredentialApiError ? error.message : copy.failed;
      if (error instanceof PresentCredentialApiError && error.code === 'code_rejected') code = '';
    } finally {
      busy = false;
    }
  }

  function onCodeInput(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    code = cleanCode(input.value).slice(0, 8);
    input.value = code;
    if (codeComplete(code)) void submitCode();
  }

  function onCodePaste(event: ClipboardEvent) {
    const pasted = event.clipboardData?.getData('text') ?? '';
    const cleaned = cleanCode(pasted);
    if (!/^[0-9]{1,8}$/.test(cleaned)) return;
    event.preventDefault();
    code = cleaned;
    (event.currentTarget as HTMLInputElement).value = cleaned;
    if (codeComplete(code)) void submitCode();
  }

  function changeEmail() {
    problem = '';
    note = '';
    code = '';
    screen = 'verify';
  }

  function verifyDifferentEmail() {
    problem = '';
    email = '';
    screen = 'verify';
  }

  function signInWindow() {
    window.location.href = withPasskeysFlag(`/auth/login?redirect=${encodeURIComponent(window.location.pathname + window.location.search)}`, passkeysSupported);
  }

  // A disabled button keeps full opacity: the browser reports a faded button as not in plain view.
  const primaryClass = 'w-full h-11 rounded-xl bg-surface-950 text-white text-sm font-medium disabled:bg-surface-400 disabled:cursor-not-allowed';
  const secondaryClass = 'w-full h-11 rounded-xl border border-surface-200 bg-white text-surface-900 text-sm font-medium';
  const linkClass = 'text-sm text-surface-700 underline underline-offset-4 bg-transparent border-none cursor-pointer p-0';
</script>

<div
  class="present-credential flex flex-col bg-[#fafafa]"
  style={inFrame ? `height: ${PRESENT_CREDENTIAL_FRAME_HEIGHT}px; max-height: 100vh;` : 'height: 100vh;'}
  data-testid="present-credential"
  data-screen={screen}
>
  <header class="flex flex-col items-center gap-1 px-5 pt-5 pb-3 text-center">
    {#if host}
      <h1 class="text-lg font-semibold text-surface-900 break-all" data-testid="present-host">{host}</h1>
      {#if request?.displayName}
        <p class="text-xs text-surface-500 break-words" data-testid="present-display-name">{request.displayName}</p>
      {/if}
    {:else}
      <h1 class="text-lg font-semibold text-surface-900">OpenKey</h1>
    {/if}
  </header>

  <main class="flex-1 min-h-0 overflow-y-auto px-5" data-testid="present-body">
    {#if screen === 'failed'}
      <p class="py-2 text-sm text-red-700" role="alert">{problem}</p>
    {:else if !host}
      <p class="py-6 text-center text-sm text-surface-500">{copy.loading}</p>
    {:else if !signedIn}
      {#if inFrame}
        <EmbeddedSignIn
          prompt={copy.signInPrompt(host)}
          note={signInNote}
          onauthenticated={() => { signInNote = null; embedAuthenticated = true; }}
          {passkeysSupported}
        />
      {:else}
        <p class="py-4 text-sm text-surface-700">{copy.signInPrompt(host)}</p>
      {/if}
    {:else if inFrame && $termsGate.phase !== 'open'}
      <TermsGate surface="embed" onsignedout={signedOut} />
    {:else if screen === 'loading' || screen === 'waiting'}
      <p class="py-6 text-center text-sm text-surface-500">{copy.loading}</p>
    {:else if screen === 'owner'}
      <p class="py-2 text-sm text-surface-700">{copy.ownerLine(host)}</p>
    {:else if screen === 'not-owner'}
      <p class="py-2 text-sm text-surface-700" data-testid="present-not-owner">{copy.notOwner(host)}</p>
    {:else if screen === 'external'}
      <p class="py-2 text-sm text-surface-700">{copy.externalLine(host)}</p>
    {:else if screen === 'none'}
      <p class="py-2 text-sm text-surface-700" data-testid="present-none">{copy.noneFound(host)}</p>
    {:else if screen === 'no-key'}
      <p class="py-2 text-sm text-surface-700">{copy.noKey}</p>
    {:else if screen === 'confirm' && request?.requirement && chosen}
      <ul class="flex flex-col gap-2 rounded-2xl border border-surface-200 bg-white p-4 text-sm text-surface-900" data-testid="present-rows">
        <li>{copy.sharedWith(host)}</li>
        <li>{copy.sharing(sharingLabel(request.requirement, chosen.email))}</li>
        <li>{copy.noAccountAccess}</li>
      </ul>
      {#if choices.length > 1}
        <fieldset class="mt-3 flex flex-col gap-2" data-testid="present-picker">
          <legend class="mb-1 text-xs text-surface-500">{copy.chooseEmail}</legend>
          {#each choices as choice (choice.recordId)}
            <label class="flex items-center gap-2 text-sm text-surface-900">
              <input type="radio" name="present-email" value={choice.recordId} bind:group={chosenId} />
              {choice.email}
            </label>
          {/each}
        </fieldset>
      {/if}
      {#if request.requirement.kind === 'exactEmail' && request.allowAcquire}
        <button type="button" class={`${linkClass} mt-3`} onclick={verifyDifferentEmail}>{copy.verifyDifferent}</button>
      {/if}
    {:else if screen === 'verify' && request?.requirement}
      <h2 class="text-base font-semibold text-surface-900">{copy.verifyTitle}</h2>
      <form class="flex flex-col gap-3 py-1" onsubmit={(event) => { event.preventDefault(); void sendCode(); }}>
        <label class="flex flex-col gap-1 text-sm text-surface-700">
          {copy.emailLabel}
          <input
            type="email"
            autocomplete="email"
            class="h-11 rounded-xl border border-surface-200 bg-white px-3 text-surface-900"
            bind:value={email}
            oninput={() => { problem = ''; }}
            data-testid="present-email"
          />
        </label>
        <p class="text-sm text-surface-900" data-testid="present-consent">
          {consentLine({ requirement: request.requirement, email, host, plan: savePlan })}
          {#if !savesToTinyCloud(savePlan)}
            <a class="underline underline-offset-4" href={TINYCLOUD_ONE_SETUP_URL} target="_blank" rel="noopener noreferrer" data-testid="present-setup-link">{copy.setupLink}</a>
          {/if}
        </p>
      </form>
    {:else if screen === 'code'}
      <div class="flex flex-col gap-3 py-1">
        <h2 class="text-base font-semibold text-surface-900">{copy.codeTitle}</h2>
        <p class="text-sm text-surface-700">{copy.codeSent(email)}</p>
        <label class="flex flex-col gap-1 text-sm text-surface-700">
          {copy.codeLabel}
          <input
            type="text"
            inputmode="numeric"
            autocomplete="one-time-code"
            class="h-11 rounded-xl border border-surface-200 bg-white px-3 tracking-widest text-surface-900"
            value={code}
            oninput={onCodeInput}
            onpaste={onCodePaste}
            disabled={busy}
            data-testid="present-code"
          />
        </label>
        <div class="flex items-center gap-4">
          <button type="button" class={linkClass} onclick={changeEmail} disabled={busy}>{copy.changeEmail}</button>
          <button type="button" class={linkClass} onclick={() => sendCode(true)} disabled={busy}>{copy.sendNewCode}</button>
        </div>
      </div>
    {:else if screen === 'working'}
      <p class="py-6 text-center text-sm text-surface-500">{copy.sharingNow}</p>
    {/if}
    {#if notSaved}
      <p class="py-2 text-sm text-surface-700" data-testid="present-not-saved">{copy.notSaved}</p>
    {/if}
    {#if note}
      <p class="py-1 text-sm text-surface-600" role="status">{note}</p>
    {/if}
    {#if problem && screen !== 'failed'}
      <p class="py-1 text-sm text-red-700" role="alert" data-testid="present-problem">{problem}</p>
    {/if}
    {#if inFrame && !visibility.coverUsable}
      <p class="py-1 text-xs text-surface-500">{copy.reopenInWindow}</p>
    {/if}
  </main>

  <footer class="flex flex-col gap-2 px-5 pt-3 pb-5">
    {#if screen === 'failed'}
      <button type="button" class={secondaryClass} onclick={cancel}>{copy.close}</button>
    {:else if host && !signedIn && !inFrame}
      <button type="button" class={primaryClass} onclick={signInWindow}>{copy.signIn}</button>
      <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
    {:else if screen === 'owner'}
      <button type="button" bind:this={gated} class={`${primaryClass} present-action`} disabled={!armed || busy} onclick={openAsOwner}>{copy.ownerButton}</button>
      <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
    {:else if screen === 'external' && key}
      <button type="button" bind:this={gated} class={`${primaryClass} present-action`} disabled={!armed || busy} onclick={continueWithWallet}>{copy.externalButton(host ?? '', key.address)}</button>
      <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
    {:else if screen === 'confirm'}
      <button type="button" bind:this={gated} class={`${primaryClass} present-action`} disabled={!armed || busy || !chosen} onclick={confirmShare}>{copy.confirm}</button>
      <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
    {:else if screen === 'verify'}
      <button type="button" bind:this={gated} class={`${primaryClass} present-action`} disabled={!armed || busy} onclick={() => sendCode()}>{copy.sendCode}</button>
      <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
    {:else if screen === 'code'}
      <button type="button" class={primaryClass} disabled={busy || !codeComplete(code)} onclick={submitCode}>{copy.verify}</button>
      <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
    {:else if screen === 'none' || screen === 'not-owner' || screen === 'no-key'}
      <button type="button" class={secondaryClass} onclick={cancel}>{copy.close}</button>
    {:else if screen !== 'working'}
      <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
    {/if}
  </footer>
</div>
