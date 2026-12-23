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
  import Icon from '$lib/components/approval/icon.svelte';
  import NumericCodeTiles from '$lib/components/present-credential/numeric-code-tiles.svelte';
  import { termsGate } from '$lib/terms-gate';
  import { SIGN_IN_AGAIN_TO_AGREE } from '$lib/terms';
  import { passkeysSupportedInRuntime } from '$lib/passkey-support';
  import { createApproveVisibility } from '$lib/approve-visibility';
  import {
    answerApprovalPasskey,
    isPasskeyApprovalRefusal,
    isPasskeyNotSupportedError,
    PasskeyPromptError,
    type ApprovalPasskeyAssertion,
    type ApprovalPasskeyNeed,
  } from '$lib/approval-passkey';
  import { resolveWidgetOrigin } from '$lib/widget-transport';
  import {
    PRESENT_CREDENTIAL_FRAME_HEIGHT,
    PRESENT_CREDENTIAL_PROTOCOL_VERSION,
    TINYCLOUD_ONE_SETUP_URL,
    acceptsDomains,
    accountDidOf,
    answeringKey,
    checkEmail,
    checkPresentRequest,
    codeComplete,
    consentLine,
    fromCounterparty,
    heldScreen,
    ownsSite,
    passkeyOutOfReach,
    passkeyRefusalLine,
    presentCredentialCopy as copy,
    savesToTinyCloud,
    sharingLabel,
    verifiedHost,
    type PresentChallenge,
    type PasskeyScreen,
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
  const passkeysSupported = passkeysSupportedInRuntime();
  // The SDK says when it cannot open a window from this page (an in-app browser): the frame then points to a browser.
  const windowOffered = $page.url.searchParams.get('newWindow') !== 'false';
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
  let needsSetup = $state(false);
  /** The account and key the API answered for: what the challenge request names. */
  let answer = $state<{ keyId: string; accountDid: string } | null>(null);
  let passkeyUnavailable = $state(false);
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
  const noPasskeyHere = $derived(passkeyOutOfReach({
    screen, passkeysSupported, signPasskey, acquirePasskey, unavailable: passkeyUnavailable,
  }));
  const noWindowHere = $derived(inFrame && !visibility.coverUsable && !windowOffered && gatedScreen);
  const topAlignedBody = $derived(
    (screen === 'confirm' && choices.length > 2) ||
    (Boolean(host) && signedIn && inFrame && $termsGate.phase !== 'open'),
  );
  const domainHelper = $derived(
    request?.requirement?.kind === 'emailDomain' ? acceptsDomains(request.requirement.domains) : null,
  );
  const emailPlaceholder = $derived(
    request?.requirement?.kind === 'emailDomain' && request.requirement.domains.length === 1
      ? `you@${request.requirement.domains[0]}`
      : 'you@example.com',
  );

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

  function refuse(code: 'INVALID_ORIGIN' | 'INVALID_REQUEST' | 'ISSUER_NOT_ALLOWED') {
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
      const checked = checkPresentRequest(data.request);
      if (!checked.ok) return refuse(checked.code);
      host = verified;
      request = checked.request;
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
        answer = { keyId: offer.keyId, accountDid: offer.accountDid };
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
      answer = { keyId: prepared.keyId, accountDid: prepared.accountDid };
      signPasskey = prepared.passkey;
      savePlan = prepared.savePlan;
      needsSetup = prepared.needsSetup === true;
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

  /**
   * The passkey answer for `need`, or null when there is none to send. A passkey the setting asks for is never skipped:
   * a browser without passkeys gets the plain line and Close instead.
   */
  async function passkeyFor(need: ApprovalPasskeyNeed | null): Promise<ApprovalPasskeyAssertion | undefined | null> {
    if (!passkeysSupported && need?.required) {
      passkeyUnavailable = true;
      return null;
    }
    try {
      return await answerApprovalPasskey(need);
    } catch (error) {
      if (isPasskeyNotSupportedError(error)) {
        passkeyUnavailable = true;
        return null;
      }
      problem = error instanceof PasskeyPromptError ? error.message : copy.failed;
      return null;
    }
  }

  /** What a refused call says: a passkey refusal names the button on this screen. */
  function refusalLine(error: unknown, on: PasskeyScreen): string {
    if (!(error instanceof PresentCredentialApiError)) return copy.failed;
    return isPasskeyApprovalRefusal(error) ? passkeyRefusalLine(error.code, on) : error.message;
  }

  /**
   * Signs for the site with the challenge it issues after this click. A passkey refusal keeps the screen. `unsaved`
   * says a new email was shared without being saved: once the site's answer is signed, that line shows before it goes.
   */
  async function present(options: { recordId?: string; assertion?: ApprovalPasskeyAssertion; back: PasskeyScreen; unsaved?: boolean }) {
    if (!answer || !intentId) return;
    screen = 'working';
    try {
      const issued = await siteChallenge(answer.accountDid, answer.keyId);
      const result = await presentCredentialApi.sign({
        intentId,
        challenge: issued,
        ...(options.recordId && issued.kind === 'held' ? { recordId: options.recordId } : {}),
        ...(options.assertion ? { passkeyAssertion: options.assertion } : {}),
      });
      if (options.unsaved) {
        notSaved = true;
        await new Promise((resolve) => setTimeout(resolve, 1500));
      }
      respond({ result });
    } catch (error) {
      if (error instanceof PresentCredentialApiError && error.passkey) signPasskey = error.passkey;
      problem = refusalLine(error, options.back);
      screen = options.back;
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
      needsSetup = started.needsSetup === true;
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
      await present({ back: 'code', unsaved: done.savePromised && !done.acquiredAndSaved });
    } catch (error) {
      if (error instanceof PresentCredentialApiError && error.passkey) acquirePasskey = error.passkey;
      problem = refusalLine(error, 'code');
      if (error instanceof PresentCredentialApiError && error.code === 'code_rejected') code = '';
    } finally {
      busy = false;
    }
  }

  function handleCodeChange(digits: string) {
    const changed = digits !== code;
    code = digits;
    if (problem && changed && digits.length > 0) problem = '';
    if (codeComplete(digits)) void submitCode();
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
    window.location.href = `/auth/login?redirect=${encodeURIComponent(window.location.pathname + window.location.search)}`;
  }

  // Disabled gated buttons keep full opacity (solid muted fill with >= 4.5:1 contrast): never fade them.
  const primaryClass =
    'inline-flex w-full min-h-11 h-auto items-center justify-center gap-2 rounded-xl border border-surface-950 bg-surface-950 px-4 py-2.5 text-center text-sm font-medium leading-snug text-white [overflow-wrap:anywhere] ' +
    'transition-[background-color,border-color,transform] duration-150 ease-[cubic-bezier(0.23,1,0.32,1)] ' +
    'hover:enabled:bg-surface-800 hover:enabled:border-surface-800 ' +
    'motion-safe:enabled:active:scale-[0.98] ' +
    'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-surface-950 ' +
    'disabled:opacity-100 disabled:border-surface-300 disabled:bg-surface-300 disabled:text-surface-600 disabled:cursor-not-allowed';

  const secondaryClass =
    'inline-flex w-full min-h-11 h-auto items-center justify-center gap-2 rounded-xl border border-surface-200 bg-white px-4 py-2.5 text-center text-sm font-medium leading-snug text-surface-900 ' +
    'transition-[background-color,border-color,transform] duration-150 ease-[cubic-bezier(0.23,1,0.32,1)] ' +
    'hover:enabled:bg-surface-100 hover:enabled:border-surface-300 ' +
    'motion-safe:enabled:active:scale-[0.98] ' +
    'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-surface-500 ' +
    'disabled:opacity-100 disabled:bg-surface-100 disabled:text-surface-400 disabled:cursor-not-allowed';

  const ghostLinkClass =
    'inline-flex min-h-9 [@media(pointer:coarse)]:min-h-11 items-center justify-center gap-1.5 rounded-lg border-0 bg-transparent px-2.5 py-1.5 text-[13px] font-medium text-surface-600 cursor-pointer ' +
    'transition-colors duration-150 hover:enabled:bg-surface-100 hover:enabled:text-surface-950 ' +
    'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-surface-500 ' +
    'disabled:opacity-100 disabled:text-surface-400 disabled:cursor-not-allowed';

  const neutralTileClass = 'flex h-10 w-10 items-center justify-center rounded-xl border border-surface-200 bg-surface-100 text-surface-700';
  const errorTileClass = 'flex h-10 w-10 items-center justify-center rounded-xl border border-[var(--color-red-line)] bg-[var(--color-red-wash)] text-[#9f2424]';
</script>

{#snippet spinnerIcon(sizeClass = 'h-4 w-4')}
  <svg class="{sizeClass} flex-none motion-safe:animate-spin" viewBox="0 0 24 24" fill="none" aria-hidden="true">
    <circle cx="12" cy="12" r="9.5" stroke="currentColor" stroke-opacity="0.22" stroke-width="2.25" />
    <path d="M21.5 12a9.5 9.5 0 0 0-9.5-9.5" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" />
  </svg>
{/snippet}

{#snippet loadingTile()}
  <div class="relative grid h-11 w-11 place-items-center rounded-xl border border-surface-200 bg-white shadow-[0_1px_2px_rgba(10,10,10,0.04)]" aria-hidden="true">
    <span class="text-surface-900">{@render spinnerIcon('h-[22px] w-[22px]')}</span>
  </div>
{/snippet}

{#snippet mailIcon(sizeClass = 'h-4 w-4')}
  <svg class="{sizeClass} flex-none" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <rect x="3" y="5" width="18" height="14" rx="2.5" />
    <path d="m3.5 7 7.2 5.4a2.2 2.2 0 0 0 2.6 0L20.5 7" />
  </svg>
{/snippet}

{#snippet walletIcon(sizeClass = 'h-5 w-5')}
  <svg class="{sizeClass} flex-none" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M4 7.5A2.5 2.5 0 0 1 6.5 5H18a2 2 0 0 1 2 2v1.5" />
    <rect x="4" y="8" width="16" height="11" rx="2.5" />
    <path d="M16 13.5h4" />
    <circle cx="16.25" cy="13.5" r="0.6" fill="currentColor" stroke="none" />
  </svg>
{/snippet}

{#snippet externalIcon(sizeClass = 'h-3 w-3')}
  <svg class="{sizeClass} flex-none" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M14 5h5v5" />
    <path d="M19 5l-9 9" />
    <path d="M18 13v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h5" />
  </svg>
{/snippet}

<div
  class="present-credential flex flex-col bg-surface-50 text-surface-900"
  style={inFrame ? `height: ${PRESENT_CREDENTIAL_FRAME_HEIGHT}px; max-height: 100vh;` : 'height: 100vh;'}
  data-testid="present-credential"
  data-screen={screen}
>
  <div class="flex min-h-0 flex-1 flex-col {inFrame ? 'w-full' : 'mx-auto w-full max-w-[420px]'}">
    <header class="flex shrink-0 flex-col items-center border-b border-surface-200 px-5 {inFrame ? 'pt-2' : 'pt-6'} pb-2.5 text-center">
      <div class="mb-0.5 inline-flex items-center gap-1.5 text-[11.5px] font-medium leading-4 text-surface-500">
        <Icon name="key" class="h-3 w-3 text-surface-400" />
        <span>{copy.brand}</span>
      </div>
      {#if host}
        <h1
          class="flex max-w-full items-center justify-center gap-1.5 text-[18px] font-semibold leading-[22px] tracking-[-0.018em] text-surface-950 text-balance [overflow-wrap:anywhere]"
          data-testid="present-host"
          translate="no"
        >
          <svg class="h-3.5 w-3.5 shrink-0 text-surface-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="4" y="11" width="16" height="10" rx="2.5" />
            <path d="M8 11V7a4 4 0 0 1 8 0v4" />
          </svg>
          <span class="min-w-0">{host}</span>
        </h1>
        {#if request?.displayName}
          <p class="mt-0.5 max-w-full truncate text-[12.5px] font-normal leading-[17px] text-surface-500" title={request.displayName} data-testid="present-display-name">
            {request.displayName}
          </p>
        {/if}
      {:else}
        <h1 class="text-[18px] font-semibold leading-[22px] tracking-[-0.018em] text-surface-950">{copy.fallbackTitle}</h1>
      {/if}
    </header>

    <main class="flex min-h-0 flex-1 flex-col overflow-y-auto overscroll-contain px-5 py-2" data-testid="present-body">
      <div class="w-full {topAlignedBody ? '' : 'my-auto'}">
        {#if screen === 'failed'}
          <div class="pc-enter flex flex-col items-center gap-3 text-center">
            <div class={errorTileClass}>
              <Icon name="alert" class="h-5 w-5" />
            </div>
            <div class="flex flex-col gap-1">
              <h2 class="text-[16px] font-semibold leading-[22px] tracking-[-0.012em] text-surface-950 text-balance">{copy.failedHeading}</h2>
              <p class="text-[13.5px] leading-[19.5px] text-[#9f2424]" role="alert">{problem}</p>
            </div>
          </div>
        {:else if !host}
          <div class="flex flex-col items-center justify-center gap-3 text-center">
            {@render loadingTile()}
            <p class="text-[14px] font-medium text-surface-500" role="status">{copy.loading}</p>
          </div>
        {:else if !signedIn}
          {#if inFrame}
            <EmbeddedSignIn
              prompt={copy.signInEmbedPrompt}
              note={signInNote}
              onauthenticated={() => { signInNote = null; embedAuthenticated = true; }}
              {passkeysSupported}
            />
          {:else}
            <div class="pc-enter flex flex-col items-center gap-3 text-center">
              <div class={neutralTileClass}>
                <Icon name="key" class="h-5 w-5" />
              </div>
              <div class="flex flex-col gap-1">
                <h2 class="text-[16px] font-semibold leading-[22px] tracking-[-0.012em] text-surface-950">{copy.signInHeading}</h2>
                <p class="text-[14px] leading-[20px] text-surface-700">{copy.signInPrompt(host)}</p>
              </div>
            </div>
          {/if}
        {:else if inFrame && $termsGate.phase !== 'open'}
          <div class="py-1">
            <TermsGate surface="embed" onsignedout={signedOut} />
          </div>
        {:else if screen === 'loading' || screen === 'waiting'}
          <div class="flex flex-col items-center justify-center gap-3 text-center">
            {@render loadingTile()}
            <p class="text-[14px] font-medium text-surface-500" role="status">{copy.loading}</p>
          </div>
        {:else if screen === 'owner'}
          <div class="pc-enter flex flex-col items-center gap-3 text-center">
            <div class={neutralTileClass}>
              <Icon name="shield" class="h-5 w-5" />
            </div>
            <div class="flex flex-col gap-1">
              <h2 class="text-[16px] font-semibold leading-[22px] tracking-[-0.012em] text-surface-950 text-balance">{copy.ownerHeading}</h2>
              <p class="text-[14px] leading-[20px] text-surface-700 text-balance">{copy.ownerLine(host)}</p>
            </div>
          </div>
        {:else if screen === 'not-owner'}
          <div class="pc-enter flex flex-col items-center gap-3 text-center">
            <div class="{neutralTileClass} text-surface-500">
              <Icon name="alert" class="h-5 w-5" />
            </div>
            <div class="flex flex-col gap-1">
              <h2 class="text-[16px] font-semibold leading-[22px] tracking-[-0.012em] text-surface-950 text-balance">{copy.notOwnerHeading}</h2>
              <p class="text-[14px] leading-[20px] text-surface-700 text-balance" data-testid="present-not-owner">{copy.notOwner(host)}</p>
            </div>
          </div>
        {:else if screen === 'external'}
          <div class="pc-enter flex flex-col items-center gap-3 text-center">
            <div class={neutralTileClass}>
              {@render walletIcon('h-5 w-5')}
            </div>
            <div class="flex flex-col gap-1">
              <h2 class="text-[16px] font-semibold leading-[22px] tracking-[-0.012em] text-surface-950 text-balance">{copy.externalHeading}</h2>
              <p class="text-[14px] leading-[20px] text-surface-700 text-balance">{copy.externalLine(host)}</p>
            </div>
          </div>
        {:else if screen === 'none'}
          <div class="pc-enter flex flex-col items-center gap-3 text-center">
            <div class="{neutralTileClass} text-surface-500">
              {@render mailIcon('h-5 w-5')}
            </div>
            <div class="flex flex-col gap-1">
              <h2 class="text-[16px] font-semibold leading-[22px] tracking-[-0.012em] text-surface-950 text-balance">{copy.noneHeading}</h2>
              <p class="text-[14px] leading-[20px] text-surface-700 text-balance" data-testid="present-none">{copy.noneFound(host)}</p>
            </div>
          </div>
        {:else if screen === 'no-key'}
          <div class="pc-enter flex flex-col items-center gap-3 text-center">
            <div class="{neutralTileClass} text-surface-500">
              <Icon name="key" class="h-5 w-5" />
            </div>
            <div class="flex flex-col gap-1">
              <h2 class="text-[16px] font-semibold leading-[22px] tracking-[-0.012em] text-surface-950 text-balance">{copy.noKeyHeading}</h2>
              <p class="text-[14px] leading-[20px] text-surface-700 text-balance">{copy.noKey}</p>
            </div>
          </div>
        {:else if screen === 'confirm' && request?.requirement && chosen}
          <div class="pc-enter w-full">
            <dl
              class="divide-y divide-surface-200 rounded-xl border border-surface-200 bg-white shadow-[0_1px_2px_rgba(10,10,10,0.04)]"
              data-testid="present-rows"
            >
              <div class="flex items-start justify-between gap-4 {choices.length > 1 ? 'px-3.5 py-2.5' : 'px-4 py-3'}">
                <dt class="flex shrink-0 items-center gap-2 text-[13.5px] leading-[20px] text-surface-500">
                  <span class="text-surface-400">{@render mailIcon('h-4 w-4')}</span>
                  <span>{copy.sharingRow}</span>
                </dt>
                <dd class="min-w-0 text-right">
                  <span class="block text-[13.5px] font-semibold leading-[20px] text-surface-950 [overflow-wrap:anywhere]">
                    {sharingLabel(request.requirement, chosen.email)}
                  </span>
                  {#if request.requirement.kind === 'emailDomain'}
                    <span class="mt-0.5 block text-[12px] font-normal leading-[16px] text-surface-500">
                      {copy.emailDomainPrivacy}
                    </span>
                  {/if}
                </dd>
              </div>
              <div class="flex items-center justify-between gap-4 {choices.length > 1 ? 'px-3.5 py-2.5' : 'px-4 py-3'}">
                <dt class="flex shrink-0 items-center gap-2 text-[13.5px] leading-[20px] text-surface-500">
                  <Icon name="shield" class="h-4 w-4 text-surface-400" />
                  <span>{copy.accessRow}</span>
                </dt>
                <dd class="text-right text-[13.5px] font-medium leading-[20px] text-surface-900">
                  {copy.noAccountAccess}
                </dd>
              </div>
            </dl>

            {#if choices.length > 1}
              <fieldset class="mt-3 border-0 p-0" aria-labelledby="present-picker-legend" data-testid="present-picker">
                <div class="mb-1.5 flex items-center justify-between gap-2">
                  <span id="present-picker-legend" class="text-[12.5px] font-medium leading-[17px] text-surface-500">{copy.chooseEmail}</span>
                  {#if request.requirement.kind === 'exactEmail' && request.allowAcquire}
                    <button
                      type="button"
                      class="-mr-1.5 inline-flex min-h-8 [@media(pointer:coarse)]:min-h-11 items-center rounded-lg border-0 bg-transparent px-1.5 py-1 text-[12.5px] font-medium text-surface-600 cursor-pointer transition-colors duration-150 hover:bg-surface-100 hover:text-surface-950 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-surface-500"
                      onclick={verifyDifferentEmail}
                    >
                      {copy.verifyDifferent}
                    </button>
                  {/if}
                </div>
                <div class="flex flex-col gap-1.5">
                  {#each choices as choice (choice.recordId)}
                    {@const selected = chosenId === choice.recordId}
                    <label
                      class="group flex min-h-11 cursor-pointer items-center gap-2.5 rounded-[10px] border px-3 py-2.5 transition-[background-color,border-color,box-shadow] duration-150 has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-surface-950 {selected
                        ? 'border-surface-950 bg-white ring-1 ring-surface-950'
                        : 'border-surface-200 bg-white hover:border-surface-300 hover:bg-surface-50'}"
                    >
                      <input
                        type="radio"
                        class="sr-only"
                        name="present-email"
                        value={choice.recordId}
                        bind:group={chosenId}
                      />
                      <span
                        class="flex h-4 w-4 shrink-0 items-center justify-center rounded-full border transition-colors duration-150 {selected
                          ? 'border-surface-950 bg-surface-950 text-white'
                          : 'border-surface-300 bg-white group-hover:border-surface-400'}"
                        aria-hidden="true"
                      >
                        {#if selected}
                          <Icon name="check" class="h-2.5 w-2.5" />
                        {/if}
                      </span>
                      <span class="min-w-0 flex-1 text-[13.5px] font-medium leading-[19px] text-surface-900 [overflow-wrap:anywhere]">
                        {choice.email}
                      </span>
                    </label>
                  {/each}
                </div>
              </fieldset>
            {:else if request.requirement.kind === 'exactEmail' && request.allowAcquire}
              <div class="mt-2.5 flex justify-center">
                <button type="button" class={ghostLinkClass} onclick={verifyDifferentEmail}>
                  {copy.verifyDifferent}
                </button>
              </div>
            {/if}
          </div>
        {:else if screen === 'verify' && request?.requirement}
          <div class="pc-enter w-full">
            <h2 class="text-[16px] font-semibold leading-[22px] tracking-[-0.012em] text-surface-950 text-balance">{copy.verifyTitle}</h2>
            <form class="mt-2.5 flex flex-col gap-2.5" onsubmit={(event) => { event.preventDefault(); void sendCode(); }}>
              <div class="flex flex-col gap-1.5">
                <div class="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-0.5">
                  <label for="present-email" class="text-[13px] font-medium leading-[18px] text-surface-700">
                    {copy.emailLabel}
                  </label>
                  {#if domainHelper && !problem}
                    <span id="present-email-help" class="text-[12px] leading-[16px] text-surface-500">{domainHelper}</span>
                  {/if}
                </div>
                <input
                  id="present-email"
                  type="email"
                  inputmode="email"
                  autocomplete="email"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder={emailPlaceholder}
                  aria-invalid={problem ? 'true' : undefined}
                  aria-describedby={problem ? 'present-problem' : domainHelper ? 'present-email-help' : undefined}
                  class="h-11 w-full rounded-xl border border-surface-300 bg-white px-3.5 text-base text-surface-950 placeholder:text-surface-400 transition-[border-color,box-shadow] duration-150 focus:outline-none focus-visible:border-surface-950 focus-visible:ring-[3px] focus-visible:ring-surface-950/10 sm:text-sm"
                  bind:value={email}
                  oninput={() => { problem = ''; }}
                  data-testid="present-email"
                />
              </div>
              <div
                class="rounded-xl border border-surface-200 bg-surface-100/70 px-3 py-2 text-[12.5px] leading-[17.5px] text-surface-700"
                data-testid="present-consent"
              >
                <p>{consentLine({ requirement: request.requirement, email, host, plan: savePlan })}</p>
                {#if needsSetup && !savesToTinyCloud(savePlan)}
                  <a
                    class="mt-1.5 flex min-h-7 [@media(pointer:coarse)]:min-h-9 items-center gap-1 border-t border-surface-200 pt-1.5 text-[12.5px] font-medium text-surface-900 underline decoration-surface-300 underline-offset-4 transition-colors duration-150 hover:decoration-surface-900 focus-visible:rounded focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-surface-500"
                    href={TINYCLOUD_ONE_SETUP_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    data-testid="present-setup-link"
                  >
                    <span>{copy.setupLink}</span>
                    {@render externalIcon('h-3 w-3 text-surface-500')}
                  </a>
                {/if}
              </div>
            </form>
          </div>
        {:else if screen === 'code'}
          <div class="pc-enter flex w-full flex-col items-center text-center">
            <h2 class="text-[16px] font-semibold leading-[22px] tracking-[-0.012em] text-surface-950 text-balance">{copy.codeTitle}</h2>
            <p id="present-code-help" class="mt-1 max-w-full text-[13.5px] leading-[19px] text-surface-600">
              We sent an 8-digit code to <strong class="font-medium text-surface-900 [overflow-wrap:anywhere]">{email}</strong>.
            </p>
            <div class="mt-3.5 w-full">
              <NumericCodeTiles
                value={code}
                disabled={busy || noPasskeyHere}
                hasError={Boolean(problem)}
                label={copy.codeAriaLabel}
                describedby={problem ? 'present-code-help present-problem' : 'present-code-help'}
                testid="present-code"
                onchange={handleCodeChange}
              />
            </div>
            <div class="mt-3 flex flex-wrap items-center justify-center gap-1">
              <button type="button" class={ghostLinkClass} onclick={changeEmail} disabled={busy || noPasskeyHere}>{copy.changeEmail}</button>
              <span class="text-surface-300" aria-hidden="true">·</span>
              <button type="button" class={ghostLinkClass} onclick={() => sendCode(true)} disabled={busy || noPasskeyHere}>{copy.sendNewCode}</button>
            </div>
          </div>
        {:else if screen === 'working'}
          <div class="flex w-full flex-col items-center justify-center gap-3 text-center">
            {#if notSaved}
              <div
                class="flex w-full items-center gap-2.5 rounded-xl border border-[var(--color-amber-line)] bg-[var(--color-amber-wash)] px-4 py-3 text-left text-[13.5px] font-medium leading-[19px] text-[#7c4a03]"
                role="status"
                data-testid="present-not-saved"
              >
                <Icon name="alert" class="h-4 w-4 shrink-0" />
                <span>{copy.notSaved}</span>
              </div>
            {:else}
              {@render loadingTile()}
              <p class="text-[14px] font-medium text-surface-700" role="status">{copy.sharingNow}</p>
            {/if}
          </div>
        {/if}

        {#if note}
          <div class="mt-2.5 flex justify-center">
            <p class="inline-flex items-center gap-1.5 rounded-lg border border-[var(--color-green-line)] bg-[var(--color-green-wash)] px-2.5 py-1.5 text-[12.5px] font-medium text-[#156032]" role="status">
              <Icon name="check" class="h-3.5 w-3.5 shrink-0" />
              <span>{note}</span>
            </p>
          </div>
        {/if}

        {#if noPasskeyHere && host}
          <div
            class="mt-2.5 flex items-start gap-2 rounded-xl border border-[var(--color-amber-line)] bg-[var(--color-amber-wash)] px-3 py-2.5 text-[13px] leading-[18px] text-[#7c4a03]"
            role="alert"
            data-testid="present-passkeys-unavailable"
          >
            <Icon name="alert" class="mt-0.5 h-[15px] w-[15px] shrink-0" />
            <span>{copy.passkeysUnavailable(host)}</span>
          </div>
        {:else if problem && screen !== 'failed'}
          <div
            id="present-problem"
            class="mt-2.5 flex items-start gap-2 rounded-xl border border-[var(--color-red-line)] bg-[var(--color-red-wash)] px-3 py-2.5 text-[13px] leading-[18px] text-[#9f2424]"
            role="alert"
            data-testid="present-problem"
          >
            <Icon name="alert" class="mt-0.5 h-[15px] w-[15px] shrink-0" />
            <span>{problem}</span>
          </div>
        {/if}

        {#if noWindowHere && host}
          <div
            class="mt-2.5 flex items-start gap-2 rounded-xl border border-[var(--color-amber-line)] bg-[var(--color-amber-wash)] px-3 py-2.5 text-[13px] leading-[18px] text-[#7c4a03]"
            data-testid="present-open-in-browser"
          >
            <Icon name="alert" class="mt-0.5 h-[15px] w-[15px] shrink-0" />
            <span>{copy.openInBrowser(host)}</span>
          </div>
        {:else if inFrame && !visibility.coverUsable && gatedScreen}
          <p class="mt-2.5 rounded-xl border border-surface-200 bg-surface-100 px-3 py-2 text-center text-[12.5px] leading-[17px] text-surface-600">
            {copy.reopenInWindow}
          </p>
        {/if}
      </div>
    </main>

    <footer class="flex shrink-0 flex-col gap-2 px-5 pt-3 pb-[max(1rem,env(safe-area-inset-bottom))]">
      {#if screen === 'failed' || noPasskeyHere || noWindowHere}
        <button type="button" class={secondaryClass} onclick={cancel}>{copy.close}</button>
      {:else if host && !signedIn && !inFrame}
        <button type="button" class={primaryClass} onclick={signInWindow}>{copy.signIn}</button>
        <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
      {:else if screen === 'owner'}
        <button type="button" bind:this={gated} class={`${primaryClass} present-action`} disabled={!armed || busy} onclick={openAsOwner}>
          {#if busy}{@render spinnerIcon('h-4 w-4')}{/if}
          <span>{busy ? copy.sharingNow : copy.ownerButton}</span>
        </button>
        <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
      {:else if screen === 'external' && key}
        <button type="button" bind:this={gated} class={`${primaryClass} present-action text-balance`} disabled={!armed || busy} onclick={continueWithWallet}>
          {copy.externalButton(host ?? '', key.address)}
        </button>
        <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
      {:else if screen === 'confirm'}
        <button type="button" bind:this={gated} class={`${primaryClass} present-action`} disabled={!armed || busy || !chosen} onclick={confirmShare}>
          {#if busy}{@render spinnerIcon('h-4 w-4')}{/if}
          <span>{busy ? copy.sharingNow : copy.confirm}</span>
        </button>
        <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
      {:else if screen === 'verify'}
        <button type="button" bind:this={gated} class={`${primaryClass} present-action`} disabled={!armed || busy} onclick={() => sendCode()}>
          {#if busy}{@render spinnerIcon('h-4 w-4')}{/if}
          <span>{busy ? copy.sendingCode : copy.sendCode}</span>
        </button>
        <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
      {:else if screen === 'code'}
        <button type="button" class={primaryClass} disabled={busy || !codeComplete(code)} onclick={submitCode}>
          {#if busy}{@render spinnerIcon('h-4 w-4')}{/if}
          <span>{busy ? copy.verifyingNow : copy.verify}</span>
        </button>
        <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
      {:else if screen === 'none' || screen === 'not-owner' || screen === 'no-key'}
        <button type="button" class={secondaryClass} onclick={cancel}>{copy.close}</button>
      {:else if screen !== 'working'}
        <button type="button" class={secondaryClass} onclick={cancel}>{copy.cancel}</button>
      {/if}
    </footer>
  </div>
</div>

<style>
  @keyframes pc-enter {
    from {
      opacity: 0;
      transform: translateY(4px);
    }
    to {
      opacity: 1;
      transform: translateY(0);
    }
  }

  .pc-enter {
    animation: pc-enter 180ms cubic-bezier(0.23, 1, 0.32, 1);
  }
</style>
