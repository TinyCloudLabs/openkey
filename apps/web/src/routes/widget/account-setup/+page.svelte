<script lang="ts">
  // OpenKey's own account setup page. Unframeable (frame-policy.ts): it runs in its own window, opened by the app, by
  // an OpenKey hand-off (`?via=embed`) or on its own. Once it knows the key, the page asks the API for the record on
  // TinyCloud hosting by itself, with no tap: an account that is set up answers `present` and the window closes with
  // nothing shown. Any other account sees one screen, whose one button confirms that record with a passkey (or starts
  // the email code when the account has no passkey that counts); the API then sets up the account and publishes the
  // record. Under "Advanced options" the owner may type a node of their own instead (TC-4436), which keeps its own
  // confirm screen. The address comes only from this page's field, never from the app. The app gets only the outcome.
  import { page } from '$app/stores';
  import { authClient } from '$lib/auth-client';
  import { api, type EthereumKey } from '$lib/api';
  import Card from '$lib/components/ui/card.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import { confirmWithPasskey, type ApprovalPasskeyOffer } from '$lib/approval-passkey';
  import { isFromWidgetCounterparty, resolveWidgetOrigin } from '$lib/widget-transport';
  import {
    ACCOUNT_SETUP_COPY,
    accountSetupFailure,
    accountSetupSuccess,
    ACCOUNT_SETUP_RATE_LIMITED_CODE,
    ACCOUNT_SETUP_RATE_LIMITED_MESSAGE,
    NODE_ADDRESS_FORMAT_ERROR,
    ownNodeAddress,
    readAccountSetupBearer,
    readAccountSetupRequest,
    TINYCLOUD_ONE_SETUP_URL,
    type AccountSetupPrepared,
    type AccountSetupRequest,
    type AccountSetupResponse,
    type AccountSetupState,
  } from '$lib/account-setup';
  import { holdSetupBearer, onSetupBearerDropped } from '$lib/setup-bearer';

  type Phase =
    | 'waiting' | 'ready' | 'preparing' | 'confirm' | 'approving' | 'working'
    | 'failed' | 'done' | 'unavailable';

  const session = authClient.useSession();
  const relayed = $page.url.searchParams.get('via') === 'embed';
  // The one window this page talks to and its exact origin: the app's window, or the OpenKey window that relays.
  const origin = relayed
    ? resolveWidgetOrigin(typeof window === 'undefined' ? null : window.location.origin)
    : resolveWidgetOrigin($page.url.searchParams.get('origin'));
  const counterparty: Window | null = typeof window === 'undefined' ? null : window.opener;
  // Opened on its own (no opener): the page sets up the account's primary key and answers no one.
  const standalone = counterparty === null || origin === null;

  let request = $state<AccountSetupRequest | null>(null);
  // The session token the embed that opened this window handed over, in memory only (`setup-bearer.ts`). A cookie
  // session wins over it. The sign-in screen shows when the API rejects the token or none came.
  let bearer = $state<string | null>(null);
  const signedIn = $derived(Boolean($session.data) || (bearer !== null && !$session.isPending));
  let answered = false;
  // False until the first prepare answers: until then the page shows no setup screen, so an account that is set up
  // sees nothing before its window closes.
  let checked = $state(false);
  let phase = $state<Phase>('waiting');
  let key = $state<EthereumKey | null>(null);
  let prepared = $state<Extract<AccountSetupPrepared, { state: 'ready' }> | null>(null);
  let email = $state<string | null>(null);
  let codeSent = $state(false);
  let code = $state('');
  let notice = $state<string | null>(null);
  let failure = $state<{ message: string; retry: boolean } | null>(null);
  let unavailableMessage = $state<string | null>(null);
  let unavailableKind = $state<'tinycloud-one' | 'passkey'>('tinycloud-one');
  let offer = $state<ApprovalPasskeyOffer | null>(null);
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  // "Advanced options": the owner's own node. Starts closed, so the default path stays one screen.
  let advancedOpen = $state(false);
  let nodeAddress = $state('');
  let nodeError = $state<string | null>(null);
  let checkingNode = $state(false);
  /** The node the current request is for: null for TinyCloud hosting. */
  let chosenNode = $state<string | null>(null);
  let detailsOpen = $state(false);

  const requesterHost = $derived(request ? new URL(request.requester).host : null);
  const loginHref = $derived(`/auth/login?redirect=${encodeURIComponent(`${$page.url.pathname}${$page.url.search}`)}`);

  $effect(() => {
    if (standalone) return;
    window.addEventListener('message', onMessage);
    window.addEventListener('pagehide', forgetBearer);
    const stopWatching = onSetupBearerDropped(() => { bearer = null; });
    counterparty!.postMessage({ type: 'openkey:ready' }, origin!);
    return () => {
      window.removeEventListener('message', onMessage);
      window.removeEventListener('pagehide', forgetBearer);
      stopWatching();
      forgetBearer();
    };
  });

  // The calls (`api.accountSetup`) read the held token: it is the signed-in session only without a cookie session.
  $effect.pre(() => {
    holdSetupBearer($session.data ? null : bearer);
  });

  function forgetBearer() {
    bearer = null;
    holdSetupBearer(null);
  }

  $effect(() => () => {
    if (pollTimer) clearTimeout(pollTimer);
  });

  function onMessage(event: MessageEvent) {
    if (request) return;
    if (!isFromWidgetCounterparty(event, origin, counterparty)) return;
    const read = readAccountSetupRequest(event, origin, counterparty, relayed);
    // The token counts only from the window that opened this one, at this page's own origin.
    bearer = read && event.origin === window.location.origin && event.source === window.opener
      ? readAccountSetupBearer(event, origin, counterparty, relayed)
      : null;
    request = read;
  }

  // The key to set up: the one the app named, else the account's primary key.
  $effect(() => {
    if (!signedIn || key || (!standalone && !request)) return;
    const wanted = request?.keyId ?? null;
    api.accountSetup.keys().then(({ keys }) => {
      const live = keys.filter((candidate) => !candidate.archivedAt);
      const chosen = wanted
        ? live.find((candidate) => candidate.id === wanted)
        : live.find((candidate) => candidate.isPrimary) ?? live.find((candidate) => candidate.keyType === 'MANAGED');
      if (!chosen) {
        showFailure('This key is not one of your OpenKey keys. Sign in with the account the app uses.', false);
        return;
      }
      key = chosen;
      if (chosen.keyType !== 'MANAGED') {
        showUnavailable("OpenKey can't set this up for a wallet key. Finish setup in TinyCloud One.");
        return;
      }
      phase = 'ready';
      void prepareSetup(null);
    }, () => showFailure('OpenKey could not read your keys. Reload this window.', false));
  });

  function answer(response: AccountSetupResponse) {
    if (answered || standalone || !request) return;
    answered = true;
    counterparty!.postMessage(response, origin!);
  }

  /** `passkey`: the account can confirm neither by passkey nor by email; else the way is TinyCloud One. */
  function showUnavailable(message: string, kind: 'tinycloud-one' | 'passkey' = 'tinycloud-one') {
    unavailableMessage = message;
    unavailableKind = kind;
    phase = 'unavailable';
  }

  function unavailableFrom(error: unknown) {
    const reason = (error as { reason?: unknown } | null)?.reason;
    showUnavailable(errorMessage(error), reason === 'no_step_up' ? 'passkey' : 'tinycloud-one');
  }

  function showFailure(message: string, retry: boolean) {
    failure = { message, retry };
    phase = 'failed';
  }

  function errorMessage(error: unknown): string {
    return error instanceof Error && error.message ? error.message : "Setup didn't finish.";
  }

  /** What a refused step-up shows: the account's hourly limit always reads the same, whatever text came back. */
  function stepUpNotice(error: unknown): string {
    return errorCode(error) === ACCOUNT_SETUP_RATE_LIMITED_CODE ? ACCOUNT_SETUP_RATE_LIMITED_MESSAGE : errorMessage(error);
  }

  function errorCode(error: unknown): string | undefined {
    const value = (error as { code?: unknown } | null)?.code;
    return typeof value === 'string' ? value : undefined;
  }

  async function setUp() {
    await prepareSetup(null);
  }

  /** `nodeUrl` null: TinyCloud hosting, which the page prepares by itself once it knows the key. */
  async function prepareSetup(nodeUrl: string | null) {
    if (!key || phase === 'preparing') return;
    chosenNode = nodeUrl;
    checkingNode = nodeUrl !== null;
    phase = 'preparing';
    notice = null;
    try {
      const result = await api.accountSetup.prepare(key.id, request?.requester ?? null, nodeUrl);
      if (result.state === 'present') {
        accountIsSetUp();
        return;
      }
      prepared = result;
      codeSent = false;
      code = '';
      email = null;
      offer = null;
      detailsOpen = false;
      await loadStepUp();
      phase = 'confirm';
    } catch (error) {
      if (errorCode(error) === 'ACCOUNT_SETUP_UNAVAILABLE') unavailableFrom(error);
      else if (nodeUrl !== null) {
        // Every refusal of a node reads alike; the field keeps what the owner typed. A refused node replaces no
        // request, so the TinyCloud hosting one the page prepared stays ready on the same screen.
        advancedOpen = true;
        nodeError = errorMessage(error);
        phase = prepared && prepared.placement !== 'custom' ? 'confirm' : 'ready';
      } else showFailure(errorMessage(error), false);
    } finally {
      checkingNode = false;
      // A window that answered `present` is closing: it keeps showing no screen.
      if (!answered) checked = true;
    }
  }

  /** The address in the field, or null after showing the format hint. Checked on blur and on submit, not while typing. */
  function checkNodeAddress(): string | null {
    const address = ownNodeAddress(nodeAddress);
    nodeError = address ? null : NODE_ADDRESS_FORMAT_ERROR;
    return address;
  }

  async function continueWithNode() {
    if (checkingNode || !nodeAddress.trim()) return;
    const address = checkNodeAddress();
    if (address) await prepareSetup(address);
  }

  /**
   * From the own-node confirm screen back to the address, as typed. The node's request replaced the TinyCloud hosting
   * one, so the page prepares that one again for the screen's button.
   */
  function backToNode() {
    prepared = null;
    offer = null;
    notice = null;
    advancedOpen = true;
    phase = 'ready';
    void prepareSetup(null);
  }

  /**
   * The challenge for this request, fetched before the tap so Confirm opens the passkey prompt straight from it. With
   * no passkey that counts, the API names the masked email a code goes to; no code is sent until the owner asks.
   */
  async function loadStepUp() {
    if (!prepared) return;
    const next = await api.accountSetup.stepUp(prepared.id);
    if (next.stepUp === 'email') {
      email = next.email;
      offer = null;
    } else {
      offer = next;
    }
  }

  async function confirmPasskey() {
    if (!prepared || !offer || phase === 'approving') return;
    const current = offer;
    phase = 'approving';
    notice = null;
    let assertion;
    try {
      assertion = await confirmWithPasskey(current);
    } catch {
      const label = prepared.placement === 'custom' ? 'Confirm with your passkey' : ACCOUNT_SETUP_COPY.passkeyButton;
      notice = `The passkey prompt closed. Tap ${label} to open it.`;
      phase = 'confirm';
      return;
    }
    // The challenge is spent either way.
    offer = null;
    try {
      settle(await api.accountSetup.approve(prepared.id, { passkeyAssertion: assertion }));
    } catch (error) {
      approvalFailed(error);
    }
  }

  async function sendCode() {
    if (!prepared) return;
    notice = null;
    try {
      const sent = await api.accountSetup.sendEmailCode(prepared.id);
      email = sent.email;
      codeSent = true;
      if (!sent.sent) notice = 'A code is on its way. Check your email.';
    } catch (error) {
      if (errorCode(error) === 'ACCOUNT_SETUP_UNAVAILABLE') showUnavailable(errorMessage(error));
      else notice = stepUpNotice(error);
    }
  }

  async function confirmCode() {
    if (!prepared || phase === 'approving' || !/^\d{6}$/.test(code.trim())) return;
    phase = 'approving';
    notice = null;
    try {
      settle(await api.accountSetup.approve(prepared.id, { emailCode: code.trim() }));
    } catch (error) {
      approvalFailed(error);
    }
  }

  function approvalFailed(error: unknown) {
    const codeName = errorCode(error);
    if (codeName === 'account_setup_code_invalid' || codeName === 'account_setup_code_ended' ||
        codeName === 'passkey_approval_invalid' || codeName === 'passkey_approval_not_step_up' ||
        codeName === 'passkey_approval_required' || codeName === ACCOUNT_SETUP_RATE_LIMITED_CODE) {
      notice = stepUpNotice(error);
      code = '';
      phase = 'confirm';
      if (prepared?.stepUp === 'passkey') loadStepUp().catch((reload) => { notice = errorMessage(reload); });
      return;
    }
    if (codeName === 'ACCOUNT_SETUP_UNAVAILABLE') {
      unavailableFrom(error);
      return;
    }
    // The request ended or was used: the owner starts over.
    prepared = null;
    showFailure(errorMessage(error), false);
  }

  function settle(state: AccountSetupState) {
    if (pollTimer) clearTimeout(pollTimer);
    pollTimer = null;
    if (state.state === 'published') {
      phase = 'done';
      if (request) answer(accountSetupSuccess(request, 'published'));
      return;
    }
    if (state.state === 'present') {
      accountIsSetUp();
      return;
    }
    if (state.state === 'working') {
      phase = 'working';
      pollTimer = setTimeout(() => void finish(), 2000);
      return;
    }
    if (!state.retry) prepared = null;
    showFailure(state.error, state.retry);
  }

  async function finish() {
    if (!prepared) return;
    phase = 'working';
    try {
      settle(await api.accountSetup.finish(prepared.id));
    } catch (error) {
      prepared = null;
      showFailure(errorMessage(error), false);
    }
  }

  /**
   * The account has a record: the window answers `present` and closes without a screen. Opened on its own, the page
   * cannot close its tab, so it says the account is set up.
   */
  function accountIsSetUp() {
    if (standalone || !request) {
      phase = 'done';
      return;
    }
    answer(accountSetupSuccess(request, 'present'));
    window.close();
  }

  function cancel() {
    if (request) {
      answer(phase === 'unavailable'
        ? accountSetupFailure(request, 'ACCOUNT_SETUP_UNAVAILABLE', unavailableMessage ?? "Account setup isn't available here.")
        : accountSetupFailure(request, 'USER_CANCELLED', 'The owner closed account setup.'));
    }
    window.close();
  }

  function leaveForTinyCloudOne() {
    if (request) answer(accountSetupFailure(request, 'ACCOUNT_SETUP_UNAVAILABLE', unavailableMessage ?? 'Finish setup in TinyCloud One.'));
  }

  function prettyRecord(text: string): string {
    try {
      return JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      return text;
    }
  }
</script>

<svelte:head>
  <title>Set up your TinyCloud account · OpenKey</title>
</svelte:head>

{#snippet requestedBy()}
  {#if requesterHost}
    <p class="mt-2 text-sm text-surface-600" data-testid="account-setup-requester">
      Requested by <span class="font-medium text-surface-900">{requesterHost}</span>
      ({relayed ? 'the site that asked OpenKey to open this window' : 'the site that opened this window'}).
    </p>
  {/if}
{/snippet}

<!-- A small centred text button that shows or hides the section after it. 44px tall for touch. -->
{#snippet expander(label: string, open: boolean, controls: string, toggle: () => void)}
  <button
    type="button"
    class="mx-auto mt-3 flex min-h-11 items-center gap-1 rounded-lg px-3 text-xs font-medium text-surface-500 hover:text-surface-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-surface-500 focus-visible:ring-offset-2"
    aria-expanded={open}
    aria-controls={controls}
    onclick={toggle}
  >
    {label}<span aria-hidden="true">{open ? '▾' : '▸'}</span>
  </button>
{/snippet}

<!-- The one screen's controls for the request the page prepared on TinyCloud hosting: the public-record sentence, then
     the one button. With no passkey that counts, that button mails a code and the code field takes its place. -->
{#snippet oneScreenControls()}
  {#if ACCOUNT_SETUP_COPY.publicRecord}
    <p class="mt-3 text-sm text-surface-700" data-testid="account-setup-public-record">{ACCOUNT_SETUP_COPY.publicRecord}</p>
  {/if}
  {#if !email}
    <div class="mt-5 flex flex-col gap-3">
      <Button onclick={confirmPasskey} disabled={phase !== 'confirm' || !offer} class="w-full rounded-xl" data-testid="account-setup-set-up">
        {phase === 'approving' ? 'Confirming…' : ACCOUNT_SETUP_COPY.passkeyButton}
      </Button>
      <Button variant="secondary" onclick={cancel} class="w-full rounded-xl">Cancel</Button>
    </div>
  {:else if !codeSent}
    <p class="mt-3 text-sm text-surface-700">We'll email a code to {email} to confirm setup.</p>
    <div class="mt-5 flex flex-col gap-3">
      <Button onclick={sendCode} disabled={phase !== 'confirm'} class="w-full rounded-xl" data-testid="account-setup-send-code">
        {ACCOUNT_SETUP_COPY.emailButton}
      </Button>
      <Button variant="secondary" onclick={cancel} class="w-full rounded-xl">Cancel</Button>
    </div>
  {:else}
    <p class="mt-3 text-sm text-surface-700">We sent a code to {email}.</p>
    {@render codeForm(ACCOUNT_SETUP_COPY.codeButton, false)}
  {/if}
  {#if notice}
    <p class="mt-3 text-sm text-red-700" role="alert">{notice}</p>
  {/if}
{/snippet}

<!-- The own-node confirm screen's step-up; its second button returns to the address. -->
{#snippet confirmControls()}
  {#if !email}
    <div class="mt-5 flex flex-col gap-3">
      <Button onclick={confirmPasskey} disabled={phase === 'approving' || !offer} class="w-full rounded-xl" data-testid="account-setup-confirm">
        {phase === 'approving' ? 'Confirming…' : 'Confirm with your passkey'}
      </Button>
      {@render back()}
    </div>
  {:else if !codeSent}
    <p class="mt-3 text-sm text-surface-700">We'll email a code to {email ?? 'your email'} to confirm setup.</p>
    <div class="mt-5 flex flex-col gap-3">
      <Button onclick={sendCode} class="w-full rounded-xl" data-testid="account-setup-send-code">Send code</Button>
      {@render back()}
    </div>
  {:else}
    <p class="mt-3 text-sm text-surface-700">We sent a code to {email}.</p>
    {@render codeForm('Confirm', true)}
  {/if}
  {#if notice}
    <p class="mt-3 text-sm text-red-700" role="alert">{notice}</p>
  {/if}
{/snippet}

{#snippet codeForm(submitLabel: string, withBack: boolean)}
  <form class="mt-4 flex flex-col gap-3" onsubmit={(event) => { event.preventDefault(); void confirmCode(); }}>
    <label class="text-xs font-medium text-surface-600" for="account-setup-code">Code</label>
    <input
      id="account-setup-code"
      class="h-11 rounded-xl border border-surface-200 px-3 text-base tracking-widest"
      inputmode="numeric"
      autocomplete="one-time-code"
      maxlength="6"
      bind:value={code}
    />
    <Button type="submit" disabled={phase === 'approving' || !/^\d{6}$/.test(code.trim())} class="w-full rounded-xl">
      {phase === 'approving' ? 'Confirming…' : submitLabel}
    </Button>
    <Button variant="ghost" type="button" onclick={sendCode} class="w-full rounded-xl">Send a new code</Button>
    {#if withBack}
      {@render back()}
    {/if}
  </form>
{/snippet}

{#snippet back()}
  <Button variant="secondary" type="button" onclick={backToNode} disabled={phase === 'approving'} class="w-full rounded-xl" data-testid="account-setup-back">Back</Button>
{/snippet}

<div class="min-h-screen bg-[#fafafa] flex flex-col items-center justify-center px-4 py-8">
  <Card class="w-full max-w-[440px]" data-testid="account-setup-card" data-phase={phase}>
    {#if $session.isPending}
      <p class="text-sm text-surface-500">Loading…</p>
    {:else if !signedIn}
      <h1 class="text-lg font-semibold text-surface-900">Set up your TinyCloud account</h1>
      <p class="mt-3 text-sm text-surface-600">Sign in to OpenKey to set up your account.</p>
      <div class="mt-5 flex flex-col gap-3">
        <Button href={loginHref} class="w-full rounded-xl">Sign in</Button>
        <Button variant="secondary" onclick={cancel} class="w-full rounded-xl">Cancel</Button>
      </div>
    {:else if phase === 'waiting'}
      <p class="text-sm text-surface-500">Waiting for the app…</p>
    {:else if phase === 'preparing' && !checked}
      <p class="text-sm text-surface-500">Loading…</p>
    {:else if (phase === 'ready' || phase === 'preparing' || phase === 'confirm' || phase === 'approving') && prepared?.placement !== 'custom'}
      <h1 class="text-lg font-semibold text-surface-900">Set up your TinyCloud account</h1>
      {@render requestedBy()}
      {#if key}
        <p class="mt-2 text-sm text-surface-600" data-testid="account-setup-account">
          Account: <span class="break-all font-mono text-xs text-surface-900">{key.address}</span>
        </p>
      {/if}
      <p class="mt-3 text-sm text-surface-700">
        You set up your account once, for all your apps. Each app asks for your approval before it gets access.
      </p>
      {#if prepared}
        {@render oneScreenControls()}
      {:else}
        <!-- No request yet: the page is preparing one (after Back, or Start over). -->
        <div class="mt-5 flex flex-col gap-3">
          <Button onclick={setUp} disabled={phase === 'preparing'} class="w-full rounded-xl" data-testid="account-setup-set-up">
            {phase === 'preparing' && !checkingNode ? 'Preparing…' : 'Continue'}
          </Button>
          <Button variant="secondary" onclick={cancel} class="w-full rounded-xl">Cancel</Button>
        </div>
      {/if}
      {@render expander('Advanced options', advancedOpen, 'account-setup-advanced', () => { advancedOpen = !advancedOpen; })}
      <div id="account-setup-advanced">
        {#if advancedOpen}
          {#if prepared}
            <!-- The request the one button approves. Collapsed with the section, so it costs no tap. -->
            <section class="mt-2 border-t border-surface-100 pb-2 pt-4" aria-labelledby="account-setup-record-heading" data-testid="account-setup-details">
              <h2 id="account-setup-record-heading" class="text-sm font-semibold text-surface-900">{ACCOUNT_SETUP_COPY.recordHeading}</h2>
              <dl class="mt-2 text-xs text-surface-500">
                <dt class="font-medium text-surface-600">{ACCOUNT_SETUP_COPY.recordNode}</dt>
                <dd class="break-all font-mono text-surface-900">{prepared.nodeUrl}</dd>
              </dl>
              <p class="mt-2 text-xs text-surface-500">{ACCOUNT_SETUP_COPY.recordText}</p>
              <pre class="mt-1 max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-surface-50 p-2 text-[11px] text-surface-500">{prettyRecord(prepared.record)}</pre>
            </section>
          {/if}
          <section class="mt-2 border-t border-surface-100 pt-4" aria-labelledby="account-setup-own-node-heading">
            <h2 id="account-setup-own-node-heading" class="text-sm font-semibold text-surface-900">Use my own node</h2>
            <form class="mt-3 flex flex-col gap-2" novalidate onsubmit={(event) => { event.preventDefault(); void continueWithNode(); }}>
              <label class="text-xs font-medium text-surface-600" for="account-setup-node">Node address</label>
              <input
                id="account-setup-node"
                class="h-11 rounded-xl border px-3 text-base text-surface-900 placeholder:text-surface-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-surface-500 {nodeError ? 'border-red-600' : 'border-surface-200'}"
                type="url"
                inputmode="url"
                autocapitalize="none"
                autocorrect="off"
                spellcheck="false"
                autocomplete="url"
                placeholder="https://node.example.com"
                aria-invalid={nodeError ? 'true' : undefined}
                aria-describedby="account-setup-node-help"
                readonly={checkingNode}
                bind:value={nodeAddress}
                onfocus={() => { nodeError = null; }}
                onblur={() => { if (nodeAddress.trim() && !checkingNode) checkNodeAddress(); }}
              />
              {#if nodeError}
                <p id="account-setup-node-help" class="flex items-start gap-1.5 text-xs text-red-700" role="alert" data-testid="account-setup-node-error">
                  <svg class="mt-px h-3.5 w-3.5 flex-none" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
                    <path d="M8 1a7 7 0 1 0 0 14A7 7 0 0 0 8 1Zm-.75 3.5h1.5v5h-1.5v-5Zm0 6.25h1.5v1.5h-1.5v-1.5Z" />
                  </svg>
                  <span>{nodeError}</span>
                </p>
              {:else}
                <p id="account-setup-node-help" class="text-xs text-surface-500">Your node must be reachable over https.</p>
              {/if}
              <Button
                type="submit"
                variant="secondary"
                size="sm"
                class="mt-1 self-start rounded-xl"
                disabled={!nodeAddress.trim() || checkingNode || phase === 'preparing' || phase === 'approving'}
                data-testid="account-setup-own-node-continue"
              >
                {#if checkingNode}
                  <span class="h-3.5 w-3.5 flex-none animate-spin rounded-full border-2 border-surface-300 border-t-surface-950" aria-hidden="true"></span>
                {/if}
                Continue with this node
              </Button>
            </form>
            <p class="mt-4 text-xs text-surface-500">
              Some apps need extra setup in
              <a class="underline" href={TINYCLOUD_ONE_SETUP_URL} target="_blank" rel="noopener">TinyCloud One</a>.
            </p>
          </section>
        {/if}
      </div>
    {:else if (phase === 'confirm' || phase === 'approving') && prepared && prepared.placement === 'custom'}
      {@const host = new URL(prepared.nodeUrl).host}
      <h1 class="break-words text-lg font-semibold text-surface-900">Set up your account on {host}</h1>
      {@render requestedBy()}
      <p class="mt-3 text-sm text-surface-700">{host} will store your data and hold the keys to your secrets.</p>
      {#if ACCOUNT_SETUP_COPY.publicRecord}
        <p class="mt-3 text-sm text-surface-700" data-testid="account-setup-public-record">{ACCOUNT_SETUP_COPY.publicRecord}</p>
      {/if}
      <p class="mt-3 text-sm font-semibold text-surface-900">You can't move your account off this node here yet.</p>
      {@render confirmControls()}
      {@render expander('Advanced details', detailsOpen, 'account-setup-details', () => { detailsOpen = !detailsOpen; })}
      <div id="account-setup-details" data-testid="account-setup-details">
        {#if detailsOpen}
          <dl class="mt-2 space-y-2 text-xs text-surface-500">
            <div>
              <dt class="font-medium text-surface-600">Node address</dt>
              <dd class="break-all font-mono text-surface-900">{prepared.nodeUrl}</dd>
            </div>
            <div>
              <dt class="font-medium text-surface-600">Node DID</dt>
              <dd class="break-all font-mono text-surface-900">{prepared.nodeDid}</dd>
            </div>
          </dl>
          <p class="mt-2 text-xs text-surface-500">The location record you approve:</p>
          <pre class="mt-1 max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-surface-50 p-2 text-[11px] text-surface-500">{prettyRecord(prepared.record)}</pre>
        {/if}
      </div>
    {:else if phase === 'working'}
      <h1 class="text-lg font-semibold text-surface-900">Setting up your account</h1>
      <ol class="mt-4 space-y-2 text-sm text-surface-700">
        <li>Create your spaces</li>
        <li>{ACCOUNT_SETUP_COPY.progressRecord}</li>
      </ol>
    {:else if phase === 'failed' && failure}
      <h1 class="text-lg font-semibold text-surface-900">Setup didn't finish</h1>
      <p class="mt-3 text-sm text-surface-700" role="alert">{failure.message}</p>
      <div class="mt-5 flex flex-col gap-3">
        {#if failure.retry && prepared}
          <Button onclick={finish} class="w-full rounded-xl" data-testid="account-setup-retry">Retry</Button>
        {:else if key?.keyType === 'MANAGED'}
          <Button onclick={() => prepareSetup(chosenNode)} class="w-full rounded-xl" data-testid="account-setup-start-over">Start over</Button>
        {/if}
        <Button variant="secondary" onclick={cancel} class="w-full rounded-xl">Close</Button>
      </div>
    {:else if phase === 'done'}
      <h1 class="text-lg font-semibold text-surface-900">Your TinyCloud account is set up</h1>
      <p class="mt-3 text-sm text-surface-700">Return to the app to continue.</p>
      <div class="mt-5 flex flex-col gap-3">
        <Button variant="secondary" onclick={() => window.close()} class="w-full rounded-xl">Close</Button>
      </div>
    {:else if phase === 'unavailable'}
      <h1 class="text-lg font-semibold text-surface-900">Set up your TinyCloud account</h1>
      <p class="mt-3 text-sm text-surface-700" role="alert">{unavailableMessage}</p>
      <div class="mt-5 flex flex-col gap-3">
        {#if unavailableKind === 'passkey'}
          <Button href="/dashboard/settings" target="_blank" rel="noopener" class="w-full rounded-xl">Open OpenKey settings</Button>
        {:else}
          <Button href={TINYCLOUD_ONE_SETUP_URL} target="_blank" rel="noopener" onclick={leaveForTinyCloudOne} class="w-full rounded-xl">
            Open TinyCloud One
          </Button>
        {/if}
        <Button variant="secondary" onclick={cancel} class="w-full rounded-xl">Close</Button>
      </div>
    {/if}
  </Card>
</div>
