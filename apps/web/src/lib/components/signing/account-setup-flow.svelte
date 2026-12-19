<script lang="ts">
  // Shared one-screen TinyCloud account setup flow used by OpenKey's standalone setup page
  // (/widget/account-setup) and inline inside the sign widgets (/widget/sign and /widget/embed/sign).
  //
  // Once mounted with a key, the flow asks the API for the record on TinyCloud hosting with no tap:
  // an account that is already set up answers `present`, and an account with Auto-Sign on is set up by
  // OpenKey's default and answers `published`; both complete immediately with nothing shown (TC-4593).
  // Any other account sees one screen ("Register where your TinyCloud lives") whose primary button,
  // Approve, confirms that record with a passkey (or starts the email code flow when the account has no
  // step-up passkey), with a working Skip under it: the owner is never trapped (`onskip`). When this window can't
  // show a passkey prompt, the screen says so up front and offers no Approve: Skip goes on without the record, and
  // with no Skip the screen links to TinyCloud One to finish in a browser. In an embedded iframe, if passkey
  // confirmation requires a top-level browser context, it falls back to opening OpenKey's account setup window only
  // when the caller allows it (the sign widgets never do: the step stays in the same OpenKey view, and Skip is the
  // way on).
  // Under "More options", the owner may type a node of their own (TC-4436), which keeps its own confirm screen.
  import { untrack, type Snippet } from 'svelte';
  import { api, type EthereumKey } from '$lib/api';
  import Button from '$lib/components/ui/button.svelte';
  import {
    confirmWithPasskey,
    isPasskeyNotSupportedError,
    type ApprovalPasskeyOffer,
  } from '$lib/approval-passkey';
  import {
    ACCOUNT_SETUP_COPY,
    ACCOUNT_SETUP_RATE_LIMITED_CODE,
    ACCOUNT_SETUP_RATE_LIMITED_MESSAGE,
    NODE_ADDRESS_FORMAT_ERROR,
    openAccountSetupWindow,
    ownNodeAddress,
    passkeyNeedsTopLevelContext,
    readPasskeyTopLevelContext,
    TINYCLOUD_ONE_SETUP_URL,
    type AccountSetupApprovalProof,
    type AccountSetupPhase,
    type AccountSetupPrepared,
    type AccountSetupState,
  } from '$lib/account-setup';

  let {
    key,
    requestOrigin,
    requesterNote = null,
    passkeysSupported = true,
    allowPopupFallback = false,
    inline = false,
    standalone = false,
    ondone,
    oncancel,
    onskip,
    onleaveForTinyCloudOne,
    onclose,
    onphasechange,
  }: {
    key: Pick<EthereumKey, 'id' | 'address' | 'keyType'>;
    /** The verified requesting app's exact origin, or null when opened standalone. */
    requestOrigin: string | null;
    /** Optional context appended in parentheses after the requesting host. */
    requesterNote?: string | null;
    /** False when the runtime lacks WebAuthn passkey support (e.g., an Electron window). */
    passkeysSupported?: boolean;
    /** True in an embedded iframe where cross-origin WebAuthn restrictions may require a top-level window. */
    allowPopupFallback?: boolean;
    /** True when rendered inline inside a sign widget rather than on the standalone setup page. */
    inline?: boolean;
    /** True when opened directly without a counterparty window (cannot close its own tab on `present`). */
    standalone?: boolean;
    ondone: (outcome: 'published' | 'present') => void;
    oncancel: (reason: { unavailable: boolean; message: string }) => void;
    /** The owner chose Skip: go on without setting the account up. With it, every screen offers Skip. */
    onskip?: () => void;
    onleaveForTinyCloudOne?: (message: string) => void;
    onclose?: () => void;
    onphasechange?: (phase: AccountSetupPhase) => void;
  } = $props();

  let answered = false;
  let destroyed = false;
  // False until the first prepare answers: until then no setup screen renders, so an account that is
  // already set up completes cleanly without flashing a screen.
  let checked = $state(false);
  let phase = $state<AccountSetupPhase>('preparing');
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
  // "More options": the owner's own node. Starts closed, so the default path stays one screen.
  let advancedOpen = $state(false);
  let nodeAddress = $state('');
  let nodeError = $state<string | null>(null);
  let checkingNode = $state(false);
  /** The node the current request is for: null for TinyCloud hosting. */
  let chosenNode = $state<string | null>(null);
  let detailsOpen = $state(false);
  // Top-level popup fallback state (only ever activated in an embedded iframe when WebAuthn requires top-level context).
  let popupOpen = $state(false);
  let popupFallbackRequired = $state(false);
  let popupSetupUrl = $state<string | null>(null);
  let initializedKeyId: string | null = null;
  // The first prepare may set the account up (OpenKey's default): after a moment, the loading line offers Skip.
  let slowPrepare = $state(false);
  let slowTimer: ReturnType<typeof setTimeout> | null = null;
  // The passkey prompt turned out not to open in this window: from then on the screen offers no passkey button.
  let passkeyBlocked = $state(false);
  /** Neither a passkey prompt nor an email code can confirm here: the screen shows the way on, not a button that can't work. */
  const cannotConfirmHere = $derived(!email && (!passkeysSupported || passkeyBlocked));

  const requesterHost = $derived.by(() => {
    if (!requestOrigin) return null;
    try {
      const url = new URL(requestOrigin);
      return url.origin === requestOrigin ? url.host : null;
    } catch {
      return null;
    }
  });

  $effect(() => {
    onphasechange?.(phase);
  });

  $effect(() => () => {
    destroyed = true;
    if (pollTimer) clearTimeout(pollTimer);
    if (slowTimer) clearTimeout(slowTimer);
  });

  $effect(() => {
    const currentKeyId = key.id;
    const currentKeyType = key.keyType;
    if (initializedKeyId === currentKeyId) return;
    initializedKeyId = currentKeyId;
    untrack(() => {
      if (currentKeyType !== 'MANAGED') {
        showUnavailable("OpenKey can't set this up for a wallet key. Finish setup in TinyCloud One.");
        checked = true;
        return;
      }
      phase = 'ready';
      slowTimer = setTimeout(() => { slowPrepare = true; }, 3000);
      void prepareSetup(null);
    });
  });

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

  /** `nodeUrl` null: TinyCloud hosting, which prepares automatically once the key is known. */
  async function prepareSetup(nodeUrl: string | null) {
    if (phase === 'preparing') return;
    chosenNode = nodeUrl;
    checkingNode = nodeUrl !== null;
    phase = 'preparing';
    notice = null;
    popupFallbackRequired = false;
    popupSetupUrl = null;
    try {
      const result = await api.accountSetup.prepare(key.id, requestOrigin, nodeUrl);
      if (destroyed) return;
      if (result.state === 'present') {
        accountIsSetUp();
        return;
      }
      // OpenKey's default set the account up just now (Auto-Sign on): done, with no screen to confirm.
      if (result.state === 'published') {
        settle({ state: 'published' });
        return;
      }
      if (result.state !== 'ready' || typeof result.id !== 'string') {
        throw new Error("Setup didn't finish.");
      }
      prepared = result;
      codeSent = false;
      code = '';
      email = null;
      offer = null;
      detailsOpen = false;
      // A window without passkeys needs no passkey challenge: Approve says so and Skip goes on. Email-only
      // accounts still query step-up to obtain the masked email address.
      if (result.stepUp === 'email' || passkeysSupported) {
        await loadStepUp();
        if (destroyed) return;
      }
      phase = 'confirm';
    } catch (error) {
      if (destroyed) return;
      if (errorCode(error) === 'ACCOUNT_SETUP_UNAVAILABLE') unavailableFrom(error);
      else if (nodeUrl !== null) {
        // Every refusal of a node reads alike; the field keeps what the owner typed. A refused node replaces no
        // request, so the TinyCloud hosting one already prepared stays ready on the same screen.
        advancedOpen = true;
        nodeError = errorMessage(error);
        phase = prepared && prepared.placement !== 'custom' ? 'confirm' : 'ready';
      } else showFailure(errorMessage(error), false);
    } finally {
      if (!destroyed) {
        if (slowTimer) clearTimeout(slowTimer);
        slowTimer = null;
        checkingNode = false;
        // A flow that answered `present` is closing or continuing immediately: keep showing no screen.
        if (!answered) checked = true;
      }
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
   * one, so TinyCloud hosting is prepared again for the screen's button.
   */
  function backToNode() {
    prepared = null;
    offer = null;
    notice = null;
    popupFallbackRequired = false;
    popupSetupUrl = null;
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
    if (destroyed) return;
    if (next.stepUp === 'email') {
      email = next.email;
      offer = null;
    } else {
      offer = next;
    }
  }

  function openPopupFallback() {
    if (!allowPopupFallback || !requestOrigin || popupOpen) return;
    popupOpen = true;
    popupFallbackRequired = true;
    notice = null;
    popupSetupUrl = null;
    openAccountSetupWindow({ keyId: key.id, requestOrigin }).then((result) => {
      if (destroyed) return;
      popupOpen = false;
      if (result.success) {
        popupFallbackRequired = false;
        if (result.outcome === 'skipped') {
          handleSkip();
          return;
        }
        answered = true;
        ondone(result.outcome);
        return;
      }
      if (result.error.code === 'USER_CANCELLED') return;
      notice = result.error.message;
      popupSetupUrl = result.error.setupUrl ?? null;
    });
  }

  async function approveWithProof(proof: AccountSetupApprovalProof) {
    if (!prepared) return;
    phase = 'approving';
    notice = null;
    try {
      const next = await api.accountSetup.approve(prepared.id, proof);
      if (destroyed) return;
      settle(next);
    } catch (error) {
      if (destroyed) return;
      approvalFailed(error);
    }
  }

  async function confirmPasskey() {
    if (!prepared || cannotConfirmHere || !offer || phase === 'approving' || popupOpen) return;
    const current = offer;
    if (!current) return;
    const context = readPasskeyTopLevelContext();
    if (allowPopupFallback && context.embedded && (popupFallbackRequired || context.credentialsGetAllowed === false)) {
      openPopupFallback();
      return;
    }
    phase = 'approving';
    notice = null;
    let assertion;
    try {
      assertion = await confirmWithPasskey(current);
    } catch (error) {
      if (destroyed) return;
      if (isPasskeyNotSupportedError(error)) {
        passkeyBlocked = true;
        notice = null;
        phase = 'confirm';
        return;
      }
      if (passkeyNeedsTopLevelContext(error, context)) {
        phase = 'confirm';
        if (allowPopupFallback) {
          openPopupFallback();
          return;
        }
        // No new window from here: the step stays in this view, and Skip goes on without it.
        notice = onskip
          ? "Your passkey can't open inside this app. Choose Skip to continue."
          : "Your passkey can't open inside this app.";
        return;
      }
      const label = prepared.placement === 'custom' ? 'Confirm with your passkey' : ACCOUNT_SETUP_COPY.passkeyButton;
      notice = `The passkey prompt closed. Tap ${label} to open it.`;
      phase = 'confirm';
      return;
    }
    if (destroyed) return;
    // The challenge is spent either way.
    offer = null;
    await approveWithProof({ passkeyAssertion: assertion });
  }

  async function sendCode() {
    if (!prepared) return;
    notice = null;
    try {
      const sent = await api.accountSetup.sendEmailCode(prepared.id);
      if (destroyed) return;
      email = sent.email;
      codeSent = true;
      if (!sent.sent) notice = 'A code is on its way. Check your email.';
    } catch (error) {
      if (destroyed) return;
      if (errorCode(error) === 'ACCOUNT_SETUP_UNAVAILABLE') showUnavailable(errorMessage(error));
      else notice = stepUpNotice(error);
    }
  }

  async function confirmCode() {
    if (!prepared || phase === 'approving' || !/^\d{6}$/.test(code.trim())) return;
    await approveWithProof({ emailCode: code.trim() });
  }

  function approvalFailed(error: unknown) {
    const codeName = errorCode(error);
    if (codeName === 'account_setup_code_invalid' || codeName === 'account_setup_code_ended' ||
        codeName === 'passkey_approval_invalid' || codeName === 'passkey_approval_not_step_up' ||
        codeName === 'passkey_approval_required' || codeName === ACCOUNT_SETUP_RATE_LIMITED_CODE) {
      notice = stepUpNotice(error);
      code = '';
      phase = 'confirm';
      if (prepared?.stepUp === 'passkey' && passkeysSupported) {
        loadStepUp().catch((reload) => { if (!destroyed) notice = errorMessage(reload); });
      }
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
      answered = true;
      if (!inline) phase = 'done';
      ondone('published');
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
    if (state.state === 'failed') {
      if (!state.retry) prepared = null;
      showFailure(state.error, state.retry);
    }
  }

  async function finish() {
    if (!prepared) return;
    phase = 'working';
    try {
      const next = await api.accountSetup.finish(prepared.id);
      if (destroyed) return;
      settle(next);
    } catch (error) {
      if (destroyed) return;
      prepared = null;
      showFailure(errorMessage(error), false);
    }
  }

  /**
   * The account has a record: complete with `present` without showing a screen. Opened standalone,
   * the page cannot close its tab, so it shows the done message instead.
   */
  function accountIsSetUp() {
    if (standalone) {
      phase = 'done';
      checked = true;
      return;
    }
    answered = true;
    ondone('present');
  }

  function handleSkip() {
    if (answered) return;
    answered = true;
    if (pollTimer) clearTimeout(pollTimer);
    pollTimer = null;
    onskip?.();
  }

  function handleCancel() {
    oncancel({
      unavailable: phase === 'unavailable',
      message: unavailableMessage ?? "Account setup isn't available here.",
    });
  }

  function handleLeaveForTinyCloudOne() {
    onleaveForTinyCloudOne?.(unavailableMessage ?? 'Finish setup in TinyCloud One.');
  }

  function prettyRecord(text: string): string {
    try {
      return JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      return text;
    }
  }
</script>

{#snippet title(text: string, breakWords = false)}
  {#if inline}
    <h2 class="{breakWords ? 'break-words ' : ''}text-lg font-semibold text-surface-900">{text}</h2>
  {:else}
    <h1 class="{breakWords ? 'break-words ' : ''}text-lg font-semibold text-surface-900">{text}</h1>
  {/if}
{/snippet}

{#snippet requestedBy()}
  {#if requesterHost}
    <p class="mt-2 text-sm text-surface-600" data-testid="account-setup-requester">
      Requested by <span class="font-medium text-surface-900">{requesterHost}</span>{#if requesterNote}{' '}({requesterNote}){/if}.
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

<!-- The secondary way out of the TinyCloud hosting screen: Skip when the caller takes it (it never fails the
     caller's flow), otherwise Cancel. -->
{#snippet skipOrCancel()}
  {#if onskip}
    <Button variant="secondary" onclick={handleSkip} class="w-full rounded-xl" data-testid="account-setup-skip">{ACCOUNT_SETUP_COPY.skipButton}</Button>
  {:else}
    <Button variant="secondary" onclick={handleCancel} class="w-full rounded-xl">Cancel</Button>
  {/if}
{/snippet}

<!-- Skip on the screens that end the flow (failed, unavailable, working); Close keeps its place when there is no Skip. -->
{#snippet skipOrClose()}
  {#if onskip}
    <Button variant="secondary" onclick={handleSkip} class="w-full rounded-xl" data-testid="account-setup-skip">{ACCOUNT_SETUP_COPY.skipButton}</Button>
  {:else}
    <Button variant="secondary" onclick={handleCancel} class="w-full rounded-xl">Close</Button>
  {/if}
{/snippet}

<!-- What replaces the step-up buttons when this window can confirm neither way: plain words and the way on. -->
{#snippet elsewhere(withSkip: boolean, after: Snippet)}
  <p class="mt-3 text-sm text-surface-700" role="status" data-testid="account-setup-passkeys-unavailable">
    {withSkip ? ACCOUNT_SETUP_COPY.passkeysUnavailableSkip : ACCOUNT_SETUP_COPY.passkeysUnavailableBrowser}
  </p>
  <div class="mt-5 flex flex-col gap-3">
    {#if withSkip}
      <Button onclick={handleSkip} class="w-full rounded-xl" data-testid="account-setup-skip">{ACCOUNT_SETUP_COPY.skipButton}</Button>
    {:else}
      <Button
        href={TINYCLOUD_ONE_SETUP_URL}
        target="_blank"
        rel="noopener"
        onclick={handleLeaveForTinyCloudOne}
        class="w-full rounded-xl"
        data-testid="account-setup-open-tinycloud-one"
      >
        {ACCOUNT_SETUP_COPY.openTinyCloudOne}
      </Button>
      {@render after()}
    {/if}
  </div>
{/snippet}

{#snippet closeButton()}
  <Button variant="secondary" onclick={handleCancel} class="w-full rounded-xl">Close</Button>
{/snippet}

{#snippet noticeBlock()}
  {#if notice}
    <p class="mt-3 text-sm text-red-700" role="alert">
      {notice}
      {#if popupSetupUrl}
        {' '}<a class="underline" href={TINYCLOUD_ONE_SETUP_URL} target="_blank" rel="noopener">Open TinyCloud One</a>
      {/if}
    </p>
  {/if}
{/snippet}

<!-- The one screen's controls for the request prepared on TinyCloud hosting: the public-record sentence, then
     the one button. With no passkey that counts, that button mails a code and the code field takes its place. -->
{#snippet oneScreenControls()}
  {#if ACCOUNT_SETUP_COPY.publicRecord}
    <p class="mt-3 text-sm text-surface-700" data-testid="account-setup-public-record">{ACCOUNT_SETUP_COPY.publicRecord}</p>
  {/if}
  {#if cannotConfirmHere && !popupFallbackRequired}
    {@render elsewhere(Boolean(onskip), closeButton)}
  {:else if !email}
    <div class="mt-5 flex flex-col gap-3">
      {#if popupFallbackRequired}
        <Button onclick={openPopupFallback} disabled={popupOpen} class="w-full rounded-xl" data-testid="account-setup-open-window">
          {popupOpen ? 'Finishing setup…' : 'Finish setup in a new window'}
        </Button>
      {:else}
        <Button
          onclick={confirmPasskey}
          disabled={phase !== 'confirm' || !offer}
          class="w-full rounded-xl"
          data-testid="account-setup-set-up"
        >
          {phase === 'approving' ? 'Confirming…' : ACCOUNT_SETUP_COPY.passkeyButton}
        </Button>
      {/if}
      {@render skipOrCancel()}
    </div>
  {:else if !codeSent}
    <p class="mt-3 text-sm text-surface-700">We'll email a code to {email} to confirm.</p>
    <div class="mt-5 flex flex-col gap-3">
      <Button onclick={sendCode} disabled={phase !== 'confirm'} class="w-full rounded-xl" data-testid="account-setup-send-code">
        {ACCOUNT_SETUP_COPY.emailButton}
      </Button>
      {@render skipOrCancel()}
    </div>
  {:else}
    <p class="mt-3 text-sm text-surface-700">We sent a code to {email}.</p>
    {@render codeForm(ACCOUNT_SETUP_COPY.codeButton, false)}
    {#if onskip}
      <div class="mt-3 flex flex-col">{@render skipOrCancel()}</div>
    {/if}
  {/if}
  {@render noticeBlock()}
{/snippet}

<!-- The own-node confirm screen's step-up; its second button returns to the address. -->
{#snippet confirmControls()}
  {#if cannotConfirmHere && !popupFallbackRequired}
    {@render elsewhere(false, back)}
  {:else if !email}
    <div class="mt-5 flex flex-col gap-3">
      {#if popupFallbackRequired}
        <Button onclick={openPopupFallback} disabled={popupOpen} class="w-full rounded-xl" data-testid="account-setup-open-window">
          {popupOpen ? 'Finishing setup…' : 'Finish setup in a new window'}
        </Button>
      {:else}
        <Button
          onclick={confirmPasskey}
          disabled={phase === 'approving' || !offer}
          class="w-full rounded-xl"
          data-testid="account-setup-confirm"
        >
          {phase === 'approving' ? 'Confirming…' : 'Confirm with your passkey'}
        </Button>
      {/if}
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
  {@render noticeBlock()}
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

{#if phase === 'preparing' && !checked}
  <p class="text-sm text-surface-500">Loading…</p>
  {#if slowPrepare && onskip}
    <div class="mt-5 flex flex-col gap-3">{@render skipOrCancel()}</div>
  {/if}
{:else if (phase === 'ready' || phase === 'preparing' || phase === 'confirm' || phase === 'approving') && prepared?.placement !== 'custom'}
  {@render title(ACCOUNT_SETUP_COPY.title)}
  <p class="mt-3 text-sm text-surface-700" data-testid="account-setup-body">{ACCOUNT_SETUP_COPY.body}</p>
  {@render requestedBy()}
  <p class="mt-2 text-sm text-surface-600" data-testid="account-setup-account">
    Account: <span class="break-all font-mono text-xs text-surface-900">{key.address}</span>
  </p>
  {#if prepared}
    {@render oneScreenControls()}
  {:else}
    <!-- No request yet: preparing one (after Back, or Start over). -->
    <div class="mt-5 flex flex-col gap-3">
      <Button onclick={setUp} disabled={phase === 'preparing'} class="w-full rounded-xl" data-testid="account-setup-set-up">
        {phase === 'preparing' && !checkingNode ? 'Preparing…' : ACCOUNT_SETUP_COPY.passkeyButton}
      </Button>
      {@render skipOrCancel()}
    </div>
  {/if}
  {@render expander(ACCOUNT_SETUP_COPY.moreOptions, advancedOpen, 'account-setup-advanced', () => { advancedOpen = !advancedOpen; })}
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
  {@render title(`Set up your account on ${host}`, true)}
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
  {@render title('Setting up your account')}
  <ol class="mt-4 space-y-2 text-sm text-surface-700">
    <li>Create your spaces</li>
    <li>{ACCOUNT_SETUP_COPY.progressRecord}</li>
  </ol>
  {#if onskip}
    <div class="mt-5 flex flex-col gap-3">{@render skipOrClose()}</div>
  {/if}
{:else if phase === 'failed' && failure}
  {@render title("Setup didn't finish")}
  <p class="mt-3 text-sm text-surface-700" role="alert">{failure.message}</p>
  <div class="mt-5 flex flex-col gap-3">
    {#if failure.retry && prepared}
      <Button onclick={finish} class="w-full rounded-xl" data-testid="account-setup-retry">Retry</Button>
    {:else if key.keyType === 'MANAGED'}
      <Button onclick={() => prepareSetup(chosenNode)} class="w-full rounded-xl" data-testid="account-setup-start-over">Start over</Button>
    {/if}
    {@render skipOrClose()}
  </div>
{:else if phase === 'done'}
  {@render title('Your TinyCloud account is set up')}
  <p class="mt-3 text-sm text-surface-700">Return to the app to continue.</p>
  <div class="mt-5 flex flex-col gap-3">
    <Button variant="secondary" onclick={() => onclose?.()} class="w-full rounded-xl">Close</Button>
  </div>
{:else if phase === 'unavailable'}
  {@render title(ACCOUNT_SETUP_COPY.title)}
  <p class="mt-3 text-sm text-surface-700" role="alert">{unavailableMessage}</p>
  <div class="mt-5 flex flex-col gap-3">
    {#if unavailableKind === 'passkey'}
      <Button href="/dashboard/settings" target="_blank" rel="noopener" class="w-full rounded-xl">Open OpenKey settings</Button>
    {:else}
      <Button href={TINYCLOUD_ONE_SETUP_URL} target="_blank" rel="noopener" onclick={handleLeaveForTinyCloudOne} class="w-full rounded-xl">
        Open TinyCloud One
      </Button>
    {/if}
    {@render skipOrClose()}
  </div>
{/if}
