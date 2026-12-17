<script lang="ts">
  // Self-correcting space registration flow (/widget/space-register).
  // When the registry already shows the named space on a usable read-write node, prepare() answers `present`;
  // when Auto-Sign is enabled on TinyCloud's trusted node (node.tinycloud.xyz), prepare() hosts and publishes it
  // immediately and answers `published`. Both call `ondone(...)` before rendering any confirmation heading (zero screen flash).
  // Otherwise it renders either a single-action default screen ("Set up your <spaceName> space") or a
  // multi-host / custom-host radio chooser ("Set up your <spaceName> space") without raw JSON.
  import { untrack } from 'svelte';
  import { api, type EthereumKey } from '$lib/api';
  import Button from '$lib/components/ui/button.svelte';
  import { shortRecipientKey } from '$lib/recipient-key';
  import {
    confirmWithPasskey,
    isPasskeyNotSupportedError,
    type ApprovalPasskeyOffer,
  } from '$lib/approval-passkey';
  import {
    passkeyNeedsTopLevelContext,
    readPasskeyTopLevelContext,
    TINYCLOUD_ONE_SETUP_URL,
  } from '$lib/account-setup';
  import {
    hostOfUrl,
    openSpaceRegistrationWindow,
    SPACE_REGISTRATION_COPY,
    SPACE_REGISTRATION_RATE_LIMITED_CODE,
    SPACE_REGISTRATION_RATE_LIMITED_MESSAGE,
    type SpaceRegistrationApprovalProof,
    type SpaceRegistrationHostOption,
    type SpaceRegistrationOutcome,
    type SpaceRegistrationPhase,
    type SpaceRegistrationPrepared,
    type SpaceRegistrationState,
  } from '$lib/space-registration';

  let {
    key,
    spaceName,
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
    key: EthereumKey;
    spaceName: string;
    requestOrigin: string | null;
    requesterNote?: string | null;
    passkeysSupported?: boolean;
    allowPopupFallback?: boolean;
    inline?: boolean;
    standalone?: boolean;
    ondone: (outcome: SpaceRegistrationOutcome) => void;
    oncancel: (reason: { unavailable: boolean; message: string }) => void;
    onskip?: () => void;
    onleaveForTinyCloudOne?: (message: string) => void;
    onclose?: () => void;
    onphasechange?: (phase: SpaceRegistrationPhase) => void;
  } = $props();

  const SLOW_PREPARE_MS = 8_000;
  const FINISH_POLL_MS = 1_200;

  type ReadyPrepared = Extract<SpaceRegistrationPrepared, { state: 'ready' }>;

  let phase = $state<SpaceRegistrationPhase>('checking');
  let checked = $state(false);
  let isDefaultOnly = $state(true);
  let prepared = $state<ReadyPrepared | null>(null);
  let retryId = $state<string | null>(null);
  let hosts = $state<SpaceRegistrationHostOption[]>([]);
  let selectedNodeDid = $state<string | null>(null);
  let chooseStepUp = $state<'passkey' | 'email' | 'none' | null>(null);
  let chooseAutoSignTinyCloud = $state(false);
  let autoCompleted = $state(false);
  let offer = $state<Extract<Awaited<ReturnType<typeof api.spaceRegistration.stepUp>>, { stepUp: 'passkey' }> | null>(null);
  let email = $state<string | null>(null);
  let codeSent = $state(false);
  let code = $state('');
  let notice = $state<string | null>(null);
  let popupSetupUrl = $state(false);
  let unavailableMessage = $state<string | null>(null);
  let slowPrepare = $state(false);
  let popupOpen = $state(false);
  let prepareFailed = $state(false);
  let doneOutcome = $state<SpaceRegistrationOutcome | null>(null);

  let destroyed = false;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  let slowTimer: ReturnType<typeof setTimeout> | null = null;

  const requesterHost = $derived(requestOrigin ? hostOfUrl(requestOrigin) : null);
  const selectedHost = $derived(hosts.find((host) => host.nodeDid === selectedNodeDid) ?? null);
  const selectedHostAutoSigns = $derived(
    !isDefaultOnly && chooseAutoSignTinyCloud && selectedHost?.placement === 'tinycloud',
  );
  const effectiveStepUp = $derived(
    selectedHostAutoSigns
      ? null
      : (prepared?.stepUp ?? (chooseStepUp === 'none' ? null : chooseStepUp)),
  );
  const popupFallbackRequired = $derived.by(() => {
    if (!allowPopupFallback || !passkeysSupported || effectiveStepUp !== 'passkey') return false;
    const context = readPasskeyTopLevelContext();
    return context.embedded && context.credentialsGetAllowed === false;
  });

  $effect(() => {
    onphasechange?.(phase);
  });

  $effect(() => () => {
    destroyed = true;
    if (pollTimer) clearTimeout(pollTimer);
    if (slowTimer) clearTimeout(slowTimer);
  });

  let activeTarget = '';
  $effect(() => {
    const target = `${key.id}:${spaceName}`;
    if (target === activeTarget) return;
    activeTarget = target;
    untrack(() => void prepareInitial());
  });

  function clearTimers() {
    if (pollTimer) clearTimeout(pollTimer);
    if (slowTimer) clearTimeout(slowTimer);
    pollTimer = null;
    slowTimer = null;
  }

  function errorCode(error: unknown): string | undefined {
    const value = (error as { code?: unknown } | null)?.code;
    return typeof value === 'string' ? value : undefined;
  }

  function errorMessage(error: unknown): string {
    return error instanceof Error && error.message ? error.message : "Space registration didn't finish.";
  }

  function stepUpNotice(error: unknown): string {
    return errorCode(error) === SPACE_REGISTRATION_RATE_LIMITED_CODE
      ? SPACE_REGISTRATION_RATE_LIMITED_MESSAGE
      : errorMessage(error);
  }

  function handleApiError(error: unknown): boolean {
    if (error instanceof Error && 'status' in error && (error as { status?: number }).status === 401) {
      window.location.reload();
      return true;
    }
    return false;
  }

  function resetStepUpState() {
    offer = null;
    email = null;
    codeSent = false;
    code = '';
    notice = null;
    popupSetupUrl = false;
  }

  async function loadStepUp(id: string) {
    const next = await api.spaceRegistration.stepUp(id);
    if (destroyed) return;
    if (next.stepUp === 'email') {
      email = next.email;
      offer = null;
    } else {
      offer = next;
      email = null;
    }
  }

  async function prepareInitial() {
    clearTimers();
    phase = 'checking';
    checked = false;
    prepared = null;
    retryId = null;
    hosts = [];
    selectedNodeDid = null;
    chooseStepUp = null;
    chooseAutoSignTinyCloud = false;
    autoCompleted = false;
    unavailableMessage = null;
    prepareFailed = false;
    slowPrepare = false;
    resetStepUpState();

    slowTimer = setTimeout(() => {
      if (!destroyed && phase === 'checking') slowPrepare = true;
    }, SLOW_PREPARE_MS);

    try {
      const result = await api.spaceRegistration.prepare(key.id, spaceName, requestOrigin);
      if (destroyed) return;
      clearTimers();
      if (result.state === 'present' || result.state === 'published') {
        checked = false;
        autoCompleted = true;
        doneOutcome = result.state;
        phase = 'done';
        ondone(result.state);
        return;
      }
      if (result.state === 'working') {
        retryId = result.id;
        checked = false;
        phase = 'checking';
        pollTimer = setTimeout(() => {
          if (!destroyed) void pollFinish(result.id);
        }, FINISH_POLL_MS);
        return;
      }
      if (result.state === 'failed') {
        retryId = result.id ?? null;
        notice = result.error;
        checked = true;
        phase = result.retry ? 'retry' : 'start-over';
        return;
      }
      if (result.state === 'choose_host') {
        const canAutoSignTinyCloud =
          result.autoSignTinyCloud === true && result.hosts.some((host) => host.placement === 'tinycloud');
        if (result.stepUp === 'passkey' && !passkeysSupported && !canAutoSignTinyCloud) {
          unavailableMessage = "Passkeys aren't available in this browser. Finish registration in a browser that supports passkeys.";
          checked = true;
          phase = 'unavailable';
          return;
        }
        isDefaultOnly = false;
        hosts = result.hosts;
        chooseStepUp = result.stepUp;
        chooseAutoSignTinyCloud = result.autoSignTinyCloud === true;
        selectedNodeDid = result.hosts.find((host) => host.isDefault)?.nodeDid ?? result.hosts[0]?.nodeDid ?? null;
        checked = true;
        phase = 'confirm';
        return;
      }
      isDefaultOnly = result.defaultOnly;
      prepared = result;
      selectedNodeDid = result.nodeDid;
      chooseStepUp = result.stepUp;
      if (result.stepUp === 'passkey' && !passkeysSupported) {
        unavailableMessage = "Passkeys aren't available in this browser. Finish registration in a browser that supports passkeys.";
        checked = true;
        phase = 'unavailable';
        return;
      }
      if (result.stepUp === 'email' || passkeysSupported) {
        await loadStepUp(result.id);
        if (destroyed) return;
      }
      checked = true;
      phase = 'confirm';
    } catch (error) {
      if (destroyed) return;
      clearTimers();
      if (handleApiError(error)) return;
      const errCode = errorCode(error);
      checked = true;
      if (errCode === 'SPACE_REGISTRATION_UNAVAILABLE' || errCode === 'space_registration_unavailable') {
        unavailableMessage = errorMessage(error);
        phase = 'unavailable';
      } else {
        prepareFailed = true;
        notice = errorMessage(error);
        phase = 'retry';
      }
    }
  }

  async function sendCode(targetId?: string) {
    const id = targetId ?? prepared?.id;
    if (!id || (!targetId && phase === 'approving') || popupOpen) return;
    notice = null;
    try {
      const res = await api.spaceRegistration.sendEmailCode(id);
      if (destroyed) return;
      email = res.email;
      codeSent = true;
      if (!res.sent) {
        notice = `Check ${res.email} for the code we sent.`;
      }
      phase = 'confirm';
    } catch (error) {
      if (destroyed || handleApiError(error)) return;
      if (errorCode(error) === 'space_registration_not_found') {
        notice = errorMessage(error);
        phase = 'start-over';
        return;
      }
      notice = stepUpNotice(error);
      phase = 'confirm';
    }
  }

  async function ensurePreparedForSelectedHost(): Promise<ReadyPrepared | null> {
    if (prepared && (!selectedNodeDid || prepared.nodeDid === selectedNodeDid)) {
      return prepared;
    }
    if (!selectedNodeDid) return null;
    const result = await api.spaceRegistration.prepare(key.id, spaceName, requestOrigin, selectedNodeDid);
    if (destroyed) return null;
    if (result.state === 'present' || result.state === 'published') {
      doneOutcome = result.state;
      phase = 'done';
      ondone(result.state);
      return null;
    }
    if (result.state === 'working') {
      retryId = result.id;
      applyState({ state: 'working' }, result.id);
      return null;
    }
    if (result.state === 'failed') {
      retryId = result.id ?? null;
      applyState({ state: 'failed', code: result.code, error: result.error, retry: result.retry }, result.id ?? '');
      return null;
    }
    if (result.state !== 'ready') {
      throw new Error('Choose an eligible TinyCloud server to continue.');
    }
    prepared = result;
    isDefaultOnly = result.defaultOnly;
    chooseStepUp = result.stepUp;
    return result;
  }

  function handleSelectHost(nodeDid: string) {
    if (phase === 'approving') return;
    if (selectedNodeDid !== nodeDid) {
      selectedNodeDid = nodeDid;
      if (hosts.length > 0) {
        prepared = null;
        resetStepUpState();
      }
    }
  }

  async function handlePrimaryAction() {
    if (phase !== 'confirm' || popupOpen) return;
    notice = null;

    if (selectedHostAutoSigns || effectiveStepUp === null) {
      phase = 'approving';
      try {
        const ready = await ensurePreparedForSelectedHost();
        if (!ready || destroyed) return;
        // Server fell back to step-up (e.g. Auto-Sign was turned off): continue below with `ready`.
        chooseAutoSignTinyCloud = false;
      } catch (error) {
        if (destroyed || handleApiError(error)) return;
        const errCode = errorCode(error);
        if (errCode === 'SPACE_REGISTRATION_UNAVAILABLE' || errCode === 'space_registration_unavailable') {
          unavailableMessage = errorMessage(error);
          phase = 'unavailable';
          return;
        }
        notice = errorMessage(error);
        phase = 'confirm';
        return;
      }
    }

    const currentPrepared = prepared;
    const stepUpMode = currentPrepared?.stepUp ?? (chooseStepUp === 'none' ? null : chooseStepUp);

    // Email verification without a sent code yet: prepare (if needed) and mail the code first.
    if (stepUpMode === 'email' && !codeSent) {
      phase = 'approving';
      try {
        const ready = await ensurePreparedForSelectedHost();
        if (!ready || destroyed) return;
        await sendCode(ready.id);
      } catch (error) {
        if (destroyed || handleApiError(error)) return;
        const errCode = errorCode(error);
        if (errCode === 'SPACE_REGISTRATION_UNAVAILABLE' || errCode === 'space_registration_unavailable') {
          unavailableMessage = errorMessage(error);
          phase = 'unavailable';
          return;
        }
        notice = errorMessage(error);
        phase = 'confirm';
      }
      return;
    }

    if (stepUpMode === 'email' && codeSent) {
      await confirmCode();
      return;
    }

    if (!passkeysSupported) {
      offer = null;
      unavailableMessage = "Passkeys aren't available in this browser. Finish registration in a browser that supports passkeys.";
      phase = 'unavailable';
      return;
    }

    const context = readPasskeyTopLevelContext();
    if (allowPopupFallback && context.embedded && (popupFallbackRequired || context.credentialsGetAllowed === false)) {
      openPopupFallback();
      return;
    }

    phase = 'approving';
    try {
      const ready = await ensurePreparedForSelectedHost();
      if (!ready || destroyed) return;
      if (!offer) {
        await loadStepUp(ready.id);
        if (destroyed) return;
      }
      if (email && !offer) {
        await sendCode(ready.id);
        return;
      }
      if (!offer) {
        phase = 'confirm';
        return;
      }

      let assertion;
      try {
        assertion = await confirmWithPasskey(offer as ApprovalPasskeyOffer);
      } catch (error) {
        if (destroyed) return;
        if (isPasskeyNotSupportedError(error)) {
          offer = null;
          unavailableMessage = "Passkeys aren't available in this browser. Finish registration in a browser that supports passkeys.";
          phase = 'unavailable';
          return;
        }
        if (passkeyNeedsTopLevelContext(error, context)) {
          phase = 'confirm';
          if (allowPopupFallback) {
            openPopupFallback();
            return;
          }
          notice = "Your passkey can't open inside this app. Choose Cancel to continue without registering.";
          return;
        }
        const label = isDefaultOnly ? SPACE_REGISTRATION_COPY.defaultApprove : SPACE_REGISTRATION_COPY.chooseApprove;
        notice = `The passkey prompt closed. Select ${label} to try again.`;
        phase = 'confirm';
        return;
      }
      if (destroyed) return;
      offer = null;
      await approveWithProof({ passkeyAssertion: assertion }, ready.id);
    } catch (error) {
      if (destroyed || handleApiError(error)) return;
      const errCode = errorCode(error);
      if (errCode === 'SPACE_REGISTRATION_UNAVAILABLE' || errCode === 'space_registration_unavailable') {
        unavailableMessage = errorMessage(error);
        phase = 'unavailable';
        return;
      }
      notice = errorMessage(error);
      phase = 'confirm';
    }
  }

  async function confirmCode() {
    if (!prepared || phase === 'approving' || !/^\d{6}$/.test(code.trim())) return;
    await approveWithProof({ emailCode: code.trim() }, prepared.id);
  }

  async function approveWithProof(proof: SpaceRegistrationApprovalProof, targetId?: string) {
    const id = targetId ?? prepared?.id;
    if (!id) return;
    phase = 'approving';
    notice = null;
    try {
      const next = await api.spaceRegistration.approve(id, proof);
      if (destroyed) return;
      applyState(next, id);
    } catch (error) {
      if (destroyed || handleApiError(error)) return;
      const errCode = errorCode(error);
      if (errCode === 'space_registration_used' || errCode === 'space_registration_not_found') {
        notice = errorMessage(error);
        phase = 'start-over';
        return;
      }
      if (
        (errCode === 'passkey_approval_required'
          || errCode === 'passkey_approval_invalid'
          || errCode === 'passkey_not_step_up_capable'
          || errCode === SPACE_REGISTRATION_RATE_LIMITED_CODE)
        && effectiveStepUp === 'passkey'
        && passkeysSupported
      ) {
        try {
          await loadStepUp(id);
        } catch {
          // Retry will fetch a fresh challenge on primary button press.
        }
      }
      if (errCode === 'space_registration_code_invalid' || errCode === 'space_registration_code_ended') {
        code = '';
      }
      notice = stepUpNotice(error);
      phase = 'confirm';
    }
  }

  function applyState(next: SpaceRegistrationState, id: string) {
    if (next.state === 'published' || next.state === 'present') {
      if (!checked) autoCompleted = true;
      doneOutcome = next.state;
      phase = 'done';
      ondone(next.state);
      return;
    }
    if (next.state === 'working') {
      phase = checked ? 'approving' : 'checking';
      pollTimer = setTimeout(() => {
        if (!destroyed) void pollFinish(id);
      }, FINISH_POLL_MS);
      return;
    }
    if (next.state === 'failed') {
      checked = true;
      notice = next.error;
      phase = next.retry ? 'retry' : 'start-over';
    }
  }

  async function pollFinish(id?: string) {
    const targetId = id ?? prepared?.id ?? retryId;
    if (!targetId) return;
    try {
      const next = await api.spaceRegistration.finish(targetId);
      if (destroyed) return;
      applyState(next, targetId);
    } catch (error) {
      if (destroyed || handleApiError(error)) return;
      checked = true;
      if (errorCode(error) === 'space_registration_not_found') {
        notice = errorMessage(error);
        phase = 'start-over';
        return;
      }
      notice = errorMessage(error);
      phase = 'retry';
    }
  }

  function retry() {
    const activeId = prepared?.id ?? retryId;
    if (prepareFailed) {
      void prepareInitial();
    } else if (activeId) {
      phase = 'approving';
      notice = null;
      void pollFinish(activeId);
    } else {
      void prepareInitial();
    }
  }

  function openPopupFallback() {
    if (!allowPopupFallback || popupOpen) return;
    popupOpen = true;
    notice = null;
    popupSetupUrl = false;
    openSpaceRegistrationWindow({
      spaceName,
      keyId: key.id,
      requestOrigin: requestOrigin ?? window.location.origin,
    }).then((result) => {
      if (destroyed) return;
      popupOpen = false;
      if (result.success) {
        if (result.outcome === 'skipped') {
          onskip?.();
          return;
        }
        doneOutcome = result.outcome;
        phase = 'done';
        ondone(result.outcome);
        return;
      }
      if (result.error.code === 'SPACE_REGISTRATION_UNAVAILABLE') {
        popupSetupUrl = true;
      }
      notice = result.error.message;
    });
  }

  function handleCancel() {
    if (pollTimer) clearTimeout(pollTimer);
    pollTimer = null;
    if (onskip && phase !== 'unavailable') {
      onskip();
      return;
    }
    oncancel({
      unavailable: phase === 'unavailable',
      message: unavailableMessage ?? 'Space registration did not complete.',
    });
  }

  function handleLeaveForTinyCloudOne() {
    onleaveForTinyCloudOne?.(unavailableMessage ?? 'Finish setup in TinyCloud One.');
  }
</script>

{#snippet title(text: string)}
  {#if inline}
    <h2 class="text-lg font-semibold tracking-tight text-surface-950 dark:text-neutral-100">{text}</h2>
  {:else}
    <h1 class="text-lg font-semibold tracking-tight text-surface-950 dark:text-neutral-100">{text}</h1>
  {/if}
{/snippet}

{#snippet detailsPanel(serverHostname: string | null = null)}
  <dl
    class="sr-details mt-4 divide-y divide-surface-200/80 rounded-xl border border-surface-200 bg-surface-50 text-xs"
    data-testid="space-register-details"
  >
    <div class="sr-details-row flex items-center justify-between gap-3 px-3.5 py-2.5">
      <dt class="shrink-0 text-surface-500 dark:text-neutral-400">Space</dt>
      <dd class="min-w-0 truncate" data-testid="space-register-space">
        <span class="sr-space-pill inline-flex items-center rounded-md border border-surface-200 bg-white px-2 py-0.5 font-mono text-xs font-medium text-surface-900">
          {spaceName}
        </span>
      </dd>
    </div>
    {#if serverHostname}
      <div class="sr-details-row flex items-center justify-between gap-3 px-3.5 py-2.5">
        <dt class="shrink-0 text-surface-500 dark:text-neutral-400">Server</dt>
        <dd class="min-w-0 truncate font-medium text-surface-900 dark:text-neutral-100" data-testid="space-register-server">
          {serverHostname}
        </dd>
      </div>
    {/if}
    {#if requesterHost}
      <div class="sr-details-row flex items-center justify-between gap-3 px-3.5 py-2.5" data-testid="space-register-requester">
        <dt class="shrink-0 text-surface-500 dark:text-neutral-400">Requested by</dt>
        <dd
          class="min-w-0 truncate font-medium text-surface-900 dark:text-neutral-100"
          title={requesterNote ? `${requesterHost} (${requesterNote})` : requesterHost}
        >
          {requesterHost}
        </dd>
      </div>
    {/if}
    <div class="sr-details-row flex items-center justify-between gap-3 px-3.5 py-2.5">
      <dt class="shrink-0 text-surface-500 dark:text-neutral-400">Account</dt>
      <dd
        class="shrink-0 font-mono text-xs font-medium text-surface-800 dark:text-neutral-200"
        title={key.address}
        data-address={key.address}
        data-testid="space-register-account"
      >
        {shortRecipientKey(key.address)}
      </dd>
    </div>
  </dl>
{/snippet}

{#snippet cancelAction(label: string = SPACE_REGISTRATION_COPY.cancel)}
  <Button
    variant="secondary"
    onclick={handleCancel}
    class="h-10 w-full rounded-xl text-sm sr-btn-secondary"
    data-testid="space-register-cancel"
  >
    {label}
  </Button>
{/snippet}

{#snippet noticeBlock()}
  {#if notice}
    <p
      class="sr-alert mt-4 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700"
      role="alert"
      data-testid="space-register-notice"
    >
      {notice}
      {#if popupSetupUrl}
        {' '}<a class="underline" href={TINYCLOUD_ONE_SETUP_URL} target="_blank" rel="noopener">Open TinyCloud One</a>
      {/if}
    </p>
  {/if}
{/snippet}

{#snippet emailStepUpForm(approveLabel: string)}
  {#if effectiveStepUp === 'email' && !codeSent && email}
    <p class="mt-3 text-xs text-surface-600 dark:text-neutral-400" data-testid="space-register-email-hint">
      We'll email a verification code to <span class="font-medium text-surface-900 dark:text-neutral-200">{email}</span>.
    </p>
  {:else if effectiveStepUp === 'email' && codeSent}
    <form
      class="mt-4 flex flex-col gap-2"
      data-testid="space-register-code-box"
      onsubmit={(event) => {
        event.preventDefault();
        void confirmCode();
      }}
    >
      <p class="text-sm text-surface-700 dark:text-neutral-300">
        We sent a 6-digit code to <span class="font-medium text-surface-900 dark:text-neutral-100">{email}</span>.
      </p>
      <label class="mt-1 text-xs font-medium text-surface-600 dark:text-neutral-400" for="space-register-email-code">
        Verification code
      </label>
      <input
        id="space-register-email-code"
        data-testid="space-register-email-code"
        class="h-11 rounded-xl border border-surface-200 bg-white px-3 text-base tracking-widest text-surface-950 focus:border-surface-900 focus:outline-none dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-100 dark:focus:border-neutral-400"
        inputmode="numeric"
        autocomplete="one-time-code"
        maxlength="6"
        placeholder="000000"
        bind:value={code}
      />
      <Button
        variant="ghost"
        type="button"
        onclick={() => void sendCode()}
        disabled={phase === 'approving'}
        class="w-full rounded-xl text-xs dark:text-neutral-300 dark:hover:bg-neutral-800"
        data-testid="space-register-send-code"
      >
        Send a new code
      </Button>
    </form>
  {/if}
{/snippet}

{#snippet primaryAndCancel(approveLabel: string)}
  {@const waitingForCode = effectiveStepUp === 'email' && codeSent && !/^\d{6}$/.test(code.trim())}
  <div class="mt-5 flex flex-col gap-2.5">
    {#if popupFallbackRequired}
      <Button
        onclick={openPopupFallback}
        disabled={popupOpen}
        class="h-11 w-full rounded-xl text-sm sr-btn-primary"
        data-testid="space-register-open-window"
      >
        {#if popupOpen}
          <svg class="h-4 w-4 animate-spin" fill="none" viewBox="0 0 24 24" aria-hidden="true">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
          </svg>
          <span>Finishing setup…</span>
        {:else}
          <span>Continue in a new window</span>
        {/if}
      </Button>
    {:else}
      <Button
        onclick={handlePrimaryAction}
        disabled={phase !== 'confirm' || waitingForCode}
        class="h-11 w-full rounded-xl text-sm sr-btn-primary"
        data-testid="space-register-approve"
      >
        {#if phase === 'approving'}
          <svg class="h-4 w-4 animate-spin" fill="none" viewBox="0 0 24 24" aria-hidden="true">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
          </svg>
          <span>Registering…</span>
        {:else}
          {approveLabel}
        {/if}
      </Button>
    {/if}
    {@render cancelAction()}
  </div>
{/snippet}

{#if (phase === 'checking' && !checked) || (phase === 'approving' && !prepared && hosts.length === 0)}
  <div class="flex flex-col items-center justify-center gap-3 py-6 text-center">
    <svg class="h-5 w-5 animate-spin text-surface-400 dark:text-neutral-400" fill="none" viewBox="0 0 24 24" aria-hidden="true">
      <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
      <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
    </svg>
    <p class="text-sm text-surface-500 dark:text-neutral-400" data-testid="space-register-checking">
      {phase === 'approving' ? 'Registering…' : 'Checking space status…'}
    </p>
  </div>
  {#if slowPrepare}
    <div class="mt-4 flex flex-col gap-2.5">{@render cancelAction()}</div>
  {/if}
{:else if (phase === 'confirm' || phase === 'approving') && isDefaultOnly && prepared}
  {@const serverHost = hostOfUrl(prepared.nodeUrl)}
  {@render title(SPACE_REGISTRATION_COPY.defaultHeading(spaceName))}
  <p class="mt-2 text-sm leading-relaxed text-surface-600 dark:text-neutral-400" data-testid="space-register-body">
    {SPACE_REGISTRATION_COPY.defaultBody(spaceName, serverHost)}
  </p>
  {@render detailsPanel(serverHost)}
  {@render emailStepUpForm(SPACE_REGISTRATION_COPY.defaultApprove)}
  {@render noticeBlock()}
  {@render primaryAndCancel(SPACE_REGISTRATION_COPY.defaultApprove)}
{:else if (phase === 'confirm' || phase === 'approving') && !isDefaultOnly && hosts.length > 0}
  {@render title(SPACE_REGISTRATION_COPY.chooseHeading(spaceName))}
  <p class="mt-2 text-sm leading-relaxed text-surface-600 dark:text-neutral-400" data-testid="space-register-body">
    {SPACE_REGISTRATION_COPY.chooseBody(spaceName)}
  </p>
  <fieldset class="mt-4 space-y-2.5" data-testid="space-register-host-list" disabled={phase === 'approving'}>
    <legend class="sr-only">TinyCloud servers</legend>
    {#each hosts as host (host.nodeDid)}
      {@const selected = selectedNodeDid === host.nodeDid}
      {@const badgeLabel = host.placement === 'custom' ? 'Your server' : host.isDefault ? 'Default' : 'TinyCloud'}
      <label
        class={`sr-host-card flex min-h-12 cursor-pointer items-center justify-between gap-2.5 rounded-xl border px-3.5 py-2.5 transition-colors ${
          selected ? 'border-surface-950 bg-surface-50' : 'border-surface-200 bg-white hover:border-surface-300'
        }`}
        data-selected={selected ? 'true' : 'false'}
        data-testid="space-register-host-option"
        data-node-did={host.nodeDid}
      >
        <span class="flex min-w-0 items-center gap-3">
          <input
            type="radio"
            name="space-registration-host"
            value={host.nodeDid}
            checked={selected}
            onchange={() => handleSelectHost(host.nodeDid)}
            class="h-4 w-4 accent-surface-950 dark:accent-white"
          />
          <span class="truncate text-sm font-medium text-surface-950 dark:text-neutral-100">{host.hostname}</span>
        </span>
        <span
          class={`shrink-0 rounded-full px-2.5 py-0.5 text-xs font-medium ${
            host.placement === 'custom'
              ? 'bg-surface-100 text-surface-700 dark:bg-neutral-700 dark:text-neutral-200'
              : 'bg-surface-950 text-white dark:bg-neutral-100 dark:text-neutral-950'
          }`}
        >
          {badgeLabel}
        </span>
      </label>
    {/each}
  </fieldset>
  {@render detailsPanel(null)}
  {@render emailStepUpForm(SPACE_REGISTRATION_COPY.chooseApprove)}
  {@render noticeBlock()}
  {@render primaryAndCancel(SPACE_REGISTRATION_COPY.chooseApprove)}
{:else if phase === 'unavailable'}
  {@render title("Space setup isn't available here")}
  <p class="sr-alert mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700" role="alert">
    {unavailableMessage ?? "OpenKey can't set up this space here. Finish setup in TinyCloud One."}
  </p>
  <div class="mt-5 flex flex-col gap-2.5">
    <a
      href={TINYCLOUD_ONE_SETUP_URL}
      target="_blank"
      rel="noopener"
      onclick={handleLeaveForTinyCloudOne}
      class="sr-btn-primary inline-flex h-11 w-full items-center justify-center rounded-xl bg-surface-950 px-4 text-sm font-semibold text-white hover:bg-surface-800"
    >
      Open TinyCloud One
    </a>
    {@render cancelAction('Close')}
  </div>
{:else if phase === 'retry'}
  {@render title('Space setup paused')}
  <p class="sr-alert mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700" role="alert">
    {notice ?? 'Something interrupted setup. Try again when ready.'}
  </p>
  <div class="mt-5 flex flex-col gap-2.5">
    <Button
      onclick={retry}
      class="h-11 w-full rounded-xl text-sm sr-btn-primary"
      data-testid="space-register-retry"
    >
      Try again
    </Button>
    {@render cancelAction()}
  </div>
{:else if phase === 'start-over'}
  {@render title('Start setup over')}
  <p class="sr-alert mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700" role="alert">
    {notice ?? 'Start setup over to load your latest TinyCloud servers.'}
  </p>
  <div class="mt-5 flex flex-col gap-2.5">
    <Button
      onclick={() => void prepareInitial()}
      class="h-11 w-full rounded-xl text-sm sr-btn-primary"
      data-testid="space-register-start-over"
    >
      Start over
    </Button>
    {@render cancelAction()}
  </div>
{:else if phase === 'done' && (standalone || (!autoCompleted && doneOutcome === 'published'))}
  <div class="flex flex-col items-center py-2 text-center">
    <div class="mb-3 flex h-10 w-10 items-center justify-center rounded-full bg-emerald-50 text-emerald-600 dark:bg-emerald-950/60 dark:text-emerald-400">
      <svg class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2" aria-hidden="true">
        <path stroke-linecap="round" stroke-linejoin="round" d="M4.5 12.75l6 6 9-13.5" />
      </svg>
    </div>
    {@render title(doneOutcome === 'present' ? 'Space already set up' : 'Space ready')}
    <p class="mt-2 text-sm text-surface-600 dark:text-neutral-400">
      Your <span class="font-medium text-surface-950 dark:text-neutral-100">{spaceName}</span> space is ready to use.
    </p>
  </div>
  {#if !standalone && onclose}
    <div class="mt-5 flex flex-col gap-2.5">
      <Button
        onclick={onclose}
        class="h-11 w-full rounded-xl text-sm sr-btn-primary"
      >
        Done
      </Button>
    </div>
  {/if}
{/if}

<style>
  @media (prefers-color-scheme: dark) {
    .sr-details {
      background-color: #1c1c1c;
      border-color: #2c2c2c;
    }
    .sr-details-row {
      border-color: #2c2c2c;
    }
    .sr-space-pill {
      background-color: #262626;
      border-color: #3a3a3a;
      color: #f5f5f5;
    }
    .sr-alert {
      background-color: rgba(127, 29, 29, 0.25);
      border-color: rgba(185, 28, 28, 0.45);
      color: #fca5a5;
    }
    .sr-host-card {
      background-color: #1c1c1c;
      border-color: #333333;
    }
    .sr-host-card:hover {
      border-color: #525252;
    }
    .sr-host-card[data-selected='true'] {
      background-color: #262626;
      border-color: #f5f5f5;
    }
    :global(.sr-btn-primary) {
      background-color: #fafafa;
      border-color: #fafafa;
      color: #0a0a0a;
    }
    :global(.sr-btn-primary:hover) {
      background-color: #e5e5e5;
      border-color: #e5e5e5;
    }
    :global(.sr-btn-primary:disabled) {
      background-color: #d4d4d4;
      border-color: #d4d4d4;
      color: #171717;
      opacity: 0.72;
    }
    :global(.sr-btn-secondary) {
      background-color: #171717;
      border-color: #333333;
      color: #fafafa;
    }
    :global(.sr-btn-secondary:hover) {
      background-color: #262626;
      border-color: #525252;
    }
  }
</style>
