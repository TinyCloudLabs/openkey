<script lang="ts">
  // OpenKey's own space registration page (/widget/space-register). Unframeable (frame-policy.ts): runs in its own
  // popup window opened by an app or by the OpenKey embedded hand-off (`?via=embed`), or standalone.
  import { page } from '$app/stores';
  import { authClient } from '$lib/auth-client';
  import { api, type EthereumKey } from '$lib/api';
  import Card from '$lib/components/ui/card.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import SpaceRegistrationFlow from '$lib/components/signing/space-registration-flow.svelte';
  import { passkeysSupportedInRuntime, withPasskeysFlag } from '$lib/passkey-support';
  import { isFromWidgetCounterparty, resolveWidgetOrigin } from '$lib/widget-transport';
  import {
    isValidSpaceName,
    readSpaceRegistrationBearer,
    readSpaceRegistrationRequest,
    spaceRegistrationFailure,
    spaceRegistrationSuccess,
    type SpaceRegistrationOutcome,
    type SpaceRegistrationPhase,
    type SpaceRegistrationRequest,
    type SpaceRegistrationResponse,
  } from '$lib/space-registration';
  import { holdSetupBearer, onSetupBearerDropped } from '$lib/setup-bearer';

  const session = authClient.useSession();
  const relayed = $page.url.searchParams.get('via') === 'embed';
  const passkeysSupported = passkeysSupportedInRuntime($page.url.searchParams);
  const origin = relayed
    ? resolveWidgetOrigin(typeof window === 'undefined' ? null : window.location.origin)
    : resolveWidgetOrigin($page.url.searchParams.get('origin'));
  const counterparty: Window | null = typeof window === 'undefined' ? null : window.opener;
  const standalone = counterparty === null || origin === null;
  const rawStandaloneSpace = $page.url.searchParams.get('space');
  const standaloneSpace = isValidSpaceName(rawStandaloneSpace) ? rawStandaloneSpace : null;

  let request = $state<SpaceRegistrationRequest | null>(null);
  let bearer = $state<string | null>(null);
  const signedIn = $derived(Boolean($session.data) || (bearer !== null && !$session.isPending));
  const activeSpaceName = $derived(request?.spaceName ?? (standalone ? standaloneSpace : null));
  let answered = false;
  let phase = $state<SpaceRegistrationPhase>('checking');
  let key = $state<EthereumKey | null>(null);
  let keyFailure = $state<string | null>(null);

  const loginHref = $derived(
    withPasskeysFlag(
      `/auth/login?redirect=${encodeURIComponent(`${$page.url.pathname}${$page.url.search}`)}`,
      passkeysSupported,
    ),
  );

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

  $effect.pre(() => {
    holdSetupBearer($session.data ? null : bearer);
  });

  function forgetBearer() {
    bearer = null;
    holdSetupBearer(null);
  }

  function onMessage(event: MessageEvent) {
    if (request) return;
    if (!isFromWidgetCounterparty(event, origin, counterparty)) return;
    const read = readSpaceRegistrationRequest(event, origin, counterparty, relayed);
    bearer = read && event.origin === window.location.origin && event.source === window.opener
      ? readSpaceRegistrationBearer(event, origin, counterparty, relayed)
      : null;
    request = read;
  }

  $effect(() => {
    if (!signedIn || key || keyFailure || (!standalone && !request)) return;
    const wanted = request?.keyId ?? null;
    api.spaceRegistration.keys().then(({ keys }) => {
      const live = keys.filter((candidate) => !candidate.archivedAt);
      const chosen = wanted
        ? live.find((candidate) => candidate.id === wanted)
        : live.find((candidate) => candidate.isPrimary) ?? live.find((candidate) => candidate.keyType === 'MANAGED');
      if (!chosen) {
        keyFailure = 'This key is not one of your OpenKey keys. Sign in with the account the app uses.';
        phase = 'retry';
        return;
      }
      key = chosen;
    }, () => {
      if (!signedIn) return;
      keyFailure = 'OpenKey could not read your keys. Reload this window.';
      phase = 'retry';
    });
  });

  function answer(response: SpaceRegistrationResponse) {
    if (answered || standalone || !request) return;
    answered = true;
    counterparty!.postMessage(response, origin!);
  }

  let skipped = $state(false);

  function handleDone(outcome: SpaceRegistrationOutcome) {
    if (request) answer(spaceRegistrationSuccess(request, outcome));
    if (!standalone && (outcome === 'present' || outcome === 'skipped' || outcome === 'published')) {
      window.close();
    }
  }

  function handleSkip() {
    skipped = true;
    handleDone('skipped');
  }

  function handleCancel(reason: { unavailable: boolean; message: string }) {
    if (request) {
      answer(
        reason.unavailable
          ? spaceRegistrationFailure(request, 'SPACE_REGISTRATION_UNAVAILABLE', reason.message)
          : spaceRegistrationSuccess(request, 'skipped'),
      );
    }
    window.close();
  }

  function leaveForTinyCloudOne(message: string) {
    if (request) answer(spaceRegistrationFailure(request, 'SPACE_REGISTRATION_UNAVAILABLE', message));
  }
</script>

<svelte:head>
  <title>Set up your TinyCloud space · OpenKey</title>
</svelte:head>

<div class="sr-page-shell min-h-screen bg-[#fafafa] text-surface-950 flex flex-col items-center justify-center px-4 py-8">
  <div class="w-full max-w-[400px] flex flex-col gap-4">
    <!-- Brand lockup (intentionally non-h1 so zero-heading-flash holds when a space is already present) -->
    <div class="flex items-center justify-center gap-2.5" data-testid="space-register-brand">
      <div class="sr-brand-icon flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-surface-800 to-surface-950 shadow-sm">
        <svg class="h-4 w-4 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2" aria-hidden="true">
          <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 5.25a3 3 0 013 3m3 0a6 6 0 01-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1121.75 8.25z" />
        </svg>
      </div>
      <span class="text-sm font-semibold tracking-tight text-surface-900 dark:text-neutral-100">OpenKey</span>
    </div>

    <Card
      class="sr-card w-full p-5 sm:p-6 shadow-sm"
      data-testid="space-register-card"
      data-phase={phase}
    >
      {#if skipped}
        <p class="py-2 text-center text-sm text-surface-600 dark:text-neutral-300">Setup cancelled.</p>
      {:else if $session.isPending}
        <div class="flex flex-col items-center justify-center gap-3 py-6 text-center">
          <svg class="h-5 w-5 animate-spin text-surface-400 dark:text-neutral-400" fill="none" viewBox="0 0 24 24" aria-hidden="true">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
          </svg>
          <p class="text-sm text-surface-500 dark:text-neutral-400">Checking space status…</p>
        </div>
      {:else if !signedIn}
        <h1 class="text-lg font-semibold tracking-tight text-surface-950 dark:text-neutral-100">Set up your TinyCloud space</h1>
        <p class="mt-2 text-sm leading-relaxed text-surface-600 dark:text-neutral-400">
          Sign in to OpenKey to continue, or cancel to return without changes.
        </p>
        <div class="mt-5 flex flex-col gap-2.5">
          <Button href={loginHref} class="h-11 w-full rounded-xl text-sm sr-btn-primary">
            Sign in
          </Button>
          <Button
            variant="secondary"
            onclick={handleSkip}
            class="h-10 w-full rounded-xl text-sm sr-btn-secondary"
            data-testid="space-register-cancel"
          >
            Cancel
          </Button>
        </div>
      {:else if keyFailure}
        <h1 class="text-lg font-semibold tracking-tight text-surface-950 dark:text-neutral-100">Space setup paused</h1>
        <p class="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700 sr-alert" role="alert">{keyFailure}</p>
        <div class="mt-5 flex flex-col gap-2.5">
          <Button
            variant="secondary"
            onclick={handleSkip}
            class="h-10 w-full rounded-xl text-sm sr-btn-secondary"
            data-testid="space-register-cancel"
          >
            Cancel
          </Button>
        </div>
      {:else if !standalone && !request}
        <div class="flex flex-col items-center justify-center gap-3 py-6 text-center">
          <svg class="h-5 w-5 animate-spin text-surface-400 dark:text-neutral-400" fill="none" viewBox="0 0 24 24" aria-hidden="true">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
          </svg>
          <p class="text-sm text-surface-500 dark:text-neutral-400" data-testid="space-register-waiting">Waiting for the app…</p>
        </div>
      {:else if !activeSpaceName}
        <h1 class="text-lg font-semibold tracking-tight text-surface-950 dark:text-neutral-100">Space name required</h1>
        <p class="mt-2 text-sm leading-relaxed text-surface-600 dark:text-neutral-400">Provide a valid TinyCloud space name to continue.</p>
      {:else if !key}
        <div class="flex flex-col items-center justify-center gap-3 py-6 text-center">
          <svg class="h-5 w-5 animate-spin text-surface-400 dark:text-neutral-400" fill="none" viewBox="0 0 24 24" aria-hidden="true">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
          </svg>
          <p class="text-sm text-surface-500 dark:text-neutral-400" data-testid="space-register-checking">Checking space status…</p>
        </div>
      {:else}
        <SpaceRegistrationFlow
          {key}
          spaceName={activeSpaceName}
          requestOrigin={request?.requester ?? null}
          requesterNote={relayed ? 'the site that asked OpenKey to open this window' : 'the site that opened this window'}
          {passkeysSupported}
          allowPopupFallback={false}
          inline={false}
          {standalone}
          ondone={handleDone}
          oncancel={handleCancel}
          onskip={handleSkip}
          onleaveForTinyCloudOne={leaveForTinyCloudOne}
          onclose={() => window.close()}
          onphasechange={(next) => { phase = next; }}
        />
      {/if}
    </Card>

    <div class="flex items-center justify-center gap-1.5 text-surface-400 dark:text-neutral-500">
      <svg class="h-3.5 w-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
        <path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
      </svg>
      <span class="text-xs">Protected by TEE hardware security</span>
    </div>
  </div>
</div>

<style>
  @media (prefers-color-scheme: dark) {
    .sr-page-shell {
      color-scheme: dark;
      background-color: #0a0a0a;
      color: #f5f5f5;
    }
    .sr-brand-icon {
      background: linear-gradient(135deg, #262626, #171717);
      border: 1px solid #333333;
    }
    :global(.sr-card) {
      background-color: #141414;
      border-color: #262626;
      color: #f5f5f5;
    }
    :global(.sr-alert) {
      background-color: rgba(127, 29, 29, 0.25);
      border-color: rgba(185, 28, 28, 0.45);
      color: #fca5a5;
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
