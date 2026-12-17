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
  <title>Register your TinyCloud space · OpenKey</title>
</svelte:head>

<div class="sr-page-shell min-h-screen bg-[#fafafa] text-surface-950 flex flex-col items-center justify-center px-4 py-8">
  <Card
    class="sr-card w-full max-w-[440px] p-5 sm:p-6"
    data-testid="space-register-card"
    data-phase={phase}
  >
    {#if skipped}
      <p class="text-sm text-surface-700 dark:text-neutral-300">Registration cancelled.</p>
    {:else if $session.isPending}
      <p class="text-sm text-surface-500 dark:text-neutral-400">Checking space status…</p>
    {:else if !signedIn}
      <h1 class="text-lg font-semibold text-surface-950 dark:text-neutral-100">Register your TinyCloud space</h1>
      <p class="mt-3 text-sm text-surface-600 dark:text-neutral-400">
        Sign in to OpenKey to continue, or cancel to return without changes.
      </p>
      <div class="mt-5 flex flex-col gap-2.5">
        <Button href={loginHref} class="w-full rounded-xl sr-btn-primary">
          Sign in
        </Button>
        <Button
          variant="secondary"
          onclick={handleSkip}
          class="w-full rounded-xl sr-btn-secondary"
          data-testid="space-register-cancel"
        >
          Cancel
        </Button>
      </div>
    {:else if keyFailure}
      <h1 class="text-lg font-semibold text-surface-950 dark:text-neutral-100">Space registration paused</h1>
      <p class="mt-3 text-sm text-surface-700 dark:text-neutral-300" role="alert">{keyFailure}</p>
      <div class="mt-5 flex flex-col gap-2.5">
        <Button
          variant="secondary"
          onclick={handleSkip}
          class="w-full rounded-xl sr-btn-secondary"
          data-testid="space-register-cancel"
        >
          Cancel
        </Button>
      </div>
    {:else if !standalone && !request}
      <p class="text-sm text-surface-500 dark:text-neutral-400" data-testid="space-register-waiting">Waiting for the app…</p>
    {:else if !activeSpaceName}
      <h1 class="text-lg font-semibold text-surface-950 dark:text-neutral-100">Space name required</h1>
      <p class="mt-3 text-sm text-surface-600 dark:text-neutral-400">Provide a valid TinyCloud space name to continue.</p>
    {:else if !key}
      <p class="text-sm text-surface-500 dark:text-neutral-400" data-testid="space-register-checking">Checking space status…</p>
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
</div>

<style>
  @media (prefers-color-scheme: dark) {
    .sr-page-shell {
      color-scheme: dark;
      background-color: #0a0a0a;
      color: #f5f5f5;
    }
    :global(.sr-card) {
      background-color: #171717;
      border-color: #262626;
      color: #f5f5f5;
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
    :global(.sr-btn-secondary) {
      background-color: #171717;
      border-color: #404040;
      color: #fafafa;
    }
    :global(.sr-btn-secondary:hover) {
      background-color: #262626;
      border-color: #525252;
    }
  }
</style>
