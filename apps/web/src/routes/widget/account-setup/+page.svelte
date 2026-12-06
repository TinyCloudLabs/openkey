<script lang="ts">
  // OpenKey's own account setup page. Unframeable (frame-policy.ts): it runs in its own window, opened by the app, by
  // an OpenKey hand-off (`?via=embed`) or on its own. Once it knows the key, the page asks the API for the record on
  // TinyCloud hosting by itself, with no tap: an account that is set up answers `present` and the window closes with
  // nothing shown; an account with Auto-Sign on is set up by OpenKey's default and answers `published` (TC-4593).
  // Nothing here blocks the app: Skip, signed in or not, answers `skipped` at once. Any other account sees one screen, whose one button confirms that record with a passkey (or starts
  // the email code when the account has no passkey that counts); the API then sets up the account and publishes the
  // record. Under "More options" the owner may type a node of their own instead (TC-4436), which keeps its own
  // confirm screen. The address comes only from this page's field, never from the app. The app gets only the outcome.
  import { page } from '$app/stores';
  import { authClient } from '$lib/auth-client';
  import { api, type EthereumKey } from '$lib/api';
  import Card from '$lib/components/ui/card.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import AccountSetupFlow from '$lib/components/signing/account-setup-flow.svelte';
  import { passkeysSupportedInRuntime, withPasskeysFlag } from '$lib/passkey-support';
  import { isFromWidgetCounterparty, resolveWidgetOrigin } from '$lib/widget-transport';
  import {
    accountSetupFailure,
    accountSetupSuccess,
    readAccountSetupBearer,
    readAccountSetupRequest,
    type AccountSetupOutcome,
    type AccountSetupPhase,
    type AccountSetupRequest,
    type AccountSetupResponse,
  } from '$lib/account-setup';
  import { holdSetupBearer, onSetupBearerDropped } from '$lib/setup-bearer';

  const session = authClient.useSession();
  const relayed = $page.url.searchParams.get('via') === 'embed';
  const passkeysSupported = passkeysSupportedInRuntime($page.url.searchParams);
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
  let phase = $state<AccountSetupPhase>('waiting');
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

  // The calls (`api.accountSetup`) read the held token: it is the signed-in session only without a cookie session.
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
    const read = readAccountSetupRequest(event, origin, counterparty, relayed);
    // The token counts only from the window that opened this one, at this page's own origin.
    bearer = read && event.origin === window.location.origin && event.source === window.opener
      ? readAccountSetupBearer(event, origin, counterparty, relayed)
      : null;
    request = read;
  }

  // The key to set up: the one the app named, else the account's primary key.
  $effect(() => {
    if (!signedIn || key || keyFailure || (!standalone && !request)) return;
    const wanted = request?.keyId ?? null;
    api.accountSetup.keys().then(({ keys }) => {
      const live = keys.filter((candidate) => !candidate.archivedAt);
      const chosen = wanted
        ? live.find((candidate) => candidate.id === wanted)
        : live.find((candidate) => candidate.isPrimary) ?? live.find((candidate) => candidate.keyType === 'MANAGED');
      if (!chosen) {
        keyFailure = 'This key is not one of your OpenKey keys. Sign in with the account the app uses.';
        phase = 'failed';
        return;
      }
      key = chosen;
    }, () => {
      if (!signedIn) return;
      keyFailure = 'OpenKey could not read your keys. Reload this window.';
      phase = 'failed';
    });
  });

  function answer(response: AccountSetupResponse) {
    if (answered || standalone || !request) return;
    answered = true;
    counterparty!.postMessage(response, origin!);
  }

  let skipped = $state(false);

  function handleDone(outcome: AccountSetupOutcome) {
    if (request) answer(accountSetupSuccess(request, outcome));
    if ((outcome === 'present' || outcome === 'skipped') && !standalone) window.close();
  }

  /** Skip: the app goes on without setup, signed in or not. Never a sign-in the owner has to get through. */
  function handleSkip() {
    skipped = true;
    handleDone('skipped');
  }

  function handleCancel(reason: { unavailable: boolean; message: string }) {
    if (request) {
      answer(reason.unavailable
        ? accountSetupFailure(request, 'ACCOUNT_SETUP_UNAVAILABLE', reason.message)
        : accountSetupFailure(request, 'USER_CANCELLED', 'The owner closed account setup.'));
    }
    window.close();
  }

  function cancelWindow() {
    handleCancel({ unavailable: false, message: 'The owner closed account setup.' });
  }

  function leaveForTinyCloudOne(message: string) {
    if (request) answer(accountSetupFailure(request, 'ACCOUNT_SETUP_UNAVAILABLE', message));
  }
</script>

<svelte:head>
  <title>Register where your TinyCloud lives · OpenKey</title>
</svelte:head>

<div class="min-h-screen bg-[#fafafa] flex flex-col items-center justify-center px-4 py-8">
  <Card class="w-full max-w-[440px]" data-testid="account-setup-card" data-phase={phase}>
    {#if skipped}
      <h1 class="text-lg font-semibold text-surface-900">Skipped</h1>
      <p class="mt-3 text-sm text-surface-700">You can return to the app.</p>
    {:else if $session.isPending}
      <p class="text-sm text-surface-500">Loading…</p>
    {:else if !signedIn}
      <h1 class="text-lg font-semibold text-surface-900">Register where your TinyCloud lives</h1>
      <p class="mt-3 text-sm text-surface-600">Sign in to OpenKey to continue, or skip this for now.</p>
      <div class="mt-5 flex flex-col gap-3">
        <Button href={loginHref} class="w-full rounded-xl">Sign in</Button>
        <Button variant="secondary" onclick={handleSkip} class="w-full rounded-xl" data-testid="account-setup-skip">Skip</Button>
        <Button variant="ghost" onclick={cancelWindow} class="w-full rounded-xl">Cancel</Button>
      </div>
    {:else if keyFailure}
      <h1 class="text-lg font-semibold text-surface-900">Setup didn't finish</h1>
      <p class="mt-3 text-sm text-surface-700" role="alert">{keyFailure}</p>
      <div class="mt-5 flex flex-col gap-3">
        <Button variant="secondary" onclick={handleSkip} class="w-full rounded-xl" data-testid="account-setup-skip">Skip</Button>
      </div>
    {:else if !key}
      <p class="text-sm text-surface-500">{!standalone && !request ? 'Waiting for the app…' : 'Loading…'}</p>
    {:else}
      <AccountSetupFlow
        {key}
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
