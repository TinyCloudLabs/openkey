<script lang="ts">
  // The phone side of a confirmation started in an app window that can't use passkeys: opened from the QR code or the
  // copied link (`/approve/x#<id>.<secret>`), it confirms or declines that one request with this device's passkey.
  // The link is kept for this tab while the person signs in, then taken out of the address bar.
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import { startAuthentication } from '@simplewebauthn/browser';
  import { authClient } from '$lib/auth-client';
  import { api } from '$lib/api';
  import { Button, Card } from '$lib/components/ui';
  import { isPasskeyNotSupportedError } from '$lib/approval-passkey';
  import {
    APPROVAL_LINK_PATH,
    approveLinkCopy as copy,
    clearStoredApprovalLink,
    parseApprovalLinkFragment,
    readStoredApprovalLink,
    storeApprovalLink,
    type ApprovalStepUpOpened,
  } from '$lib/approval-step-up';

  type PageState =
    | 'loading' | 'missing' | 'signed-out' | 'ready' | 'confirmed' | 'declined' | 'wrong-account' | 'expired'
    | 'no-passkey' | 'error';

  const session = authClient.useSession();
  const loginHref = `/auth/login?redirect=${encodeURIComponent(APPROVAL_LINK_PATH)}`;

  let link = $state<{ id: string; secret: string } | null>(null);
  let linkRead = $state(false);
  let stateName = $state<PageState>('loading');
  let opened = $state.raw<ApprovalStepUpOpened | null>(null);
  let openedForUser = $state<string | null>(null);
  let maskedEmail = $state<string | null>(null);
  let errorMessage = $state('');
  let confirming = $state(false);
  let declining = $state(false);
  // A refused passkey answer spends the challenge; Confirm waits for a fresh one.
  let refreshing = $state(false);

  onMount(() => {
    const fromUrl = parseApprovalLinkFragment(window.location.hash);
    if (window.location.hash) history.replaceState(history.state, '', APPROVAL_LINK_PATH);
    if (fromUrl) {
      storeApprovalLink(sessionStorage, fromUrl);
      link = fromUrl;
    } else {
      link = readStoredApprovalLink(sessionStorage);
    }
    linkRead = true;
  });

  $effect(() => {
    if (!linkRead || $session.isPending) return;
    if (!link) {
      stateName = 'missing';
      return;
    }
    const userId = $session.data?.user?.id ?? null;
    if (!userId) {
      if (stateName === 'loading') stateName = 'signed-out';
      return;
    }
    if (openedForUser !== userId) void open(link, userId);
  });

  function failed(cause: unknown) {
    const { code, status, maskedEmail: masked } = (cause ?? {}) as { code?: unknown; status?: unknown; maskedEmail?: unknown };
    if (status === 403 && code === 'step_up_wrong_account') {
      maskedEmail = typeof masked === 'string' ? masked : null;
      stateName = 'wrong-account';
      return;
    }
    if (status === 410 || status === 404) {
      clearStoredApprovalLink(sessionStorage);
      stateName = 'expired';
      return;
    }
    if (status === 409 || code === 'step_up_no_passkey') {
      stateName = 'no-passkey';
      return;
    }
    if (status === 401) {
      stateName = 'signed-out';
      return;
    }
    errorMessage = cause instanceof Error && cause.message && code ? cause.message : copy.failed;
    stateName = 'error';
  }

  async function open(current: { id: string; secret: string }, userId: string) {
    openedForUser = userId;
    stateName = 'loading';
    errorMessage = '';
    try {
      opened = await api.approvalStepUp.open(current.id, current.secret);
      stateName = 'ready';
    } catch (cause) {
      failed(cause);
    }
  }

  async function confirm() {
    if (!link || !opened || confirming || declining || refreshing) return;
    confirming = true;
    errorMessage = '';
    try {
      let response;
      try {
        response = await startAuthentication({ optionsJSON: opened.options });
      } catch (cause) {
        // Closed or failed in the browser: nothing was sent, so the same request can be tried again.
        errorMessage = isPasskeyNotSupportedError(cause)
          ? copy.passkeyUnavailable
          : copy.passkeyCancelled;
        return;
      }
      await api.approvalStepUp.confirm(link.id, link.secret, response);
      clearStoredApprovalLink(sessionStorage);
      stateName = 'confirmed';
    } catch (cause) {
      const code = (cause as { code?: unknown })?.code;
      if (code === 'passkey_approval_invalid' || code === 'passkey_not_step_up_capable') {
        errorMessage = (cause as Error).message;
        confirming = false;
        await reopen(link);
        return;
      }
      failed(cause);
    } finally {
      confirming = false;
    }
  }

  // The server spent the challenge on the refused answer: fetch a fresh one and keep the message on screen.
  async function reopen(current: { id: string; secret: string }) {
    refreshing = true;
    try {
      opened = await api.approvalStepUp.open(current.id, current.secret);
    } catch (cause) {
      failed(cause);
    } finally {
      refreshing = false;
    }
  }

  async function decline() {
    if (!link || confirming || declining || refreshing) return;
    declining = true;
    errorMessage = '';
    try {
      await api.approvalStepUp.decline(link.id, link.secret);
      clearStoredApprovalLink(sessionStorage);
      stateName = 'declined';
    } catch (cause) {
      failed(cause);
    } finally {
      declining = false;
    }
  }

  async function switchAccount() {
    try {
      await authClient.signOut();
    } finally {
      await goto(loginHref);
    }
  }
</script>

<svelte:head>
  <title>{copy.title(opened?.managedSigning ?? false)} · OpenKey</title>
  <meta name="referrer" content="no-referrer" />
</svelte:head>

<div class="mx-auto flex min-h-screen max-w-md flex-col justify-center px-4 py-12">
  <Card>
    <h1 class="text-2xl font-semibold text-surface-950">{copy.title(opened?.managedSigning ?? false)}</h1>

    {#if stateName === 'loading'}
      <p class="mt-4 text-sm text-surface-600" role="status">{copy.loading}</p>
    {:else if stateName === 'missing'}
      <p class="mt-4 text-sm text-surface-600">{copy.missing}</p>
    {:else if stateName === 'signed-out'}
      <p class="mt-4 text-sm text-surface-600">{copy.signIn}</p>
      <div class="mt-6 flex flex-wrap gap-3">
        <Button href={loginHref}>{copy.signInButton}</Button>
      </div>
    {:else if stateName === 'ready' && opened}
      <p class="mt-4 text-base text-surface-900" data-testid="approve-link-summary">{opened.summary}</p>
      {#if opened.callerLabel}
        <p class="mt-2 text-sm font-medium text-surface-700">{opened.callerLabel}</p>
      {/if}
      <p class="mt-2 text-sm text-surface-600">{copy.requestedElsewhere}</p>
      {#if opened.trustRequested}
        <p class="mt-4 rounded-xl border border-surface-200 bg-surface-50 px-4 py-3 text-sm text-surface-700">
          {copy.trustNotice(opened.callerLabel)}
        </p>
      {/if}
      {#if errorMessage}
        <p class="mt-4 text-sm text-red-700" role="alert">{errorMessage}</p>
      {/if}
      <div class="mt-6 flex flex-col gap-3">
        <Button onclick={() => void confirm()} disabled={confirming || declining || refreshing}>
          {confirming ? copy.confirming : copy.confirm}
        </Button>
        <Button variant="secondary" onclick={() => void decline()} disabled={confirming || declining || refreshing}>{copy.decline}</Button>
      </div>
    {:else if stateName === 'confirmed'}
      <p class="mt-4 text-sm text-surface-800" role="status">{copy.confirmed}</p>
    {:else if stateName === 'declined'}
      <p class="mt-4 text-sm text-surface-800" role="status">{copy.declined}</p>
    {:else if stateName === 'wrong-account'}
      <p class="mt-4 text-sm text-surface-800" role="alert">{copy.wrongAccount(maskedEmail)}</p>
      <div class="mt-6 flex flex-wrap gap-3">
        <Button onclick={() => void switchAccount()}>{copy.switchAccount}</Button>
      </div>
    {:else if stateName === 'expired'}
      <p class="mt-4 text-sm text-surface-800" role="alert">{copy.expired}</p>
    {:else if stateName === 'no-passkey'}
      <p class="mt-4 text-sm text-surface-800" role="alert">{copy.noPasskey}</p>
    {:else}
      <p class="mt-4 text-sm text-red-700" role="alert">{errorMessage || copy.failed}</p>
    {/if}
  </Card>
</div>
