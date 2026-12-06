<script lang="ts">
  // TC-1441: cancel a key export (or freeze the account) from the link in an export alert email. Works signed out
  // and before the current Terms are accepted. Loading the page never cancels anything; only the buttons do.
  import { onMount } from 'svelte';
  import { cancelTokenFromHash, cancelWithToken, inspectCancelToken, type CancelAction, type CancelTokenStatus } from '$lib/key-export-cancel';

  const API_URL = import.meta.env.VITE_API_URL || '';

  let token = $state<string | null>(null);
  let status = $state<CancelTokenStatus | null>(null);
  let busy = $state(false);
  let confirmFreeze = $state(false);
  let result = $state<'cancelled' | 'locked' | 'invalid' | 'busy' | 'failed' | null>(null);

  onMount(async () => {
    token = cancelTokenFromHash(window.location.hash);
    // Take the token out of the address bar and history straight away.
    history.replaceState(null, '', window.location.pathname);
    status = token ? await inspectCancelToken(token, API_URL) : { valid: false };
  });

  async function act(action: CancelAction) {
    if (!token || busy) return;
    busy = true;
    const outcome = await cancelWithToken(token, action, API_URL);
    busy = false;
    token = null;
    result = outcome.ok ? (outcome.locked ? 'locked' : 'cancelled') : outcome.reason;
  }
</script>

<svelte:head>
  <title>Cancel key export · OpenKey</title>
  <meta name="referrer" content="no-referrer" />
</svelte:head>

<main class="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-6 p-6">
  <h1 class="text-2xl font-semibold">Cancel a key export</h1>

  {#if result === 'cancelled'}
    <p>The export was cancelled. Your key never left OpenKey.</p>
    <p>If you didn't start it, sign in and review your passkeys and sessions.</p>
  {:else if result === 'locked'}
    <p>The export was cancelled and your account is frozen: every session and app access has been ended.</p>
    <p>Contact OpenKey support to unlock your account.</p>
  {:else if result === 'invalid'}
    <p>This link has already been used or has expired. If an export is still pending, sign in to cancel it.</p>
  {:else if result === 'busy'}
    <p>Too many attempts from this network. Wait a minute and try again, or sign in to cancel.</p>
  {:else if result === 'failed'}
    <p>Something went wrong. Try again, or sign in to cancel.</p>
  {:else if status === null}
    <p>Checking the link…</p>
  {:else if !status.valid || !status.active}
    <p>This link has already been used or has expired. If an export is still pending, sign in to cancel it.</p>
  {:else}
    <p>
      An export of the private key <span class="font-mono">{status.maskedAddress}</span> is pending.
      It can be claimed from {new Date(status.unlockAt).toUTCString()}.
    </p>
    <p>If you didn't ask for this, cancel it now.</p>
    <div class="flex flex-col gap-3">
      <button class="rounded-md bg-red-600 px-4 py-2 font-medium text-white disabled:opacity-50" disabled={busy} onclick={() => act('cancel')}>
        Cancel key export
      </button>
      {#if !confirmFreeze}
        <button class="rounded-md border px-4 py-2 font-medium" disabled={busy} onclick={() => (confirmFreeze = true)}>
          Cancel export &amp; freeze account
        </button>
      {:else}
        <p class="text-sm">
          Freezing cancels the export, signs out every device and ends every app's access. The account stays locked
          until OpenKey support unlocks it.
        </p>
        <button class="rounded-md bg-red-800 px-4 py-2 font-medium text-white disabled:opacity-50" disabled={busy} onclick={() => act('cancel_and_lock_account')}>
          Freeze my account
        </button>
      {/if}
    </div>
  {/if}
</main>
