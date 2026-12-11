<script lang="ts">
  // TC-1441: add or remove the authenticator app (TOTP). Both need a fresh step-up on this session: the passkey
  // when the account has one that counts for step-up, else an email code (removing then also asks for the
  // app's current code).
  import { onDestroy, onMount } from 'svelte';
  import { renderSVG } from 'uqr';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Input from '$lib/components/ui/input.svelte';
  import { copyText } from '$lib/clipboard';
  import { exportErrorCode, totpApi, type TotpEnrolment, type TotpStatus } from '$lib/key-export';
  import { verifyPasskeyStepUpCode, verifyWithExistingPasskey } from '$lib/passkey-step-up';
  import {
    formatTotpDate,
    formatTotpDateTime,
    groupSecret,
    normaliseTotpCode,
    sendTotpStepUpCode,
    totpErrorCopy,
    totpMatureAt,
  } from '$lib/totp-card';

  interface Props {
    /** Passkeys on the account that count for step-up; null while unknown (the email route then says). */
    stepUpPasskeys?: number | null;
  }

  let { stepUpPasskeys = null }: Props = $props();

  type Phase = 'idle' | 'confirm-remove' | 'passkey' | 'email-code' | 'setup';

  let status = $state<TotpStatus | null>(null);
  let loadingStatus = $state(true);
  let statusError = $state('');
  let phase = $state<Phase>('idle');
  let action = $state<'setup' | 'remove'>('setup');
  // True when the email route answered that this account confirms with its passkey.
  let passkeyOnly = $state(false);
  let busy = $state(false);
  let error = $state('');
  let notice = $state('');
  let enrolment = $state<TotpEnrolment | null>(null);
  let setupCode = $state('');
  let emailCode = $state('');
  let removeCode = $state('');
  let copied = $state(false);
  let now = $state(Date.now());

  const purpose = $derived(action === 'setup' ? 'totp_register' as const : 'totp_remove' as const);
  const usesPasskey = $derived((stepUpPasskeys ?? 0) > 0);
  const qrSvg = $derived(enrolment ? renderSVG(enrolment.otpauthUri, { border: 2 }) : '');
  const matureAt = $derived(totpMatureAt(status?.verifiedAt ?? null));
  const mature = $derived(matureAt !== null && matureAt.getTime() <= now);

  onMount(() => { void loadStatus(); });

  onDestroy(clearCodes);

  // Flips "Can confirm key exports from …" to ready when the 24 hours pass while the page is open.
  $effect(() => {
    if (!matureAt) return;
    const wait = matureAt.getTime() - Date.now();
    if (wait <= 0) return;
    const timer = setTimeout(() => { now = Date.now(); }, Math.min(wait + 1000, 2 ** 31 - 1));
    return () => clearTimeout(timer);
  });

  async function loadStatus() {
    loadingStatus = true;
    statusError = '';
    try {
      status = await totpApi.status();
      now = Date.now();
    } catch (e) {
      statusError = totpErrorCopy(e, "Couldn't load your authenticator app. Try again.");
    } finally {
      loadingStatus = false;
    }
  }

  function clearCodes() {
    enrolment = null;
    setupCode = '';
    emailCode = '';
    removeCode = '';
    copied = false;
  }

  function backToIdle() {
    clearCodes();
    phase = 'idle';
    passkeyOnly = false;
  }

  async function run(task: () => Promise<void>) {
    busy = true;
    error = '';
    try {
      await task();
    } catch (e) {
      error = totpErrorCopy(e);
    } finally {
      busy = false;
    }
  }

  function startSetup() {
    notice = '';
    action = 'setup';
    void stepUp();
  }

  function startRemove() {
    notice = '';
    error = '';
    action = 'remove';
    phase = 'confirm-remove';
  }

  function cancel() {
    error = '';
    const wasSetup = phase === 'setup';
    backToIdle();
    // A cancelled setup stays pending on the server: show the restart offer.
    if (wasSetup) void loadStatus();
  }

  async function stepUp() {
    // The passkey prompt opens straight from the tap.
    if (usesPasskey) return confirmWithPasskey();
    await sendEmailCode();
  }

  async function sendEmailCode() {
    await run(async () => {
      const sent = await sendTotpStepUpCode(purpose);
      emailCode = '';
      if (sent === 'passkey') {
        passkeyOnly = true;
        phase = 'passkey';
        return;
      }
      phase = 'email-code';
    });
  }

  async function confirmWithPasskey() {
    phase = 'passkey';
    await run(async () => {
      await verifyWithExistingPasskey();
      await afterStepUp();
    });
  }

  async function submitEmailCode(event: SubmitEvent) {
    event.preventDefault();
    const code = normaliseTotpCode(emailCode);
    if (code.length !== 6 || busy) return;
    await run(async () => {
      await verifyPasskeyStepUpCode(purpose, code);
      await afterStepUp();
    });
  }

  /** The step-up has passed: begin or remove. A refusal here needs a new step-up, so the flow starts over. */
  async function afterStepUp() {
    try {
      if (action === 'setup') {
        enrolment = await totpApi.begin();
        emailCode = '';
        setupCode = '';
        phase = 'setup';
        return;
      }
      const code = normaliseTotpCode(removeCode);
      const result = await totpApi.remove(code || undefined);
      backToIdle();
      notice = result.removed ? 'Authenticator app removed.' : 'There was no authenticator app to remove.';
      await loadStatus();
    } catch (e) {
      const keepConfirm = action === 'remove' && exportErrorCode(e) !== 'totp_locked';
      backToIdle();
      if (keepConfirm) phase = 'confirm-remove';
      if (exportErrorCode(e) === 'totp_already_enrolled') void loadStatus();
      throw e;
    }
  }

  async function submitSetupCode(event: SubmitEvent) {
    event.preventDefault();
    const code = normaliseTotpCode(setupCode);
    if (code.length !== 6 || busy) return;
    await run(async () => {
      try {
        await totpApi.confirm(code);
      } catch (e) {
        setupCode = '';
        throw e;
      }
      backToIdle();
      notice = 'Authenticator app added.';
      await loadStatus();
    });
  }

  async function copySecret() {
    if (!enrolment) return;
    copied = await copyText(enrolment.secret);
    if (copied) setTimeout(() => { copied = false; }, 2000);
  }
</script>

<Card id="authenticator-app" class="mt-6">
  <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
    <div class="max-w-xl">
      <h2 class="text-xl font-semibold text-surface-900">Authenticator app</h2>
      <p class="mt-1 text-sm text-surface-500">
        An authenticator app gives you a second way to confirm sensitive actions, such as exporting a key.
      </p>
    </div>
    {#if phase === 'idle' && status && !status.enrolled}
      <Button class="shrink-0" onclick={startSetup} disabled={busy}>
        {busy ? 'Starting…' : status.pending ? 'Restart setup' : 'Set up authenticator app'}
      </Button>
    {/if}
  </div>

  {#if !status}
    {#if loadingStatus}
      <p class="mt-4 text-sm text-surface-400">Loading...</p>
    {:else if statusError}
      <p class="mt-4 text-sm text-red-600" role="alert">
        {statusError}
        <button type="button" class="ml-2 underline" onclick={loadStatus}>Try again</button>
      </p>
    {/if}
  {:else if phase === 'idle'}
    {#if status.enrolled}
      <div class="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-surface-200 bg-surface-50 p-4">
        <div>
          <div class="font-semibold text-surface-900">Authenticator app</div>
          {#if status.verifiedAt}
            <div class="text-sm text-surface-500">Added {formatTotpDate(status.verifiedAt)}</div>
          {/if}
          {#if matureAt && !mature}
            <div class="mt-1 text-sm text-amber-700">Can confirm key exports from {formatTotpDateTime(matureAt)}</div>
          {:else}
            <div class="mt-1 text-sm text-surface-600">Ready to confirm key exports</div>
          {/if}
        </div>
        <button
          type="button"
          onclick={startRemove}
          class="rounded-lg border border-red-200 px-3 py-1.5 text-sm text-red-500 transition-colors hover:border-red-300 hover:bg-red-50"
        >
          Remove
        </button>
      </div>
    {:else if status.pending}
      <p class="mt-4 text-sm text-surface-600">
        Setup was started but not finished. Restart setup to get a new QR code.
      </p>
    {/if}
  {:else if phase === 'confirm-remove'}
    <div class="mt-4 rounded-xl border border-surface-200 bg-surface-50 p-4">
      <p class="text-sm font-medium text-surface-900">Remove the authenticator app from your account?</p>
      <p class="mt-1 text-sm text-surface-500">
        {usesPasskey
          ? 'You will confirm with your passkey.'
          : 'We will email you a code to confirm, and ask for the current code from your authenticator app.'}
      </p>
      <div class="mt-4 flex flex-wrap gap-2">
        <Button size="sm" onclick={stepUp} disabled={busy}>{busy ? 'Working…' : 'Remove'}</Button>
        <Button size="sm" variant="secondary" onclick={cancel} disabled={busy}>Cancel</Button>
      </div>
    </div>
  {:else if phase === 'passkey'}
    <div class="mt-4 rounded-xl border border-surface-200 bg-surface-50 p-4">
      <p class="text-sm text-surface-700">
        Confirm it's you with your passkey to {action === 'setup' ? 'set up' : 'remove'} the authenticator app.
      </p>
      <div class="mt-4 flex flex-wrap gap-2">
        <Button size="sm" onclick={confirmWithPasskey} disabled={busy}>
          {busy ? 'Waiting for passkey…' : 'Confirm with passkey'}
        </Button>
        {#if !passkeyOnly && error && !busy}
          <Button size="sm" variant="secondary" onclick={sendEmailCode}>Email me a code instead</Button>
        {/if}
        <Button size="sm" variant="ghost" onclick={cancel} disabled={busy}>Cancel</Button>
      </div>
    </div>
  {:else if phase === 'email-code'}
    <form class="mt-4 flex flex-col gap-3 rounded-xl border border-surface-200 bg-surface-50 p-4" onsubmit={submitEmailCode}>
      <p class="text-sm text-surface-700">
        We emailed you a code to confirm it's you{action === 'remove' ? ', then enter the code your authenticator app shows now' : ''}.
      </p>
      <label class="text-sm font-medium text-surface-700" for="totp-email-code">Code from your email</label>
      <Input
        id="totp-email-code"
        bind:value={emailCode}
        inputmode="numeric"
        autocomplete="one-time-code"
        maxlength={6}
        disabled={busy}
        class="max-w-40"
      />
      {#if action === 'remove'}
        <label class="text-sm font-medium text-surface-700" for="totp-remove-code">Code from your authenticator app</label>
        <Input
          id="totp-remove-code"
          bind:value={removeCode}
          inputmode="numeric"
          autocomplete="one-time-code"
          maxlength={6}
          disabled={busy}
          class="max-w-40"
        />
      {/if}
      <div class="flex flex-wrap gap-2">
        <Button
          type="submit"
          size="sm"
          disabled={busy || normaliseTotpCode(emailCode).length !== 6
            || (action === 'remove' && normaliseTotpCode(removeCode).length !== 6)}
        >
          {busy ? 'Checking…' : action === 'remove' ? 'Remove' : 'Continue'}
        </Button>
        <Button type="button" size="sm" variant="secondary" onclick={sendEmailCode} disabled={busy}>Send a new code</Button>
        <Button type="button" size="sm" variant="ghost" onclick={cancel} disabled={busy}>Cancel</Button>
      </div>
    </form>
  {:else if phase === 'setup' && enrolment}
    <div class="mt-4 flex flex-col gap-5 rounded-xl border border-surface-200 bg-surface-50 p-4 sm:flex-row">
      <div
        class="h-44 w-44 shrink-0 overflow-hidden rounded-xl border border-surface-200 bg-white [&>svg]:h-full [&>svg]:w-full"
        role="img"
        aria-label="QR code for your authenticator app"
      >
        {@html qrSvg}
      </div>
      <div class="flex min-w-0 flex-1 flex-col gap-4">
        <div>
          <div class="text-sm font-medium text-surface-700">Setup key</div>
          <div class="mt-1 flex flex-wrap items-center gap-2">
            <code class="break-all font-mono text-sm text-surface-900">{groupSecret(enrolment.secret)}</code>
            <Button type="button" size="sm" variant="secondary" onclick={copySecret}>{copied ? 'Copied' : 'Copy'}</Button>
          </div>
        </div>
        <form class="flex flex-col gap-2" onsubmit={submitSetupCode}>
          <label class="text-sm font-medium text-surface-700" for="totp-setup-code">6-digit code</label>
          <p class="text-sm text-surface-500">
            Scan the code or enter the key in your authenticator app, then type the 6-digit code it shows.
            <a class="font-medium text-surface-900 underline underline-offset-4" href={enrolment.otpauthUri}>Open in authenticator app</a>
          </p>
          <div class="flex flex-wrap items-center gap-2">
            <Input
              id="totp-setup-code"
              bind:value={setupCode}
              inputmode="numeric"
              autocomplete="one-time-code"
              maxlength={6}
              disabled={busy}
              class="max-w-40"
            />
            <Button type="submit" size="sm" disabled={busy || normaliseTotpCode(setupCode).length !== 6}>
              {busy ? 'Verifying…' : 'Verify'}
            </Button>
            <Button type="button" size="sm" variant="ghost" onclick={cancel} disabled={busy}>Cancel</Button>
          </div>
        </form>
      </div>
    </div>
  {/if}

  {#if error}
    <p class="mt-3 text-sm text-red-600" role="alert">{error}</p>
  {/if}
  {#if notice}
    <p class="mt-3 text-sm text-surface-600" role="status">{notice}</p>
  {/if}
</Card>
