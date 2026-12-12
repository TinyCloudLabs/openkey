<script lang="ts">
  // TC-1441: exporting a key's private key, in five steps.
  //   0. Eligibility: an active key OpenKey holds, and two ways to confirm that are at least 24 hours old.
  //   1. What an export is (one secp256k1 private key, not a recovery phrase), confirmed by typing EXPORT <last 6>.
  //   2. Passkey and an email or authenticator code (or, with no passkey, both codes): the 24-hour wait starts.
  //   3. The wait: a countdown, Cancel, and Freeze account.
  //   4. Claim: a fresh confirmation, with the passkey bound to this browser's one-time key; the key is decrypted here.
  //   5. Save: an encrypted keystore file by default; the raw key only on request, hidden again after 30 seconds.
  // The page is never framed (frame-policy.ts). The decrypted key lives only in this page's memory and is wiped when
  // the page is left or hidden away.
  import { goto } from '$app/navigation';
  import { page } from '$app/stores';
  import { onDestroy, onMount } from 'svelte';
  import { authClient } from '$lib/auth-client';
  import { api, type EthereumKey } from '$lib/api';
  import { confirmWithPasskey, type ApprovalPasskeyOffer } from '$lib/approval-passkey';
  import { copyText } from '$lib/clipboard';
  import {
    blockerCopy,
    confirmationMatches,
    exportConfirmationPhrase,
    formatCountdown,
    keyExportApi,
    KeyExportError,
    msUntil,
    needsPasskey,
    notifyKeyExportChanged,
    type ActiveExport,
    type ExportProof,
    type KeyExportStatus,
  } from '$lib/key-export';
  import {
    buildKeystoreInWorker,
    chooseScryptN,
    createEphemeralRecipient,
    keystoreFileName,
    MIN_PASSPHRASE_LENGTH,
    openExportEnvelope,
    passphraseBytes,
    toHex,
    wipe,
    type EphemeralRecipient,
  } from '$lib/key-export-crypto';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Input from '$lib/components/ui/input.svelte';

  const session = authClient.useSession();
  const keyId = $derived($page.params.id ?? '');

  let key = $state<EthereumKey | null>(null);
  let status = $state<KeyExportStatus | null>(null);
  let readAt = $state(0);
  let loading = $state(true);
  let loadError = $state('');
  let error = $state('');
  let now = $state(Date.now());

  // Steps 1 and 2.
  let acknowledged = $state(false);
  let typedConfirmation = $state('');
  let requestStep = $state(false);
  let secondFactor = $state<'email' | 'totp'>('email');
  let emailCode = $state('');
  let totpCode = $state('');
  let codeSent = $state(false);
  let sendingCode = $state(false);
  let passkeyOffer = $state<ApprovalPasskeyOffer | null>(null);
  let submitting = $state(false);

  // Steps 3 and 4.
  let cancelling = $state<'cancel' | 'freeze' | null>(null);
  let confirmingFreeze = $state(false);
  let frozen = $state(false);
  let recipient = $state<EphemeralRecipient | null>(null);

  // Step 5. The private key bytes are never put in reactive state; only whether they are held.
  let secretKey: Uint8Array | null = null;
  let haveKey = $state(false);
  let verifiedAddress = $state('');
  let passphrase = $state('');
  let passphraseConfirm = $state('');
  let building = $state(false);
  let buildProgress = $state(0);
  let downloaded = $state(false);
  let revealed = $state<string | null>(null);
  let revealLeft = $state(0);
  let revealTimer: ReturnType<typeof setInterval> | undefined;
  const REVEAL_MS = 30_000;

  const userId = $derived($session.data?.user?.id ?? null);

  $effect(() => {
    if ($session.isPending) return;
    if (!$session.data?.user) {
      goto('/auth/login');
      return;
    }
    if (loading && !key && !loadError) void load();
  });

  async function load() {
    loading = true;
    loadError = '';
    try {
      const startedAt = Date.now();
      const [keyResult, statusResult] = await Promise.all([api.getKey(keyId), keyExportApi.status(keyId)]);
      key = keyResult.key;
      status = statusResult;
      readAt = startedAt;
    } catch (e) {
      loadError = e instanceof Error ? e.message : "Couldn't load this key.";
    } finally {
      loading = false;
    }
  }

  async function reloadStatus() {
    try {
      const startedAt = Date.now();
      status = await keyExportApi.status(keyId);
      readAt = startedAt;
    } catch {
      // Keep the current view; the next tick reads again.
    }
  }

  const active = $derived<ActiveExport | null>(status?.activeExport ?? null);
  const remaining = $derived(active ? msUntil(active.unlockAt, active.serverNow, readAt, now) : 0);
  const claimLeft = $derived(active ? msUntil(active.claimExpiresAt, active.serverNow, readAt, now) : 0);
  const eligibility = $derived(status?.eligibility ?? null);
  // A claim confirms with the kind of factors its request used; a new request with what the account has now.
  const passkeyRequired = $derived(
    status?.activeExport && status.claimRequiresPasskey !== null ? status.claimRequiresPasskey : needsPasskey(eligibility),
  );
  const exportable = $derived(!!key && !key.archivedAt && key.keyType === 'MANAGED' && status?.exportable === true);
  const phrase = $derived(key ? exportConfirmationPhrase(key.address) : '');

  type Step = 'loading' | 'error' | 'unavailable' | 'other' | 'eligibility' | 'warning' | 'verify' | 'waiting' | 'claim' | 'save' | 'frozen';
  const step = $derived<Step>(
    frozen ? 'frozen'
      : haveKey ? 'save'
        : loading ? 'loading'
          : loadError || !key || !status ? 'error'
            : !exportable ? 'unavailable'
              : active ? (active.status === 'READY_TO_CLAIM' || remaining === 0 ? 'claim' : 'waiting')
                : status.otherActiveExport ? 'other'
                  : !eligibility?.eligible ? 'eligibility'
                    : requestStep ? 'verify' : 'warning',
  );
  const stepNumber = $derived(({ eligibility: 0, warning: 1, verify: 2, waiting: 3, claim: 4, save: 5 } as Record<string, number>)[step] ?? null);

  // A live countdown; when the wait ends, the status is read again so the claim can start.
  let tick: ReturnType<typeof setInterval> | undefined;
  let poll: ReturnType<typeof setInterval> | undefined;
  let reloadedAtZero = false;
  $effect(() => {
    if (step === 'waiting' && remaining === 0 && !reloadedAtZero) {
      reloadedAtZero = true;
      void reloadStatus();
    }
    if (step !== 'waiting') reloadedAtZero = false;
  });

  // --- Leaving the page wipes the key -------------------------------------------------------------------------------
  function hideReveal() {
    clearInterval(revealTimer);
    revealTimer = undefined;
    revealed = null;
    revealLeft = 0;
  }
  function forgetKey() {
    hideReveal();
    wipe(secretKey);
    secretKey = null;
    haveKey = false;
  }
  const onVisibility = () => {
    if (document.visibilityState === 'hidden') hideReveal();
  };
  const onBeforeUnload = (event: BeforeUnloadEvent) => {
    if (haveKey && !downloaded) {
      event.preventDefault();
      event.returnValue = '';
    }
  };
  onMount(() => {
    tick = setInterval(() => { now = Date.now(); }, 1000);
    poll = setInterval(() => { if (step === 'waiting' || step === 'claim') void reloadStatus(); }, 60_000);
    document.addEventListener('visibilitychange', onVisibility);
    window.addEventListener('beforeunload', onBeforeUnload);
  });
  onDestroy(() => {
    clearInterval(tick);
    clearInterval(poll);
    forgetKey();
    recipient = null;
    passphrase = '';
    passphraseConfirm = '';
    if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', onVisibility);
    if (typeof window !== 'undefined') window.removeEventListener('beforeunload', onBeforeUnload);
  });

  // --- Step 2: request ----------------------------------------------------------------------------------------------
  const codeInput = (value: string) => value.replace(/\D/g, '').slice(0, 6);
  const emailReady = $derived(codeInput(emailCode).length === 6);
  const totpReady = $derived(codeInput(totpCode).length === 6);
  const proofReady = $derived(
    passkeyRequired ? (secondFactor === 'email' ? emailReady : totpReady) : emailReady && totpReady,
  );

  function message(e: unknown, fallback: string): string {
    if (e instanceof KeyExportError) return e.message;
    if (e instanceof Error && e.name === 'NotAllowedError') return 'The passkey prompt was closed. Try again.';
    return fallback;
  }

  async function startRequestStep() {
    if (!key || !confirmationMatches(typedConfirmation, key.address)) return;
    requestStep = true;
    error = '';
    secondFactor = passkeyRequired && eligibility?.hasMatureTotp ? 'totp' : 'email';
    passkeyOffer = null;
    if (passkeyRequired) void prefetchRequestPasskey();
    // Without an authenticator app to use, the email code is the second step: send it now, one tap fewer.
    if (secondFactor === 'email') await sendCode('request');
  }

  async function prefetchRequestPasskey() {
    try {
      passkeyOffer = await keyExportApi.requestPasskeyOptions(keyId);
    } catch (e) {
      error = message(e, "Couldn't prepare the passkey check. Try again.");
    }
  }

  async function sendCode(phase: 'request' | 'claim') {
    if (sendingCode) return;
    sendingCode = true;
    error = '';
    try {
      if (phase === 'request') await keyExportApi.requestEmailCode(keyId);
      else if (active) await keyExportApi.claimEmailCode(keyId, active.id);
      codeSent = true;
    } catch (e) {
      error = message(e, "Couldn't send the code. Try again.");
    } finally {
      sendingCode = false;
    }
  }

  function proof(): ExportProof {
    if (!passkeyRequired) return { emailOtp: codeInput(emailCode), totpCode: codeInput(totpCode) };
    return secondFactor === 'email' ? { emailOtp: codeInput(emailCode) } : { totpCode: codeInput(totpCode) };
  }

  async function submitRequest() {
    if (!key || submitting || !proofReady) return;
    submitting = true;
    error = '';
    try {
      let passkeyAssertion;
      if (passkeyRequired) {
        // The prompt comes straight from the tap, with the challenge fetched ahead of time when possible.
        const offer = passkeyOffer ?? await keyExportApi.requestPasskeyOptions(keyId);
        passkeyOffer = null;
        passkeyAssertion = await confirmWithPasskey(offer);
      }
      await keyExportApi.request(keyId, typedConfirmation.trim(), { ...proof(), passkeyAssertion });
      emailCode = '';
      totpCode = '';
      codeSent = false;
      requestStep = false;
      typedConfirmation = '';
      notifyKeyExportChanged();
      await reloadStatus();
    } catch (e) {
      error = message(e, "Couldn't start the export. Try again.");
      if (passkeyRequired) void prefetchRequestPasskey();
    } finally {
      submitting = false;
    }
  }

  // --- Step 3: cancel or freeze -------------------------------------------------------------------------------------
  async function cancelExport(action: 'cancel' | 'cancel_and_lock_account') {
    if (!active || cancelling) return;
    cancelling = action === 'cancel' ? 'cancel' : 'freeze';
    error = '';
    try {
      await keyExportApi.cancel(active.id, action);
      notifyKeyExportChanged();
      if (action === 'cancel_and_lock_account') {
        frozen = true;
        return;
      }
      recipient = null;
      await reloadStatus();
    } catch (e) {
      error = message(e, "Couldn't cancel. Try again.");
    } finally {
      cancelling = null;
      confirmingFreeze = false;
    }
  }

  // --- Step 4: claim ------------------------------------------------------------------------------------------------
  let claimPrepared = $state<string | null>(null);
  $effect(() => {
    if (step !== 'claim' || !active || claimPrepared === active.id) return;
    claimPrepared = active.id;
    void prepareClaim(active.id);
  });

  async function prepareClaim(exportId: string) {
    error = '';
    emailCode = '';
    totpCode = '';
    codeSent = false;
    secondFactor = passkeyRequired && eligibility?.hasMatureTotp ? 'totp' : 'email';
    try {
      // A one-time key pair for this claim; its private half never leaves Web Crypto.
      recipient = await createEphemeralRecipient();
      if (passkeyRequired) passkeyOffer = await keyExportApi.claimPasskeyOptions(keyId, exportId, recipient.publicKey);
    } catch (e) {
      error = message(e, "Couldn't prepare the claim. Reload the page and try again.");
    }
  }

  async function submitClaim() {
    if (!key || !active || !recipient || !userId || submitting || !proofReady) return;
    submitting = true;
    error = '';
    const current = active;
    const own = recipient;
    try {
      let passkeyAssertion;
      if (passkeyRequired) {
        const offer = passkeyOffer ?? await keyExportApi.claimPasskeyOptions(keyId, current.id, own.publicKey);
        passkeyOffer = null;
        passkeyAssertion = await confirmWithPasskey(offer);
      }
      const claimed = await keyExportApi.claim(keyId, current.id, own.publicKey, { ...proof(), passkeyAssertion });
      emailCode = '';
      totpCode = '';
      const opened = await openExportEnvelope(claimed.envelope, own, {
        exportId: current.id, userId, keyId: key.id, address: key.address,
      });
      secretKey = opened.privateKey;
      verifiedAddress = opened.address;
      haveKey = true;
      recipient = null;
      notifyKeyExportChanged();
    } catch (e) {
      if (e instanceof KeyExportError) {
        error = e.message;
        if (passkeyRequired && recipient) {
          try {
            passkeyOffer = await keyExportApi.claimPasskeyOptions(keyId, current.id, own.publicKey);
          } catch {
            // Shown on the next try.
          }
        }
      } else if (e instanceof Error && e.name === 'NotAllowedError') {
        error = 'The passkey prompt was closed. Try again.';
      } else {
        error = "This browser couldn't open the exported key. Contact OpenKey support before trying again.";
      }
    } finally {
      submitting = false;
    }
  }

  // --- Step 5: save -------------------------------------------------------------------------------------------------
  const passphraseLongEnough = $derived(passphrase.length >= MIN_PASSPHRASE_LENGTH);
  const passphrasesMatch = $derived(passphrase.length > 0 && passphrase === passphraseConfirm);

  async function downloadKeystore() {
    if (!secretKey || building || !passphraseLongEnough || !passphrasesMatch) return;
    building = true;
    buildProgress = 0;
    error = '';
    const secret = passphraseBytes(passphrase);
    try {
      const keystore = await buildKeystoreInWorker(secretKey, secret, chooseScryptN(), (fraction) => { buildProgress = fraction; });
      const blob = new Blob([JSON.stringify(keystore)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = keystoreFileName(verifiedAddress);
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      downloaded = true;
      passphrase = '';
      passphraseConfirm = '';
    } catch {
      error = "The keystore file couldn't be created on this device. Try again, or reveal the raw key instead.";
    } finally {
      wipe(secret);
      building = false;
    }
  }

  function reveal() {
    if (!secretKey) return;
    revealed = `0x${toHex(secretKey)}`;
    revealLeft = REVEAL_MS;
    const shownAt = Date.now();
    clearInterval(revealTimer);
    revealTimer = setInterval(() => {
      revealLeft = Math.max(0, REVEAL_MS - (Date.now() - shownAt));
      if (revealLeft === 0) hideReveal();
    }, 250);
  }

  async function copyRevealed() {
    if (revealed && !(await copyText(revealed))) error = "Couldn't copy. Select the key and copy it by hand.";
  }

  function finish() {
    forgetKey();
    goto(`/dashboard/keys/${encodeURIComponent(keyId)}`);
  }

  const dateTime = (iso: string) => new Date(iso).toLocaleString(undefined, {
    year: 'numeric', month: 'long', day: 'numeric', hour: '2-digit', minute: '2-digit',
  });
  const eligibleIn = $derived(
    eligibility?.nextEligibleAt ? Math.max(0, Date.parse(eligibility.nextEligibleAt) - now) : 0,
  );
</script>

<svelte:head>
  <title>Export private key · OpenKey</title>
  <meta name="referrer" content="no-referrer" />
</svelte:head>

<div class="mx-auto max-w-2xl px-4 py-8">
  <div class="mb-6">
    <a href={`/dashboard/keys/${encodeURIComponent(keyId)}`} class="text-sm text-surface-500 hover:text-surface-700 transition-colors">
      &larr; Back to key
    </a>
  </div>

  <h1 class="mb-1 text-2xl font-bold text-surface-900">Export private key</h1>
  {#if key}
    <p class="mb-6 text-sm text-surface-500">
      {key.label || `Key ${key.keyIndex}`} · <span class="font-mono">{key.address}</span>
      {#if stepNumber !== null}<span class="ml-2 rounded-full bg-surface-100 px-2 py-0.5 text-xs">Step {stepNumber} of 5</span>{/if}
    </p>
  {/if}

  {#if error}
    <div role="alert" class="mb-6 rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-700">{error}</div>
  {/if}

  {#if step === 'loading'}
    <Card><p class="py-10 text-center text-surface-400">Loading…</p></Card>

  {:else if step === 'error'}
    <Card><p class="py-10 text-center text-surface-500">{loadError || 'Key not found.'}</p></Card>

  {:else if step === 'unavailable' && key}
    <Card>
      <h2 class="mb-2 text-lg font-semibold text-surface-900">This key can't be exported</h2>
      <p class="text-sm text-surface-600">
        {#if key.keyType !== 'MANAGED'}
          This is a wallet you connected. Its private key stays in your wallet; OpenKey never held it.
        {:else if key.archivedAt}
          This key is archived. Restore it on the key page to export it.
        {:else}
          OpenKey can't export this key.
        {/if}
      </p>
    </Card>

  {:else if step === 'other'}
    <Card>
      <h2 class="mb-2 text-lg font-semibold text-surface-900">Another export is in progress</h2>
      <p class="text-sm text-surface-600">
        One key can be exported at a time. Finish or cancel the export shown at the top of the page first.
      </p>
    </Card>

  {:else if step === 'eligibility' && eligibility}
    <Card>
      <h2 class="mb-2 text-lg font-semibold text-surface-900">Before you can export</h2>
      <p class="mb-4 text-sm text-surface-600">
        An export is confirmed twice, with two different ways to confirm it's you: once to start it, and again 24 hours later
        to receive the key.
      </p>
      <ul class="mb-4 space-y-2 text-sm text-surface-800">
        {#each eligibility.blockers as blocker (blocker)}
          {#if blockerCopy(blocker)}<li class="rounded-lg bg-surface-50 p-3">{blockerCopy(blocker)}</li>{/if}
        {/each}
      </ul>
      {#if eligibility.nextEligibleAt && eligibleIn > 0}
        <p class="mb-4 text-sm text-surface-700">
          You can start an export on {dateTime(eligibility.nextEligibleAt)}
          (in <span class="font-mono tabular-nums">{formatCountdown(eligibleIn)}</span>).
        </p>
      {/if}
      <div class="flex flex-wrap gap-2">
        {#if !eligibility.hasMaturePasskey}
          <Button variant="secondary" href="/dashboard/settings">Add a passkey</Button>
        {/if}
        {#if !eligibility.hasMatureTotp}
          <Button variant="secondary" href="/dashboard/settings">Set up an authenticator app</Button>
        {/if}
      </div>
    </Card>

  {:else if step === 'warning' && key}
    <Card>
      <h2 class="mb-3 text-lg font-semibold text-surface-900">What exporting means</h2>
      <ul class="mb-4 list-disc space-y-2 pl-5 text-sm text-surface-700">
        <li>
          You get this one Ethereum private key (secp256k1). OpenKey keys are single private keys, not a 12- or 24-word
          recovery phrase.
        </li>
        <li>
          Once exported, a copy of the key exists outside OpenKey, wherever you keep it. OpenKey can't revoke or protect that copy.
        </li>
        <li>
          After you confirm, there is a 24-hour wait before the key can be received. We email you when it starts, after 12 hours
          and when it is ready, and you can cancel at any time.
        </li>
        <li>The key keeps working in OpenKey, so your apps and TinyCloud spaces are unaffected.</li>
      </ul>
      <label class="mb-4 flex items-start gap-2 text-sm text-surface-800">
        <input type="checkbox" class="mt-1" bind:checked={acknowledged} />
        <span>I understand that an exported key can't be taken back.</span>
      </label>
      <label for="export-confirmation" class="mb-1 block text-sm text-surface-600">
        Type <span class="font-mono font-semibold text-surface-900">{phrase}</span> to continue
      </label>
      <Input id="export-confirmation" bind:value={typedConfirmation} autocomplete="off" autocapitalize="characters" spellcheck="false"
        placeholder={phrase} />
      <div class="mt-4">
        <Button onclick={startRequestStep} disabled={!acknowledged || !confirmationMatches(typedConfirmation, key.address) || sendingCode}>
          Continue
        </Button>
      </div>
    </Card>

  {:else if step === 'verify' || step === 'claim'}
    <Card>
      {#if step === 'verify'}
        <h2 class="mb-2 text-lg font-semibold text-surface-900">Confirm it's you to start the 24-hour wait</h2>
      {:else if active}
        <h2 class="mb-2 text-lg font-semibold text-surface-900">The key is ready to receive</h2>
        <p class="mb-2 text-sm text-surface-600">
          Confirm it's you again. The key is encrypted to this browser only and decrypted here.
          This export expires in <span class="font-mono tabular-nums">{formatCountdown(claimLeft)}</span>.
        </p>
      {/if}
      <form class="mt-4 space-y-4" onsubmit={(event) => { event.preventDefault(); void (step === 'verify' ? submitRequest() : submitClaim()); }}>
        {#if passkeyRequired && eligibility?.hasMatureTotp}
          <div class="flex gap-2 text-sm" role="radiogroup" aria-label="Second step">
            <button type="button" role="radio" aria-checked={secondFactor === 'email'}
              class={`rounded-full px-3 py-1.5 ${secondFactor === 'email' ? 'bg-surface-900 text-white' : 'bg-surface-100 text-surface-700'}`}
              onclick={() => { secondFactor = 'email'; }}>Email code</button>
            <button type="button" role="radio" aria-checked={secondFactor === 'totp'}
              class={`rounded-full px-3 py-1.5 ${secondFactor === 'totp' ? 'bg-surface-900 text-white' : 'bg-surface-100 text-surface-700'}`}
              onclick={() => { secondFactor = 'totp'; }}>Authenticator app</button>
          </div>
        {/if}

        {#if !passkeyRequired || secondFactor === 'email'}
          <div>
            <label for="export-email-code" class="mb-1 block text-sm text-surface-600">Code from your email</label>
            <p class="mb-2 text-xs text-surface-500">
              {#if codeSent}We sent a 6-digit code to your email address. It works for 5 minutes.{:else}We'll email you a 6-digit code.{/if}
              <button type="button" class="ml-1 underline" onclick={() => sendCode(step === 'verify' ? 'request' : 'claim')} disabled={sendingCode}>
                {sendingCode ? 'Sending…' : codeSent ? 'Send a new code' : 'Send code'}
              </button>
            </p>
            <Input id="export-email-code" bind:value={emailCode} inputmode="numeric" autocomplete="one-time-code" maxlength={6} placeholder="123456" />
          </div>
        {/if}

        {#if !passkeyRequired || secondFactor === 'totp'}
          <div>
            <label for="export-totp-code" class="mb-1 block text-sm text-surface-600">Code from your authenticator app</label>
            <p class="mb-2 text-xs text-surface-500">
              Open the authenticator app you set up in <a href="/dashboard/settings" class="underline">Settings</a> and type the
              6-digit OpenKey code it shows.
            </p>
            <Input id="export-totp-code" bind:value={totpCode} inputmode="numeric" autocomplete="one-time-code" maxlength={6} placeholder="123456" />
          </div>
        {/if}

        <Button type="submit" disabled={submitting || !proofReady || (step === 'claim' && !recipient)}>
          {#if submitting}
            {step === 'verify' ? 'Starting…' : 'Receiving the key…'}
          {:else if passkeyRequired}
            {step === 'verify' ? 'Confirm with passkey and start' : 'Confirm with passkey and receive key'}
          {:else}
            {step === 'verify' ? 'Start the 24-hour wait' : 'Receive key'}
          {/if}
        </Button>
        {#if step === 'verify'}
          <button type="button" class="ml-3 text-sm text-surface-500 underline" onclick={() => { requestStep = false; error = ''; }}>Back</button>
        {/if}
      </form>
    </Card>
    {#if step === 'claim' && active}
      <div class="mt-4 text-sm">
        <button type="button" class="text-surface-500 underline" onclick={() => cancelExport('cancel')} disabled={cancelling !== null}>
          {cancelling === 'cancel' ? 'Cancelling…' : 'Cancel this export instead'}
        </button>
      </div>
    {/if}

  {:else if step === 'waiting' && active}
    <Card>
      <h2 class="mb-2 text-lg font-semibold text-surface-900">The 24-hour wait has started</h2>
      <p class="mb-4 text-sm text-surface-600">
        You can receive the key in
      </p>
      <p class="mb-4 font-mono text-4xl tabular-nums text-surface-900" data-testid="export-countdown">{formatCountdown(remaining)}</p>
      <dl class="mb-6 grid grid-cols-[auto,1fr] gap-x-4 gap-y-1 text-sm">
        <dt class="text-surface-500">Requested</dt><dd class="text-surface-900">{dateTime(active.requestedAt)}</dd>
        <dt class="text-surface-500">Ready</dt><dd class="text-surface-900">{dateTime(active.unlockAt)}</dd>
        <dt class="text-surface-500">Expires</dt><dd class="text-surface-900">{dateTime(active.claimExpiresAt)}</dd>
      </dl>
      <p class="mb-4 text-sm text-surface-600">
        Come back to this page when the wait ends. You'll confirm it's you once more to receive the key. If you didn't start
        this export, freeze your account.
      </p>
      <div class="flex flex-wrap items-center gap-2">
        {#if confirmingFreeze}
          <span class="text-sm text-surface-800">Cancel the export, sign out everywhere and lock the account until OpenKey support unlocks it?</span>
          <Button onclick={() => cancelExport('cancel_and_lock_account')} disabled={cancelling !== null}
            class="border-red-600 bg-red-600 hover:border-red-700 hover:bg-red-700">
            {cancelling === 'freeze' ? 'Freezing…' : 'Freeze account'}
          </Button>
          <Button variant="ghost" onclick={() => { confirmingFreeze = false; }} disabled={cancelling !== null}>Back</Button>
        {:else}
          <Button variant="secondary" onclick={() => cancelExport('cancel')} disabled={cancelling !== null}>
            {cancelling === 'cancel' ? 'Cancelling…' : 'Cancel export'}
          </Button>
          <Button variant="ghost" class="text-red-700" onclick={() => { confirmingFreeze = true; }} disabled={cancelling !== null}>
            Wasn't me? Freeze account
          </Button>
        {/if}
      </div>
    </Card>

  {:else if step === 'save'}
    <Card class="mb-6">
      <h2 class="mb-2 text-lg font-semibold text-surface-900">Save your key</h2>
      <p class="mb-4 rounded-lg bg-emerald-50 p-3 text-sm text-emerald-800">
        Decrypted in this browser and checked: it is the private key of <span class="font-mono">{verifiedAddress}</span>.
      </p>
      <p class="mb-4 text-sm text-surface-600">
        Download it as an encrypted keystore file, which wallets such as MetaMask, Rabby and Foundry can import with the
        passphrase you choose here. Keep the passphrase somewhere safe: without it the file can't be opened.
      </p>
      <form class="space-y-3" onsubmit={(event) => { event.preventDefault(); void downloadKeystore(); }}>
        <div>
          <label for="keystore-passphrase" class="mb-1 block text-sm text-surface-600">Passphrase (at least {MIN_PASSPHRASE_LENGTH} characters)</label>
          <Input id="keystore-passphrase" type="password" bind:value={passphrase} autocomplete="new-password" minlength={MIN_PASSPHRASE_LENGTH} />
        </div>
        <div>
          <label for="keystore-passphrase-confirm" class="mb-1 block text-sm text-surface-600">Type it again</label>
          <Input id="keystore-passphrase-confirm" type="password" bind:value={passphraseConfirm} autocomplete="new-password" />
          {#if passphraseConfirm && !passphrasesMatch}<p class="mt-1 text-xs text-red-600">The passphrases don't match.</p>{/if}
        </div>
        <Button type="submit" disabled={building || !passphraseLongEnough || !passphrasesMatch}>
          {building ? `Encrypting… ${Math.round(buildProgress * 100)}%` : 'Download encrypted keystore (JSON)'}
        </Button>
        {#if downloaded}<p class="text-sm text-emerald-700" role="status">Keystore downloaded.</p>{/if}
      </form>
    </Card>

    <Card class="mb-6">
      <h3 class="mb-2 font-semibold text-surface-900">Raw private key</h3>
      <p class="mb-3 text-sm text-surface-600">
        Only if your wallet needs the key itself (64 hex characters). It is shown for 30 seconds.
      </p>
      {#if revealed}
        <code class="mb-2 block break-all rounded-xl border border-surface-200 bg-surface-50 p-3 font-mono text-sm text-surface-900"
          data-testid="revealed-key">{revealed}</code>
        <div class="flex flex-wrap items-center gap-2 text-sm">
          <Button variant="secondary" size="sm" onclick={copyRevealed}>Copy</Button>
          <Button variant="ghost" size="sm" onclick={hideReveal}>Hide now</Button>
          <span class="text-surface-500">Hides in {Math.ceil(revealLeft / 1000)} s. Clear your clipboard after pasting it.</span>
        </div>
      {:else}
        <Button variant="secondary" onclick={reveal}>Reveal raw private key</Button>
      {/if}
    </Card>

    <Card>
      <h3 class="mb-2 font-semibold text-surface-900">After exporting</h3>
      <ul class="mb-4 list-disc space-y-1 pl-5 text-sm text-surface-700">
        <li>This key keeps working in OpenKey. Its page now shows when it was exported.</li>
        <li>
          To go back to a key that exists only in OpenKey, <a href="/dashboard" class="underline">create a new key</a> and make it
          your primary key on its page, then <a href={`/dashboard/keys/${encodeURIComponent(keyId)}`} class="underline">archive this one</a>.
        </li>
        <li>Review the apps and permissions that renew with this key in <a href="/dashboard/settings" class="underline">Settings</a>.</li>
      </ul>
      <Button onclick={finish}>Done</Button>
    </Card>

  {:else if step === 'frozen'}
    <Card>
      <h2 class="mb-2 text-lg font-semibold text-surface-900">Account frozen</h2>
      <p class="text-sm text-surface-600">
        The export was cancelled, every session was signed out and the account is locked. Contact OpenKey support to unlock it.
      </p>
    </Card>
  {/if}
</div>
