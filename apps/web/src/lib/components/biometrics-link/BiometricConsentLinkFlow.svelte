<script lang="ts">
  // Hosted biometric consent link: sign in (display name only), a one-time release and voice sample when the
  // guest has none, a separate biometric permission step, then the match-only delegation goes back to the
  // requester. The app that sent the link makes the voiceprint on this device; TinyCloud receives only the voiceprint,
  // never audio. Details: TC-4610
  import { onDestroy, onMount, untrack } from 'svelte';
  import BiometricStorageHost from './BiometricStorageHost.svelte';
  import { answerApprovalPasskey, PasskeyPromptError, type ApprovalPasskeyAssertion, type ApprovalPasskeyNeed } from '$lib/approval-passkey';
  import { authClient, authErrorMessage, confirmEmailSignUp } from '$lib/auth-client';
  import { newAccountSignupToken } from '$lib/email-signup';
  import { BIOMETRICS_SETTINGS_PATH } from '$lib/biometrics-settings';
  import {
    acceptTemplateMessage,
    consentLinkApi,
    consentLinkErrorMessage,
    ConsentLinkApiError,
    durationChoices,
    durationLabel,
    ENROLLMENT_MAX_SECONDS,
    ENROLLMENT_MIN_SECONDS,
    ENROLLMENT_PASSPHRASE,
    handoffAvailable,
    MAX_DISPLAY_NAME,
    normalizeDisplayName,
    originHost,
    postHandoffEnrolled,
    postHandoffReady,
    POLICY_URL,
    purposeLabel,
    safeRedirectUrl,
    sanitizeCallback,
    submitEnrollmentTemplate,
    surfaceLabel,
    type BiometricConsentLinkCallback,
    type BiometricCopy,
    type ClientTemplate,
    type ConsentLinkView,
  } from '$lib/biometrics-consent-link';

  let { linkId }: { linkId: string } = $props();

  type Step = 'loading' | 'unavailable' | 'error' | 'signin' | 'release' | 'enroll' | 'permission' | 'done' | 'declined';
  let step = $state<Step>('loading');
  let view = $state<ConsentLinkView | null>(null);
  /** The node chosen for the template (null: the server's default, TinyCloud's node). */
  let storageHost = $state<string | null>(null);
  let errorText = $state('');
  let busy = $state(false);

  // Step 1
  let displayName = $state('');
  let email = $state('');
  let otp = $state('');
  let otpSent = $state(false);
  let signupToken = $state<string | null>(null);

  // Step 2a
  let copy = $state<BiometricCopy | null>(null);
  let releaseChecked = $state(false);

  // Step 2b
  let enrolledNow = $state(false);

  // Step 2b, client-computed voiceprint: a template handed over by the app that opened this page.
  // The template is held only until it is posted (or refused), then the reference is dropped.
  let offeredTemplate = $state.raw<{ template: ClientTemplate; origin: string } | null>(null);

  // Step 3
  let consentChecked = $state(false);
  let durationSeconds = $state(0);
  // The passkey offer for Approve, fetched on reaching the permission so the prompt runs straight from the tap.
  let passkeyNeed: ApprovalPasskeyNeed | null = null;
  let passkeyFetch: Promise<ApprovalPasskeyNeed> | null = null;

  // Step 4
  let callback = $state<BiometricConsentLinkCallback | null>(null);
  let redirectUrl = $state<string | null>(null);

  // Set once the component is gone: late async results (a redirect) are then dropped.
  let destroyed = false;
  let redirectTimer: ReturnType<typeof setTimeout> | undefined;

  const allowLoopback = typeof window !== 'undefined' && ['localhost', '127.0.0.1'].includes(window.location.hostname);
  const invite = $derived(view?.invite ?? null);
  const family = $derived(invite?.family);
  const choices = $derived(invite ? durationChoices(invite.durationSeconds) : []);
  // `window.opener` is not reactive; it is read once (an opener cannot appear later).
  const opener: Window | null = typeof window !== 'undefined' ? window.opener ?? null : null;
  const canHandoff = $derived(handoffAvailable(opener, invite?.appOrigins));
  const appLabel = $derived(family?.name ?? invite?.appName ?? null);
  const appHosts = $derived((invite?.appOrigins ?? []).map((origin) => {
    try {
      return new URL(origin).host;
    } catch {
      return origin;
    }
  }));

  async function load() {
    errorText = '';
    try {
      const next = await consentLinkApi.read(linkId);
      if (view && next.invite.family?.digest !== view.invite.family?.digest) {
        throw new ConsentLinkApiError(409, 'family_scope_changed', {});
      }
      view = next;
      if (next.invite.status === 'declined') { step = 'declined'; return; }
      if (next.invite.status === 'approved') { errorText = 'This link has already been answered.'; step = 'error'; return; }
      if (!durationSeconds || !durationChoices(next.invite.durationSeconds).some((c) => c.seconds === durationSeconds)) {
        durationSeconds = Math.min(next.invite.durationSeconds, 365 * 86_400);
        const presetMatch = durationChoices(next.invite.durationSeconds).find((c) => c.seconds === next.invite.durationSeconds);
        if (presetMatch) durationSeconds = presetMatch.seconds;
      }
      if (step === 'loading') step = 'signin';
    } catch (error) {
      if (error instanceof ConsentLinkApiError && error.code === 'biometrics_disabled') { step = 'unavailable'; return; }
      errorText = consentLinkErrorMessage(error);
      step = 'error';
    }
  }

  function onHandoffMessage(event: MessageEvent) {
    if (destroyed || step !== 'enroll' || !invite) return;
    const template = acceptTemplateMessage(event, { opener, appOrigins: invite.appOrigins, linkId });
    if (!template) return;
    errorText = '';
    offeredTemplate = { template, origin: event.origin };
  }

  onMount(() => {
    window.addEventListener('message', onHandoffMessage);
    void load();
  });
  onDestroy(() => {
    destroyed = true;
    if (typeof window !== 'undefined') window.removeEventListener('message', onHandoffMessage);
    offeredTemplate = null;
    clearTimeout(redirectTimer);
    redirectTimer = undefined;
  });

  // ------------------------------------------------------------------ Step 1: light sign-in, display name only
  async function sendCode() {
    busy = true; errorText = '';
    try {
      const result = await authClient.emailOtp.sendVerificationOtp({ email: email.trim(), type: 'sign-in' });
      if (result.error) { errorText = authErrorMessage(result.error, 'Could not send the code'); return; }
      otpSent = true;
    } catch (error) {
      errorText = error instanceof Error ? error.message : 'Could not send the code';
    } finally { busy = false; }
  }

  async function verifyCode() {
    busy = true; errorText = '';
    try {
      const result = await authClient.signIn.emailOtp({ email: email.trim(), otp: otp.trim() });
      if (result.error) {
        const token = newAccountSignupToken(result.error);
        if (token) { signupToken = token; return; }
        errorText = authErrorMessage(result.error, 'That code did not work');
        return;
      }
      await load();
    } catch (error) {
      errorText = error instanceof Error ? error.message : 'That code did not work';
    } finally { busy = false; }
  }

  async function createAccount() {
    if (!signupToken) return;
    busy = true; errorText = '';
    try {
      const result = await confirmEmailSignUp({ email: email.trim(), signupToken });
      signupToken = null;
      if (result.error) { errorText = authErrorMessage(result.error, 'Could not create your account'); otpSent = false; return; }
      await load();
    } catch (error) {
      signupToken = null;
      errorText = error instanceof Error ? error.message : 'Could not create your account';
    } finally { busy = false; }
  }

  async function google() {
    busy = true; errorText = '';
    try {
      await authClient.signIn.social({ provider: 'google', callbackURL: window.location.href });
    } catch (error) {
      errorText = error instanceof Error ? error.message : 'Google sign-in failed';
      busy = false;
    }
  }

  async function continueFromSignIn() {
    errorText = '';
    try {
      normalizeDisplayName(displayName);
    } catch (error) {
      errorText = (error as Error).message;
      return;
    }
    busy = true;
    await load();
    busy = false;
    if (step !== 'signin' || !view?.signedIn) return;
    if (view.hasEnrolledVoiceprint) { step = 'permission'; return; }
    if (!view.hasActiveRelease) { await openRelease(); return; }
    step = 'enroll';
  }

  // ------------------------------------------------------------------ Step 2a: release
  async function openRelease() {
    busy = true; errorText = '';
    try {
      copy = await consentLinkApi.copy();
      releaseChecked = false;
      step = 'release';
    } catch (error) {
      errorText = consentLinkErrorMessage(error);
    } finally { busy = false; }
  }

  async function signRelease() {
    if (!copy || !invite || !releaseChecked) return;
    busy = true; errorText = '';
    try {
      await consentLinkApi.release({ copy, invite });
      await load();
      if (step === 'release') step = view?.hasEnrolledVoiceprint ? 'permission' : 'enroll';
    } catch (error) {
      if (error instanceof ConsentLinkApiError && error.code === 'policy_version_mismatch') {
        copy = await consentLinkApi.copy().catch(() => copy);
        releaseChecked = false;
        errorText = 'The release text was updated. Please read it again.';
      } else {
        errorText = consentLinkErrorMessage(error);
      }
    } finally { busy = false; }
  }

  // ------------------------------------------------------------------ Step 2b: a template from the app that opened this page
  function announceReady() {
    if (!opener || !invite || !canHandoff) return;
    postHandoffReady(opener, invite.appOrigins, linkId);
  }

  // On entering enrollment, tell the opener (each of the app's proven origins) that a template can be sent.
  $effect(() => {
    if (step !== 'enroll') return;
    untrack(announceReady);
  });

  async function useOfferedTemplate() {
    const offer = offeredTemplate;
    if (!offer || busy) return;
    busy = true; errorText = '';
    try {
      await submitEnrollmentTemplate(linkId, offer.template, fetch, storageHost);
      if (opener) postHandoffEnrolled(opener, offer.origin, linkId);
      enrolledNow = true;
      step = 'permission';
    } catch (error) {
      errorText = consentLinkErrorMessage(error);
      // Ask the app again so it can send a fresh sample.
      if (!destroyed && step === 'enroll') announceReady();
    } finally {
      // Drop every reference to the embedding, whatever the answer.
      offer.template.embedding_fp32_b64 = '';
      offeredTemplate = null;
      busy = false;
    }
  }

  // ------------------------------------------------------------------ Step 3: permission
  function fetchPasskeyNeed(): Promise<ApprovalPasskeyNeed> {
    const pending = consentLinkApi.passkey(linkId);
    passkeyFetch = pending;
    pending.then((need) => {
      if (passkeyFetch === pending) passkeyNeed = need;
    }, () => undefined).finally(() => {
      if (passkeyFetch === pending) passkeyFetch = null;
    });
    return pending;
  }

  // Fetch the passkey offer as the permission opens, so the prompt can run straight from the Approve tap.
  $effect(() => {
    if (step !== 'permission') return;
    untrack(() => {
      if (!passkeyNeed && !passkeyFetch) void fetchPasskeyNeed().catch(() => undefined);
    });
  });

  async function allow() {
    if (busy || !consentChecked || !invite) return;
    const familyDigest = family?.digest;
    busy = true; errorText = '';
    // An offer is used once: take it now; a fresh one is fetched if this approval does not go through.
    let need: ApprovalPasskeyNeed | null = passkeyNeed;
    passkeyNeed = null;
    try {
      need ??= await (passkeyFetch ?? fetchPasskeyNeed());
      passkeyNeed = null;
      let passkeyAssertion: ApprovalPasskeyAssertion | undefined;
      try {
        passkeyAssertion = await answerApprovalPasskey(need);
      } catch (error) {
        // The prompt was dismissed before anything reached the API: the same offer can be tried again.
        passkeyNeed = need;
        need = null;
        throw error;
      }
      need = null;
      const answer = await consentLinkApi.approve(linkId, {
        expiresInSeconds: durationSeconds,
        optionalDisplayName: normalizeDisplayName(displayName),
        ...(familyDigest ? { familyDigest } : {}),
        ...(passkeyAssertion ? { passkeyAssertion } : {}),
      });
      callback = sanitizeCallback(answer.callback);
      redirectUrl = safeRedirectUrl(answer.redirectUrl, allowLoopback);
      step = 'done';
      clearTimeout(redirectTimer);
      if (redirectUrl && !destroyed) {
        const target = redirectUrl;
        redirectTimer = setTimeout(() => {
          redirectTimer = undefined;
          if (!destroyed) window.location.assign(target);
        }, 1500);
      }
    } catch (error) {
      if (error instanceof ConsentLinkApiError && error.body.field === 'optionalDisplayName') {
        consentChecked = false;
        step = 'signin';
        errorText = 'Enter a name, not a speaker label or contact details, or leave the field blank.';
        return;
      }
      if (error instanceof ConsentLinkApiError && error.code === 'family_scope_changed') {
        consentChecked = false;
        step = 'error';
      }
      if (error instanceof ConsentLinkApiError && error.code === 'enrollment_required') {
        consentChecked = false;
        step = 'enroll';
      }
      errorText = error instanceof PasskeyPromptError ? error.message : consentLinkErrorMessage(error);
      // The challenge (if any) is spent: get a fresh offer for the next tap.
      if (!destroyed && step === 'permission' && !passkeyNeed && !passkeyFetch) void fetchPasskeyNeed().catch(() => undefined);
    } finally { busy = false; }
  }

  // ------------------------------------------------------------------ Decline (never blocks)
  async function decline() {
    busy = true; errorText = '';
    try {
      const answer = await consentLinkApi.decline(linkId);
      redirectUrl = safeRedirectUrl(answer.redirectUrl, allowLoopback);
    } catch {
      // Declining never fails for the guest: nothing is shared either way.
    } finally {
      busy = false;
      step = 'declined';
    }
  }

  const stepNumber = $derived(
    step === 'signin' ? 1 : step === 'release' || step === 'enroll' ? 2 : step === 'permission' ? 3 : step === 'done' ? 4 : 0,
  );
</script>

<svelte:head>
  <!-- The link id is a bearer of the invite: never send it onward in a Referer. -->
  <meta name="referrer" content="no-referrer" />
</svelte:head>

<main class="min-h-screen w-full overflow-x-hidden bg-surface-50 px-4 py-6 text-surface-900 sm:py-10" data-testid="biometric-consent-link">
  <div class="mx-auto w-full max-w-lg">
    <header class="mb-4 flex items-center justify-between gap-3">
      <p class="text-sm font-semibold tracking-tight">OpenKey</p>
      {#if stepNumber > 0}
        <p class="text-xs text-surface-500" aria-live="polite">Step {stepNumber} of 4</p>
      {/if}
    </header>

    {#if step === 'loading'}
      <section class="rounded-xl border border-surface-200 bg-white p-5" aria-busy="true">
        <p class="text-sm text-surface-600">Loading request…</p>
      </section>
    {:else if step === 'unavailable'}
      <section class="rounded-xl border border-surface-200 bg-white p-5">
        <h1 class="text-lg font-semibold">Voice recognition is not available</h1>
        <p class="mt-2 text-sm text-surface-600">This feature is not turned on right now. Nothing was shared.</p>
      </section>
    {:else if step === 'error'}
      <section class="rounded-xl border border-surface-200 bg-white p-5">
        <h1 class="text-lg font-semibold">This link can't be used</h1>
        <p class="mt-2 text-sm text-surface-600">{errorText}</p>
      </section>
    {:else if step === 'declined'}
      <section class="rounded-xl border border-surface-200 bg-white p-5" data-testid="declined">
        <h1 class="text-lg font-semibold">You declined</h1>
        <p class="mt-2 text-sm text-surface-600">
          {#if family}No new access was granted. Existing permissions are unchanged.
          {:else}Nothing was shared. Meeting features keep working without voice recognition.{/if}
        </p>
        {#if redirectUrl}
          <a class="mt-4 inline-block text-sm font-medium text-primary-700 underline" href={redirectUrl}>Return to {invite?.requesterName ?? 'the requester'}</a>
        {/if}
      </section>
    {:else if invite}
      {#if !family || step !== 'permission'}
        <section class="mb-4 rounded-xl border border-surface-200 bg-white p-4" data-testid="requester">
          <p class="text-xs uppercase tracking-wide text-surface-500">Request from</p>
          <p class="mt-1 break-words text-base font-semibold" data-testid="requester-name"><bdi>{invite.requesterName}</bdi> <span class="text-xs font-normal text-surface-500">(name given by the requester, not verified by OpenKey)</span></p>
          <p class="break-words text-sm text-surface-600" data-testid="requester-legal-entity"><bdi>{invite.requesterLegalEntity}</bdi> <span class="text-xs text-surface-500">(legal entity given by the requester, not verified by OpenKey)</span></p>
          {#if family}
            <p class="mt-2 text-sm font-medium text-primary-800">Verified by OpenKey: {family.name}</p>
            <p class="text-sm">{family.surfaces.join(' · ')}</p>
            <p class="mt-1 break-all font-mono text-xs text-surface-600">Account: {invite.requesterDid}</p>
            {#if invite.status === 'pending' && step !== 'done'}
              <p class="mt-2 text-sm">This is a new request across devices. Declining leaves existing permissions unchanged.</p>
            {/if}
          {:else if invite.appName}
            <p class="mt-1 break-words text-sm text-surface-700"><span data-testid="requester-app">Requested through {invite.appName}</span> <span class="text-xs text-surface-500">(app name not verified by OpenKey)</span></p>
            {#if appHosts.length > 0}
              <p class="break-words text-xs text-surface-600" data-testid="requester-app-hosts">App web address: {appHosts.join(', ')}</p>
            {/if}
          {/if}
          <p class="mt-2 break-words text-sm">{purposeLabel(invite.purpose)}</p>
          {#if invite.groupName || invite.meetingId}
            <p class="mt-1 break-words text-xs text-surface-500">{invite.groupName ?? invite.meetingId}</p>
          {/if}
        </section>
      {/if}

      {#if errorText}
        <p class="mb-4 rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-800" role="alert">{errorText}</p>
      {/if}

      {#if step === 'signin'}
        <section class="rounded-xl border border-surface-200 bg-white p-5" data-testid="step-signin">
          <h1 class="text-lg font-semibold">Sign in to answer</h1>
          <p class="mt-1 text-sm text-surface-600">
            No app to install. We only ask for an optional display name.
            <a class="underline" href={POLICY_URL} target="_blank" rel="noopener noreferrer">Biometric Information Privacy Policy</a>
          </p>

          {#if !view?.signedIn}
            <div class="mt-4 space-y-3">
              {#if signupToken}
                <p class="text-sm">No OpenKey account uses {email}. Create one?</p>
                <button class="w-full rounded-lg bg-surface-950 px-4 py-2.5 text-sm font-medium text-white disabled:opacity-50" disabled={busy} onclick={createAccount}>Create account</button>
              {:else if !otpSent}
                <label class="block text-sm font-medium" for="bcl-email">Email</label>
                <input id="bcl-email" class="w-full rounded-lg border border-surface-300 px-3 py-2 text-base" type="email" autocomplete="email" bind:value={email} />
                <button class="w-full rounded-lg bg-surface-950 px-4 py-2.5 text-sm font-medium text-white disabled:opacity-50" disabled={busy || !email.includes('@')} onclick={sendCode}>Email me a code</button>
                <button class="w-full rounded-lg border border-surface-300 bg-white px-4 py-2.5 text-sm font-medium disabled:opacity-50" disabled={busy} onclick={google}>Continue with Google</button>
              {:else}
                <label class="block text-sm font-medium" for="bcl-otp">Code sent to {email}</label>
                <input id="bcl-otp" class="w-full rounded-lg border border-surface-300 px-3 py-2 text-base tracking-widest" inputmode="numeric" autocomplete="one-time-code" maxlength="6" bind:value={otp} />
                <button class="w-full rounded-lg bg-surface-950 px-4 py-2.5 text-sm font-medium text-white disabled:opacity-50" disabled={busy || otp.trim().length !== 6} onclick={verifyCode}>Verify code</button>
              {/if}
            </div>
          {:else}
            <p class="mt-4 rounded-lg bg-green-wash p-3 text-sm" data-testid="signed-in">You're signed in.</p>
          {/if}

          <div class="mt-4">
            <label class="block text-sm font-medium" for="bcl-display-name">Display name (shown in transcript labels)</label>
            <input id="bcl-display-name" class="mt-1 w-full rounded-lg border border-surface-300 px-3 py-2 text-base" maxlength={invite.hasRecipientName ? 80 : MAX_DISPLAY_NAME} autocomplete="nickname" placeholder="Optional" bind:value={displayName} />
            {#if invite.hasRecipientName}
              <p class="mt-1 text-sm text-surface-600">Leave blank to keep the name your inviter chose, or enter the name you prefer.</p>
            {/if}
          </div>

          <div class="mt-5 grid grid-cols-2 gap-3">
            <button class="rounded-lg border border-surface-300 bg-white px-4 py-2.5 text-sm font-medium" disabled={busy} onclick={decline}>Decline</button>
            <button class="rounded-lg bg-surface-950 px-4 py-2.5 text-sm font-medium text-white disabled:opacity-50" disabled={busy || !view?.signedIn} onclick={continueFromSignIn}>Continue</button>
          </div>
        </section>
      {:else if step === 'release'}
        <section class="rounded-xl border border-surface-200 bg-white p-5" data-testid="step-release">
          <h1 class="text-lg font-semibold">Biometric release</h1>
          <p class="mt-1 text-sm text-surface-600">Read this before you agree. You can say no and keep every meeting feature.</p>
          {#if copy}
            <div class="mt-3 max-h-64 overflow-y-auto whitespace-pre-line break-words rounded-lg border border-surface-200 bg-surface-50 p-3 text-sm leading-relaxed" role="region" aria-label="Release text">{copy.text}</div>
            <a class="mt-2 inline-block text-sm underline" href={copy.policyUrl || POLICY_URL} target="_blank" rel="noopener noreferrer">{copy.policyUrl || POLICY_URL}</a>
          {/if}
          <label class="mt-4 flex items-start gap-3 text-sm">
            <input type="checkbox" class="mt-0.5 h-5 w-5 shrink-0" bind:checked={releaseChecked} data-testid="release-checkbox" />
            <span>I am 18 or older, and I sign this release electronically.</span>
          </label>
          <div class="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <button class="rounded-lg border border-surface-300 bg-white px-4 py-2.5 text-sm font-medium" disabled={busy} onclick={decline}>Skip — Decline</button>
            <button class="rounded-lg bg-surface-950 px-4 py-2.5 text-sm font-medium text-white disabled:opacity-50" disabled={busy || !releaseChecked} onclick={signRelease}>I Agree &amp; Electronically Sign Release</button>
          </div>
        </section>
      {:else if step === 'enroll'}
        <section class="rounded-xl border border-surface-200 bg-white p-5" data-testid="step-enroll">
          <h1 class="text-lg font-semibold">Read this aloud</h1>
          <p class="mt-1 text-sm text-surface-600">Read for {ENROLLMENT_MIN_SECONDS}–{ENROLLMENT_MAX_SECONDS} seconds. {appLabel ?? 'The requesting app'} makes your voiceprint on this device. TinyCloud receives only a voiceprint, never audio.</p>
          <blockquote class="mt-3 break-words rounded-lg border border-surface-200 bg-surface-50 p-4 text-base leading-relaxed" data-testid="passphrase">{ENROLLMENT_PASSPHRASE}</blockquote>
          <BiometricStorageHost {linkId} bind:value={storageHost} disabled={busy} />
          {#if offeredTemplate}
            <div class="mt-4 rounded-lg border border-primary-200 bg-primary-50 p-3" data-testid="enroll-handoff">
              <p class="break-words text-sm font-medium">Use the voiceprint {appLabel ?? originHost(offeredTemplate.origin)} made on this device</p>
              <button class="mt-3 w-full rounded-lg bg-surface-950 px-4 py-2.5 text-sm font-medium text-white disabled:opacity-50" disabled={busy} onclick={useOfferedTemplate}>{busy ? 'Saving…' : 'Use this voiceprint'}</button>
            </div>
          {:else if canHandoff}
            <p class="mt-4 rounded-lg border border-surface-200 bg-surface-50 p-3 text-sm text-surface-700" data-testid="enroll-handoff-waiting" aria-live="polite">Waiting for your voiceprint from {appLabel ?? 'the requesting app'}...</p>
          {:else}
            <p class="mt-4 rounded-lg border border-surface-200 bg-surface-50 p-3 text-sm text-surface-700" data-testid="enroll-handoff-unavailable">Voice enrollment for this request runs in {appLabel ?? 'the requesting app'}. Open this link from that app to continue.</p>
          {/if}
          <div class="mt-4">
            <button class="w-full rounded-lg border border-surface-300 bg-white px-4 py-2.5 text-sm font-medium" disabled={busy} onclick={decline}>Skip — Decline</button>
          </div>
        </section>
      {:else if step === 'permission'}
        {#if view?.hasEnrolledVoiceprint && !enrolledNow}
          <p class="mb-4 rounded-lg border border-green-line bg-green-wash p-3 text-sm font-medium" data-testid="enrolled-badge">Your voiceprint is already in your TinyCloud</p>
        {:else if enrolledNow}
          <p class="mb-4 rounded-lg border border-green-line bg-green-wash p-3 text-sm font-medium">Voiceprint saved to your TinyCloud. TinyCloud received only the voiceprint, never audio.</p>
        {/if}
        <section class="rounded-xl border-2 border-primary-200 bg-white p-5" data-testid="step-permission">
          <div class="flex items-center gap-2">
            <svg aria-hidden="true" viewBox="0 0 24 24" class="h-6 w-6 shrink-0 text-primary-700" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z" /></svg>
            <h1 class="text-lg font-semibold">Biometric permission</h1>
          </div>
          {#if family}
            <div class="mt-3 rounded-lg bg-primary-50 p-3 text-primary-950" data-testid="family-scope">
              <p class="font-semibold">{family.name} <span class="text-xs font-medium text-primary-800">· Verified by OpenKey</span></p>
              <p class="mt-1 text-sm font-medium">{family.surfaces.join(' · ')}</p>
              <p class="mt-1 text-sm">Only this requester’s account, signed in separately on each device.</p>
              <p class="mt-1 break-all font-mono text-xs">{invite.requesterDid}</p>
            </div>
          {/if}
          <dl class="mt-3 space-y-2 text-sm">
            <div><dt class="text-surface-500">Who</dt><dd class="break-words"><span class="font-medium"><bdi>{invite.requesterName}</bdi> · <bdi>{invite.requesterLegalEntity}</bdi></span> <span class="text-xs text-surface-500" data-testid="who-unverified">(given by the requester, not verified by OpenKey)</span></dd></div>
            {#if family}
              {#if invite.groupName || invite.meetingId}
                <div><dt class="text-surface-500">Meeting or group</dt><dd class="break-words">{invite.groupName ?? invite.meetingId}</dd></div>
              {/if}
            {:else if invite.appName}
              <div>
                <dt class="text-surface-500">Through</dt>
                <dd class="break-words">Requested through {invite.appName} <span class="text-xs text-surface-500">(app name not verified by OpenKey{appHosts.length > 0 ? `; web address ${appHosts.join(', ')}` : ''})</span></dd>
                <dd class="text-xs text-surface-600">Only this app registration. Access is not shared across apps.</dd>
              </div>
            {/if}
            <div><dt class="text-surface-500">What</dt><dd class="break-words">{purposeLabel(invite.purpose)}. They get a yes or no answer; OpenKey never gives them your voiceprint.</dd></div>
            <div><dt class="text-surface-500">Where</dt><dd><span class="inline-block rounded-full bg-primary-50 px-2.5 py-0.5 text-xs font-medium text-primary-800" data-testid="surface-badge">{surfaceLabel(invite.processingSurface)}</span></dd></div>
          </dl>
          <label class="mt-4 block text-sm font-medium" for="bcl-duration">For how long</label>
          <select id="bcl-duration" class="mt-1 w-full rounded-lg border border-surface-300 bg-white px-3 py-2 text-base" disabled={busy}
            bind:value={durationSeconds} onchange={() => { consentChecked = false; }}>
            {#each choices as choice (choice.seconds)}
              <option value={choice.seconds}>{choice.label}</option>
            {/each}
          </select>
          {#if family}
            <p class="mt-1 text-xs text-surface-600">Expires {durationLabel(durationSeconds)} after approval. Never renewed automatically.</p>
            <div class="mt-4 space-y-2 border-t border-surface-200 pt-3 text-sm text-surface-700">
              <p>Approval replaces any previous all-device approval for this account. Separate single-app permissions keep their original expiry. Denying changes nothing.</p>
              <p><strong>Revoke in OpenKey Settings → Biometrics.</strong> This stops matching on all devices and also ends this account’s separate voice matching permissions for the listed apps.</p>
            </div>
          {:else}
            <p class="mt-1 text-xs text-surface-500">At most {durationLabel(Math.min(invite.durationSeconds, 365 * 86_400))}. Never renewed automatically.</p>
          {/if}
          <label class="mt-4 flex items-start gap-3 text-sm">
            <input type="checkbox" class="mt-0.5 h-5 w-5 shrink-0" disabled={busy} bind:checked={consentChecked} data-testid="permission-checkbox" />
            {#if family}
              <span>I allow this account to match my voice across all four {family.name} apps for {durationLabel(durationSeconds)}.</span>
            {:else}
              <span>I explicitly allow {invite.requesterName} to match against my voiceprint for this purpose and time.</span>
            {/if}
          </label>
          {#if invite.callbackHost}
            <p class="mt-4 break-words text-xs text-surface-600" data-testid="callback-host">When you answer, you will return to {invite.callbackHost}</p>
          {/if}
          <div class="mt-5 grid grid-cols-2 gap-3">
            <button class="rounded-lg border border-surface-300 bg-white px-4 py-2.5 text-sm font-medium" disabled={busy} onclick={decline}>Deny</button>
            <button class="rounded-lg border border-surface-950 bg-surface-950 px-4 py-2.5 text-sm font-medium text-white disabled:opacity-50" disabled={busy || !consentChecked} onclick={allow}>Allow Biometric Access</button>
          </div>
        </section>
      {:else if step === 'done' && callback}
        <section class="rounded-xl border border-surface-200 bg-white p-5" data-testid="step-done">
          <h1 class="text-lg font-semibold">Done</h1>
          <p class="mt-2 text-sm text-surface-600">
            <bdi>{invite.requesterName}</bdi> can match against your voiceprint{#if family} in {family.name} ({family.surfaces.join(', ')}){/if} until {new Date(callback.expiresAt).toLocaleString()}.
            They received a match-only permission. OpenKey never gives them your voiceprint.
            {#if callback.optionalDisplayName}
              Transcript name: <bdi>{callback.optionalDisplayName}</bdi>.
            {/if}
          </p>
          <p class="mt-2 break-all text-xs text-surface-500">Receipt: {callback.delegationCid}</p>
          <div class="mt-4 flex flex-col gap-2">
            <a class="text-sm underline" href={BIOMETRICS_SETTINGS_PATH}>View receipts or revoke access in OpenKey Settings → Biometrics</a>
            {#if redirectUrl}
              <a class="inline-block rounded-lg bg-surface-950 px-4 py-2.5 text-center text-sm font-medium text-white" href={redirectUrl} data-testid="return-link">Return to {invite.requesterName}</a>
            {/if}
          </div>
        </section>
      {/if}
    {/if}
  </div>
</main>
