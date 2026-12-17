<script lang="ts">
  // The standalone biometric (voiceprint) release screen. It is its own step, never part of the Terms or sign-up.
  // The text, version, digest and policy link come from `GET /api/biometrics/copy`, so publishing a new copy
  // version changes no code here. The checkbox starts unticked; Skip is as prominent as Agree and records
  // nothing. A copy that changed while the screen was open (409 `policy_version_mismatch`) is reloaded and the
  // person is asked to confirm again. Details: TC-4607
  import { onMount } from 'svelte';
  import {
    BIOMETRIC_SURFACE_DESCRIPTIONS,
    BIOMETRIC_SURFACE_LABELS,
    DEFAULT_BIOMETRICS_POLICY_URL,
    fetchBiometricConsentCopy,
    formatReceiptBlob,
    receiptFileName,
    safePolicyUrl,
    submitBiometricRelease,
    type BiometricConsentCopy,
    type BiometricConsentRecord,
    type BiometricProcessingSurface,
    type BiometricPurpose,
    type BiometricReceipt,
  } from '$lib/biometrics-consent';

  type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

  interface Props {
    /** Initial copy (tests and harnesses); otherwise it is loaded from the server. */
    copy?: BiometricConsentCopy | null;
    signedIn?: boolean;
    signInHref?: string;
    /** A validated same-origin page to go back to once the release is signed or skipped. */
    returnHref?: string | null;
    purpose?: BiometricPurpose;
    processingSurface?: BiometricProcessingSurface;
    modelId?: string | null;
    requesterDid?: string | null;
    requesterName?: string | null;
    requesterLegalEntity?: string | null;
    expiresAt?: string | null;
    fetchImpl?: FetchLike;
    onaccepted?: (result: { record: BiometricConsentRecord; receipt: BiometricReceipt }) => void;
    onskip?: () => void;
  }

  let {
    copy: initialCopy = null,
    signedIn = false,
    signInHref = '/auth/login?redirect=%2Fbiometrics%2Frelease',
    returnHref = null,
    purpose = 'voiceprint_self',
    processingSurface = 'attested_tee',
    modelId = null,
    requesterDid = null,
    requesterName = null,
    requesterLegalEntity = null,
    expiresAt = null,
    fetchImpl,
    onaccepted,
    onskip,
  }: Props = $props();

  // svelte-ignore state_referenced_locally
  let copy = $state<BiometricConsentCopy | null>(initialCopy);
  // svelte-ignore state_referenced_locally
  let loading = $state(initialCopy === null);
  let loadError = $state('');
  let checked = $state(false);
  let submitting = $state(false);
  let submitError = $state('');
  let copyUpdated = $state(false);
  let skipped = $state(false);
  let accepted = $state<{ record: BiometricConsentRecord; receipt: BiometricReceipt } | null>(null);

  const policyUrl = $derived(safePolicyUrl(copy?.policyUrl ?? DEFAULT_BIOMETRICS_POLICY_URL));
  const enabled = $derived(copy?.enabled === true);
  const forSomeoneElse = $derived(purpose !== 'voiceprint_self');
  const canAgree = $derived(Boolean(copy) && enabled && signedIn && checked && !submitting);

  /** Loads the current copy. Returns true only when fresh copy arrived without a load error. */
  async function loadCopy(): Promise<boolean> {
    loading = true;
    loadError = '';
    try {
      copy = await fetchBiometricConsentCopy(fetchImpl);
      return true;
    } catch (e) {
      loadError = e instanceof Error ? e.message : 'Could not load the consent text.';
      return false;
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    if (!copy) void loadCopy();
  });

  async function agree(): Promise<void> {
    if (!canAgree || !copy) return;
    submitting = true;
    submitError = '';
    copyUpdated = false;
    try {
      const result = await submitBiometricRelease({
        ageVerified18Plus: true,
        policyVersion: copy.policyVersion,
        copySha256: copy.copySha256,
        signatureMethod: 'openkey_esign_checkbox',
        purpose,
        processingSurface,
        modelId,
        requesterDid: forSomeoneElse ? requesterDid : null,
        requesterName: forSomeoneElse ? requesterName : null,
        requesterLegalEntity: forSomeoneElse ? requesterLegalEntity : null,
        expiresAt,
      }, fetchImpl);
      if (result.ok) {
        accepted = { record: result.record, receipt: result.receipt };
        onaccepted?.(accepted);
        return;
      }
      if (result.reason === 'policy_version_mismatch') {
        // The text changed: show the current version and ask again from an unticked box.
        checked = false;
        // Only claim the text was updated when the current version actually loaded; otherwise the load
        // error (with its retry) is what the person sees.
        copyUpdated = await loadCopy();
        return;
      }
      if (result.reason === 'biometrics_disabled') {
        if (copy) copy = { ...copy, enabled: false };
        return;
      }
      if (result.reason === 'signed_out') {
        submitError = 'Your session ended. Sign in again to continue.';
        return;
      }
      submitError = 'The release could not be recorded. Nothing was saved. Try again.';
    } catch {
      submitError = 'The release could not be recorded. Nothing was saved. Try again.';
    } finally {
      submitting = false;
    }
  }

  function skip(): void {
    checked = false;
    skipped = true;
    onskip?.();
  }

  function downloadReceipt(): void {
    if (!accepted) return;
    const blob = formatReceiptBlob(accepted.receipt);
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = receiptFileName(accepted.record.id);
    link.rel = 'noopener';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }
</script>

<main class="bio-release" data-testid="biometric-release-screen" aria-labelledby="bio-release-title">
  <header class="bio-release__header">
    <p class="bio-release__eyebrow">Biometric consent · separate from the Terms of Service</p>
    <h1 id="bio-release-title" class="bio-release__title">Voice recognition release</h1>
    <p class="bio-release__policy">
      Read the
      <a
        data-testid="biometric-policy-link"
        href={policyUrl}
        target="_blank"
        rel="noopener noreferrer"
      >Biometric Information Privacy Policy</a>
      before you decide.
    </p>
  </header>

  {#if accepted}
    <section class="bio-release__done" role="status" data-testid="biometric-release-confirmation">
      <h2>Release signed</h2>
      <p>
        Your signed release (policy version <code>{accepted.record.policyVersion}</code>) is recorded.
        You can withdraw it at any time in your OpenKey Settings.
      </p>
      {#if returnHref}
        <a class="bio-release__return" href={returnHref} data-testid="biometric-release-return">Continue where you left off</a>
      {/if}
      <button type="button" class="bio-btn bio-btn--primary" data-testid="biometric-receipt-download" onclick={downloadReceipt}>
        Download receipt (JSON)
      </button>
    </section>
  {:else if skipped}
    <section class="bio-release__done" role="status" data-testid="biometric-release-skipped">
      <h2>No voiceprint was created</h2>
      <p>
        Nothing was recorded. Manual speaker labels and meeting display names keep working, with no loss of
        features. You can come back to this screen later.
      </p>
      {#if returnHref}
        <a class="bio-release__return" href={returnHref} data-testid="biometric-release-return">Go back</a>
      {/if}
    </section>
  {:else}
    {#if loading}
      <p class="bio-release__muted" role="status">Loading the consent text…</p>
    {:else if loadError}
      <div class="bio-release__error" role="alert">
        {loadError}
        <button type="button" class="bio-link" onclick={() => void loadCopy()}>Try again</button>
      </div>
    {/if}

    {#if copy}
      {#if !enabled}
        <div class="bio-release__notice" role="status" data-testid="biometric-disabled">
          Voice recognition is not available right now, so no release can be signed. Nothing has been recorded.
        </div>
      {/if}
      {#if copyUpdated}
        <div class="bio-release__notice" role="alert" data-testid="biometric-copy-updated">
          The consent text was updated (now version <code>{copy.policyVersion}</code>). Read the current text below
          and confirm again.
        </div>
      {/if}

      <section class="bio-release__copy" aria-label="Consent text">
        <p class="bio-release__version">
          Policy version <code data-testid="biometric-policy-version">{copy.policyVersion}</code>
        </p>
        <div class="bio-release__text" data-testid="biometric-copy-text">{copy.text}</div>
      </section>

      <section class="bio-release__facts" aria-label="Processing details">
        <p>
          <span class="bio-release__label">Processing:</span>
          <span data-testid="biometric-processing-surface">{BIOMETRIC_SURFACE_LABELS[processingSurface]}</span>
        </p>
        <p class="bio-release__muted">{BIOMETRIC_SURFACE_DESCRIPTIONS[processingSurface]}</p>
        {#if forSomeoneElse}
          <p data-testid="biometric-requester">
            <span class="bio-release__label">Requested by:</span>
            {requesterName ?? 'Unnamed requester'}
            {#if requesterLegalEntity}({requesterLegalEntity}){:else}<span class="bio-release__flag">(legal entity not provided)</span>{/if}
          </p>
        {/if}
      </section>

      {#if !signedIn && enabled}
        <p class="bio-release__notice" data-testid="biometric-sign-in">
          <a href={signInHref}>Sign in</a> to sign this release. You can read the policy first.
        </p>
      {/if}

      <label class="bio-release__check">
        <input
          type="checkbox"
          data-testid="biometric-release-checkbox"
          bind:checked
          disabled={!enabled || submitting}
        />
        <span>
          I confirm that I am 18 or older, and I give my explicit electronic consent, as my written release, to the
          collection, storage and use of my voiceprint (biometric data) as described above and in the Biometric
          Information Privacy Policy.
        </span>
      </label>
    {/if}

    {#if submitError}
      <div class="bio-release__error" role="alert">{submitError}</div>
    {/if}

    <div class="bio-release__actions">
      <button
        type="button"
        class="bio-btn bio-btn--secondary"
        data-testid="biometric-release-skip"
        onclick={skip}
        disabled={submitting}
      >
        Skip — Do Not Create a Voiceprint
      </button>
      <button
        type="button"
        class="bio-btn bio-btn--primary"
        data-testid="biometric-release-agree"
        onclick={() => void agree()}
        disabled={!canAgree}
      >
        {submitting ? 'Signing…' : 'I Agree & Electronically Sign Release'}
      </button>
    </div>
  {/if}
</main>

<style>
  .bio-release {
    box-sizing: border-box;
    width: 100%;
    max-width: 40rem;
    margin: 0 auto;
    padding: 1.5rem 1rem 2rem;
    display: flex;
    flex-direction: column;
    gap: 1rem;
    overflow-wrap: anywhere;
    color: #0f172a;
  }
  .bio-release__header { display: flex; flex-direction: column; gap: 0.35rem; }
  .bio-release__eyebrow {
    margin: 0;
    font-size: 0.7rem;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #0f766e;
  }
  .bio-release__title { margin: 0; font-size: 1.35rem; font-weight: 650; }
  .bio-release__policy { margin: 0; font-size: 0.9rem; }
  .bio-release__policy a, .bio-release__notice a { color: #0f766e; text-decoration: underline; }
  .bio-release__copy {
    border: 1px solid #cbd5e1;
    border-radius: 0.75rem;
    background: #f8fafc;
    padding: 0.75rem;
  }
  .bio-release__version { margin: 0 0 0.5rem; font-size: 0.8rem; color: #475569; }
  .bio-release__text {
    white-space: pre-line;
    font-size: 0.88rem;
    line-height: 1.5;
    max-height: 22rem;
    overflow-y: auto;
  }
  .bio-release__facts { display: flex; flex-direction: column; gap: 0.25rem; font-size: 0.88rem; }
  .bio-release__facts p { margin: 0; }
  .bio-release__label { font-weight: 600; }
  .bio-release__muted { color: #475569; font-size: 0.85rem; }
  .bio-release__flag { color: #b45309; }
  .bio-release__notice {
    margin: 0;
    border: 1px solid #fcd34d;
    background: #fffbeb;
    color: #78350f;
    border-radius: 0.75rem;
    padding: 0.6rem 0.75rem;
    font-size: 0.88rem;
  }
  .bio-release__error {
    border: 1px solid #fecaca;
    background: #fef2f2;
    color: #b91c1c;
    border-radius: 0.75rem;
    padding: 0.6rem 0.75rem;
    font-size: 0.88rem;
  }
  .bio-release__check {
    display: flex;
    align-items: flex-start;
    gap: 0.6rem;
    font-size: 0.9rem;
    line-height: 1.45;
    cursor: pointer;
  }
  .bio-release__check input { margin-top: 0.2rem; width: 1.1rem; height: 1.1rem; flex: 0 0 auto; }
  .bio-release__actions {
    display: flex;
    flex-direction: column;
    gap: 0.6rem;
  }
  @media (min-width: 640px) {
    .bio-release__actions { flex-direction: row; }
    .bio-release__actions .bio-btn { flex: 1 1 0; }
  }
  .bio-release__done {
    border: 1px solid #99f6e4;
    background: #f0fdfa;
    border-radius: 0.75rem;
    padding: 1rem;
    display: flex;
    flex-direction: column;
    gap: 0.6rem;
  }
  .bio-release__done h2 { margin: 0; font-size: 1.05rem; }
  .bio-release__done p { margin: 0; font-size: 0.9rem; }
  .bio-release__return { color: #0f766e; text-decoration: underline; font-size: 0.9rem; font-weight: 600; }
  .bio-btn {
    box-sizing: border-box;
    width: 100%;
    min-height: 2.75rem;
    padding: 0.6rem 1rem;
    border-radius: 0.75rem;
    font-size: 0.95rem;
    font-weight: 600;
    line-height: 1.25;
    white-space: normal;
    text-align: center;
    cursor: pointer;
  }
  .bio-btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .bio-btn--primary { border: 2px solid #0f172a; background: #0f172a; color: #fff; }
  .bio-btn--secondary { border: 2px solid #0f172a; background: #fff; color: #0f172a; }
  .bio-link {
    margin-left: 0.5rem;
    background: none;
    border: none;
    padding: 0;
    color: inherit;
    text-decoration: underline;
    cursor: pointer;
  }
</style>
