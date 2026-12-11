<script lang="ts">
  // Second screen of a sign-in that also asks for voiceprint access. The checkbox starts unticked and Decline is
  // as prominent as Agree; declining still completes the sign-in. The consent copy, version and digest come from
  // `GET /api/biometrics/copy`.
  import { onMount } from 'svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import BiometricStorageHost from '$lib/components/biometrics-link/BiometricStorageHost.svelte';
  import {
    describeDuration,
    loadBiometricsCopy,
    loadBiometricsStorage,
    type BiometricsAsk,
    type BiometricsCopy,
  } from '$lib/biometrics-session-grant';

  interface Props {
    ask: BiometricsAsk;
    /** The verified requesting site, shown as its host. */
    requesterHost: string;
    busy?: boolean;
    error?: string;
    copy?: BiometricsCopy | null;
    fetchImpl?: typeof fetch;
    showTitle?: boolean;
    /** `storageHost`: the node chosen for the voiceprint (null: TinyCloud's node). */
    onagree: (copy: BiometricsCopy, storageHost: string | null) => void;
    ondecline: () => void;
  }

  let { ask, requesterHost, busy = false, error = '', copy: initialCopy = null, fetchImpl, showTitle = true, onagree, ondecline }: Props = $props();

  // svelte-ignore state_referenced_locally
  let copy = $state<BiometricsCopy | null>(initialCopy);
  let loadError = $state('');
  let checked = $state(false);
  let storageHost = $state<string | null>(null);

  const canEnroll = $derived(ask.actions.includes('enroll'));
  const canAgree = $derived(copy?.enabled === true && checked && !busy);

  /** Unwrap hard line breaks inside paragraphs from server consent copy so lines flow cleanly inside narrow modals. */
  function consentParagraphs(text: string): string[] {
    return text
      .split(/\n{2,}/)
      .map((para) => para.replace(/\s*\n\s*/g, ' ').trim())
      .filter(Boolean);
  }

  onMount(async () => {
    if (copy) return;
    try {
      copy = await loadBiometricsCopy(fetchImpl);
    } catch {
      loadError = 'The consent text could not be loaded. You can decline and continue.';
    }
  });
</script>

<div class="flex flex-col gap-2.5 flex-1" data-testid="biometric-session-grant">
  {#if showTitle}
    <h2 class="text-base font-semibold text-surface-900">Voiceprint access for {requesterHost}</h2>
  {/if}
  <p class="text-xs leading-snug text-surface-600">
    <span class="font-semibold text-surface-900" data-testid="biometric-session-grant-host">{requesterHost}</span> asks to
    {canEnroll ? 'save a voiceprint of your voice and check your voice against it' : 'check your voice against your saved voiceprint'}.
  </p>
  {#if ask.legalEntity}
    <p class="text-[11px] leading-snug text-surface-500" data-testid="biometric-session-grant-entity">
      The site says it is operated by {ask.legalEntity}. OpenKey has not checked this.
    </p>
  {/if}
  <div class="rounded-xl border border-surface-200 bg-surface-50/70 divide-y divide-surface-200/80">
    <dl class="grid grid-cols-[50px_1fr] gap-x-2 gap-y-1 px-3 py-2 text-xs leading-snug">
      <dt class="font-medium text-surface-500">Purpose</dt>
      <dd class="text-surface-900">{ask.purpose}</dd>
      <dt class="font-medium text-surface-500">Kept</dt>
      <dd class="text-surface-800">{ask.retention}</dd>
      <dt class="font-medium text-surface-500">Access</dt>
      <dd class="text-surface-800">{describeDuration(ask.durationSeconds)}, unless you revoke it sooner</dd>
    </dl>
    <div class="flex flex-col gap-1 px-3 py-2 text-[11.5px] leading-snug text-surface-600">
      {#if canEnroll}
        <p>{requesterHost} makes your voiceprint on your device. TinyCloud receives only a voiceprint, never audio.</p>
      {/if}
      <p>Kept in your Biometrics space, on the storage node shown on this screen. The site gets yes or no answers, never the voiceprint.</p>
      {#if canEnroll}
        <p>Can save a voiceprint only if you do not have one yet. Replace, revoke, or delete anytime in Settings → Biometrics.</p>
      {:else}
        <p>Revoke this or delete your voiceprint anytime in Settings → Biometrics.</p>
      {/if}
    </div>
  </div>

  <BiometricStorageHost load={() => loadBiometricsStorage(fetchImpl)} bind:value={storageHost} disabled={busy} />

  {#if copy?.text}
    <details class="group rounded-xl border border-surface-200 bg-white text-xs text-surface-700">
      <summary class="flex items-center justify-between px-3 py-1.5 cursor-pointer select-none font-medium text-surface-700 hover:text-surface-900 list-none [&::-webkit-details-marker]:hidden">
        <span>Biometric consent terms</span>
        <svg class="w-3.5 h-3.5 text-surface-400 transition-transform group-open:rotate-180" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
          <path stroke-linecap="round" stroke-linejoin="round" d="M19 9l-7 7-7-7" />
        </svg>
      </summary>
      <div class="max-h-32 overflow-y-auto border-t border-surface-200/80 px-3 py-2 space-y-2 text-[11px] leading-relaxed text-surface-600" data-testid="biometric-consent-terms-body">
        {#each consentParagraphs(copy.text) as paragraph}
          <p>{paragraph}</p>
        {/each}
      </div>
    </details>
  {/if}

  {#if loadError}
    <div class="rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-600" role="alert">{loadError}</div>
  {:else if copy && !copy.enabled}
    <div class="rounded-xl border border-surface-200 bg-surface-50 px-3 py-2 text-xs text-surface-700" role="status">Voiceprint access is not available right now. You can continue without it.</div>
  {/if}
  {#if error}
    <div class="rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-600" role="alert">{error}</div>
  {/if}

  <label class="flex gap-2 items-start rounded-xl border border-surface-200/80 bg-surface-50/50 px-3 py-2 text-xs leading-snug text-surface-800 cursor-pointer">
    <input type="checkbox" class="mt-0.5 shrink-0 accent-surface-900" bind:checked disabled={!copy?.enabled || busy} data-testid="biometric-session-grant-check" />
    <span>I am 18 or older and I explicitly agree to {requesterHost} using my voiceprint as described above.</span>
  </label>

  <div class="flex gap-2.5 pt-0.5">
    <Button variant="secondary" size="sm" class="flex-1 rounded-xl h-9" onclick={ondecline} disabled={busy}>Decline</Button>
    <Button size="sm" class="flex-1 rounded-xl h-9" onclick={() => copy && onagree(copy, storageHost)} disabled={!canAgree}>Agree</Button>
  </div>
</div>
