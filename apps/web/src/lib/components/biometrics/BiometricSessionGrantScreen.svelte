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

  onMount(async () => {
    if (copy) return;
    try {
      copy = await loadBiometricsCopy(fetchImpl);
    } catch {
      loadError = 'The consent text could not be loaded. You can decline and continue.';
    }
  });
</script>

<div class="flex flex-col gap-2 flex-1" data-testid="biometric-session-grant">
  {#if showTitle}
    <h2 class="text-base font-semibold text-surface-900">Voiceprint access for {requesterHost}</h2>
  {/if}
  <p class="text-xs leading-relaxed text-surface-600">
    <span class="font-medium text-surface-800" data-testid="biometric-session-grant-host">{requesterHost}</span> asks to
    {canEnroll ? 'save a voiceprint of your voice and check your voice against it' : 'check your voice against your saved voiceprint'}.
  </p>
  {#if ask.legalEntity}
    <p class="text-xs text-surface-500" data-testid="biometric-session-grant-entity">
      The site says it is operated by {ask.legalEntity}. OpenKey has not checked this.
    </p>
  {/if}
  <div class="rounded-xl border border-surface-200 bg-surface-50 p-2.5 text-[11px] leading-snug text-surface-700 flex flex-col gap-1">
    <div><span class="font-medium text-surface-900">Purpose:</span> {ask.purpose}</div>
    <div><span class="font-medium text-surface-900">Kept:</span> {ask.retention}</div>
    <div><span class="font-medium text-surface-900">For:</span> {describeDuration(ask.durationSeconds)}, unless you revoke it sooner</div>
    {#if canEnroll}
      <div>{requesterHost} makes your voiceprint on your device. OpenKey receives only a voiceprint, never audio.</div>
    {/if}
    <div>Your voiceprint is kept in your Biometrics space, on the storage node shown on this screen. The site gets yes or no answers, never the voiceprint.</div>
    {#if canEnroll}
      <div>The site can save a voiceprint only if you do not have one yet. Replacing it is up to you, in OpenKey.</div>
    {/if}
    <div>You can revoke this or delete your voiceprint in Settings → Biometrics.</div>
  </div>

  <BiometricStorageHost load={() => loadBiometricsStorage(fetchImpl)} bind:value={storageHost} disabled={busy} />

  {#if copy?.text}
    <details class="text-xs text-surface-600">
      <summary class="cursor-pointer">Biometric consent terms</summary>
      <p class="whitespace-pre-line mt-2">{copy.text}</p>
    </details>
  {/if}

  {#if loadError}
    <Card class="bg-red-500/10 border-red-500 text-red-500 p-3 text-xs" role="alert">{loadError}</Card>
  {:else if copy && !copy.enabled}
    <Card class="p-3 text-xs" role="status">Voiceprint access is not available right now. You can continue without it.</Card>
  {/if}
  {#if error}
    <Card class="bg-red-500/10 border-red-500 text-red-500 p-3 text-xs" role="alert">{error}</Card>
  {/if}

  <label class="flex gap-2 items-start text-xs leading-snug text-surface-800 cursor-pointer">
    <input type="checkbox" class="mt-0.5 shrink-0" bind:checked disabled={!copy?.enabled || busy} data-testid="biometric-session-grant-check" />
    <span>I am 18 or older and I explicitly agree to {requesterHost} using my voiceprint as described above.</span>
  </label>

  <div class="flex gap-2.5 pt-1">
    <Button variant="secondary" size="sm" class="flex-1 rounded-xl" onclick={ondecline} disabled={busy}>Decline</Button>
    <Button size="sm" class="flex-1 rounded-xl" onclick={() => copy && onagree(copy, storageHost)} disabled={!canAgree}>Agree</Button>
  </div>
</div>
