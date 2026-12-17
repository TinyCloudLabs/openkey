<script lang="ts">
  // The standalone voiceprint release page. Readable before sign-in (copy and policy link load without a
  // session); signing needs a session and the server flag. An optional `returnTo` (validated with the same
  // rules as sign-in redirects) offers a way back, e.g. to the /delegate request that needed a release.
  // Details: TC-4607
  import { onMount } from 'svelte';
  import { page } from '$app/stores';
  import BiometricReleaseScreen from '$lib/components/biometrics/BiometricReleaseScreen.svelte';
  import { fetchBiometricStatus, type BiometricStatus } from '$lib/biometrics-consent';
  import { normalizeAuthReturnTo } from '$lib/auth-flow';

  let status = $state<BiometricStatus | null>(null);
  let checked = $state(false);

  const returnTo = $derived.by(() => {
    const value = normalizeAuthReturnTo($page.url.searchParams.get('returnTo'), $page.url.origin);
    // Only same-origin relative paths; never loop back to this page.
    if (!value || !value.startsWith('/') || value.startsWith('/biometrics/release')) return null;
    return value;
  });
  const signInHref = $derived(
    `/auth/login?redirect=${encodeURIComponent(
      returnTo ? `/biometrics/release?returnTo=${encodeURIComponent(returnTo)}` : '/biometrics/release',
    )}`,
  );

  onMount(() => {
    fetchBiometricStatus()
      .then((value) => { status = value; })
      .catch(() => { status = null; })
      .finally(() => { checked = true; });
  });
</script>

<svelte:head>
  <title>Voice recognition release · OpenKey</title>
</svelte:head>

<div class="min-h-screen bg-surface-50">
  {#if checked && status?.hasActiveRelease}
    <p class="mx-auto max-w-[40rem] px-4 pt-6 text-sm text-surface-700" role="status" data-testid="biometric-active-release">
      You already have an active voiceprint release. You can withdraw it in your OpenKey Settings.
      {#if returnTo}<a class="underline" href={returnTo} data-testid="biometric-active-release-return">Go back</a>{/if}
    </p>
  {/if}
  <BiometricReleaseScreen signedIn={checked && status !== null} {signInHref} returnHref={returnTo} />
</div>
