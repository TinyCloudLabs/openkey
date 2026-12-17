<script lang="ts">
  // Hosted biometric consent link (Details: TC-4610).
  import { page } from '$app/stores';
  import BiometricConsentLinkFlow from '$lib/components/biometrics-link/BiometricConsentLinkFlow.svelte';
</script>

<svelte:head>
  <title>Voice recognition request · OpenKey</title>
</svelte:head>

{#key $page.params.id}
  <BiometricConsentLinkFlow linkId={$page.params.id ?? ''} />
{/key}
