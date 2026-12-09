<script lang="ts">
  import { page } from '$app/stores';
  import Delegate from '../../delegate/+page.svelte';
  import BiometricConsentLinkFlow from '$lib/components/biometrics-link/BiometricConsentLinkFlow.svelte';
</script>

{#key $page.params.id}
  {#if $page.url.searchParams.get('flow') === 'biometric' || ($page.params.id ?? '').startsWith('bcl_')}
    <!-- Biometric consent link: bare /a/bcl_… from sdk-core biometricConsentLinkUrl, or legacy ?flow=biometric (Details: TC-4610). -->
    <BiometricConsentLinkFlow linkId={$page.params.id ?? ''} />
  {:else}
    <Delegate />
  {/if}
{/key}
