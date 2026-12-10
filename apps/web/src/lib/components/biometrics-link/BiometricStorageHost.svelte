<!--
  Where the voiceprint template is stored. Asks only when the owner has a node besides TinyCloud's (TinyCloud
  preselected, choices from their own space registry only); otherwise one line naming the node. The server checks
  the chosen host again. The choices come from the consent link (`linkId`) or from `load`.
-->
<script lang="ts">
  import { onMount } from 'svelte';
  import { consentLinkApi, initialStorageHost, type StorageChoices } from '$lib/biometrics-consent-link';

  let { linkId, load, value = $bindable(null), disabled = false }: {
    linkId?: string;
    load?: () => Promise<StorageChoices | null>;
    value?: string | null;
    disabled?: boolean;
  } = $props();

  let choices = $state<StorageChoices | null>(null);

  onMount(() => {
    let cancelled = false;
    (load ? load() : consentLinkApi.storage(linkId ?? '')).then((answer) => {
      if (cancelled) return;
      if (!answer || !Array.isArray(answer.hosts)) return;
      choices = answer;
      value = initialStorageHost(answer);
    }).catch(() => {
      // Without an answer the server stores on TinyCloud's node, as when nothing is chosen.
    });
    return () => { cancelled = true; };
  });

  const stored = $derived(choices && !choices.choose ? choices.hosts[0] ?? null : null);
</script>

{#if choices?.choose}
  <fieldset class="mt-1" data-testid="storage-host-chooser">
    <legend class="text-xs font-medium text-surface-800">Where should your biometric data live?</legend>
    <div class="mt-1.5 grid gap-1.5">
      {#each choices.hosts as option (option.host)}
        <label class="flex items-center gap-2.5 rounded-lg border border-surface-200 px-3 py-1.5 text-xs">
          <input type="radio" name="storage-host" value={option.host} bind:group={value} {disabled} />
          <span class="break-all">{option.tinycloud ? 'TinyCloud' : option.hostname}</span>
        </label>
      {/each}
    </div>
  </fieldset>
{:else if stored}
  <p class="mt-1 break-all text-xs text-surface-600" data-testid="storage-host">Stored on {stored.hostname}</p>
{/if}
