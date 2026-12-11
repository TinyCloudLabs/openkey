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
  <fieldset data-testid="storage-host-chooser">
    <legend class="text-xs font-medium text-surface-700">Where should your biometric data live?</legend>
    <div class={choices.hosts.length === 2 ? 'mt-1.5 grid grid-cols-2 gap-1.5' : 'mt-1.5 grid gap-1.5'}>
      {#each choices.hosts as option (option.host)}
        {@const labelText = option.tinycloud ? 'TinyCloud' : option.hostname}
        <label
          class="flex items-center gap-2 rounded-xl border px-2.5 py-1.5 text-xs cursor-pointer transition-colors {value === option.host ? 'border-surface-900 bg-surface-50 text-surface-900 font-medium' : 'border-surface-200 bg-white text-surface-700 hover:border-surface-300'}"
          title={labelText}
        >
          <input type="radio" class="shrink-0 accent-surface-900" name="storage-host" value={option.host} bind:group={value} {disabled} />
          <span class="truncate">{labelText}</span>
        </label>
      {/each}
    </div>
  </fieldset>
{:else if stored}
  <div class="flex items-center justify-between gap-2 rounded-xl border border-surface-200 bg-surface-50/70 px-3 py-1.5 text-xs" data-testid="storage-host">
    <span class="text-surface-500">Stored on </span>
    <span class="font-medium text-surface-900 break-all">{stored.hostname}</span>
  </div>
{/if}
