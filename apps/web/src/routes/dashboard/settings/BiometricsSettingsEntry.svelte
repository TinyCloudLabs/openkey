<script lang="ts">
  // Settings -> Biometrics entry (TC-4608): shown while the feature is on, or whenever the account has any
  // biometric history, so what was given can always be found, seen and taken back.
  import { onMount } from 'svelte';
  import { API_BASE } from '$lib/auth-client';
  import {
    BIOMETRICS_SETTINGS_PATH,
    biometricsCopy as text,
    loadBiometricsOverview,
    showsBiometricsEntry,
  } from '$lib/biometrics-settings';
  import Card from '$lib/components/ui/card.svelte';

  let visible = $state(false);

  onMount(() => {
    void loadBiometricsOverview(API_BASE).then((overview) => { visible = showsBiometricsEntry(overview); }).catch(() => {});
  });
</script>

{#if visible}
  <Card id="biometrics" class="mt-6">
    <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
      <div class="max-w-xl">
        <h2 class="text-xl font-semibold text-surface-900">{text.entryTitle}</h2>
        <p class="mt-1 text-sm text-surface-500">{text.entryBody}</p>
      </div>
      <a
        href={BIOMETRICS_SETTINGS_PATH}
        class="inline-flex h-10 shrink-0 items-center justify-center rounded-full border border-surface-300 bg-white px-4 text-sm font-semibold text-surface-800 transition-colors hover:border-surface-500 hover:bg-surface-50"
      >
        {text.entryAction}
      </a>
    </div>
  </Card>
{/if}
