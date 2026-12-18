<script lang="ts">
  // Account -> Devices: the apps this account chose not to be asked again for during a session, with Stop on each.
  import { onMount } from 'svelte';
  import { api } from '$lib/api';
  import Button from '$lib/components/ui/button.svelte';
  import { approvalSkipCopy, approvalSkipsCopy as text, type ApprovalSessionTrustEntry } from '$lib/approval-step-up';

  let trusts = $state<ApprovalSessionTrustEntry[] | null>(null);
  let loadError = $state('');
  let error = $state('');
  let busyId = $state<string | null>(null);

  async function load() {
    loadError = '';
    try {
      const result = await api.approvalStepUp.listTrusts();
      trusts = Array.isArray(result?.trusts) ? result.trusts : [];
    } catch {
      loadError = text.loadFailed;
    }
  }

  onMount(() => {
    void load();
  });

  async function stop(trust: ApprovalSessionTrustEntry) {
    if (busyId) return;
    busyId = trust.id;
    error = '';
    try {
      await api.approvalStepUp.stopTrust(trust.id).catch((cause: { status?: number }) => {
        if (cause?.status !== 404) throw cause;
      });
      await load();
    } catch {
      error = approvalSkipCopy.stopFailed;
    } finally {
      busyId = null;
    }
  }

  function when(value: string | null): string {
    if (!value) return '';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? '' : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }
</script>

<div>
  <h2 class="text-xl font-semibold text-surface-900">{text.title}</h2>
  <p class="mt-1 text-sm text-surface-500">{text.help}</p>

  {#if error}<p role="alert" class="mt-4 text-sm text-red-600">{error}</p>{/if}

  {#if loadError}
    <p role="alert" class="mt-4 text-sm text-red-600">{loadError}</p>
  {:else if trusts === null}
    <p class="mt-4 text-sm text-surface-400">Loading...</p>
  {:else if trusts.length === 0}
    <p class="mt-4 text-sm text-surface-500">{text.empty}</p>
  {:else}
    <ul class="mt-4 flex flex-col gap-3">
      {#each trusts as trust (trust.id)}
        <li class="flex flex-col gap-3 rounded-xl border border-surface-200 bg-surface-50 p-4 sm:flex-row sm:items-center sm:justify-between" data-testid="approval-skip">
          <div class="min-w-0">
            <p class="break-words font-semibold text-surface-900">{trust.callerLabel}</p>
            <p class="mt-1 text-sm text-surface-500">
              {trust.current ? text.thisDevice : text.otherDevice}
              {#if when(trust.lastUsedAt)} · Last used {when(trust.lastUsedAt)}{/if}
              {#if when(trust.expiresAt)} · Until {when(trust.expiresAt)}{/if}
            </p>
          </div>
          <Button variant="secondary" size="sm" onclick={() => void stop(trust)} disabled={busyId !== null}>
            {busyId === trust.id ? approvalSkipCopy.stopping : text.stop}
          </Button>
        </li>
      {/each}
    </ul>
  {/if}
</div>
