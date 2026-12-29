<script lang="ts">
  // Settings -> Biometrics (TC-4608): voiceprint metadata, 1-tap revocation of each access, consent receipts,
  // the activity log, and "Delete my voiceprint". Seeing, revoking and deleting work whatever the feature flag.
  // Details: TC-4608
  import { goto } from '$app/navigation';
  import { tick } from 'svelte';
  import { API_BASE, authClient } from '$lib/auth-client';
  import {
    BIOMETRICS_SETTINGS_PATH,
    BiometricsSettingsError,
    biometricsCopy as text,
    deleteVoiceprint,
    downloadBiometricReceipt,
    formatBiometricsDate,
    loadBiometricsOverview,
    revokeBiometricDelegation,
    type BiometricsDelegation,
    type BiometricsOverview,
  } from '$lib/biometrics-settings';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';

  const session = authClient.useSession();

  let overview = $state<BiometricsOverview | null>(null);
  let loadError = $state('');
  let loadedUserId: string | null = null;
  let sessionEpoch = 0;
  let revokingCid = $state<string | null>(null);
  let notice = $state('');
  let error = $state('');
  let deletePending = $state(false);
  let confirmingDelete = $state(false);
  let deleting = $state(false);
  let downloadingId = $state<string | null>(null);
  let cancelButton = $state<HTMLButtonElement | null>(null);
  let returnFocus: HTMLElement | null = null;

  function hasDeletableState(next: BiometricsOverview): boolean {
    return next.status.templateStored || next.status.hasActiveRelease || next.delegations.length > 0;
  }

  function applyOverview(next: BiometricsOverview) {
    overview = next;
    if (next.status.voiceprint === 'deleted' || next.status.voiceprint === 'active' || !hasDeletableState(next)) {
      deletePending = false;
    }
  }

  function resetAccountState(userId: string | null) {
    sessionEpoch += 1;
    loadedUserId = userId;
    overview = null;
    loadError = '';
    deletePending = false;
    confirmingDelete = false;
    deleting = false;
    revokingCid = null;
    downloadingId = null;
    error = '';
    notice = '';
  }

  const metadata = $derived(overview?.voiceprintMetadata ?? null);
  const canDelete = $derived(!!overview && hasDeletableState(overview));
  const activity = $derived(overview ? [...overview.activityLog].reverse() : []);

  $effect(() => {
    if ($session.isPending) return;
    const userId = $session.data?.user?.id ?? null;
    if (!userId) {
      resetAccountState(null);
      goto(`/auth/login?redirect=${encodeURIComponent(BIOMETRICS_SETTINGS_PATH)}`);
    } else if (userId !== loadedUserId) {
      resetAccountState(userId);
      void load(sessionEpoch);
    }
  });

  async function load(expectedEpoch = sessionEpoch) {
    loadError = '';
    try {
      const next = await loadBiometricsOverview(API_BASE);
      if (expectedEpoch !== sessionEpoch) return;
      applyOverview(next);
    } catch (cause) {
      if (expectedEpoch !== sessionEpoch) return;
      loadError = cause instanceof Error ? cause.message : text.loadFailed;
    }
  }

  async function revoke(delegation: BiometricsDelegation) {
    if (revokingCid || deleting) return;
    const epoch = sessionEpoch;
    revokingCid = delegation.delegationCid;
    notice = '';
    error = '';
    const name = text.requesterLabel(delegation);
    try {
      const result = await revokeBiometricDelegation(API_BASE, delegation.delegationCid);
      if (epoch !== sessionEpoch) return;
      applyOverview(result.overview);
      const parts = [delegation.family ? text.revokedFamily(name, delegation.family.name) : text.revoked(name)];
      if (result.webhooks.length > 0) {
        parts.push(result.webhooks.every((report) => report.delivered) ? text.notified : text.notNotified);
      }
      notice = parts.join(' ');
    } catch (cause) {
      if (epoch !== sessionEpoch) return;
      // `node_revocation_failed`: nothing was recorded, so the delegation stays listed and its button retries.
      error = cause instanceof BiometricsSettingsError && cause.code === 'node_revocation_failed'
        ? text.nodeRevocationFailed
        : cause instanceof Error ? cause.message : text.revokeFailed;
      if (cause instanceof BiometricsSettingsError && (cause.code === 'not_active' || cause.code === 'not_found')) await load(epoch);
    } finally {
      if (epoch === sessionEpoch) revokingCid = null;
    }
  }

  function requestDelete() {
    if (deleting) return;
    returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    confirmingDelete = true;
    void tick().then(() => cancelButton?.focus());
  }

  function dismissDelete() {
    confirmingDelete = false;
    void tick().then(() => returnFocus?.focus());
  }

  async function confirmDelete() {
    if (deleting) return;
    const epoch = sessionEpoch;
    confirmingDelete = false;
    deleting = true;
    error = '';
    notice = '';
    try {
      const result = await deleteVoiceprint(API_BASE);
      if (epoch !== sessionEpoch) return;
      if (result.purged) {
        deletePending = false;
        notice = text.deleted;
      } else {
        deletePending = true;
      }
      if (result.overview) applyOverview(result.overview);
      else await load(epoch);
    } catch (cause) {
      if (epoch !== sessionEpoch) return;
      error = cause instanceof BiometricsSettingsError && cause.code === 'node_revocation_failed'
        ? text.nodeRevocationFailed
        : cause instanceof Error ? cause.message : text.deleteFailed;
      await load(epoch);
    } finally {
      if (epoch === sessionEpoch) deleting = false;
    }
  }

  async function download(id: string) {
    if (downloadingId) return;
    const epoch = sessionEpoch;
    downloadingId = id;
    error = '';
    try {
      await downloadBiometricReceipt(API_BASE, id);
    } catch (cause) {
      if (epoch !== sessionEpoch) return;
      error = cause instanceof Error ? cause.message : text.receiptFailed;
    } finally {
      if (epoch === sessionEpoch) downloadingId = null;
    }
  }
</script>

<svelte:head><title>{text.title} · OpenKey</title></svelte:head>

<div class="mx-auto max-w-3xl px-4 py-8">
  <div class="mb-6">
    <a href="/dashboard/settings" class="text-sm text-surface-500 transition-colors hover:text-surface-700">&larr; {text.back}</a>
  </div>

  <h1 class="text-2xl font-bold text-surface-900">{text.title}</h1>
  <p class="mt-2 text-sm text-surface-500">{text.intro}</p>

  <div aria-live="polite" class="mt-4">
    {#if notice}<p class="break-words rounded-lg border border-green-200 bg-green-50 px-4 py-3 text-sm text-green-800">{notice}</p>{/if}
  </div>
  {#if deletePending}<p role="alert" class="mt-2 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">{text.deletePending}</p>{/if}
  {#if error}<p role="alert" class="mt-2 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">{error}</p>{/if}

  {#if !overview}
    <Card class="mt-6">
      {#if loadError}
        <p class="text-sm text-red-700" role="alert">{loadError}</p>
        <Button class="mt-4" variant="secondary" onclick={() => load()}>Try again</Button>
      {:else}
        <p class="py-8 text-center text-surface-400">Loading…</p>
      {/if}
    </Card>
  {:else}
    <Card class="mt-6">
      <div class="flex items-center justify-between gap-3">
        <h2 class="text-xl font-semibold text-surface-900">{text.voiceprintHeading}</h2>
        <span class="rounded-full border border-surface-200 bg-surface-50 px-3 py-1 text-xs font-medium text-surface-700" data-testid="voiceprint-status">
          {overview.status.recordAgain && overview.status.voiceprint === 'none' ? text.notInUse : text.statusLabel(overview.status.voiceprint)}
        </span>
      </div>
      {#if deletePending && (!metadata || overview.status.recordAgain)}
        <p class="mt-3 text-sm text-surface-500">{text.voiceprintDeletePending}</p>
      {:else if overview.status.recordAgain && overview.enabled}
        <p class="mt-3 text-sm text-surface-500">{text.recordAgain[0]}<a href={text.recordSite.href} target="_blank" rel="noopener noreferrer"
          class="font-medium text-surface-700 underline underline-offset-4 hover:text-surface-900">{text.recordSite.label}</a>{text.recordAgain[1]}</p>
      {:else if overview.status.recordAgain}
        <p class="mt-3 text-sm text-surface-500">{text.recordAgainDark}</p>
      {:else if metadata}
        <dl class="mt-4 grid grid-cols-1 gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
          <div><dt class="text-surface-500">{text.model}</dt><dd class="font-medium text-surface-900">{metadata.modelId ?? '—'}</dd></div>
          <div><dt class="text-surface-500">{text.processing}</dt><dd class="font-medium text-surface-900">{text.surfaceLabel(metadata.processingSurface)}</dd></div>
          <div><dt class="text-surface-500">{text.purpose}</dt><dd class="font-medium text-surface-900">{text.purposeLabel(metadata.purpose)}</dd></div>
          <div><dt class="text-surface-500">{text.enrolled}</dt><dd class="font-medium text-surface-900">{formatBiometricsDate(metadata.createdAt)}</dd></div>
          <div><dt class="text-surface-500">{text.lastUsed}</dt><dd class="font-medium text-surface-900">{formatBiometricsDate(metadata.lastUsedAt) ?? text.never}</dd></div>
          <div><dt class="text-surface-500">{text.expires}</dt><dd class="font-medium text-surface-900">{formatBiometricsDate(metadata.expiresAt) ?? text.noExpiry}</dd></div>
        </dl>
      {:else if overview.status.voiceprint !== 'none' && overview.status.voiceprint !== 'deleted'}
        <p class="mt-3 text-sm text-surface-500">{canDelete ? text.voiceprintDetailsUnavailableWithDelete : text.voiceprintDetailsUnavailable}</p>
      {:else}
        <p class="mt-3 text-sm text-surface-500">{text.noVoiceprint}</p>
      {/if}
    </Card>

    <Card class="mt-6">
      <h2 class="text-xl font-semibold text-surface-900">{text.delegationsHeading}</h2>
      {#if overview.delegations.length === 0}
        <p class="mt-3 text-sm text-surface-500">{text.noDelegations}</p>
      {:else}
        <p class="mt-2 text-sm text-surface-600">{text.revokeExplanation}</p>
        <ul class="mt-4 flex flex-col gap-3">
          {#each overview.delegations as delegation, index (delegation.delegationCid)}
            {@const family = delegation.family}
            <li class="flex flex-col gap-3 rounded-xl border border-surface-200 bg-surface-50 p-4 sm:flex-row sm:items-center sm:justify-between">
              <div class="min-w-0">
                {#if family}
                  <p class="font-semibold text-primary-900">{family.name} · Match only</p>
                  <p class="mb-2 text-sm font-medium text-primary-800">{family.surfaces.join(' · ')}</p>
                  <p class="break-all font-mono text-xs text-surface-700">{delegation.requesterDid}</p>
                  <p class="mt-1 break-words text-sm text-surface-600">
                    <bdi>{delegation.requesterName}</bdi>{#if delegation.requesterLegalEntity} · <bdi>{delegation.requesterLegalEntity}</bdi>{/if}
                    <span class="text-xs">(name and legal entity not verified by OpenKey)</span>
                  </p>
                {:else}
                  <p class="truncate font-semibold text-surface-900">{text.requesterLabel(delegation)}</p>
                  {#if delegation.requesterLegalEntity}<p class="truncate text-sm text-surface-600">{delegation.requesterLegalEntity}</p>{/if}
                  {#if delegation.purpose === 'voiceprint_peer_match'}
                    <p class="mt-1 text-sm font-medium text-surface-700">{text.individualPermission}</p>
                  {/if}
                {/if}
                <p class="mt-1 text-xs text-surface-500">
                  {text.purposeLabel(delegation.purpose)} · {text.surfaceLabel(delegation.processingSurface)} ·
                  {formatBiometricsDate(delegation.grantedAt)}{#if delegation.expiresAt} – {formatBiometricsDate(delegation.expiresAt)}{/if}
                </p>
                {#if family}
                  <p id="family-effect-{index}" class="mt-2 text-sm text-surface-700">{text.familyEffect}</p>
                {/if}
              </div>
              <button type="button" disabled={revokingCid !== null || deleting} onclick={() => revoke(delegation)}
                class="shrink-0 rounded-lg border border-red-300 bg-white px-3 py-1.5 text-sm font-medium text-red-700 hover:border-red-500 hover:bg-red-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-surface-900 disabled:cursor-not-allowed disabled:opacity-60"
                aria-describedby={family ? `family-effect-${index}` : undefined}
                aria-label={family ? `${text.revokeFamily}: ${family.name} for ${text.requesterLabel(delegation)}` : text.revokeLabel(text.requesterLabel(delegation))}>
                {revokingCid === delegation.delegationCid ? text.revoking : family ? text.revokeFamily : text.revoke}
              </button>
            </li>
          {/each}
        </ul>
      {/if}
    </Card>

    <Card class="mt-6">
      <h2 class="text-xl font-semibold text-surface-900">{text.activityHeading}</h2>
      {#if activity.length === 0}
        <p class="mt-3 text-sm text-surface-500">{text.noActivity}</p>
      {:else}
        <ol class="mt-4 flex flex-col divide-y divide-surface-100">
          {#each activity as entry (entry.id)}
            <li class="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between">
              <div class="min-w-0">
                <p class="text-sm font-medium text-surface-900">{text.eventLabel(entry.eventType)}</p>
                <p class="break-words text-xs text-surface-500">
                  <time datetime={entry.createdAt}>{formatBiometricsDate(entry.createdAt)}</time>
                  {#if entry.requesterName || entry.requesterDid}· {entry.requesterName ?? entry.requesterDid}{/if}
                  · {text.purposeLabel(entry.purpose)}
                  {#if entry.family}· {entry.family.name} ({entry.family.surfaces.join(', ')}){/if}
                </p>
              </div>
              <button type="button" disabled={downloadingId !== null} onclick={() => download(entry.id)}
                class="shrink-0 text-left text-sm font-medium text-surface-700 underline-offset-4 hover:text-surface-900 hover:underline disabled:opacity-60 sm:text-right"
                aria-label={text.receiptLabel(text.eventLabel(entry.eventType), formatBiometricsDate(entry.createdAt) ?? '')}>
                {text.receiptDownload}
              </button>
            </li>
          {/each}
        </ol>
      {/if}
    </Card>

    {#if canDelete}
      <Card class="mt-6 border-red-200">
        <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div class="max-w-xl">
            <h2 class="text-xl font-semibold text-surface-900">{text.deleteHeading}</h2>
            <p class="mt-1 text-sm text-surface-500">{text.deleteBody}</p>
          </div>
          <button type="button" disabled={deleting || revokingCid !== null} onclick={requestDelete}
            class="inline-flex h-10 shrink-0 items-center justify-center rounded-full border border-red-300 bg-white px-4 text-sm font-semibold text-red-700 transition-colors hover:border-red-500 hover:bg-red-50 disabled:cursor-not-allowed disabled:opacity-60">
            {deleting ? text.deleting : text.deleteAction}
          </button>
        </div>
      </Card>
    {/if}
  {/if}
</div>

{#if confirmingDelete}
  <div class="fixed inset-0 z-50 flex items-center justify-center bg-surface-900/40 p-4" role="presentation">
    <div class="w-full max-w-md rounded-2xl bg-white p-6 shadow-xl" role="dialog" aria-modal="true"
      aria-labelledby="delete-voiceprint-title" aria-describedby="delete-voiceprint-description" tabindex="-1"
      onkeydown={(event) => { if (event.key === 'Escape') { event.preventDefault(); dismissDelete(); } }}>
      <h2 id="delete-voiceprint-title" class="text-xl font-semibold text-surface-900">{text.deleteConfirmTitle}</h2>
      <p id="delete-voiceprint-description" class="mt-3 text-sm leading-6 text-surface-600">{overview?.enabled ? text.deleteConfirmBody : text.deleteConfirmBodyDark}</p>
      <div class="mt-6 flex justify-end gap-3">
        <button type="button" bind:this={cancelButton} onclick={dismissDelete}
          class="rounded-lg border border-surface-300 bg-white px-4 py-2 text-sm font-medium text-surface-700 hover:border-surface-400">{text.cancel}</button>
        <button type="button" onclick={confirmDelete}
          class="rounded-lg border border-red-700 bg-red-700 px-4 py-2 text-sm font-semibold text-white hover:bg-red-800">{text.deleteAction}</button>
      </div>
    </div>
  </div>
{/if}
