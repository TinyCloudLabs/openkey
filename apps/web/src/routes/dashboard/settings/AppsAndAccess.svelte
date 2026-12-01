<script lang="ts">
  import { tick } from 'svelte';
  import {
    api,
    type ConnectedIdentityApp,
    type ConnectedMcpApp,
    type TinyCloudManageKeyApp,
  } from '$lib/api';
  import {
    appsAndAccessCopy as copy,
    buildAppsAndAccessView,
    type RenewalLeaseBucket,
  } from '$lib/apps-and-access';
  import {
    describeMcpScopes,
    identityAppCopy,
    mcpAppCopy,
  } from '$lib/connected-mcp-apps';
  import { tinyCloudDisconnectCopy } from '$lib/connected-tinycloud-apps';
  import {
    leaseStatements,
    nodeHost,
    renewalLeaseCopy,
    signLeaseRevocationWithWallet,
    type RenewalLease,
  } from '$lib/renewal-leases';

  let {
    tinyCloudApps = [],
    mcpApps = [],
    identityApps = [],
    renewalLeases = [],
    loadingApps = false,
    appsError = '',
    appSaveError = '',
    leasesError = '',
    savingAppId = null,
    onToggleApp,
    onRetryApps,
    onAppsChanged,
    onLeasesChanged,
  }: {
    tinyCloudApps: TinyCloudManageKeyApp[];
    mcpApps: ConnectedMcpApp[];
    identityApps: ConnectedIdentityApp[];
    renewalLeases: RenewalLease[];
    loadingApps?: boolean;
    appsError?: string;
    appSaveError?: string;
    leasesError?: string;
    savingAppId?: string | null;
    onToggleApp: (app: TinyCloudManageKeyApp, enabled: boolean) => void | Promise<void>;
    onRetryApps?: () => void | Promise<void>;
    onAppsChanged: () => void | Promise<void>;
    onLeasesChanged: () => void | Promise<void>;
  } = $props();

  type DisconnectTarget =
    | { kind: 'tinycloud'; app: TinyCloudManageKeyApp }
    | { kind: 'mcp'; app: ConnectedMcpApp }
    | { kind: 'identity'; app: ConnectedIdentityApp };

  const view = $derived(buildAppsAndAccessView({
    tinyCloudApps,
    mcpApps,
    identityApps,
    renewalLeases,
  }));

  let expandedBuckets = $state<Record<string, boolean>>({});
  let confirming = $state<DisconnectTarget | null>(null);
  let busyDisconnectKey = $state<string | null>(null);
  let busyLeaseCid = $state<string | null>(null);
  let notice = $state('');
  let actionError = $state('');
  let cancelButton = $state<HTMLButtonElement | null>(null);
  let returnFocus: HTMLElement | null = null;

  function formatDay(value: string): string {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? '' : date.toLocaleDateString(undefined, { dateStyle: 'medium' });
  }

  function tinyCloudStatusText(app: TinyCloudManageKeyApp): string {
    if (app.disabled) return 'Disabled by the app owner';
    if (app.status === 'PENDING_USER_APPROVAL') return 'Waiting for your approval';
    if (app.status === 'CONSENT_WITHDRAWN') return 'OAuth consent withdrawn';
    if (!app.enabled) return 'Blocked from new signatures';
    if (app.nativeDelegation) {
      return `${app.activeNativeGrants} active device grant${app.activeNativeGrants === 1 ? '' : 's'}`;
    }
    return 'Allowed to request new signatures';
  }

  function requestDisconnect(target: DisconnectTarget) {
    if (busyDisconnectKey) return;
    returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    notice = '';
    actionError = '';
    confirming = target;
    void tick().then(() => cancelButton?.focus());
  }

  function dismissDisconnect() {
    confirming = null;
    void tick().then(() => returnFocus?.focus());
  }

  async function confirmDisconnect() {
    const target = confirming;
    if (!target || busyDisconnectKey) return;
    confirming = null;
    busyDisconnectKey = target.kind === 'tinycloud'
      ? `tinycloud:${target.app.clientId}`
      : `${target.kind}:${target.app.consentId}`;
    notice = '';
    actionError = '';
    try {
      if (target.kind === 'tinycloud') {
        await api.disconnectTinyCloudApp(target.app.clientId);
        notice = tinyCloudDisconnectCopy.disconnected;
      } else if (target.kind === 'mcp') {
        await api.disconnectMcpApp(target.app.consentId);
        notice = mcpAppCopy.disconnected;
      } else {
        await api.disconnectIdentityApp(target.app.consentId);
        notice = identityAppCopy.disconnected;
      }
      await onAppsChanged();
    } catch (cause) {
      const fallback = target.kind === 'tinycloud'
        ? tinyCloudDisconnectCopy.failed
        : target.kind === 'mcp'
          ? mcpAppCopy.failed
          : identityAppCopy.failed;
      actionError = cause instanceof Error && cause.message ? cause.message : fallback;
    } finally {
      busyDisconnectKey = null;
    }
  }

  async function stopLease(lease: RenewalLease) {
    if (busyLeaseCid) return;
    busyLeaseCid = lease.leaseCid;
    notice = '';
    actionError = '';
    try {
      let result = await api.stopRenewalLease(lease.leaseCid);
      if ('walletMessage' in result) {
        notice = renewalLeaseCopy.walletPrompt;
        const signature = await signLeaseRevocationWithWallet(result.walletMessage);
        result = await api.stopRenewalLease(lease.leaseCid, { siwe: result.walletMessage, signature });
      }
      notice = renewalLeaseCopy.stopped(lease.grantExpiresAt);
      await onLeasesChanged();
    } catch (cause) {
      notice = '';
      actionError = cause instanceof Error && !('status' in cause) && cause.message
        ? cause.message
        : renewalLeaseCopy.failed;
    } finally {
      busyLeaseCid = null;
    }
  }

  function toggleBucket(bucketKey: string) {
    expandedBuckets = { ...expandedBuckets, [bucketKey]: !expandedBuckets[bucketKey] };
  }

  function dialogTitle(target: DisconnectTarget): string {
    if (target.kind === 'tinycloud') return tinyCloudDisconnectCopy.title(target.app.name);
    if (target.kind === 'mcp') return mcpAppCopy.confirmTitle(target.app.name);
    return identityAppCopy.confirmTitle(target.app.name);
  }

  function dialogBody(target: DisconnectTarget): string {
    if (target.kind === 'tinycloud') return tinyCloudDisconnectCopy.body;
    if (target.kind === 'mcp') return mcpAppCopy.confirmBody;
    return identityAppCopy.confirmBody;
  }

  function dialogAction(target: DisconnectTarget): string {
    if (target.kind === 'tinycloud') return tinyCloudDisconnectCopy.action;
    if (target.kind === 'mcp') return mcpAppCopy.confirmAction;
    return identityAppCopy.confirmAction;
  }
</script>

{#snippet leaseRow(lease: RenewalLease, older: boolean)}
  <li
    class="flex flex-col gap-3 rounded-lg border border-surface-200 {older ? 'bg-surface-50/70' : 'bg-white'} p-3 sm:flex-row sm:items-center sm:justify-between"
    data-testid="renewal-lease"
    data-lease-cid={lease.leaseCid}
  >
    <div class="min-w-0">
      <p class="break-words text-sm font-medium text-surface-900">
        {lease.reason || renewalLeaseCopy.untitled(nodeHost(lease.nodeOrigin))}
      </p>
      {#each leaseStatements(lease.grantSiwe) as line}
        <p class="mt-1 break-words text-sm text-surface-600" data-testid="renewal-lease-permission">{line}</p>
      {/each}
      <p class="mt-1 text-xs text-surface-500">
        {renewalLeaseCopy.renewsUntil} <time datetime={lease.leaseExpiresAt}>{formatDay(lease.leaseExpiresAt)}</time>
        · {renewalLeaseCopy.approved} <time datetime={lease.approvedAt}>{formatDay(lease.approvedAt)}</time>
      </p>
    </div>
    <button
      type="button"
      disabled={busyLeaseCid !== null}
      onclick={() => stopLease(lease)}
      class="shrink-0 rounded-lg border border-surface-300 bg-white px-3 py-1.5 text-sm font-medium text-surface-700 hover:border-surface-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-surface-900 disabled:cursor-not-allowed disabled:opacity-60"
    >
      {busyLeaseCid === lease.leaseCid ? renewalLeaseCopy.stopping : renewalLeaseCopy.stop}
    </button>
  </li>
{/snippet}

{#snippet leaseBucketList(buckets: RenewalLeaseBucket[])}
  <div class="flex flex-col gap-2.5">
    {#each buckets as bucket (bucket.key)}
      <div class="flex flex-col gap-2" data-testid="renewal-lease-bucket">
        <ul class="flex flex-col gap-2">
          {@render leaseRow(bucket.latest, false)}
          {#if expandedBuckets[bucket.key]}
            {#each bucket.older as olderLease (olderLease.leaseCid)}
              {@render leaseRow(olderLease, true)}
            {/each}
          {/if}
        </ul>
        {#if bucket.older.length > 0}
          <div>
            <button
              type="button"
              aria-expanded={Boolean(expandedBuckets[bucket.key])}
              onclick={() => toggleBucket(bucket.key)}
              class="text-xs font-medium text-surface-600 underline underline-offset-2 hover:text-surface-900"
            >
              {expandedBuckets[bucket.key] ? copy.hideOlder : copy.showOlder(bucket.older.length)}
            </button>
          </div>
        {/if}
      </div>
    {/each}
  </div>
{/snippet}

<div id="renewing-permissions">
  <div class="mb-5">
    <h2 class="text-xl font-semibold text-surface-900">{copy.title}</h2>
    <p class="mt-1 text-sm text-surface-500">{copy.intro}</p>
  </div>

  {#if notice}
    <p role="status" class="mb-4 rounded-lg border border-surface-200 bg-surface-50 p-3 text-sm text-surface-700">{notice}</p>
  {/if}
  {#if appSaveError}
    <p role="alert" class="mb-4 text-sm text-red-600">{appSaveError}</p>
  {/if}
  {#if actionError}
    <p role="alert" class="mb-4 text-sm text-red-600">{actionError}</p>
  {/if}
  {#if leasesError}
    <p role="alert" class="mb-4 text-sm text-red-600">{leasesError}</p>
  {/if}

  {#if loadingApps}
    <p class="py-4 text-sm text-surface-400">{copy.loading}</p>
  {:else if appsError}
    <div class="py-4 text-sm text-red-600" role="alert">
      <p>{appsError}</p>
      {#if onRetryApps}
        <button type="button" onclick={onRetryApps} class="mt-2 font-medium underline hover:text-red-700">Try again</button>
      {/if}
    </div>
  {:else if view.groups.length === 0 && view.otherLeaseBuckets.length === 0}
    <p class="py-4 text-sm text-surface-500">{copy.empty}</p>
  {:else}
    <div class="flex flex-col gap-4">
      {#each view.groups as group (group.id)}
        <section
          class="rounded-xl border border-surface-200 bg-surface-50 p-4"
          data-testid="app-access-group"
        >
          <div class="flex items-center gap-2.5">
            {#if group.icon}
              <img src={group.icon} alt="" referrerpolicy="no-referrer" class="h-6 w-6 rounded" />
            {/if}
            <div class="min-w-0">
              <h3 class="truncate font-semibold text-surface-900">{group.name}</h3>
              {#if group.host || group.uri}
                <p class="truncate text-sm text-surface-500">{group.host ?? group.uri}</p>
              {/if}
            </div>
          </div>

          <div class="mt-3 flex flex-col gap-3">
            {#each group.tinyCloudApps as app (app.clientId)}
              <div class="flex flex-col gap-2.5 rounded-lg border border-surface-200 bg-white p-3 sm:flex-row sm:items-center sm:justify-between">
                <span id={`tinycloud-app-status-${app.clientId}`} class="text-sm text-surface-600">
                  {tinyCloudStatusText(app)}
                </span>
                <div class="flex shrink-0 items-center gap-2.5">
                  <button
                    type="button"
                    role="switch"
                    aria-checked={app.enabled}
                    aria-label={`${app.enabled ? 'Block' : 'Allow'} ${app.name}`}
                    aria-describedby={`tinycloud-app-status-${app.clientId}`}
                    disabled={app.disabled || savingAppId === app.clientId}
                    onclick={() => onToggleApp(app, !app.enabled)}
                    class="relative h-7 w-12 shrink-0 rounded-full transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-surface-900 disabled:cursor-not-allowed disabled:opacity-60 {app.enabled ? 'bg-surface-900' : 'bg-surface-300'}"
                  >
                    <span
                      class="absolute left-1 top-1 h-5 w-5 rounded-full bg-white shadow-sm transition-transform {app.enabled ? 'translate-x-5' : 'translate-x-0'}"
                    ></span>
                  </button>
                  {#if app.nativeDelegation}
                    <button
                      type="button"
                      disabled={savingAppId === app.clientId || busyDisconnectKey === `tinycloud:${app.clientId}`}
                      onclick={() => requestDisconnect({ kind: 'tinycloud', app })}
                      aria-label={`${tinyCloudDisconnectCopy.disconnect} ${app.name}`}
                      class="rounded-lg border border-surface-300 bg-white px-3 py-1.5 text-sm font-medium text-surface-700 hover:border-surface-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-surface-900 disabled:cursor-not-allowed disabled:opacity-60"
                    >
                      {tinyCloudDisconnectCopy.disconnect}
                    </button>
                  {/if}
                </div>
              </div>
            {/each}

            {#each group.mcpApps as app (app.consentId)}
              <div class="flex flex-col gap-2.5 rounded-lg border border-surface-200 bg-white p-3 sm:flex-row sm:items-center sm:justify-between">
                <div class="min-w-0">
                  <span class="inline-block rounded-full bg-surface-100 px-2 py-0.5 text-xs font-medium text-surface-600">
                    {copy.mcpBadge}
                  </span>
                  <p class="mt-1 text-sm text-surface-600">
                    {#each describeMcpScopes(app.scopes) as line, index}{index ? ' ' : ''}{line}{/each}
                  </p>
                  {#if formatDay(app.connectedAt)}
                    <p class="mt-1 text-xs text-surface-500">
                      {mcpAppCopy.connected} <time datetime={app.connectedAt}>{formatDay(app.connectedAt)}</time>
                    </p>
                  {/if}
                </div>
                <button
                  type="button"
                  disabled={busyDisconnectKey === `mcp:${app.consentId}`}
                  onclick={() => requestDisconnect({ kind: 'mcp', app })}
                  aria-label={`${mcpAppCopy.disconnect} ${app.name}`}
                  class="shrink-0 rounded-lg border border-surface-300 bg-white px-3 py-1.5 text-sm font-medium text-surface-700 hover:border-surface-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-surface-900 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {mcpAppCopy.disconnect}
                </button>
              </div>
            {/each}

            {#each group.identityApps as app (app.consentId)}
              <div class="flex flex-col gap-2.5 rounded-lg border border-surface-200 bg-white p-3 sm:flex-row sm:items-center sm:justify-between">
                <div class="min-w-0">
                  <p class="text-sm text-surface-600">{copy.identitySummary}</p>
                  {#if formatDay(app.connectedAt)}
                    <p class="mt-1 text-xs text-surface-500">
                      {identityAppCopy.connected} <time datetime={app.connectedAt}>{formatDay(app.connectedAt)}</time>
                    </p>
                  {/if}
                </div>
                <button
                  type="button"
                  disabled={busyDisconnectKey === `identity:${app.consentId}`}
                  onclick={() => requestDisconnect({ kind: 'identity', app })}
                  aria-label={`${identityAppCopy.disconnect} ${app.name}`}
                  class="shrink-0 rounded-lg border border-surface-300 bg-white px-3 py-1.5 text-sm font-medium text-surface-700 hover:border-surface-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-surface-900 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {identityAppCopy.disconnect}
                </button>
              </div>
            {/each}

            {#if group.leaseBuckets.length > 0}
              <div class="pt-1" data-testid="app-renewing-permissions">
                <p class="mb-2 text-xs font-semibold uppercase tracking-wide text-surface-500">
                  {copy.renewingHeading}
                </p>
                {@render leaseBucketList(group.leaseBuckets)}
              </div>
            {/if}
          </div>
        </section>
      {/each}

      {#if view.otherLeaseBuckets.length > 0}
        <section
          class="rounded-xl border border-surface-200 bg-surface-50 p-4"
          data-testid="other-renewing-permissions"
        >
          <h3 class="font-semibold text-surface-900">{copy.otherRenewingHeading}</h3>
          <p class="mt-1 text-sm text-surface-500">{copy.otherRenewingIntro}</p>
          <div class="mt-3">
            {@render leaseBucketList(view.otherLeaseBuckets)}
          </div>
        </section>
      {/if}
    </div>
  {/if}
</div>

{#if confirming}
  <div class="fixed inset-0 z-50 flex items-center justify-center bg-surface-900/40 p-4" role="presentation">
    <div
      class="w-full max-w-md rounded-2xl bg-white p-6 shadow-xl"
      role="dialog"
      aria-modal="true"
      aria-labelledby="app-disconnect-title"
      aria-describedby="app-disconnect-description"
      tabindex="-1"
      onkeydown={(event) => { if (event.key === 'Escape') { event.preventDefault(); dismissDisconnect(); } }}
    >
      <h2 id="app-disconnect-title" class="text-xl font-semibold text-surface-900">{dialogTitle(confirming)}</h2>
      <p id="app-disconnect-description" class="mt-3 text-sm leading-6 text-surface-600">{dialogBody(confirming)}</p>
      <div class="mt-6 flex justify-end gap-3">
        <button
          type="button"
          bind:this={cancelButton}
          onclick={dismissDisconnect}
          class="rounded-lg border border-surface-300 bg-white px-4 py-2 text-sm font-medium text-surface-700 hover:border-surface-400"
        >
          {tinyCloudDisconnectCopy.cancel}
        </button>
        <button
          type="button"
          onclick={confirmDisconnect}
          class="rounded-lg bg-surface-900 px-4 py-2 text-sm font-medium text-white hover:bg-surface-800"
        >
          {dialogAction(confirming)}
        </button>
      </div>
    </div>
  </div>
{/if}
