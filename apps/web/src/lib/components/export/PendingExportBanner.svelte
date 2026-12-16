<script lang="ts">
  // TC-1441: while a key export is pending on the account, every OpenKey page shows it, with a live countdown,
  // Cancel export, and "Wasn't me? Freeze account". It cannot be dismissed, and the root layout renders it above the
  // Terms gate too, so an owner who has not accepted the current Terms can still stop an export (both calls are ways
  // out of the Terms gate on the API).
  import { onDestroy, onMount } from 'svelte';
  import { takeBootstrapActiveExport } from '$lib/account-bootstrap';
  import {
    formatCountdown,
    keyExportApi,
    KEY_EXPORT_CHANGED_EVENT,
    msUntil,
    notifyKeyExportChanged,
    shortAddress,
    type ActiveExport,
  } from '$lib/key-export';

  interface Props {
    /** The signed-in account; null shows nothing. */
    userId: string | null;
    /** The current path: the export's own page already shows these actions, so the bar stays off there. */
    pathname?: string;
    /**
     * False while the layout still reads the account's Terms status: the first read waits for it, so no account call
     * goes out before that read resolves. Once shown, the bar stays while the status is read again.
     */
    ready?: boolean;
    /** Where a frozen account goes next (every session ends). */
    onfrozen?: () => void;
  }

  let { userId, pathname = '', ready = true, onfrozen }: Props = $props();

  let active = $state<ActiveExport | null>(null);
  let readAt = $state(0);
  let now = $state(Date.now());
  let busy = $state<'cancel' | 'freeze' | null>(null);
  let confirmingFreeze = $state(false);
  let error = $state('');
  let outcome = $state<'cancelled' | 'frozen' | null>(null);
  let loadedFor: string | null = null;
  let request = 0;

  const REFRESH_MS = 60_000;

  async function refresh(force = false) {
    const subject = userId;
    if (!subject) {
      active = null;
      loadedFor = null;
      return;
    }
    if (!force && loadedFor === subject) return;
    loadedFor = subject;
    const mine = ++request;
    if (!force) {
      const preloaded = takeBootstrapActiveExport(subject);
      if (preloaded !== undefined) {
        active = preloaded.activeExport;
        readAt = preloaded.readAt;
        return;
      }
    }
    try {
      const startedAt = Date.now();
      const status = await keyExportApi.active();
      if (mine !== request || subject !== userId) return;
      active = status.activeExport;
      readAt = startedAt;
    } catch {
      // A failed read keeps what is shown; the next tick or focus reads again.
    }
  }

  $effect(() => {
    void userId;
    if (!ready) return;
    void refresh();
  });

  let tick: ReturnType<typeof setInterval> | undefined;
  let poll: ReturnType<typeof setInterval> | undefined;
  const onVisible = () => {
    if (document.visibilityState === 'visible') void refresh(true);
  };
  const onChanged = () => void refresh(true);

  onMount(() => {
    tick = setInterval(() => { now = Date.now(); }, 1000);
    poll = setInterval(() => { if (active) void refresh(true); }, REFRESH_MS);
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener(KEY_EXPORT_CHANGED_EVENT, onChanged);
  });

  onDestroy(() => {
    clearInterval(tick);
    clearInterval(poll);
    if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', onVisible);
    if (typeof window !== 'undefined') window.removeEventListener(KEY_EXPORT_CHANGED_EVENT, onChanged);
  });

  const exportPage = $derived(active ? `/dashboard/keys/${encodeURIComponent(active.keyId)}/export` : '');
  const onOwnPage = $derived(!!active && pathname === exportPage);
  const remaining = $derived(active ? msUntil(active.unlockAt, active.serverNow, readAt, now) : 0);
  const claimLeft = $derived(active ? msUntil(active.claimExpiresAt, active.serverNow, readAt, now) : 0);
  const unlocked = $derived(!!active && (active.status === 'READY_TO_CLAIM' || remaining === 0));
  const keyName = $derived(active ? `${active.keyLabel ? `${active.keyLabel} ` : ''}(${shortAddress(active.keyAddress)})` : '');

  async function cancel() {
    if (!active || busy) return;
    busy = 'cancel';
    error = '';
    try {
      await keyExportApi.cancel(active.id, 'cancel');
      active = null;
      outcome = 'cancelled';
      notifyKeyExportChanged();
    } catch (e) {
      error = e instanceof Error ? e.message : "Couldn't cancel. Try again.";
      void refresh(true);
    } finally {
      busy = null;
    }
  }

  async function freeze() {
    if (!active || busy) return;
    busy = 'freeze';
    error = '';
    try {
      await keyExportApi.cancel(active.id, 'cancel_and_lock_account');
      active = null;
      confirmingFreeze = false;
      outcome = 'frozen';
      onfrozen?.();
    } catch (e) {
      error = e instanceof Error ? e.message : "Couldn't freeze the account. Try again.";
    } finally {
      busy = null;
    }
  }
</script>

{#if outcome === 'frozen'}
  <div role="alert" class="border-b border-red-200 bg-red-50 px-5 py-3 text-sm text-red-800" data-testid="pending-export-frozen">
    <div class="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3">
      <p>The key export was cancelled and your account is frozen. Every session was signed out. Contact OpenKey support to unlock it.</p>
      <a href="/auth/login" class="font-medium text-red-800 underline">Sign in page</a>
    </div>
  </div>
{:else if outcome === 'cancelled' && !active}
  <div role="status" class="border-b border-emerald-200 bg-emerald-50 px-5 py-3 text-sm text-emerald-800" data-testid="pending-export-cancelled">
    <p class="mx-auto max-w-6xl">The key export was cancelled. The key stays only in OpenKey.</p>
  </div>
{:else if active && !onOwnPage}
  <div role="alert" aria-live="polite" class="border-b border-amber-300 bg-amber-50 px-5 py-3 text-sm text-amber-900" data-testid="pending-export-banner">
    <div class="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3">
      <p class="min-w-0">
        {#if unlocked}
          <strong>Key export ready to claim:</strong> {keyName}. It expires in
          <span class="font-mono tabular-nums">{formatCountdown(claimLeft)}</span>.
        {:else}
          <strong>Key export pending:</strong> {keyName} can be exported in
          <span class="font-mono tabular-nums" data-testid="pending-export-countdown">{formatCountdown(remaining)}</span>.
        {/if}
        <a href={exportPage} class="ml-1 text-amber-900 underline">Details</a>
      </p>
      <div class="flex flex-wrap items-center gap-2">
        {#if confirmingFreeze}
          <span class="text-amber-900">Cancel the export, sign out everywhere and lock the account?</span>
          <button type="button" class="rounded-full bg-red-600 px-3 py-1.5 font-medium text-white hover:bg-red-700 disabled:opacity-60"
            onclick={freeze} disabled={busy !== null}>
            {busy === 'freeze' ? 'Freezing…' : 'Freeze account'}
          </button>
          <button type="button" class="rounded-full px-3 py-1.5 text-amber-900 hover:bg-amber-100" onclick={() => { confirmingFreeze = false; }}
            disabled={busy !== null}>
            Back
          </button>
        {:else}
          <button type="button" class="rounded-full border border-amber-400 bg-white px-3 py-1.5 font-medium text-amber-900 hover:bg-amber-100 disabled:opacity-60"
            onclick={cancel} disabled={busy !== null}>
            {busy === 'cancel' ? 'Cancelling…' : 'Cancel export'}
          </button>
          <button type="button" class="rounded-full px-3 py-1.5 font-medium text-red-700 hover:bg-red-50"
            onclick={() => { confirmingFreeze = true; }} disabled={busy !== null}>
            Wasn't me? Freeze account
          </button>
        {/if}
      </div>
    </div>
    {#if error}
      <p class="mx-auto mt-2 max-w-6xl text-red-700" role="alert">{error}</p>
    {/if}
  </div>
{/if}
