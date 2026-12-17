<script lang="ts">
  // Embedded hand-off for space registration (/widget/embed/space-register). Frameable when embedded via SDK;
  // matches the SDK's light #fafafa modal shell, reports its exact height via openkey:resize, and opens the
  // unframeable /widget/space-register?via=embed popup on user click.
  import { tick } from 'svelte';
  import { page } from '$app/stores';
  import Button from '$lib/components/ui/button.svelte';
  import { isFromWidgetCounterparty, resolveWidgetOrigin } from '$lib/widget-transport';
  import {
    hostOfUrl,
    openSpaceRegistrationWindow,
    readSpaceRegistrationRequest,
    SPACE_REGISTRATION_COPY,
    spaceRegistrationAnswer,
    spaceRegistrationResizeMessage,
    spaceRegistrationSuccess,
    type SpaceRegistrationRequest,
  } from '$lib/space-registration';

  const origin = resolveWidgetOrigin($page.url.searchParams.get('origin'));
  const parentWindow: Window | null = typeof window !== 'undefined' && window.parent !== window ? window.parent : null;

  let contentEl = $state<HTMLDivElement | undefined>(undefined);
  let request = $state<SpaceRegistrationRequest | null>(null);
  let open = $state(false);
  let notice = $state<string | null>(null);
  let answered = false;

  const requesterHost = $derived(request ? hostOfUrl(request.requester) : null);

  function reportHeight() {
    if (!contentEl || !parentWindow || !origin || !request) return;
    const measured = Math.max(contentEl.scrollHeight, Math.ceil(contentEl.getBoundingClientRect().height));
    const msg = spaceRegistrationResizeMessage(request, measured);
    if (msg) parentWindow.postMessage(msg, origin);
  }

  $effect(() => {
    if (!parentWindow || !origin) return;
    window.addEventListener('message', onMessage);
    parentWindow.postMessage({ type: 'openkey:ready' }, origin);
    return () => window.removeEventListener('message', onMessage);
  });

  $effect(() => {
    if (!contentEl || !request) return;
    const observer = new ResizeObserver(() => reportHeight());
    observer.observe(contentEl);
    void tick().then(reportHeight);
    return () => observer.disconnect();
  });

  $effect(() => {
    void open;
    void notice;
    if (!request) return;
    void tick().then(reportHeight);
  });

  function onMessage(event: MessageEvent) {
    if (request) return;
    if (!isFromWidgetCounterparty(event, origin, parentWindow)) return;
    request = readSpaceRegistrationRequest(event, origin, parentWindow, false);
  }

  function finishRegistration() {
    if (!request || answered || open || !parentWindow || !origin) return;
    const current = request;
    open = true;
    notice = null;
    openSpaceRegistrationWindow({
      spaceName: current.spaceName,
      keyId: current.keyId,
      requestOrigin: current.requester,
    }).then((result) => {
      open = false;
      if (!result.success && result.error.code === 'POPUP_BLOCKED') {
        notice = result.error.message;
        return;
      }
      if (answered) return;
      answered = true;
      parentWindow.postMessage(spaceRegistrationAnswer(current, result), origin);
    });
  }

  function cancel() {
    if (!request || answered || !parentWindow || !origin) return;
    answered = true;
    parentWindow.postMessage(spaceRegistrationSuccess(request, 'skipped'), origin);
  }
</script>

<div
  bind:this={contentEl}
  class="flex flex-col gap-4 bg-[#fafafa] px-4 pb-4 pt-1 text-surface-950"
  data-testid="space-register-handoff"
>
  <div class="flex flex-col items-center gap-2.5 text-center">
    <div class="flex h-11 w-11 items-center justify-center rounded-xl bg-gradient-to-br from-surface-800 to-surface-950 shadow-sm">
      <svg class="h-5 w-5 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2" aria-hidden="true">
        <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 5.25a3 3 0 013 3m3 0a6 6 0 01-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1121.75 8.25z" />
      </svg>
    </div>
    <h1 class="text-base font-semibold tracking-tight text-surface-950" data-testid="space-register-handoff-heading">
      {request
        ? SPACE_REGISTRATION_COPY.handoffHeading(request.spaceName)
        : SPACE_REGISTRATION_COPY.handoffFallbackHeading}
    </h1>
  </div>

  <div class="flex flex-col gap-4 rounded-2xl border border-surface-200 bg-white p-5 shadow-sm">
    <p class="text-center text-sm leading-relaxed text-surface-600" data-testid="space-register-handoff-body">
      {request
        ? SPACE_REGISTRATION_COPY.handoffBody(request.spaceName, requesterHost)
        : SPACE_REGISTRATION_COPY.handoffFallbackBody}
    </p>

    {#if notice}
      <p class="rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700" role="alert">
        {notice}
      </p>
    {/if}

    <div class="flex flex-col gap-2.5">
      <Button
        onclick={finishRegistration}
        disabled={!request || open}
        class="h-11 w-full rounded-xl text-sm"
        data-testid="space-register-finish"
      >
        {#if open}
          <svg class="h-4 w-4 animate-spin" fill="none" viewBox="0 0 24 24" aria-hidden="true">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
          </svg>
          <span>{SPACE_REGISTRATION_COPY.handoffPending}</span>
        {:else}
          <span>{SPACE_REGISTRATION_COPY.handoffApprove}</span>
          <svg class="h-4 w-4 opacity-80" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <path stroke-linecap="round" stroke-linejoin="round" d="M13.5 6H5.25A2.25 2.25 0 003 8.25v10.5A2.25 2.25 0 005.25 21h10.5A2.25 2.25 0 0018 18.75V10.5m-10.5 6L21 3m0 0h-5.25M21 3v5.25" />
          </svg>
        {/if}
      </Button>
      <Button
        variant="secondary"
        onclick={cancel}
        disabled={!request}
        class="h-10 w-full rounded-xl text-sm"
        data-testid="space-register-cancel"
      >
        {SPACE_REGISTRATION_COPY.cancel}
      </Button>
    </div>
  </div>

  <div class="flex items-center justify-center gap-1.5 text-surface-400">
    <svg class="h-3.5 w-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
      <path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
    </svg>
    <span class="text-xs">Protected by TEE hardware security</span>
  </div>
</div>
