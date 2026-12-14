<script lang="ts">
  // Embedded hand-off for space registration (/widget/embed/space-register). Frameable when embedded via SDK;
  // renders a minimal prompt and opens the unframeable /widget/space-register?via=embed popup on user click.
  import { page } from '$app/stores';
  import Button from '$lib/components/ui/button.svelte';
  import { isFromWidgetCounterparty, resolveWidgetOrigin } from '$lib/widget-transport';
  import {
    openSpaceRegistrationWindow,
    readSpaceRegistrationRequest,
    spaceRegistrationAnswer,
    spaceRegistrationSuccess,
    type SpaceRegistrationRequest,
  } from '$lib/space-registration';

  const origin = resolveWidgetOrigin($page.url.searchParams.get('origin'));
  const parentWindow: Window | null = typeof window !== 'undefined' && window.parent !== window ? window.parent : null;

  let request = $state<SpaceRegistrationRequest | null>(null);
  let open = $state(false);
  let notice = $state<string | null>(null);
  let answered = false;

  $effect(() => {
    if (!parentWindow || !origin) return;
    window.addEventListener('message', onMessage);
    parentWindow.postMessage({ type: 'openkey:ready' }, origin);
    return () => window.removeEventListener('message', onMessage);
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
  class="flex flex-col gap-4 bg-[#fafafa] text-surface-950 dark:bg-neutral-900 dark:text-neutral-100 p-4 rounded-2xl"
  data-testid="space-register-handoff"
>
  <p class="text-sm text-surface-700 dark:text-neutral-300">
    {request
      ? `Register your ${request.spaceName} space in an OpenKey window to continue.`
      : 'Your TinyCloud space needs confirmation in an OpenKey window.'}
  </p>
  <Button
    onclick={finishRegistration}
    disabled={!request || open}
    class="w-full rounded-xl dark:bg-white dark:text-neutral-950 dark:hover:bg-neutral-200"
    data-testid="space-register-finish"
  >
    {open ? 'Registering in the OpenKey window…' : 'Continue'}
  </Button>
  <Button
    variant="secondary"
    onclick={cancel}
    disabled={!request}
    class="w-full rounded-xl dark:bg-neutral-900 dark:text-neutral-100 dark:border-neutral-700 dark:hover:bg-neutral-800"
    data-testid="space-register-cancel"
  >
    Cancel
  </Button>
  {#if notice}
    <p class="text-sm text-red-700 dark:text-red-400" role="alert">{notice}</p>
  {/if}
</div>
