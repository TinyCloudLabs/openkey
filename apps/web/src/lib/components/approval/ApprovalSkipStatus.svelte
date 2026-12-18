<script lang="ts">
  // Shown on an approval screen while this session is not asking again for the app: Approve goes ahead without a
  // passkey. "Stop skipping" ends that, and the screen fetches its offer again.
  import Button from '$lib/components/ui/button.svelte';
  import { api } from '$lib/api';
  import { approvalSkipCopy, offerSessionTrust } from '$lib/approval-step-up';
  import type { ApprovalPasskeyNeed } from '$lib/approval-passkey';

  interface Props {
    need: ApprovalPasskeyNeed | null | undefined;
    /** Called once the skip is stopped, to fetch the offer again. */
    onstopped: () => void | Promise<void>;
    class?: string;
  }

  let { need, onstopped, class: className = '' }: Props = $props();

  const trust = $derived(offerSessionTrust(need));
  let stopping = $state(false);
  let error = $state('');

  async function stop() {
    if (!trust || stopping) return;
    stopping = true;
    error = '';
    try {
      await api.approvalStepUp.stopTrust(trust.id).catch((cause: { status?: number }) => {
        // Already gone: the offer fetched next says so.
        if (cause?.status !== 404) throw cause;
      });
      await onstopped();
    } catch {
      error = approvalSkipCopy.stopFailed;
    } finally {
      stopping = false;
    }
  }
</script>

{#if trust}
  <div class="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-surface-600 {className}" data-testid="approval-skip-status">
    <span role="status">{approvalSkipCopy.status(trust.callerLabel)}</span>
    <Button variant="link" size="sm" class="h-auto py-0" onclick={() => void stop()} disabled={stopping}>
      {stopping ? approvalSkipCopy.stopping : approvalSkipCopy.stop}
    </Button>
    {#if error}<span class="w-full text-red-700" role="alert">{error}</span>{/if}
  </div>
{/if}
