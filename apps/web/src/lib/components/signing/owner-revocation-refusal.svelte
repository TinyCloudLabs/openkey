<script lang="ts">
  // Shown INSTEAD of the approval UI for a revoke (a sign-in message whose URI is ucan:<CID>) with no end time or one
  // more than ten minutes after it was made. There is no approve control and no override, only a way back (embed)
  // or a way to close (popup).
  import { OWNER_REVOCATION_REFUSED } from '@openkey/capability-review';
  import Button from '$lib/components/ui/button.svelte';

  let { variant, onclose }: { variant: 'embed' | 'popup'; onclose: () => void } = $props();
</script>

<div
  class="flex flex-col gap-4 flex-1"
  data-testid="owner-revocation-refusal"
  data-refusal-code={OWNER_REVOCATION_REFUSED.code}
>
  <div
    class="bg-red-500/10 border border-red-500 text-red-600 rounded-xl p-4 text-sm flex flex-col gap-2"
    role="alert"
  >
    <p class="font-semibold">{OWNER_REVOCATION_REFUSED.title}</p>
    <p>{variant === 'embed' ? OWNER_REVOCATION_REFUSED.embedBody : OWNER_REVOCATION_REFUSED.popupBody}</p>
  </div>
  <div class="flex gap-3 mt-auto">
    <Button variant="secondary" class="flex-1" onclick={onclose}>
      {variant === 'embed' ? OWNER_REVOCATION_REFUSED.embedButton : OWNER_REVOCATION_REFUSED.popupButton}
    </Button>
  </div>
</div>
