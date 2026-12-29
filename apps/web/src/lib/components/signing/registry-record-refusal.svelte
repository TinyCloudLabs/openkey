<script lang="ts">
  // Hardening: registry record signing, and `tinycloud.site/erase`. Shown INSTEAD of the approval UI: there is no
  // approve control and no override, only a way back (embed) or a way to close (popup).
  import { REGISTRY_RECORD_SIGN_REFUSED, SITE_ERASE_SIGN_REFUSED } from '@openkey/capability-review';
  import Button from '$lib/components/ui/button.svelte';

  let { variant, siteErase = false, onclose }: { variant: 'embed' | 'popup'; siteErase?: boolean; onclose: () => void } = $props();
  const words = $derived(siteErase ? SITE_ERASE_SIGN_REFUSED : REGISTRY_RECORD_SIGN_REFUSED);
</script>

<div
  class="flex flex-col gap-4 flex-1"
  data-testid={siteErase ? 'site-erase-refusal' : 'registry-record-refusal'}
  data-refusal-code={words.code}
>
  <div
    class="bg-red-500/10 border border-red-500 text-red-600 rounded-xl p-4 text-sm flex flex-col gap-2"
    role="alert"
  >
    <p class="font-semibold">{words.title}</p>
    <p>{variant === 'embed' ? words.embedBody : words.popupBody}</p>
  </div>
  <div class="flex gap-3 mt-auto">
    <Button variant="secondary" class="flex-1" onclick={onclose}>
      {variant === 'embed' ? words.embedButton : words.popupButton}
    </Button>
  </div>
</div>
