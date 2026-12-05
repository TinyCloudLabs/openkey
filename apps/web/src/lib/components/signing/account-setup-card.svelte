<script lang="ts">
  // Shown by the sign widgets in place of the approval when the API refuses a host message because the owner's
  // TinyCloud account is not set up. Runs the one-screen account setup inline using the widget's active session;
  // once the account is set up the widget prepares the request a second time. Falls back to opening OpenKey's
  // top-level account setup window only when embedded passkey confirmation requires a top-level browser context.
  import type { EthereumKey } from '$lib/api';
  import type { AccountSetupPhase } from '$lib/account-setup';
  import AccountSetupFlow from '$lib/components/signing/account-setup-flow.svelte';

  let {
    key,
    requestOrigin,
    passkeysSupported = true,
    allowPopupFallback = false,
    ondone,
    oncancel,
  }: {
    key: Pick<EthereumKey, 'id' | 'address' | 'keyType'>;
    /** The app this widget verified; named to the owner on the inline setup screen. */
    requestOrigin: string;
    /** False when this runtime lacks WebAuthn passkey support (e.g., Electron or `passkeys=false`). */
    passkeysSupported?: boolean;
    /** True in an embedded iframe where cross-origin WebAuthn restrictions may require a top-level setup window. */
    allowPopupFallback?: boolean;
    ondone: (outcome: 'published' | 'present') => void;
    oncancel: () => void;
  } = $props();

  let phase = $state<AccountSetupPhase>('preparing');
</script>

<div class="flex flex-col gap-4 flex-1" data-testid="account-setup-card" data-phase={phase}>
  <AccountSetupFlow
    {key}
    {requestOrigin}
    {passkeysSupported}
    {allowPopupFallback}
    inline={true}
    {ondone}
    oncancel={() => oncancel()}
    onphasechange={(next) => { phase = next; }}
  />
</div>
