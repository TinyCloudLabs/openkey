<script lang="ts">
  import { page } from '$app/stores';
  import { untrack } from 'svelte';
  import { authClient } from '$lib/auth-client';
  import { api, type EthereumKey } from '$lib/api';
  import {
    answerApprovalPasskey, approvalPasskeyGate, isPasskeyApprovalRefusal, passkeyApprovalCopy, resolveApprovalPasskey,
    type ApprovalPasskeyAssertion, type ApprovalPasskeyNeed, type PasskeyOfferFetch,
  } from '$lib/approval-passkey';
  import ApprovalSkipStatus from '$lib/components/approval/ApprovalSkipStatus.svelte';
  import { activeKeys, ARCHIVED_KEY_MESSAGE } from '$lib/delegate-key-selection';
  import { clearSessionToken, getSessionToken, isEmbedContext } from '$lib/embed-passkey';
  import { isFromWidgetCounterparty, resolveWidgetOrigin } from '$lib/widget-transport';
  import EmbeddedSignIn from '$lib/components/auth/embedded-sign-in.svelte';
  import TermsGate from '$lib/components/auth/terms-gate.svelte';
  import { termsGate } from '$lib/terms-gate';
  import { SIGN_IN_AGAIN_TO_AGREE } from '$lib/terms';
  import { passkeysSupportedInRuntime } from '$lib/passkey-support';
  import Button from '$lib/components/ui/button.svelte';
  import KeyPicker from '$lib/components/keys/KeyPicker.svelte';
  import SigningKeyRefusal from '$lib/components/signing/signing-key-refusal.svelte';
  import { originAuthority } from '$lib/requester-display';
  import { registryTypedDataSignRefusal } from '@openkey/capability-review';
  import RegistryRecordRefusal from '$lib/components/signing/registry-record-refusal.svelte';

  type KeyCredential = { token: string | null; sessionId: string | null | undefined };
  let keyReadCredential: KeyCredential | null = null;
  let keyOwnerCredential: KeyCredential | null = null;

  const session = authClient.useSession();
  const inIframe = typeof window !== 'undefined' && isEmbedContext();

  let typedData = $state<{
    domain: any;
    types: any;
    primaryType: string;
    message: any;
  } | null>(null);
  let keyId = $state<string | null>(null);
  let key = $state<EthereumKey | null>(null);
  let keys = $state<EthereumKey[]>([]);
  let loading = $state(true);
  let signing = $state(false);
  let error = $state('');
  let archivedKey = $state(false);
  let requestVersion = $state(0);
  let initialized = $state(false);
  let contentEl = $state<HTMLDivElement | undefined>(undefined);
  // A stored token is a credential, not yet a signed-in account: the Terms check reads it first (and drops it if it
  // no longer signs anyone in).
  let embedAuthenticated = $state(typeof window !== 'undefined' && !!getSessionToken());
  let signInNote = $state<string | null>(null);

  const signedIn = $derived(inIframe ? embedAuthenticated : !!$session.data);
  // In the frame the request is read only once the account is known to have agreed to the Terms.
  const isAuthenticated = $derived(signedIn && (!inIframe || $termsGate.phase === 'open'));
  $effect(() => {
    if (inIframe) termsGate.follow(embedAuthenticated ? getSessionToken() : null, () => termsSignedOut(false));
  });
  function termsSignedOut(again: boolean) {
    clearSessionToken();
    embedAuthenticated = false;
    signInNote = again ? SIGN_IN_AGAIN_TO_AGREE : null;
  }

  // Exact embedding origin; never '*' (TC-690).
  const origin = resolveWidgetOrigin($page.url.searchParams.get('origin'));
  const passkeysSupported = passkeysSupportedInRuntime();
  const requester = originAuthority(origin ?? '');
  const reconnectHint = `Go back to ${requester || 'the requesting app'} and connect again to choose a key.`;
  const refusalMessage = $derived(archivedKey ? ARCHIVED_KEY_MESSAGE :
    error || (keyId ? 'Selected key could not be loaded.' : 'No active managed keys are available to sign this data.'));

  $effect(() => {
    if (typeof window !== 'undefined' && !initialized) {
      initialized = true;

      window.addEventListener('message', handleMessage);

      if (origin) window.parent.postMessage({ type: 'openkey:ready' }, origin);
    }
  });

  // ResizeObserver to notify parent of height changes
  $effect(() => {
    if (!contentEl) return;
    const observer = new ResizeObserver(() => {
      const height = contentEl!.scrollHeight;
      if (origin) window.parent.postMessage({ type: 'openkey:resize', height }, origin);
    });
    observer.observe(contentEl);
    return () => observer.disconnect();
  });

  // Load public metadata before allowing this request to reach signing review.
  $effect(() => {
    const requestedKeyId = keyId;
    const version = requestVersion;
    if (!isAuthenticated) return;
    if (!version) {
      loading = false;
      return;
    }

    let active = true;
    loading = true;
    key = null;
    keys = [];
    archivedKey = false;
    error = '';
    const credential = {
      token: getSessionToken(),
      sessionId: inIframe ? null : $session.data?.session?.id,
    };
    keyReadCredential = credential;
    keyOwnerCredential = null;
    void (async () => {
      try {
        if (requestedKeyId) {
          const result = await api.getKey(requestedKeyId);
          if (!active || version !== requestVersion) return;
          if (!checkKeyCredential(credential)) return;
          if (result.key.archivedAt != null) {
            archivedKey = true;
          } else if (result.key.keyType !== 'MANAGED') {
            error = 'This key cannot sign typed data here. Reconnect to choose a managed key.';
          } else {
            key = result.key;
            keyOwnerCredential = credential;
          }
        } else {
          const result = await api.listKeys();
          if (!active || version !== requestVersion) return;
          if (!checkKeyCredential(credential)) return;
          // External-wallet typed-data signing is handled separately by the SDK.
          const usableKeys = activeKeys(result.keys).filter(candidate => candidate.keyType === 'MANAGED');
          keys = usableKeys;
          if (usableKeys.length === 1) chooseSigningKey(usableKeys[0]!);
        }
      } catch {
        if (!active || version !== requestVersion) return;
        if (!checkKeyCredential(credential)) return;
        error = requestedKeyId ? 'Selected key could not be loaded.' : 'Keys could not be loaded. Reconnect to try again.';
      } finally {
        if (active && version === requestVersion) loading = false;
      }
    })();
    return () => { active = false; };
  });

  // Hardening: typed-data signing. The registry's node-location struct is refused unless the requester is TinyCloud One;
  // the host is told once, and nothing is offered or sent to the API.
  const registryRefusal = $derived(typedData ? registryTypedDataSignRefusal(typedData, origin) : null);
  let registryRefusalReported = false;
  $effect(() => {
    if (!registryRefusal || registryRefusalReported) return;
    registryRefusalReported = true;
    sendResponse({
      type: 'openkey:signTypedData:response',
      success: false,
      error: { code: 'UNKNOWN', message: 'REGISTRY_RECORD_SIGN_REFUSED' },
    });
  });

  // TC-3442: whether Sign needs the passkey, with the challenge for exactly this key and data. Fetched once the request
  // and its key are on screen; a passkey refusal spends the challenge, so the revision fetches a new one. Sign sends
  // nothing until the offer for the current request has landed: it waits while the fetch is in flight and fetches
  // again after a failure.
  const passkeyOfferInput = $derived(
    key && key.keyType === 'MANAGED' && key.archivedAt == null && !archivedKey && typedData && !registryRefusal ? `${requestVersion}:${key.id}` : null,
  );
  let passkeyOffer = $state<{ input: string; need: ApprovalPasskeyNeed } | null>(null);
  let passkeyOfferRevision = $state(0);
  let passkeyOfferFetch = $state<PasskeyOfferFetch>('idle');
  const passkeyOfferGate = $derived(approvalPasskeyGate({
    input: passkeyOfferInput, held: passkeyOffer, fetch: passkeyOfferFetch,
  }));
  $effect(() => {
    const input = passkeyOfferInput;
    void passkeyOfferRevision;
    const [offerKey, data] = untrack(() => [key, typedData]);
    if (input === null || !offerKey || !data) {
      passkeyOfferFetch = 'idle';
      return;
    }
    let current = true;
    passkeyOfferFetch = 'pending';
    api.signTypedDataPasskey(offerKey.id, data, origin ?? undefined).then(
      (need) => {
        if (!current) return;
        passkeyOffer = { input, need };
        passkeyOfferFetch = 'idle';
      },
      () => { if (current) passkeyOfferFetch = 'failed'; },
    );
    return () => { current = false; };
  });
  const offerFailure = $derived(passkeyOfferFetch === 'failed' ? passkeyApprovalCopy.offerFailed : '');

  function handleMessage(event: MessageEvent) {
    if (!isFromWidgetCounterparty(event, origin, window.parent)) return;
    if (event.data?.type === 'openkey:signTypedData:request') {
      requestVersion += 1;
      key = null;
      keys = [];
      keyReadCredential = null;
      keyOwnerCredential = null;
      archivedKey = false;
      error = '';
      signing = false;
      loading = true;
      typedData = event.data.data;
      keyId = event.data.data?.keyId || null;
      // A sessionToken in the message is ignored: the session comes only
      // from OpenKey-origin storage or cookies (TC-690).
    }
  }

  function checkKeyCredential(credential: KeyCredential | null): boolean {
    if (credential && isAuthenticated && getSessionToken() === credential.token &&
        (inIframe ? null : $session.data?.session?.id) === credential.sessionId) return true;
    key = null;
    keys = [];
    keyReadCredential = null;
    keyOwnerCredential = null;
    archivedKey = false;
    error = 'Signing session changed. Reconnect to choose a key.';
    return false;
  }

  function chooseSigningKey(selected: EthereumKey) {
    if (!checkKeyCredential(keyReadCredential)) return;
    const choice = keys.find(candidate => candidate.id === selected.id);
    if (!choice) return;
    key = choice;
    keyOwnerCredential = keyReadCredential;
  }

  async function signTypedData() {
    if (!key || key.keyType !== 'MANAGED' || key.archivedAt != null || archivedKey || !typedData || signing || registryRefusal) return;

    const credential = keyOwnerCredential;
    if (!checkKeyCredential(credential)) return;
    const version = requestVersion;
    // Without the offer for this data nothing is sent: Sign waits for the fetch in flight, or fetches again.
    const gate = passkeyOfferGate;
    if (gate.action === 'retry') passkeyOfferRevision++;
    if (gate.action !== 'send') return;
    const passkeyNeed = gate.need;

    signing = true;
    error = '';

    // TC-3442: the passkey prompt comes first, straight from the tap. A dismissed prompt reached nothing: the same offer
    // stays for the next tap. A window without passkeys confirms with an email code or a phone.
    let passkeyAssertion: ApprovalPasskeyAssertion | undefined;
    let approvalStepUpId: string | undefined;
    try {
      ({ passkeyAssertion, approvalStepUpId } = await resolveApprovalPasskey(passkeyNeed, { answer: answerApprovalPasskey }));
    } catch (e: unknown) {
      if (version === requestVersion) {
        error = (e as Error).message;
        signing = false;
        // The step-up dialog closed because the offer's challenge expired: replace the offer before the next tap.
        if (isPasskeyApprovalRefusal(e)) {
          passkeyOffer = null;
          passkeyOfferRevision++;
        }
      }
      return;
    }

    try {
      const result = await api.signTypedData(key.id, typedData, passkeyAssertion, origin ?? undefined, approvalStepUpId);
      if (version !== requestVersion) return;
      if (!checkKeyCredential(credential)) return;
      sendResponse({
        type: 'openkey:signTypedData:response',
        success: true,
        signature: result.signature,
        address: result.address,
      });
      sendClose();
    } catch (e: any) {
      if (version === requestVersion && checkKeyCredential(credential)) {
        error = e.message || 'Signing failed';
        // TC-3442: the API refused over the passkey; its text is shown and the spent challenge is replaced.
        if (isPasskeyApprovalRefusal(e)) {
          passkeyOffer = null;
          passkeyOfferRevision++;
        }
      }
    } finally {
      if (version === requestVersion) signing = false;
    }
  }

  function reconnect() {
    sendResponse({
      type: 'openkey:signTypedData:response',
      success: false,
      error: { code: 'NO_KEY', message: `${refusalMessage} ${reconnectHint}` },
    });
    sendClose();
  }

  function cancel() {
    sendResponse({
      type: 'openkey:signTypedData:response',
      success: false,
      error: archivedKey
        ? { code: 'NO_KEY', message: ARCHIVED_KEY_MESSAGE }
        : { code: 'USER_CANCELLED', message: 'User cancelled' },
    });
    sendClose();
  }

  function sendResponse(data: object) {
    if (origin) window.parent.postMessage(data, origin);
  }

  function sendClose() {
    if (origin) window.parent.postMessage({ type: 'openkey:close' }, origin);
  }

  function formatAddress(address: string): string {
    return `${address.slice(0, 6)}...${address.slice(-4)}`;
  }

</script>

<div bind:this={contentEl} class="flex flex-col gap-4 bg-[#fafafa] p-4 rounded-2xl">
  <!-- Header -->
  <div class="flex flex-col items-center gap-3">
    <div class="w-12 h-12 rounded-xl bg-gradient-to-br from-surface-800 to-surface-900 flex items-center justify-center shadow-sm">
      <svg class="w-6 h-6 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
        <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 5.25a3 3 0 013 3m3 0a6 6 0 01-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1121.75 8.25z" />
      </svg>
    </div>
    <h1 class="text-lg font-semibold text-surface-900">Sign Typed Data</h1>
  </div>

  <!-- Card body -->
  <div class="bg-white border border-surface-200 rounded-2xl shadow-sm p-5">
    {#if registryRefusal}
      <RegistryRecordRefusal variant="embed" onclose={sendClose} />
    {:else if !signedIn}
      <EmbeddedSignIn
        prompt="Sign in to review and sign this data"
        note={signInNote}
        onauthenticated={() => { signInNote = null; embedAuthenticated = true; }}
        {passkeysSupported}
      />
    {:else if !isAuthenticated}
      <TermsGate surface="embed" onsignedout={termsSignedOut} />
    {:else if loading}
      <div class="flex flex-col items-center justify-center text-center text-surface-400 py-6">
        <svg class="w-6 h-6 animate-spin text-surface-400 mb-3" fill="none" viewBox="0 0 24 24">
          <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
          <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
        </svg>
        <span class="text-sm text-surface-500">Loading...</span>
      </div>
    {:else if archivedKey}
      <SigningKeyRefusal message={refusalMessage} {requester} onreconnect={reconnect} />
    {:else if !key && !keyId && keys.length > 1}
      <div class="flex flex-col gap-4">
        <KeyPicker
          {keys}
          onselect={chooseSigningKey}
          listHeading="Select a key to sign this data:"
          primaryHeading="Sign with your primary key:"
          compact={true}
        />
        <Button variant="secondary" onclick={cancel}>Cancel</Button>
      </div>
    {:else if !key}
      <SigningKeyRefusal message={refusalMessage} {requester} onreconnect={reconnect} />
    {:else if !typedData}
      <div class="flex flex-col items-center justify-center text-center text-surface-500 py-4">
        <p class="text-sm">No data to sign.</p>
      </div>
    {:else}
      <div class="flex flex-col gap-3">
        <!-- Signing with -->
        <div class="bg-surface-50 border border-surface-200 rounded-xl p-3">
          <span class="block text-surface-400 text-xs uppercase tracking-wide mb-1">Signing with</span>
          <div class="flex items-center gap-2">
            <span class="font-medium text-sm text-surface-900">{key.label || `Key ${key.keyIndex}`}</span>
            <code class="font-mono text-surface-400 text-xs">{formatAddress(key.address)}</code>
          </div>
        </div>

        <!-- Domain -->
        <div class="bg-surface-50 border border-surface-200 rounded-xl p-3">
          <span class="block text-surface-400 text-xs uppercase tracking-wide mb-1">Domain</span>
          <pre class="m-0 whitespace-pre-wrap break-all font-mono text-xs text-surface-900 max-h-[100px] overflow-y-auto">{JSON.stringify(typedData.domain, null, 2)}</pre>
        </div>

        <!-- Primary type data -->
        <div class="bg-surface-50 border border-surface-200 rounded-xl p-3">
          <span class="block text-surface-400 text-xs uppercase tracking-wide mb-1">{typedData.primaryType}</span>
          <pre class="m-0 whitespace-pre-wrap break-all font-mono text-xs text-surface-900 max-h-[100px] overflow-y-auto">{JSON.stringify(typedData.message, null, 2)}</pre>
        </div>

        {#if error || offerFailure}
          <div class="bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-xl text-sm" role="alert">
            {error || offerFailure}
          </div>
        {/if}

        <ApprovalSkipStatus need={passkeyOffer?.need} onstopped={() => { passkeyOffer = null; passkeyOfferRevision++; }} />

        <div class="flex gap-2 mt-1">
          <Button variant="secondary" size="sm" class="flex-1 rounded-xl" onclick={cancel}>Cancel</Button>
          <Button size="sm" class="flex-1 rounded-xl" onclick={signTypedData} disabled={signing || passkeyOfferGate.action === 'wait'}>
            {signing ? 'Signing...' : 'Sign Data'}
          </Button>
        </div>
      </div>
    {/if}
  </div>

  <!-- Trust badge -->
  <div class="flex items-center justify-center gap-1.5 text-surface-400">
    <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5">
      <path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
    </svg>
    <span class="text-xs">Protected by TEE hardware security</span>
  </div>
</div>
