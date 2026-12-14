<script lang="ts">
  import { page } from '$app/stores';
  import { authClient } from '$lib/auth-client';
  import { api, type EthereumKey } from '$lib/api';
  import { isEmbedContext, clearSessionToken, getSessionToken, setSessionToken } from '$lib/embed-passkey';
  import { isFromWidgetCounterparty, resolveWidgetOrigin } from '$lib/widget-transport';
  import { connectAuthResponse } from '$lib/connect-widget';
  import EmbeddedSignIn from '$lib/components/auth/embedded-sign-in.svelte';
  import TermsGate from '$lib/components/auth/terms-gate.svelte';
  import { termsGate } from '$lib/terms-gate';
  import { SIGN_IN_AGAIN_TO_AGREE } from '$lib/terms';
  import { passkeysSupportedInRuntime } from '$lib/passkey-support';
  import Button from '$lib/components/ui/button.svelte';
  import KeyPicker from '$lib/components/keys/KeyPicker.svelte';
  import { activeKeys } from '$lib/delegate-key-selection';
  import { clearEmbedBootstrap, embedBootstrapCheck, takeEmbedBootstrapKeys } from '$lib/embed-connect-bootstrap';

  const session = authClient.useSession();
  const inIframe = typeof window !== 'undefined' && isEmbedContext();

  let keys = $state<EthereumKey[]>([]);
  let loading = $state(true);
  let appName = $state('');
  let selectedKey = $state<EthereumKey | null>(null);
  let showOtherKeys = $state(false);
  let error = $state('');
  let keysLoaded = $state(false);
  let initialized = $state(false);
  let contentEl = $state<HTMLDivElement | undefined>(undefined);
  // Track embed auth separately since better-auth session store won't update. A stored token is a credential, not
  // yet a signed-in account: the Terms check reads it first (and drops it if it no longer signs anyone in).
  let embedAuthenticated = $state(typeof window !== 'undefined' && !!getSessionToken());
  let signInNote = $state<string | null>(null);

  const signedIn = $derived(inIframe ? embedAuthenticated : !!$session.data);
  // In the frame the keys load only once the account is known to have agreed to the Terms (a window's layout
  // holds its pages the same way).
  const isAuthenticated = $derived(signedIn && (!inIframe || $termsGate.phase === 'open'));

  // A new session token reads the Terms and, for an account that owes nothing, its keys in one bootstrap request.
  $effect(() => {
    if (!inIframe) return;
    const token = embedAuthenticated ? getSessionToken() : null;
    termsGate.follow(token, () => signedOut(false), token ? embedBootstrapCheck(token) : undefined);
  });

  function signedOut(again: boolean) {
    clearEmbedBootstrap();
    clearSessionToken();
    embedAuthenticated = false;
    keysLoaded = false;
    keys = [];
    signInNote = again ? SIGN_IN_AGAIN_TO_AGREE : null;
  }

  // Every message goes to the exact embedding origin; never '*' (TC-688).
  const origin = resolveWidgetOrigin($page.url.searchParams.get('origin'));
  const hasEoa = $page.url.searchParams.get('hasEoa') === 'true';
  const passkeysSupported = passkeysSupportedInRuntime($page.url.searchParams);
  const requestId = $page.url.searchParams.get('requestId');
  const protocolVersion = $page.url.searchParams.get('protocolVersion') === '2' && requestId ? 2 : null;
  const phase = protocolVersion === 2 && requestId ? { requestId, protocolVersion } : {};
  let layoutId = 0;

  $effect(() => {
    if (typeof window !== 'undefined' && !initialized) {
      initialized = true;

      window.addEventListener('message', handleMessage);

      if (origin) window.parent.postMessage({ type: 'openkey:ready', ...phase }, origin);
    }
  });

  // ResizeObserver to notify parent of height changes
  $effect(() => {
    if (!contentEl) return;
    const observer = new ResizeObserver(() => {
      const height = contentEl!.scrollHeight;
      if (origin) window.parent.postMessage({ type: 'openkey:resize', height, ...phase, ...(protocolVersion === 2 ? { layoutId: ++layoutId } : {}) }, origin);
    });
    observer.observe(contentEl);
    return () => observer.disconnect();
  });

  // Load keys once the account may use them; a fresh Terms check (a refused call) loads them again afterwards.
  $effect(() => {
    if (!isAuthenticated) {
      keysLoaded = false;
      return;
    }
    if (!keysLoaded) {
      keysLoaded = true;
      error = '';
      loadKeys();
    }
  });

  function handleMessage(event: MessageEvent) {
    if (!isFromWidgetCounterparty(event, origin, window.parent)) return;
    if (protocolVersion === 2 &&
        (event.data?.requestId !== requestId || event.data?.protocolVersion !== protocolVersion)) return;
    if (event.data?.type === 'openkey:auth:request') {
      appName = event.data.appName || 'Unknown App';
    }
    if (event.data?.type === 'openkey:link-wallet:result') {
      if (event.data.success) {
        // The key list changed: list it from the API, never from a bootstrap read before the link.
        clearEmbedBootstrap();
        keysLoaded = false;
        loadKeys().then(() => { keysLoaded = true; });
      }
    }
  }

  async function loadKeys() {
    loading = true;
    try {
      // The frame's bootstrap keys, only if read for this same session token; otherwise (a refused call's recheck,
      // after agreeing to the Terms, a linked wallet) the API lists them.
      const preloaded = inIframe ? takeEmbedBootstrapKeys(embedAuthenticated ? getSessionToken() : null) : null;
      keys = activeKeys(preloaded ?? (await api.listKeys()).keys);
      if (keys.length === 1) {
        selectKey(keys[0]);
        return;
      }
    } catch (e: any) {
      if (inIframe && e?.status === 401) {
        signedOut(false);
        return;
      }
      error = e.message;
    } finally {
      loading = false;
    }
  }

  async function generateAndSelect() {
    loading = true;
    error = '';
    try {
      const { key } = await api.generateKey();
      selectKey(key);
    } catch (e: any) {
      if (inIframe && e?.status === 401) {
        signedOut(false);
        return;
      }
      error = e.message;
      loading = false;
    }
  }

  function selectKey(key: EthereumKey) {
    selectedKey = key;
    sendResponse(connectAuthResponse(key));
  }

  function linkWallet() {
    // In embed mode, delegate wallet linking to parent SDK
    if (origin) window.parent.postMessage({ type: 'openkey:link-wallet:delegate', ...phase }, origin);
  }

  function register() {
    if (inIframe) {
      // Open register page in a popup directly from this click handler.
      // Must be synchronous with the user gesture — if we delegate to the
      // parent SDK via postMessage, the gesture context is lost and mobile
      // browsers silently block the popup.
      const returnTo = encodeURIComponent(window.location.href);
      const registerUrl = `${window.location.origin}/auth/register?embed=true&returnTo=${returnTo}`;
      const popup = window.open(registerUrl, 'openkey-register', 'popup=true');
      if (!popup) {
        error = 'Your browser blocked the registration window. Allow popups for OpenKey, then try Register again.';
        return;
      }
      // Listen for completion from the popup
      const onMessage = (event: MessageEvent) => {
        if (event.origin !== window.location.origin) return;
        if (event.source !== popup) return;
        if (
          (event.data?.type === 'openkey:register:complete' ||
            event.data?.type === 'openkey:recover:complete') &&
          event.data.sessionToken
        ) {
          window.removeEventListener('message', onMessage);
          clearInterval(poll);
          popup.close();
          setSessionToken(event.data.sessionToken);
          embedAuthenticated = true;
        }
      };
      window.addEventListener('message', onMessage);
      const poll = setInterval(() => {
        if (popup.closed) {
          window.removeEventListener('message', onMessage);
          clearInterval(poll);
        }
      }, 500);
    } else {
      window.location.href = '/auth/register';
    }
  }

  function recover() {
    if (inIframe) {
      const returnTo = encodeURIComponent(window.location.href);
      const recoverUrl = `${window.location.origin}/auth/recover?embed=true&returnTo=${returnTo}`;
      const popup = window.open(recoverUrl, 'openkey-recover', 'popup=true');
      if (!popup) {
        error = 'Your browser blocked the recovery window. Allow popups for OpenKey, then try Recover account again.';
        return;
      }
      const onMessage = (event: MessageEvent) => {
        if (event.origin !== window.location.origin) return;
        if (event.source !== popup) return;
        if (event.data?.type === 'openkey:recover:complete' && event.data.sessionToken) {
          window.removeEventListener('message', onMessage);
          clearInterval(poll);
          popup.close();
          setSessionToken(event.data.sessionToken);
          embedAuthenticated = true;
        }
      };
      window.addEventListener('message', onMessage);
      const poll = setInterval(() => {
        if (popup.closed) {
          window.removeEventListener('message', onMessage);
          clearInterval(poll);
        }
      }, 500);
    } else {
      window.location.href = '/auth/recover';
    }
  }

  function cancel() {
    sendResponse({
      type: 'openkey:auth:response',
      success: false,
      error: { code: 'USER_CANCELLED', message: 'User cancelled' },
    });
    sendClose();
  }

  function useExternalWallet() {
    sendResponse({ type: 'openkey:auth:use-external-wallet' });
  }

  function sendResponse(data: object) {
    if (origin) window.parent.postMessage({ ...data, ...phase }, origin);
  }

  function sendClose() {
    if (origin) window.parent.postMessage({ type: 'openkey:close', ...phase }, origin);
  }

</script>

<div bind:this={contentEl} class="flex flex-col gap-4 bg-[#fafafa] p-4 rounded-2xl">
  <!-- Logo + Header -->
  <div class="flex flex-col items-center gap-3">
    <div class="w-12 h-12 rounded-xl bg-gradient-to-br from-surface-800 to-surface-900 flex items-center justify-center shadow-sm">
      <svg class="w-6 h-6 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
        <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 5.25a3 3 0 013 3m3 0a6 6 0 01-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1121.75 8.25z" />
      </svg>
    </div>
    <h1 class="text-lg font-semibold text-surface-900">Connect to {appName || 'App'}</h1>
  </div>

  <!-- Card body -->
  <div class="bg-white border border-surface-200 rounded-2xl shadow-sm p-5">
    {#if !signedIn}
      {#if error}
        <div class="mb-4 w-full rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700" role="alert">
          {error}
        </div>
      {/if}
      <EmbeddedSignIn
        prompt="Sign in to continue. We'll ask before creating a new account."
        note={signInNote}
        onauthenticated={() => { signInNote = null; embedAuthenticated = true; }}
        {hasEoa}
        onuseexternalwallet={useExternalWallet}
        {passkeysSupported}
        onrecover={recover}
      />
    {:else if !isAuthenticated}
      <TermsGate surface="embed" onsignedout={signedOut} />
    {:else if loading}
      <div class="flex flex-col items-center justify-center text-center text-surface-400 py-6">
        <svg class="w-6 h-6 animate-spin text-surface-400 mb-3" fill="none" viewBox="0 0 24 24">
          <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
          <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
        </svg>
        <span class="text-sm text-surface-500">Loading your keys...</span>
      </div>
    {:else if error}
      <div class="bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-xl text-sm" role="alert">
        {error}
      </div>
    {:else if keys.length === 0}
      <div class="flex flex-col items-center justify-center text-center py-2">
        <p class="text-surface-500 text-sm mb-4">No keys found. Generate your first key to connect.</p>
        <Button onclick={generateAndSelect} class="w-full rounded-xl">
          Generate Key
        </Button>
      </div>
    {:else}
      <KeyPicker
        {keys}
        compact
        bind:showOtherKeys
        selectedId={selectedKey?.id ?? null}
        onselect={selectKey}
        primaryHeading="Connect with your primary key:"
        listHeading="Select a key to connect:"
      >
        {#snippet actions()}
          <Button variant="secondary" size="sm" onclick={generateAndSelect} class="rounded-xl">
            + Generate New Key
          </Button>
          <Button variant="secondary" size="sm" onclick={linkWallet} class="rounded-xl">
            Link External Wallet
          </Button>
        {/snippet}
      </KeyPicker>
    {/if}
  </div>

  <!-- The Terms card has its own Sign out; while the Terms are checked (or the check failed) Sign out stays here. -->
  {#if signedIn && $termsGate.phase !== 'required'}
    <button
      onclick={() => {
        if (inIframe) {
          signedOut(false);
        } else {
          authClient.signOut();
        }
      }}
      class="text-xs text-surface-400 hover:text-surface-600 transition-colors bg-transparent border-none cursor-pointer mx-auto block"
    >
      Sign out
    </button>
  {:else if signedIn}
    <!-- The Terms card is showing, with its own Sign out. -->
  {:else if !passkeysSupported}
    <!-- Register and Recover set up passkeys. Email sign-in already creates
         accounts and recovers existing ones, so point there instead. -->
    <p class="text-center text-xs text-surface-400" data-testid="passkeys-unavailable">
      Passkeys aren't available in this app. Email sign-in creates new accounts and recovers existing ones.
    </p>
  {:else}
    <div class="flex items-center justify-center gap-3 text-sm">
      <button onclick={register} class="text-surface-500 hover:text-surface-700 transition-colors bg-transparent border-none cursor-pointer text-sm">Register</button>
      <span class="text-surface-300">|</span>
      <button onclick={recover} class="text-surface-500 hover:text-surface-700 transition-colors bg-transparent border-none cursor-pointer text-sm">Recover account</button>
    </div>
  {/if}

  <!-- Trust badge -->
  <div class="flex items-center justify-center gap-1.5 text-surface-400">
    <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5">
      <path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
    </svg>
    <span class="text-xs">Protected by TEE hardware security</span>
  </div>
</div>
