<script lang="ts">
  import { page } from '$app/stores';
  import { goto } from '$app/navigation';
  import { authClient, API_BASE } from '$lib/auth-client';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import { redirectHostForDisplay, safeExternalHttpUrl, safeOAuthNavigationUrl } from '$lib/safe-oauth-url';
  import NativeDelegationConsent from './NativeDelegationConsent.svelte';
  import { isTermsRequired } from '$lib/terms';
  import { termsRefused } from '$lib/terms-gate';
  import { isPasskeyApprovalRefusal, resolveApprovalPasskey, type ApprovalPasskeyNeed } from '$lib/approval-passkey';
  import { formatDuration, SECRET_BLOCK_COPY } from '$lib/approval-expiry';
  import { takeMcpConsentFlow, webSignFlowHeaders } from '$lib/web-sign-flow';

  const session = authClient.useSession();

  let clientInfo = $state<{
    name: string;
    uri?: string;
    icon?: string;
  } | null>(null);
  let loading = $state(true);
  let submitting = $state(false);
  let error = $state('');
  let fetched = $state(false);
  /** The TinyCloud access this page approves together with the sign-in; null when the MCP server asks for it later. */
  type McpDelegationState = {
    contextToken: string;
    permissionLines: string[];
    leaseLifetimeSeconds?: number;
    passkey: ApprovalPasskeyNeed;
  };
  let mcpDelegation = $state<McpDelegationState | null>(null);
  let mcpRenew = $state(true);
  // Set once the access is approved, so a consent that fails after it is retried without approving again.
  let mcpApproved = false;
  // The passkey sign-in that led here, when there was one, covers Allow.
  let mcpFlowId: string | null = null;

  // The signed query params (up to and including sig); the consent endpoint verifies them.
  function signedOAuthParams(search: string): URLSearchParams | undefined {
    const params = new URLSearchParams(search);
    if (!params.has('sig')) return undefined;
    const signed = new URLSearchParams();
    for (const [key, value] of params.entries()) {
      signed.append(key, value);
      if (key === 'sig') break;
    }
    return signed;
  }

  function getOAuthQuery(): string | undefined {
    return signedOAuthParams(window.location.search)?.toString();
  }

  // Get OAuth parameters from URL. What the page tells the owner they are granting (scope)
  // and where they return to (redirect_uri) comes only from the signed part of the query:
  // the authorize endpoint matched redirect_uri to the client's registered URIs before
  // sending the owner here, and a changed value fails the signature on Allow.
  const signedParams = signedOAuthParams($page.url.search);
  const clientId = $page.url.searchParams.get('client_id');
  const nativeRequest = clientId ? $page.url.searchParams.get('tinycloud_request') : null;
  const scope = (signedParams ?? $page.url.searchParams).get('scope') || 'openid';
  const requestedScopes = new Set(scope.split(/\s+/).filter(Boolean));
  const identityOnlyConsent = requestedScopes.has('tinycloud:identity')
    && !['keys', 'tinycloud:manage-key', 'tinycloud:delegation', 'tinycloud:session', 'tinycloud:mcp']
      .some((capability) => requestedScopes.has(capability));
  const redirectHost = redirectHostForDisplay(signedParams?.get('redirect_uri'));

  // Scopes with their own row below. Every other scope that can be described in a line gets a
  // plain row. A scope with no plain description still gets a row naming it, and then the note
  // under the list ("only the access listed above") is not shown, because it would not be true.
  const SCOPES_WITH_OWN_ROW = new Set(['openid', 'tinycloud:identity', 'tinycloud:manage-key', 'tinycloud:mcp', 'offline_access']);
  const OTHER_SCOPE_ROWS: Record<string, string> = {
    email: 'See your email address',
    keys: 'See the addresses of your OpenKey keys',
    'tinycloud:session': "Read and save this app's data in your TinyCloud, up to an hour at a time",
  };
  const otherScopes = [...requestedScopes].filter((requested) => !SCOPES_WITH_OWN_ROW.has(requested));
  const otherScopeRows = otherScopes.map((requested) => (Object.hasOwn(OTHER_SCOPE_ROWS, requested) ? OTHER_SCOPE_ROWS[requested]! : `Use the “${requested}” permission`));
  const everyScopeDescribed = otherScopes.every((requested) => Object.hasOwn(OTHER_SCOPE_ROWS, requested));

  async function fetchClientInfo() {
    if (!clientId) {
      error = 'Missing client_id';
      return;
    }
    try {
      const res = await fetch(
        `${API_BASE}/api/auth/oauth2/public-client?client_id=${encodeURIComponent(clientId)}`,
        { credentials: 'include' }
      );
      if (res.ok) {
        const data = await res.json();
        clientInfo = {
          name: data.client_name || data.name || 'Unknown',
          uri: data.client_uri || data.uri,
          icon: data.logo_uri || data.icon,
        };
      } else {
        const data = await res.json().catch(() => null);
        error = data?.message || `Failed to load application (${res.status})`;
      }
    } catch (e: unknown) {
      error = 'Failed to load application info';
    }
  }

  // Wait for session to resolve, then either redirect or fetch client info
  $effect(() => {
    if ($session.isPending || fetched) return;

    if (!$session.data) {
      const returnUrl = encodeURIComponent($page.url.pathname + $page.url.search);
      goto(`/auth/login?redirect=${returnUrl}`);
      return;
    }

    // Session is resolved and user is authenticated - fetch client info
    fetched = true;
    if (nativeRequest) { loading = false; return; }
    if (requestedScopes.has('tinycloud:mcp')) mcpFlowId = takeMcpConsentFlow();
    void load();
  });

  // Allow is offered only once the page knows what it approves; pressed earlier, it would leave a second approval.
  async function load() {
    if (requestedScopes.has('tinycloud:mcp')) await Promise.all([prepareMcpDelegation(), fetchClientInfo()]);
    else await fetchClientInfo();
    loading = false;
  }

  const mcpHeaders = () => ({ 'Content-Type': 'application/json', ...(mcpFlowId ? webSignFlowHeaders(mcpFlowId) : {}) });

  async function prepareMcpDelegation() {
    mcpDelegation = null;
    const oauthQuery = getOAuthQuery();
    if (!oauthQuery) return;
    try {
      const res = await fetch(`${API_BASE}/api/oauth/mcp-delegation/prepare`, {
        method: 'POST',
        credentials: 'include',
        headers: mcpHeaders(),
        body: JSON.stringify({ oauth_query: oauthQuery }),
      });
      if (!res.ok) return;
      const data = await res.json();
      if (data?.supported === true) mcpDelegation = data as McpDelegationState;
    } catch {
      // Fall back to standard OAuth consent when single-approval prep is unavailable.
    }
  }

  /** Approves the TinyCloud access; false when the page shows an error or leaves for the Terms instead. */
  async function approveMcpDelegation(delegation: McpDelegationState): Promise<boolean> {
    const passkey = await resolveApprovalPasskey(delegation.passkey).catch(async (failure: unknown) => {
      // The passkey offer expired; a prompt that was only closed keeps it.
      if (isPasskeyApprovalRefusal(failure)) await prepareMcpDelegation();
      throw failure;
    });
    const res = await fetch(`${API_BASE}/api/oauth/mcp-delegation/approve`, {
      method: 'POST',
      credentials: 'include',
      headers: mcpHeaders(),
      body: JSON.stringify({
        contextToken: delegation.contextToken,
        renew: delegation.leaseLifetimeSeconds !== undefined && mcpRenew,
        ...passkey,
      }),
    });
    if (res.ok) {
      mcpApproved = true;
      return true;
    }
    const refusal = await res.json().catch(() => null);
    if (isTermsRequired(res.status, refusal)) {
      termsRefused();
      return false;
    }
    // A refused approval is spent: the next tap needs a new one.
    await prepareMcpDelegation();
    error = refusal?.error || 'Could not approve TinyCloud access.';
    return false;
  }

  async function handleConsent(accept: boolean) {
    submitting = true;
    error = '';

    try {
      if (accept && mcpDelegation && !mcpApproved && !await approveMcpDelegation(mcpDelegation)) {
        submitting = false;
        return;
      }

      const res = await fetch(`${API_BASE}/api/auth/oauth2/consent`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ accept, oauth_query: getOAuthQuery() }),
      });

      const result = await res.json();

      if (isTermsRequired(res.status, result)) {
        submitting = false;
        termsRefused();
        return;
      }
      if (!res.ok) {
        error = result?.message || 'Consent failed';
        submitting = false;
        return;
      }

      // Better Auth 1.6 returns { redirect: true, url }. Older responses used
      // uri or a string-valued redirect, so accept each explicit URL shape.
      const redirectUrl = result?.uri
        ?? result?.url
        ?? (typeof result?.redirect === 'string' ? result.redirect : undefined);
      const target = safeOAuthNavigationUrl(redirectUrl);
      if (!target) throw new Error('The application returned an unsafe redirect URI');
      window.location.href = target;
    } catch (e: unknown) {
      error = e instanceof Error ? e.message : 'An error occurred';
      submitting = false;
    }
  }

  function deny() {
    handleConsent(false);
  }

  function allow() {
    handleConsent(true);
  }
</script>

{#if nativeRequest && clientId}
  <NativeDelegationConsent requestId={nativeRequest} {clientId} email={$session.data?.user?.email} ready={fetched} />
{:else}
<div class="min-h-screen bg-surface-50 flex items-center justify-center px-4">
  <Card class="w-full max-w-md">
    {#if loading}
      <div class="py-12 text-center text-surface-500">
        Loading...
      </div>
    {:else if error && !clientInfo}
      <div class="py-12 text-center">
        <div class="text-red-600 mb-4">{error}</div>
        <a href="/" class="text-primary-600 hover:text-primary-700">Return home</a>
      </div>
    {:else if clientInfo}
      <div class="text-center mb-6">
        {#if safeExternalHttpUrl(clientInfo.icon)}
          <img
            src={safeExternalHttpUrl(clientInfo.icon)!}
            alt={clientInfo.name}
            class="w-16 h-16 rounded-lg mx-auto mb-4"
          />
        {:else}
          <div class="w-16 h-16 rounded-lg bg-surface-100 mx-auto mb-4 flex items-center justify-center">
            <span class="text-2xl text-surface-500">
              {clientInfo.name.charAt(0).toUpperCase()}
            </span>
          </div>
        {/if}

        <h1 class="text-xl font-bold text-surface-900 mb-2">
          {clientInfo.name}
        </h1>

        {#if safeExternalHttpUrl(clientInfo.uri)}
          <a
            href={safeExternalHttpUrl(clientInfo.uri)!}
            target="_blank"
            rel="noopener noreferrer"
            class="text-sm text-surface-500 hover:text-surface-700"
          >
            {clientInfo.uri}
          </a>
        {/if}
      </div>

      <div class="border-t border-surface-200 pt-6 mb-6">
        <p class="text-surface-600 mb-4 text-center">
          {requestedScopes.has('tinycloud:mcp') ? 'wants to connect to your TinyCloud' : 'wants to verify your identity'}
        </p>

        <div class="bg-surface-100 rounded-lg p-4">
          <h3 class="text-sm font-semibold text-surface-500 uppercase tracking-wide mb-2">
            This will allow the app to:
          </h3>
          <ul class="space-y-2">
            <li class="flex items-center gap-2 text-surface-700">
              <svg class="w-4 h-4 text-primary-600 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7" />
              </svg>
              Verify your OpenKey identity
            </li>
            {#if requestedScopes.has('tinycloud:identity')}
            <li class="flex items-center gap-2 text-surface-700">
              <svg class="w-4 h-4 text-primary-600 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7" />
              </svg>
              See your OpenKey wallet address
            </li>
            {/if}
            {#if requestedScopes.has('tinycloud:manage-key')}
            <li class="flex items-start gap-2 text-surface-700">
              <svg class="w-4 h-4 text-amber-500 flex-shrink-0 mt-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
              <span>Silently request TinyCloud delegation signatures from your canonical OpenKey key. You can <a href="/dashboard/settings#tinycloud-signing" class="text-primary-600 underline hover:text-primary-700">stop new signatures later in OpenKey</a>; existing delegations are not revoked by this permission.</span>
            </li>
            {/if}
            {#if requestedScopes.has('tinycloud:mcp')}
              {#if mcpDelegation}
                {#each mcpDelegation.permissionLines as line}
                <li class="flex items-center gap-2 text-surface-700">
                  <svg class="w-4 h-4 text-primary-600 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7" />
                  </svg>
                  {line}
                </li>
                {/each}
              {:else}
                <li class="flex items-center gap-2 text-surface-700">
                  <svg class="w-4 h-4 text-primary-600 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7" />
                  </svg>
                  Connect to TinyCloud. You approve access to your data separately.
                </li>
              {/if}
            {/if}
            {#if requestedScopes.has('offline_access')}
            <li class="flex items-center gap-2 text-surface-700">
              <svg class="w-4 h-4 text-primary-600 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7" />
              </svg>
              {requestedScopes.has('tinycloud:mcp') ? 'Stay connected for up to 30 days, or until you disconnect it.' : 'Stay connected until the connection expires or you disconnect it.'}
            </li>
            {/if}
            {#each otherScopeRows as row}
            <li class="flex items-center gap-2 text-surface-700">
              <svg class="w-4 h-4 text-primary-600 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7" />
              </svg>
              {row}
            </li>
            {/each}
          </ul>
        </div>
        {#if mcpDelegation?.leaseLifetimeSeconds}
          <label class="mt-3 flex items-center gap-2 text-sm text-surface-700 cursor-pointer">
            <input type="checkbox" bind:checked={mcpRenew} class="rounded border-surface-300 text-primary-600" />
            <span>{SECRET_BLOCK_COPY.renewLabel(formatDuration(mcpDelegation.leaseLifetimeSeconds * 1000))}</span>
          </label>
        {/if}
        {#if everyScopeDescribed}
          <p class="mt-3 text-xs text-surface-500">
            {#if identityOnlyConsent}
              This app can't sign anything or use your TinyCloud data.
            {:else}
              This app gets only the access listed above.
            {/if}
          </p>
        {/if}
      </div>

      {#if redirectHost}
        <p class="text-sm text-surface-600 text-center mb-4">
          After you allow, you'll return to <span class="font-medium text-surface-900 break-all">{redirectHost}</span>
        </p>
      {/if}

      {#if error}
        <div class="text-red-600 text-sm text-center mb-4">{error}</div>
      {/if}

      <div class="flex flex-col gap-3">
        <Button onclick={allow} disabled={submitting}>
          {submitting ? 'Processing...' : 'Allow'}
        </Button>
        <Button variant="secondary" onclick={deny} disabled={submitting}>
          Deny
        </Button>
      </div>

      <p class="text-xs text-surface-400 text-center mt-6">
        Signed in as {$session.data?.user?.email}
      </p>
    {/if}
  </Card>
</div>
{/if}
