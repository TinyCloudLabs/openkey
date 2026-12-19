<script lang="ts">
  // A command asks the owner to host one of their spaces on one server (a typed `space-host` request). The API built
  // the host message from that request; this page shows the space and the server, and approving signs that message.
  import { onMount, tick } from 'svelte';
  import { authClient, authErrorMessage } from '$lib/auth-client';
  import { api, type EthereumKey } from '$lib/api';
  import type { AccountBootstrapSession } from '$lib/account-bootstrap';
  import { isEmbedContext, withSessionCredential } from '$lib/embed-passkey';
  import { passkeysSupportedInRuntime } from '$lib/passkey-support';
  import { termsGate, termsRefused } from '$lib/terms-gate';
  import EmbeddedSignIn from '$lib/components/auth/embedded-sign-in.svelte';
  import TermsGate from '$lib/components/auth/terms-gate.svelte';
  import { activeKeys } from '$lib/delegate-key-selection';
  import {
    approvalNeedsPasskeyPrompt,
    approvalPasskeyOfferFresh,
    isPasskeyApprovalRefusal,
    passkeyPromptCopy,
    PasskeyPromptError,
    resolveApprovalPasskey,
    tapStillCounts,
    type ApprovalPasskeyNeed,
  } from '$lib/approval-passkey';
  import ApprovalSkipStatus from '$lib/components/approval/ApprovalSkipStatus.svelte';
  import { probeOriginsFor, watchHostPeer, type PeerRecognitionState } from '$lib/host-peer-recognition';
  import { shortWallet } from '$lib/approval-stop';
  import { formatEndDay } from '$lib/approval-expiry';
  import { OwnerMessageError } from '$lib/delegate-failure-text';
  import { isTermsRequired } from '$lib/terms';
  import Button from '$lib/components/ui/button.svelte';
  import CloseTabButton from '$lib/components/ui/close-tab-button.svelte';
  import DonePage from '$lib/components/approval/done-page.svelte';
  import { focusHeading } from '$lib/components/approval/focus-heading';
  import Loader from '$lib/components/approval/loader.svelte';
  import SignInCard from '$lib/components/approval/sign-in-card.svelte';
  import Slip from '$lib/components/approval/slip.svelte';
  import SigningApproval from '$lib/components/signing/signing-approval.svelte';
  import { STOPS, UNVERIFIED_REQUESTER, fill } from '@openkey/sdk/approval-copy';
  import { parseCapabilityReview, readSpaceHostFacts, type CapabilityReviewModel } from '@openkey/capability-review';

  export interface SpaceHostApprovalState {
    requestId: string;
    reference: string;
    payload: { spaceId: string; nodeOrigin: string; nodeDid: string };
    /** The host message OpenKey built: what is shown and what is signed. */
    message: string;
    approved: boolean;
    denied: boolean;
    bootstrap?: {
      session?: { user?: { id?: string; email?: string } } | null;
      keys?: EthereumKey[] | null;
    } | null;
  }

  interface Props {
    request: SpaceHostApprovalState;
    embedded?: boolean;
    embedSession?: AccountBootstrapSession | null;
    embedSessionPending?: boolean;
    onEmbedAuthenticated?: () => void | Promise<void>;
    onEmbedSignOut?: () => void | Promise<void>;
    onEmbedClose?: () => void;
    onApproved: () => void;
    onDeclined: () => void;
  }

  let {
    request,
    embedded = false,
    embedSession = null,
    embedSessionPending = false,
    onEmbedAuthenticated,
    onEmbedSignOut,
    onEmbedClose,
    onApproved,
    onDeclined,
  }: Props = $props();

  type Eip1193 = { request: (args: { method: string; params?: unknown[] }) => Promise<unknown> };

  const API_URL = import.meta.env.VITE_API_URL || '';
  const KNOWN_NODES = import.meta.env.VITE_DELEGATE_NODE_ORIGINS;
  // Answers a retry cannot change: Approve stays off, Decline still works where the request is open.
  const FINAL_CODES = new Set(['host_signing_first_party_only', 'account_mismatch', 'expired_request', 'not_found']);
  const session = authClient.useSession();

  let keys = $state<EthereumKey[]>([]);
  let keysLoaded = $state(false);
  let loadingKeys = $state(false);
  let passkeyOffer = $state<ApprovalPasskeyNeed | null>(null);
  let passkeyOfferFetchedAt = $state<number | null>(null);
  let signingIn = $state(false);
  let approving = $state(false);
  let declining = $state(false);
  let refused = $state(false);
  let notice = $state('');
  let error = $state('');
  let passkeyInAppBrowser = $state(false);
  let passkeyLinkCopyState = $state<'idle' | 'copied' | 'failed'>('idle');
  let peerRecognition = $state<PeerRecognitionState | null>(null);
  /** Browser wallets that announced themselves (EIP-6963), as on the other approval pages. */
  let wallets = $state<Eip1193[]>([]);

  const effectiveSession = $derived(
    embedded
      ? embedSession
      : ($session.data ?? (request.bootstrap?.session?.user?.id ? request.bootstrap.session : null)),
  );
  const sessionPending = $derived(
    embedded
      ? embedSessionPending
      : ($session.isPending && !request.bootstrap?.session),
  );
  const sessionFetchInit = (init: RequestInit = {}): RequestInit =>
    embedded || (typeof window !== 'undefined' && isEmbedContext())
      ? withSessionCredential(init)
      : { ...init, credentials: 'include' };
  const spaceOwner = $derived(/^tinycloud:pkh:eip155:(\d+):(0x[a-fA-F0-9]{40}):/.exec(request.payload.spaceId));
  const ownerAddress = $derived(spaceOwner?.[2] ?? null);
  const ownerChainId = $derived(Number(spaceOwner?.[1] ?? 1));
  const spaceName = $derived(request.payload.spaceId.slice(request.payload.spaceId.lastIndexOf(':') + 1));
  const serverName = $derived.by(() => {
    try {
      return new URL(request.payload.nodeOrigin).host;
    } catch {
      return request.payload.nodeOrigin;
    }
  });
  const spaceHostCopy = $derived({
    headline: `Host your "${spaceName}" space on ${serverName}`,
    lastsLine: (ms: number) => `This lets ${serverName} host the space for 1 year, until ${formatEndDay(ms)}.`,
  });
  const matchedKey = $derived(
    ownerAddress ? keys.find((key) => key.address.toLowerCase() === ownerAddress.toLowerCase()) ?? null : null,
  );
  const returnHref = $derived(typeof location === 'undefined' ? '/a/' + request.requestId : location.pathname);

  const model = $derived.by<CapabilityReviewModel | null>(() => {
    if (!matchedKey) return null;
    try {
      const parsed = parseCapabilityReview({
        message: request.message,
        signer: {
          label: matchedKey.label ?? `Key ${matchedKey.keyIndex}`,
          address: matchedKey.address,
          chainId: ownerChainId,
          provenance: matchedKey.keyType === 'EXTERNAL' ? 'external' : 'managed',
        },
        editable: false,
        metadataTrust: { status: 'unsigned', reason: 'no manifest supplied' },
        reason: { text: '', source: 'none' },
        requester: {
          displayName: '',
          verifiedOrigin: null,
          appId: null,
          manifestName: null,
          manifestNameProvenance: 'none',
          manifestId: null,
          manifestIdProvenance: 'none',
          manifestDigest: null,
          domainWarning: false,
          originWarning: false,
        },
      });
      // The message must host exactly the space the request names, on the server key the request names.
      const facts = readSpaceHostFacts(parsed);
      return facts?.spaces.length === 1 && facts.spaces[0]!.spaceId === request.payload.spaceId && facts.peerDid === request.payload.nodeDid
        ? parsed
        : null;
    } catch {
      return null;
    }
  });
  const selection = $derived(new Set(model?.permissions.flatMap((grant) => grant.actions.map((action) => action.id)) ?? []));

  // The node key is checked on the server the request names, when that is a TinyCloud node OpenKey knows.
  $effect(() => {
    const facts = model ? readSpaceHostFacts(model) : null;
    return watchHostPeer(facts, KNOWN_NODES, (next) => { peerRecognition = next; }, request.payload.nodeOrigin);
  });
  // A request that names a TinyCloud node must carry that node's own key for this space, or the address shown is wrong.
  const blockedReason = $derived(
    peerRecognition !== null && peerRecognition.state !== 'known' && peerRecognition.state !== 'checking'
      && probeOriginsFor(request.payload.nodeOrigin, KNOWN_NODES).length > 0
      ? `OpenKey could not confirm that this request is for ${request.payload.nodeOrigin}. Nothing was signed. Run the command again to get a new link.`
      : null,
  );

  async function post(path: string, body: unknown) {
    const response = await fetch(
      `${API_URL}/api/approval-requests/${request.requestId}/${path}`,
      sessionFetchInit({
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      }),
    );
    const answer = await response.json().catch(() => null) as ({ error?: string; code?: string } & Record<string, unknown>) | null;
    // The account owes the Terms (a release went live while the page was open): the page's Terms gate shows them.
    if (isTermsRequired(response.status, answer)) termsRefused();
    return { ok: response.ok, body: answer };
  }

  function showRefusal(body: { error?: string; code?: string } | null, fallback: string) {
    error = body?.error || fallback;
    refused = FINAL_CODES.has(body?.code ?? '');
  }

  async function fetchPasskeyOffer(key: EthereumKey | null) {
    if (!key || key.keyType === 'EXTERNAL') {
      passkeyOffer = { required: false };
      return;
    }
    // An old offer is never answered once a new one is asked for.
    passkeyOffer = null;
    const result = await post('space-host/passkey', { keyId: key.id });
    if (result.ok) {
      passkeyOffer = result.body as unknown as ApprovalPasskeyNeed;
      passkeyOfferFetchedAt = Date.now();
    } else showRefusal(result.body, 'Could not get this request ready. Try again.');
  }

  async function focusApprove() {
    await tick();
    document.querySelector<HTMLButtonElement>('[data-testid="space-host-approval"] button.approve')?.focus();
  }

  async function copyPageLink() {
    try {
      if (!navigator.clipboard?.writeText) {
        passkeyLinkCopyState = 'failed';
        return;
      }
      await navigator.clipboard.writeText(window.location.href);
      passkeyLinkCopyState = 'copied';
    } catch {
      passkeyLinkCopyState = 'failed';
    }
  }

  async function refreshKeysAndPasskey() {
    if (!effectiveSession?.user?.id || request.approved || request.denied) return;
    loadingKeys = true;
    notice = '';
    error = '';
    passkeyInAppBrowser = false;
    passkeyLinkCopyState = 'idle';
    refused = false;
    try {
      keys = activeKeys((await api.listKeys()).keys ?? []);
      keysLoaded = true;
      await fetchPasskeyOffer(matchedKey);
    } catch {
      error = 'Could not load your account keys. Try again.';
    } finally {
      loadingKeys = false;
    }
  }

  onMount(() => {
    const announced = ((event: CustomEvent<{ info?: { uuid?: string }; provider?: Eip1193 }>) => {
      const provider = event.detail?.provider;
      if (provider && typeof provider.request === 'function' && !wallets.includes(provider)) wallets = [...wallets, provider];
    }) as EventListener;
    window.addEventListener('eip6963:announceProvider', announced);
    window.dispatchEvent(new Event('eip6963:requestProvider'));
    return () => window.removeEventListener('eip6963:announceProvider', announced);
  });

  onMount(() => {
    if (request.approved || request.denied || !Array.isArray(request.bootstrap?.keys)) return;
    keys = activeKeys(request.bootstrap.keys);
    keysLoaded = true;
    void fetchPasskeyOffer(matchedKey).catch(() => { error = 'Could not get this request ready. Try again.'; });
  });

  $effect(() => {
    if (!keysLoaded && !loadingKeys && !error && effectiveSession?.user?.id && (!embedded || $termsGate.phase === 'open') && !Array.isArray(request.bootstrap?.keys)) {
      void refreshKeysAndPasskey();
    }
  });

  async function signInWithPasskey() {
    signingIn = true;
    error = '';
    try {
      const result = await authClient.signIn.passkey();
      if (result.error) error = authErrorMessage(result.error, 'Passkey sign-in failed');
      else await refreshKeysAndPasskey();
    } catch (cause) {
      error = authErrorMessage(cause instanceof Error ? cause : null, 'Passkey sign-in failed');
    } finally {
      signingIn = false;
    }
  }

  async function switchAccount() {
    if (embedded) {
      await onEmbedSignOut?.();
      keys = [];
      keysLoaded = false;
      passkeyOffer = null;
      return;
    }
    await authClient.signOut().catch(() => null);
    location.reload();
  }

  /** Asks each browser wallet in turn for the account that owns the space, then has that wallet sign the host message. */
  async function externalSignature(key: EthereumKey): Promise<string> {
    const injected = (window as unknown as { ethereum?: Eip1193 }).ethereum;
    const providers = wallets.length > 0 ? wallets : injected && typeof injected.request === 'function' ? [injected] : [];
    if (providers.length === 0) throw new OwnerMessageError(STOPS.S32.lines.noWallet);
    let found: { provider: Eip1193; account: string } | null = null;
    for (const provider of providers) {
      try {
        const accounts = await provider.request({ method: 'eth_requestAccounts' });
        if (!Array.isArray(accounts)) continue;
        const account = accounts.find((entry): entry is string => typeof entry === 'string' && entry.toLowerCase() === key.address.toLowerCase());
        if (account) {
          found = { provider, account };
          break;
        }
      } catch {
        // This wallet refused or failed; try the next one.
      }
    }
    if (!found) throw new OwnerMessageError(fill(STOPS.S32.lines.walletLacks, { short: shortWallet(key.address) }));
    let signature: unknown;
    try {
      signature = await found.provider.request({ method: 'personal_sign', params: [request.message, found.account] });
    } catch {
      throw new OwnerMessageError(STOPS.S32.lines.walletDeclined);
    }
    if (typeof signature !== 'string') throw new OwnerMessageError(STOPS.S32.lines.walletDeclined);
    return signature;
  }

  async function approve() {
    if (!matchedKey || !model || approving || declining || refused || blockedReason) return;
    approving = true;
    notice = '';
    error = '';
    passkeyInAppBrowser = false;
    passkeyLinkCopyState = 'idle';
    let refocusApprove = false;
    try {
      const payload: Record<string, unknown> = { keyId: matchedKey.id };
      if (matchedKey.keyType === 'EXTERNAL') payload.externalSignature = await externalSignature(matchedKey);
      else {
        let need = passkeyOffer && (!passkeyOffer.required || approvalPasskeyOfferFresh(passkeyOfferFetchedAt)) ? passkeyOffer : null;
        if (!need) {
          // No offer yet, or one too old to answer: fetch a new one. The passkey prompt then opens only while the
          // browser still counts this tap; otherwise Approve asks for one more.
          await fetchPasskeyOffer(matchedKey);
          need = passkeyOffer;
          if (!need) return;
          if (approvalNeedsPasskeyPrompt(need) && !tapStillCounts()) {
            notice = passkeyPromptCopy.tapAgain;
            refocusApprove = true;
            return;
          }
        }
        // The passkey prompt, or in a window without passkeys an email code or a phone; nothing while the session skips.
        const { passkeyAssertion, approvalStepUpId } = await resolveApprovalPasskey(need);
        if (passkeyAssertion) payload.passkeyAssertion = passkeyAssertion;
        if (approvalStepUpId) payload.approvalStepUpId = approvalStepUpId;
      }
      const result = await post('space-host/approve', payload);
      if (result.ok) {
        onApproved();
        return;
      }
      if (isPasskeyApprovalRefusal(result.body)) await fetchPasskeyOffer(matchedKey);
      showRefusal(result.body, 'Could not approve this request. Try again.');
    } catch (cause) {
      if (cause instanceof PasskeyPromptError) {
        passkeyInAppBrowser = cause.kind === 'in-app-browser';
      }
      const message = cause instanceof Error ? cause.message : 'Could not approve this request. Try again.';
      // The step-up dialog closed because the offer's challenge expired: fetch a new offer for the next tap.
      if (isPasskeyApprovalRefusal(cause)) {
        try { await fetchPasskeyOffer(matchedKey); } catch { /* the next Approve fetches the offer again */ }
      }
      error = message;
    } finally {
      approving = false;
      if (refocusApprove) void focusApprove();
    }
  }

  async function decline() {
    if (approving || declining) return;
    declining = true;
    notice = '';
    error = '';
    passkeyInAppBrowser = false;
    passkeyLinkCopyState = 'idle';
    try {
      const result = await post('deny', { reference: request.reference });
      if (result.ok) onDeclined();
      else error = result.body?.error || 'Could not decline right now. Nothing was changed. Try again.';
    } catch {
      error = 'Could not decline right now. Nothing was changed. Try again.';
    } finally {
      declining = false;
    }
  }
</script>

{#if request.approved}
  <Slip {embedded} at={4} last="terminal" center>
    <DonePage
      outcome="approved"
      line="Approved. Return to your terminal, where the command finishes setting up the space."
      rows={[
        { label: 'Space', value: request.payload.spaceId, mono: true },
        { label: 'Server', value: request.payload.nodeOrigin, mono: true },
      ]}
    />
    {#if embedded && onEmbedClose}
      <Button variant="secondary" class="mt-3 w-full" onclick={onEmbedClose}>Return to app</Button>
    {/if}
  </Slip>
{:else if request.denied}
  <Slip {embedded} at={3} last="terminal" center>
    <DonePage outcome="declined" line="Nothing was signed. The space was not set up on this server." />
  </Slip>
{:else if sessionPending || (effectiveSession && loadingKeys && !keysLoaded && (!embedded || $termsGate.phase === 'open'))}
  <Slip {embedded} at={0} center>
    <Loader phases={['link', 'session', 'keys']} lit={sessionPending ? 'session' : 'keys'} />
  </Slip>
{:else if !effectiveSession}
  <Slip {embedded} at={1} last="terminal">
    {#if embedded}
      <EmbeddedSignIn
        prompt="Sign in to OpenKey to review and approve this request."
        passkeysSupported={passkeysSupportedInRuntime()}
        onauthenticated={() => {
          keysLoaded = false;
          void onEmbedAuthenticated?.();
        }}
      />
    {:else}
      <SignInCard
        emailHref={`/auth/login?redirect=${encodeURIComponent(returnHref)}`}
        registerHref={`/auth/register?redirect=${encodeURIComponent(returnHref)}`}
        {error}
        {signingIn}
        onPasskey={signInWithPasskey}
        onBegin={() => { error = ''; }}
        onSignedIn={() => { void refreshKeysAndPasskey(); }}
      />
    {/if}
  </Slip>
{:else if embedded && $termsGate.phase !== 'open'}
  <Slip {embedded} at={1} last="terminal" email={effectiveSession.user?.email ?? null} onSignOut={switchAccount}>
    <TermsGate surface="embed" layoutReady={true} onsignedout={() => { void switchAccount(); }} />
  </Slip>
{:else}
  <Slip {embedded} at={2} last="terminal" email={effectiveSession.user?.email ?? null} onSignOut={switchAccount}>
    <div class="w-full text-left" data-testid="space-host-approval">
      {#if model}
        {#snippet server()}
          <dl class="m-0 rounded-xl border border-surface-200 bg-surface-50 px-3.5 py-3 text-[13px]" data-testid="space-host-server">
            <dt class="font-semibold text-surface-600">Server</dt>
            <dd class="m-0 mt-0.5 font-mono text-surface-950 [overflow-wrap:anywhere]">{request.payload.nodeOrigin}</dd>
          </dl>
        {/snippet}
        <SigningApproval
          {model}
          spaceHost={spaceHostCopy}
          {selection}
          editing={false}
          {approving}
          {declining}
          {refused}
          notice={notice || null}
          error={error || null}
          approveBlockedReason={blockedReason}
          {peerRecognition}
          passkeyRequired={approvalNeedsPasskeyPrompt(passkeyOffer)}
          previewPending={passkeyOffer === null && !error}
          context={server}
          showSigner={keys.length > 1}
          unverifiedRequester={{ name: UNVERIFIED_REQUESTER.name, line: UNVERIFIED_REQUESTER.line }}
          cancelText="Switch account"
          onApprove={approve}
          onCancel={switchAccount}
          onDecline={decline}
          onSelectionChange={() => {}}
          onEditingChange={() => {}}
        />
        <ApprovalSkipStatus class="mt-3" need={passkeyOffer} onstopped={() => fetchPasskeyOffer(matchedKey)} />
        {#if passkeyInAppBrowser && error}
          <div class="mt-3 flex flex-wrap items-center gap-3 text-sm text-surface-600" data-testid="passkey-copy-link">
            <Button variant="secondary" onclick={() => void copyPageLink()} class="rounded-xl">{passkeyPromptCopy.copyLink}</Button>
            {#if passkeyLinkCopyState === 'copied'}
              <span role="status">{passkeyPromptCopy.linkCopied}</span>
            {:else if passkeyLinkCopyState === 'failed'}
              <span role="status">{passkeyPromptCopy.copyLinkFailed}</span>
            {/if}
          </div>
        {/if}
      {:else if keysLoaded && !matchedKey}
        <h1 use:focusHeading class="m-0 mb-2 text-[24px] leading-[1.2] font-bold tracking-[-0.012em] text-surface-950">This request is for another account</h1>
        <p class="m-0 mb-4 text-pretty" data-testid="space-host-other-account">
          It is for the account <span class="font-mono">{ownerAddress ? shortWallet(ownerAddress) : 'that owns the space'}</span>, which is not in your signed-in OpenKey account. Switch accounts to review it.
        </p>
        {#if error}<p class="m-0 mb-3 text-[13px] text-[#b42318]" role="alert">{error}</p>{/if}
        <div class="grid w-full gap-2.5">
          <Button class="w-full" onclick={switchAccount}>Switch account</Button>
          <Button variant="ghost" class="w-full" disabled={declining} onclick={decline}>Decline</Button>
        </div>
      {:else if !keysLoaded}
        <p class="m-0 mb-3 text-[14px] text-[#b42318]" role="alert">{error || 'Could not load your account keys.'}</p>
        <Button class="w-full" onclick={refreshKeysAndPasskey}>Try again</Button>
      {:else}
        <p class="m-0 mb-4 text-[14px] text-[#b42318]" role="alert">This request could not be read. Nothing was signed.</p>
        <CloseTabButton />
      {/if}
    </div>
  </Slip>
{/if}
