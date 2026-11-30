<script lang="ts">
  // OpenKey-origin widget page for the Nostr custody + signing flow
  // (secp256k1 Schnorr / BIP-340, NIP-01/NIP-42). Handles both
  // `openkey:nostr:connect:request` (get-or-create identity, optionally a
  // relay-scoped kind:22242 grant) and `openkey:nostr:sign:request` (silent
  // when an active grant covers the request, otherwise an interaction-
  // required consent card followed by a single signing retry).
  //
  // Security invariants for this route specifically:
  //  - `targetOrigin` is parsed once via `parseCanonicalOrigin` and is either
  //    an exact http(s) origin or `null`. It is NEVER `'*'`. If it is `null`
  //    this page never sends or accepts any postMessage traffic.
  //  - Every incoming `message` event is checked against both
  //    `event.origin === targetOrigin` and `event.source === window.parent`
  //    before its payload is read.
  //  - Every outgoing `postMessage` call targets `targetOrigin` explicitly.
  //  - Response payloads to the parent only ever carry public identity data
  //    (keyId/pubkey/npub) or a signed event - never a sessionToken, and
  //    never secret/nsec material (which never leaves the API/TEE).
  import { untrack } from 'svelte';
  import { authClient } from '$lib/auth-client';
  import { api, type NostrKey, type SignedNostrEvent, type UnsignedNostrEvent } from '$lib/api';
  import {
    answerApprovalPasskey,
    approvalPasskeyGate,
    isPasskeyApprovalRefusal,
    passkeyApprovalCopy,
    resolveApprovalPasskey,
    type ApprovalPasskeyAssertion,
    type ApprovalPasskeyNeed,
    type PasskeyOfferFetch,
  } from '$lib/approval-passkey';
  import { clearSessionToken, getSessionToken, isEmbedContext } from '$lib/embed-passkey';
  import { parseCanonicalOrigin, parseNostrRelayUrl, extractRelayTag } from '$lib/nostr-origin';
  import {
    createVersionedIframeTransport,
    type VersionedWidgetRequest,
    type VersionedWidgetTransport,
  } from '$lib/widget-transport';
  import EmbeddedSignIn from '$lib/components/auth/embedded-sign-in.svelte';
  import TermsGate from '$lib/components/auth/terms-gate.svelte';
  import { termsGate } from '$lib/terms-gate';
  import { SIGN_IN_AGAIN_TO_AGREE, isTermsRequired } from '$lib/terms';
  import { passkeysSupportedInRuntime } from '$lib/passkey-support';
  import Button from '$lib/components/ui/button.svelte';

  type NostrErrorCode = 'USER_CANCELLED' | 'TIMEOUT' | 'INTERACTION_REQUIRED' | 'UNAUTHORIZED' | 'UNKNOWN';
  type Mode = 'connect' | 'sign' | null;
  // 'terms': the request waits for the Terms check. The frame stays hidden while the check runs and is shown only when
  // the Terms are owed or the check failed; an account that has agreed continues silently.
  type Step = 'idle' | 'sign-in' | 'terms' | 'consent' | 'working' | 'error';

  const session = authClient.useSession();
  const inIframe = typeof window !== 'undefined' && isEmbedContext();

  // Parsed exactly once, never re-derived from a mutable/attacker-influenced
  // source after mount. `null` means "fail closed" - see invariants above.
  const targetOrigin: string | null = typeof window !== 'undefined'
    ? parseCanonicalOrigin(new URL(window.location.href).searchParams.get('origin'))
    : null;
  const passkeysSupported = typeof window === 'undefined'
    || passkeysSupportedInRuntime(new URL(window.location.href).searchParams);

  // A stored token is a credential, not yet a signed-in account: the Terms check reads it first (and drops it if it
  // no longer signs anyone in).
  let embedAuthenticated = $state(typeof window !== 'undefined' && !!getSessionToken());
  let signInNote = $state<string | null>(null);
  const signedIn = $derived(inIframe ? embedAuthenticated : !!$session.data);
  // A window's layout holds this page until its account has agreed; in the frame this page checks itself.
  const termsOpen = $derived(!inIframe || $termsGate.phase === 'open');
  $effect(() => {
    if (inIframe) termsGate.follow(embedAuthenticated ? getSessionToken() : null, () => termsSignedOut(false));
  });
  $effect(() => {
    if (step !== 'terms') return;
    const phase = $termsGate.phase;
    if (termsOpen) untrack(resume);
    else if (phase === 'required' || phase === 'failed') untrack(reveal);
  });

  let mode = $state<Mode>(null);
  let step = $state<Step>(targetOrigin ? 'idle' : 'error');
  let error = $state(targetOrigin ? '' : 'This page must be opened by OpenKey with a valid origin.');
  let initialized = $state(false);
  let revealed = $state(false);
  let contentEl = $state<HTMLDivElement | undefined>(undefined);
  let currentRequestId = $state<string | null>(null);
  let transport: VersionedWidgetTransport | null = null;

  // connect() request state
  let pendingRelayUrl = $state<string | undefined>(undefined);
  let nostrKey = $state<NostrKey | null>(null);

  // signEvent() request state
  let pendingKeyId = $state<string | null>(null);
  let pendingEvent = $state<UnsignedNostrEvent | null>(null);

  // TC-3442: Approve creates a signing grant, which the account's passkey setting may ask the passkey for. The offer
  // for this grant is held while the consent card is up; null until it arrives, or when the fetch failed.
  let passkeyOffer = $state<{ input: string; need: ApprovalPasskeyNeed } | null>(null);
  let passkeyOfferFetch = $state<PasskeyOfferFetch>('idle');
  const grantInput = $derived.by(() => {
    if (!passkeysSupported) return null;
    const grant = pendingGrant();
    return grant ? JSON.stringify(grant) : null;
  });
  const offerGate = $derived(approvalPasskeyGate({ input: grantInput, held: passkeyOffer, fetch: passkeyOfferFetch }));
  const offerFailure = $derived(passkeyOfferFetch === 'failed' ? passkeyApprovalCopy.offerFailed : '');
  let passkeyOfferRequest = 0;
  let approvalError = $state('');

  $effect(() => {
    if (typeof window === 'undefined' || initialized) return;
    initialized = true;
    if (!targetOrigin) return; // fail closed: never send `ready` without a valid target
    transport = createVersionedIframeTransport({
      origin: targetOrigin,
      requestTypes: ['openkey:nostr:connect:request', 'openkey:nostr:sign:request'],
      onRequest: handleTransportRequest,
      onClose: () => {
        step = 'error';
        error = 'Request cancelled';
      },
      validateRequest: isValidNostrRequest,
    });
    transport.emitReady();
  });

  $effect(() => () => transport?.destroy());

  $effect(() => {
    if (!contentEl || !targetOrigin) return;
    const observer = new ResizeObserver(() => {
      transport?.emitResize(contentEl!.scrollHeight);
    });
    observer.observe(contentEl);
    return () => observer.disconnect();
  });

  function reveal() {
    if (revealed || !targetOrigin) return;
    revealed = true;
    transport?.emit('openkey:nostr:show');
  }

  function isPlausibleEvent(value: unknown): value is UnsignedNostrEvent {
    if (!value || typeof value !== 'object') return false;
    const e = value as Record<string, unknown>;
    return typeof e.kind === 'number'
      && typeof e.created_at === 'number'
      && typeof e.content === 'string'
      && Array.isArray(e.tags)
      && typeof e.pubkey === 'string';
  }

  function isValidNostrRequest(request: VersionedWidgetRequest): boolean {
    if (request.type === 'openkey:nostr:connect:request') {
      return request.data.relayUrl === undefined || parseNostrRelayUrl(request.data.relayUrl) !== null;
    }
    return typeof request.data.keyId === 'string'
      && !!request.data.keyId
      && isPlausibleEvent(request.data.event);
  }

  function handleTransportRequest(request: VersionedWidgetRequest) {
    if (mode !== null) return;
    currentRequestId = request.requestId;
    const data = request.data;

    if (request.type === 'openkey:nostr:connect:request') {
      mode = 'connect';
      pendingRelayUrl = parseNostrRelayUrl(data.relayUrl) ?? undefined;
      void startConnect();
      return;
    }

    if (request.type === 'openkey:nostr:sign:request') {
      mode = 'sign';
      pendingKeyId = data.keyId as string;
      pendingEvent = data.event as UnsignedNostrEvent;
      void startSign();
    }
  }

  // ===== connect() =====

  async function startConnect() {
    if (!signedIn) {
      step = 'sign-in';
      reveal();
      return;
    }
    if (!termsOpen) {
      step = 'terms';
      return;
    }
    await runConnect();
  }

  async function runConnect() {
    step = 'working';
    reveal();
    try {
      const { key } = await api.nostr.getOrCreateKey();
      nostrKey = key;
      step = 'consent';
      loadGrantPasskey();
    } catch (e: any) {
      if (inIframe && isTermsRequired(403, { error: e?.message })) {
        step = 'terms';
        return;
      }
      failConnect('UNKNOWN', e?.message || 'Failed to load your Nostr identity');
    }
  }

  /** The grant Approve creates: the relay grant on connect (none without a relay), the event's kind on sign. */
  function pendingGrant() {
    if (!targetOrigin) return null;
    if (mode === 'connect') {
      return nostrKey && pendingRelayUrl
        ? { keyId: nostrKey.id, input: { clientOrigin: targetOrigin, kinds: [22242], relayUrl: pendingRelayUrl } }
        : null;
    }
    if (mode === 'sign' && pendingKeyId && pendingEvent) {
      const relayUrl = pendingEvent.kind === 22242 ? extractRelayTag(pendingEvent) : null;
      return {
        keyId: pendingKeyId,
        input: { clientOrigin: targetOrigin, kinds: [pendingEvent.kind], ...(relayUrl ? { relayUrl } : {}) },
      };
    }
    return null;
  }

  // Approve sends nothing until the offer for the current grant has landed; a failed fetch shows `offerFailure` and the
  // next tap fetches again.
  function loadGrantPasskey() {
    if (!passkeysSupported) {
      passkeyOffer = null;
      passkeyOfferFetch = 'idle';
      return;
    }
    const grant = pendingGrant();
    const request = ++passkeyOfferRequest;
    passkeyOffer = null;
    if (!grant) {
      passkeyOfferFetch = 'idle';
      return;
    }
    const input = JSON.stringify(grant);
    passkeyOfferFetch = 'pending';
    api.nostr.createGrantPasskey(grant.keyId, grant.input).then(
      (need) => {
        if (request !== passkeyOfferRequest) return;
        passkeyOffer = { input, need };
        passkeyOfferFetch = 'idle';
      },
      () => { if (request === passkeyOfferRequest) passkeyOfferFetch = 'failed'; },
    );
  }

  /**
   * Creates the pending grant with the passkey answer its offer needs. False when it wasn't created: a dismissed
   * prompt or a passkey refusal keeps the consent card up with the message, anything else goes to `onFailure`.
   */
  async function approveGrant(onFailure: (message: string | undefined) => void): Promise<boolean> {
    // Without the offer for this grant nothing is sent: Approve waits for the fetch in flight, or fetches again.
    const gate = offerGate;
    if (gate.action === 'retry') loadGrantPasskey();
    if (gate.action !== 'send') return false;
    let passkeyAssertion: ApprovalPasskeyAssertion | undefined;
    let passkeyUnsupported: true | undefined;
    try {
      // First, before any other await: the passkey prompt needs the tap's user gesture.
      // Intentional behavior: skip the passkey prompt in runtimes that do not support passkeys.
      ({ passkeyAssertion, passkeyUnsupported } = await resolveApprovalPasskey(gate.need, {
        passkeysSupported,
        answer: answerApprovalPasskey,
      }));
    } catch (e) {
      approvalError = (e as Error).message;
      return false;
    }
    const grant = pendingGrant();
    approvalError = '';
    step = 'working';
    if (!grant) return true;
    try {
      await api.nostr.createGrant(grant.keyId, grant.input, passkeyAssertion, passkeyUnsupported);
      return true;
    } catch (e: any) {
      if (isPasskeyApprovalRefusal(e)) {
        // The challenge is spent: show the API's words and hold a fresh offer for the next tap.
        approvalError = e.message;
        step = 'consent';
        loadGrantPasskey();
      } else {
        onFailure(e?.message);
      }
      return false;
    }
  }

  async function approveConnect() {
    if (!nostrKey || !targetOrigin) return;
    if (await approveGrant((message) => failConnect('UNKNOWN', message || 'Failed to authorize this app'))) {
      respondConnect(true);
    }
  }

  function cancelConnect() {
    respondConnect(false, { code: 'USER_CANCELLED', message: 'User cancelled' });
  }

  function failConnect(code: NostrErrorCode, message: string) {
    error = message;
    step = 'error';
    respondConnect(false, { code, message });
  }

  function respondConnect(success: boolean, err?: { code: NostrErrorCode; message: string }) {
    if (!currentRequestId) return;
    transport?.respond(
      'openkey:nostr:connect:response',
      currentRequestId,
      success,
      success && nostrKey
        ? { keyId: nostrKey.id, pubkey: nostrKey.pubkeyHex, npub: nostrKey.npub }
        : { error: err ?? { code: 'UNKNOWN', message: 'Connect failed' } },
    );
  }

  // ===== signEvent() =====

  async function startSign() {
    if (!signedIn) {
      step = 'sign-in';
      reveal();
      return;
    }
    if (!termsOpen) {
      step = 'terms';
      return;
    }
    await attemptSign(false);
  }

  async function attemptSign(afterGrant: boolean) {
    if (!pendingKeyId || !pendingEvent || !targetOrigin) return;
    step = 'working';
    try {
      const { event: signed } = await api.nostr.signEvent(pendingKeyId, pendingEvent, targetOrigin);
      respondSign(true, undefined, signed);
    } catch (e: any) {
      if (inIframe && isTermsRequired(403, { error: e?.message })) {
        step = 'terms';
        return;
      }
      if (!afterGrant && e?.status === 403 && e?.message === 'interaction_required') {
        step = 'consent';
        loadGrantPasskey();
        reveal();
        return;
      }
      const code: NostrErrorCode = e?.status === 404 ? 'UNAUTHORIZED' : e?.status === 403 ? 'INTERACTION_REQUIRED' : 'UNKNOWN';
      failSign(code, e?.message || 'Signing failed');
    }
  }

  async function approveSign() {
    if (!pendingKeyId || !pendingEvent || !targetOrigin) return;
    // Signing retry: exactly one retry immediately after the grant is
    // created, so approval leads straight to a signed event instead of a
    // second consent round-trip.
    if (await approveGrant((message) => failSign('UNKNOWN', message || 'Failed to authorize signing'))) {
      await attemptSign(true);
    }
  }

  function cancelSign() {
    failSignCancelled();
  }

  function failSignCancelled() {
    step = 'error';
    error = 'Request cancelled';
    respondSign(false, { code: 'USER_CANCELLED', message: 'User cancelled' });
  }

  function failSign(code: NostrErrorCode, message: string) {
    error = message;
    step = 'error';
    respondSign(false, { code, message });
  }

  function respondSign(success: boolean, err?: { code: NostrErrorCode; message: string }, signed?: SignedNostrEvent) {
    if (!currentRequestId) return;
    transport?.respond(
      'openkey:nostr:sign:response',
      currentRequestId,
      success,
      success && signed
        ? { event: signed }
        : { error: err ?? { code: 'UNKNOWN', message: 'Signing failed' } },
    );
  }

  function onAuthenticated() {
    signInNote = null;
    embedAuthenticated = true;
    // The new session's Terms check decides when the request continues.
    if (inIframe) step = 'terms';
    else resume();
  }

  function resume() {
    if (mode === 'connect') void runConnect();
    else if (mode === 'sign') void attemptSign(false);
  }

  function termsSignedOut(again: boolean) {
    clearSessionToken();
    embedAuthenticated = false;
    signInNote = again ? SIGN_IN_AGAIN_TO_AGREE : null;
    if (mode) {
      step = 'sign-in';
      reveal();
    }
  }

  function eventSummary(evt: UnsignedNostrEvent | null): { title: string; detail: string } {
    if (!evt) return { title: '', detail: '' };
    if (evt.kind === 22242) {
      return { title: 'Authenticate to relay', detail: extractRelayTag(evt) || 'an unknown relay' };
    }
    if (evt.kind === 9) {
      const preview = evt.content.length > 240 ? `${evt.content.slice(0, 240)}…` : evt.content;
      return { title: 'Send a channel message', detail: preview || '(empty message)' };
    }
    return { title: `Sign event (kind ${evt.kind})`, detail: '' };
  }
</script>

<div bind:this={contentEl} class="flex flex-col gap-4 bg-[#fafafa] p-4 rounded-2xl">
  <div class="flex flex-col items-center gap-3">
    <div class="w-12 h-12 rounded-xl bg-gradient-to-br from-surface-800 to-surface-900 flex items-center justify-center shadow-sm">
      <svg class="w-6 h-6 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
        <path stroke-linecap="round" stroke-linejoin="round" d="M9 12h.01M15 12h.01M21 12c0 4.97-4.03 9-9 9-1.6 0-3.1-.42-4.4-1.15L3 21l1.15-3.6A8.96 8.96 0 013 12c0-4.97 4.03-9 9-9s9 4.03 9 9z" />
      </svg>
    </div>
    <h1 class="text-lg font-semibold text-surface-900">
      {mode === 'sign' ? 'Sign Nostr Event' : 'Connect Nostr Identity'}
    </h1>
  </div>

  <div class="bg-white border border-surface-200 rounded-2xl shadow-sm p-5">
    {#if step === 'error'}
      <div class="bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-xl text-sm" role="alert">
        {error}
      </div>
    {:else if step === 'sign-in'}
      <EmbeddedSignIn
        prompt={mode === 'sign' ? 'Sign in to approve this signing request' : "Sign in to connect. We'll ask before creating a new account."}
        note={signInNote}
        onauthenticated={onAuthenticated}
        {passkeysSupported}
      />
    {:else if step === 'terms'}
      <TermsGate surface="embed" onsignedout={termsSignedOut} />
    {:else if step === 'consent' && mode === 'connect'}
      <div class="flex flex-col gap-3">
        <p class="text-surface-500 text-sm">Connect your OpenKey Nostr identity to this app.</p>
        {#if nostrKey}
          <div class="bg-surface-50 border border-surface-200 rounded-xl p-3">
            <span class="block text-surface-400 text-xs uppercase tracking-wide mb-1">Identity</span>
            <code class="font-mono text-xs text-surface-900 break-all">{nostrKey.npub}</code>
          </div>
        {/if}
        {#if pendingRelayUrl}
          <div class="bg-surface-50 border border-surface-200 rounded-xl p-3">
            <span class="block text-surface-400 text-xs uppercase tracking-wide mb-1">Also allow silent relay authentication</span>
            <code class="font-mono text-xs text-surface-900 break-all">{pendingRelayUrl}</code>
          </div>
        {/if}
        {#if approvalError || offerFailure}
          <p class="text-sm text-red-600" role="alert">{approvalError || offerFailure}</p>
        {/if}
        <div class="flex gap-2 mt-1">
          <Button variant="secondary" size="sm" class="flex-1 rounded-xl" onclick={cancelConnect}>Cancel</Button>
          <Button size="sm" class="flex-1 rounded-xl" onclick={approveConnect} disabled={offerGate.action === 'wait'}>Connect</Button>
        </div>
      </div>
    {:else if step === 'consent' && mode === 'sign'}
      {@const summary = eventSummary(pendingEvent)}
      <div class="flex flex-col gap-3">
        <p class="text-surface-500 text-sm">This app is requesting your approval to sign a Nostr event.</p>
        <div class="bg-surface-50 border border-surface-200 rounded-xl p-3">
          <span class="block text-surface-400 text-xs uppercase tracking-wide mb-1">{summary.title}</span>
          <span class="text-sm text-surface-900 break-all">{summary.detail}</span>
        </div>
        {#if approvalError || offerFailure}
          <p class="text-sm text-red-600" role="alert">{approvalError || offerFailure}</p>
        {/if}
        <div class="flex gap-2 mt-1">
          <Button variant="secondary" size="sm" class="flex-1 rounded-xl" onclick={cancelSign}>Cancel</Button>
          <Button size="sm" class="flex-1 rounded-xl" onclick={approveSign} disabled={offerGate.action === 'wait'}>Approve</Button>
        </div>
      </div>
    {:else}
      <div class="flex flex-col items-center justify-center text-center text-surface-400 py-6">
        <svg class="w-6 h-6 animate-spin text-surface-400 mb-3" fill="none" viewBox="0 0 24 24">
          <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
          <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
        </svg>
        <span class="text-sm text-surface-500">Working…</span>
      </div>
    {/if}
  </div>

  <div class="flex items-center justify-center gap-1.5 text-surface-400">
    <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5">
      <path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
    </svg>
    <span class="text-xs">Protected by TEE hardware security</span>
  </div>
</div>
