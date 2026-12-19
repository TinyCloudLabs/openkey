<script lang="ts">
  import { onMount } from 'svelte';
  import { authClient, authErrorMessage } from '$lib/auth-client';
  import { api, type EthereumKey } from '$lib/api';
  import type { AccountBootstrapSession } from '$lib/account-bootstrap';
  import { isEmbedContext, withSessionCredential } from '$lib/embed-passkey';
  import { passkeysSupportedInRuntime } from '$lib/passkey-support';
  import { termsGate } from '$lib/terms-gate';
  import EmbeddedSignIn from '$lib/components/auth/embedded-sign-in.svelte';
  import TermsGate from '$lib/components/auth/terms-gate.svelte';
  import { activeKeys } from '$lib/delegate-key-selection';
  import { isPasskeyApprovalRefusal, PasskeyPromptError, resolveApprovalPasskey, type ApprovalPasskeyNeed } from '$lib/approval-passkey';
  import ApprovalSkipStatus from '$lib/components/approval/ApprovalSkipStatus.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import CloseTabButton from '$lib/components/ui/close-tab-button.svelte';
  import DonePage from '$lib/components/approval/done-page.svelte';
  import { focusHeading } from '$lib/components/approval/focus-heading';
  import Loader from '$lib/components/approval/loader.svelte';
  import SignInCard from '$lib/components/approval/sign-in-card.svelte';
  import Slip from '$lib/components/approval/slip.svelte';
  import { shortWallet } from '$lib/approval-stop';
  import {
    abbreviateDid,
    parseLocationRecordV2,
    REGISTRY_RECORD_COPY,
    registryRecordEncryptionServer,
    registryRecordHeadline,
    registryRecordServerLabel,
    registryRecordSpacesSummary,
    registryRecordStepLabel,
    registryRecordWarnings,
  } from '@openkey/capability-review';

  export interface RegistryPublishApprovalState {
    requestId: string;
    reference: string;
    payload: Record<string, unknown>;
    approved: boolean;
    denied: boolean;
    bootstrap?: {
      session?: { user?: { id?: string; email?: string } } | null;
      keys?: EthereumKey[] | null;
      registryPublish?: {
        canonicalMessage?: string;
        matchedKeyId?: string | null;
        subjectAddress?: string;
      };
    } | null;
  }

  interface Props {
    request: RegistryPublishApprovalState;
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

  const API_URL = import.meta.env.VITE_API_URL || '';
  const session = authClient.useSession();
  const sessionFetchInit = (init: RequestInit = {}): RequestInit =>
    embedded || (typeof window !== 'undefined' && isEmbedContext())
      ? withSessionCredential(init)
      : { ...init, credentials: 'include' };

  let keys = $state<EthereumKey[]>([]);
  let keysLoaded = $state(false);
  let loadingKeys = $state(false);
  let passkeyOffer = $state<ApprovalPasskeyNeed | null>(null);
  let signingIn = $state(false);
  let busy = $state(false);
  let error = $state('');
  let copiedValue = $state('');

  const parsedRecord = $derived(parseLocationRecordV2(JSON.stringify(request.payload)));
  const headline = $derived(parsedRecord ? registryRecordHeadline(parsedRecord) : REGISTRY_RECORD_COPY.publish);
  const spacesSummary = $derived(parsedRecord ? registryRecordSpacesSummary(parsedRecord) : null);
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
  const subjectAddress = $derived(
    request.bootstrap?.registryPublish?.subjectAddress ?? parsedRecord?.subjectAddress ?? null,
  );
  const matchedKey = $derived(
    subjectAddress
      ? keys.find((key) => key.address.toLowerCase() === subjectAddress.toLowerCase()) ?? null
      : null,
  );
  const warnings = $derived(
    parsedRecord ? registryRecordWarnings(parsedRecord, matchedKey?.address ?? subjectAddress) : [],
  );
  const returnHref = $derived(typeof location === 'undefined' ? '/a/' + request.requestId : location.pathname);

  async function refreshKeysAndPasskey() {
    if (!effectiveSession?.user?.id || request.approved || request.denied) return;
    loadingKeys = true;
    error = '';
    try {
      const loaded = await api.listKeys();
      keys = activeKeys(loaded.keys ?? []);
      keysLoaded = true;
      const found = subjectAddress
        ? keys.find((k) => k.address.toLowerCase() === subjectAddress.toLowerCase()) ?? null
        : null;
      if (found && found.keyType !== 'EXTERNAL') {
        await fetchPasskeyOffer(found.id);
      } else {
        passkeyOffer = { required: false };
      }
    } catch {
      error = 'Could not load your account keys. Try again.';
    } finally {
      loadingKeys = false;
    }
  }

  async function fetchPasskeyOffer(keyId: string) {
    try {
      const response = await fetch(
        `${API_URL}/api/approval-requests/${request.requestId}/registry-publish/passkey`,
        sessionFetchInit({
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ keyId }),
        }),
      );
      if (response.ok) {
        passkeyOffer = await response.json();
      } else {
        passkeyOffer = { required: false };
      }
    } catch {
      passkeyOffer = { required: false };
    }
  }

  onMount(async () => {
    if (request.approved || request.denied) return;
    if (Array.isArray(request.bootstrap?.keys)) {
      keys = activeKeys(request.bootstrap.keys);
      keysLoaded = true;
      const matchedId = request.bootstrap.registryPublish?.matchedKeyId;
      const found = matchedId ? keys.find((k) => k.id === matchedId) ?? null : matchedKey;
      if (found && found.keyType !== 'EXTERNAL') {
        await fetchPasskeyOffer(found.id);
      } else {
        passkeyOffer = { required: false };
      }
      return;
    }
    if (effectiveSession?.user?.id) {
      await refreshKeysAndPasskey();
    }
  });

  $effect(() => {
    if (!keysLoaded && !loadingKeys && effectiveSession?.user?.id && (!embedded || $termsGate.phase === 'open') && !request.approved && !request.denied) {
      void refreshKeysAndPasskey();
    }
  });

  async function signInWithPasskey() {
    signingIn = true;
    error = '';
    try {
      const result = await authClient.signIn.passkey();
      if (result.error) {
        error = authErrorMessage(result.error, 'Passkey sign-in failed');
      } else {
        keysLoaded = false;
        await refreshKeysAndPasskey();
      }
    } catch (cause) {
      error = authErrorMessage(cause instanceof Error ? cause : null, 'Passkey sign-in failed');
    } finally {
      signingIn = false;
    }
  }

  async function switchAccount() {
    if (embedded) {
      await onEmbedSignOut?.();
    } else {
      await authClient.signOut().catch(() => null);
    }
    keys = [];
    keysLoaded = false;
    passkeyOffer = null;
  }

  async function copyServerId(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      copiedValue = value;
      setTimeout(() => {
        if (copiedValue === value) copiedValue = '';
      }, 1500);
    } catch {
      // Clipboard access can be unavailable in restricted contexts.
    }
  }

  async function approve() {
    if (!matchedKey || busy) return;
    busy = true;
    error = '';
    try {
      const payload: Record<string, unknown> = { keyId: matchedKey.id };
      if (matchedKey.keyType === 'EXTERNAL') {
        const canonicalMessage = request.bootstrap?.registryPublish?.canonicalMessage;
        const ethereum = (window as unknown as { ethereum?: { request: (args: { method: string; params?: unknown[] }) => Promise<unknown> } }).ethereum;
        if (!canonicalMessage || !ethereum) {
          error = 'Connect your external wallet in this browser to sign this storage settings record.';
          return;
        }
        const accounts = await ethereum.request({ method: 'eth_requestAccounts' }) as string[];
        const activeAccount = accounts.find((addr) => addr.toLowerCase() === matchedKey.address.toLowerCase());
        if (!activeAccount) {
          error = `Switch your browser wallet to ${shortWallet(matchedKey.address)} to sign this record.`;
          return;
        }
        payload.externalSignature = await ethereum.request({
          method: 'personal_sign',
          params: [canonicalMessage, activeAccount],
        });
      } else {
        // The passkey prompt, or in a window without passkeys an email code or a phone; nothing while the session skips.
        const { passkeyAssertion, approvalStepUpId } = await resolveApprovalPasskey(passkeyOffer);
        if (passkeyAssertion) payload.passkeyAssertion = passkeyAssertion;
        if (approvalStepUpId) payload.approvalStepUpId = approvalStepUpId;
      }

      const response = await fetch(
        `${API_URL}/api/approval-requests/${request.requestId}/registry-publish/approve`,
        sessionFetchInit({
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        }),
      );
      const body = await response.json().catch(() => null) as { error?: string; code?: string } | null;
      if (!response.ok) {
        if (isPasskeyApprovalRefusal(body)) {
          await fetchPasskeyOffer(matchedKey.id);
        }
        error = body?.error || 'Could not sign these storage settings. Try again.';
        return;
      }
      onApproved();
    } catch (cause) {
      if (cause instanceof PasskeyPromptError) {
        error = cause.message;
      } else {
        error = cause instanceof Error ? cause.message : 'Could not sign these storage settings.';
      }
      // The step-up dialog closed because the offer's challenge expired: fetch a new offer for the next tap.
      if (isPasskeyApprovalRefusal(cause) && matchedKey) await fetchPasskeyOffer(matchedKey.id);
    } finally {
      busy = false;
    }
  }

  async function decline() {
    if (busy) return;
    busy = true;
    error = '';
    try {
      const response = await fetch(
        `${API_URL}/api/approval-requests/${request.requestId}/deny`,
        sessionFetchInit({
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ reference: request.reference }),
        }),
      );
      if (!response.ok) {
        const body = await response.json().catch(() => null) as { error?: string } | null;
        error = body?.error || 'Could not decline this request.';
        return;
      }
      onDeclined();
    } catch {
      error = 'Could not reach OpenKey to decline this request.';
    } finally {
      busy = false;
    }
  }
</script>

{#if request.approved}
  <Slip {embedded} at={4} last="terminal" center>
    <DonePage outcome="approved" requester="TinyCloud CLI" line="Storage settings signed. You can return to your terminal." />
    {#if embedded && onEmbedClose}
      <Button variant="secondary" class="mt-3 w-full" onclick={onEmbedClose}>Return to app</Button>
    {/if}
  </Slip>
{:else if request.denied}
  <Slip {embedded} at={3} last="terminal" center>
    <DonePage outcome="declined" requester="TinyCloud CLI" line="Storage settings request declined. Nothing was signed." />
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
        onSignedIn={() => { keysLoaded = false; void refreshKeysAndPasskey(); }}
      />
    {/if}
  </Slip>
{:else if embedded && $termsGate.phase !== 'open'}
  <Slip {embedded} at={1} last="terminal" email={effectiveSession.user?.email ?? null} onSignOut={switchAccount}>
    <TermsGate surface="embed" layoutReady={true} onsignedout={() => { void switchAccount(); }} />
  </Slip>
{:else}
  <Slip {embedded} at={2} last="terminal" email={effectiveSession.user?.email ?? null} onSignOut={switchAccount}>
    <div class="w-full text-left" data-testid="registry-publish-approval">
      <h1 use:focusHeading class="m-0 mb-2 text-[24px] leading-[1.2] font-bold tracking-[-0.012em] text-surface-950">
        {headline.headline}
      </h1>
      <p class="m-0 mb-4 text-[14px] leading-[1.5] text-surface-600">{headline.hint}</p>

      {#if !parsedRecord}
        <p class="m-0 mb-4 text-[14px] text-[#b42318]">This storage location record could not be read. Nothing was signed.</p>
        <CloseTabButton />
      {:else}
        {#if warnings.length > 0}
          <div class="mb-4 rounded-xl border border-amber-300 bg-amber-50 p-3.5 text-[13px] text-amber-950" role="alert" data-testid="registry-record-warning">
            <p class="m-0 mb-1.5 font-semibold">{REGISTRY_RECORD_COPY.warningHeading}</p>
            <ul class="m-0 pl-4 space-y-1">
              {#each warnings as warning (warning)}
                <li>{warning}</li>
              {/each}
            </ul>
          </div>
        {/if}

        <dl class="m-0 mb-4 space-y-3 rounded-xl border border-surface-200 bg-surface-50 p-4 text-[13px]" data-testid="registry-record-review">
          {#if subjectAddress}
            <div>
              <dt class="text-[11px] font-semibold uppercase tracking-wide text-surface-500">Account</dt>
              <dd class="m-0 mt-0.5 font-mono text-surface-900">{shortWallet(subjectAddress)}</dd>
            </div>
          {/if}
          {#if parsedRecord.isClearRecord}
            <p class="m-0 text-surface-700" data-testid="registry-record-cleared">{REGISTRY_RECORD_COPY.clearedSummary}</p>
          {:else}
            <div data-testid="registry-record-servers">
              <dt class="text-[11px] font-semibold uppercase tracking-wide text-surface-500">{registryRecordServerLabel(parsedRecord.nodes.length)}</dt>
              <dd class="m-0 mt-1 space-y-1.5">
                {#each parsedRecord.nodes as node (node.did)}
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="font-mono text-surface-900">{node.url}</span>
                    <code class="text-[12px] text-surface-500" title={node.did}>{abbreviateDid(node.did)}</code>
                    <button
                      type="button"
                      class="rounded border border-surface-300 px-1.5 py-0.5 text-[11px] text-surface-700 hover:bg-surface-100"
                      onclick={() => copyServerId(node.did)}
                    >
                      {copiedValue === node.did ? 'Copied' : REGISTRY_RECORD_COPY.copyServerId}
                    </button>
                  </div>
                {/each}
              </dd>
            </div>

            <div data-testid="registry-record-spaces">
              <dt class="text-[11px] font-semibold uppercase tracking-wide text-surface-500">{REGISTRY_RECORD_COPY.labels.spaces}</dt>
              <dd class="m-0 mt-0.5 text-surface-900">
                {#if spacesSummary?.kind === 'per-space'}
                  <ul class="m-0 pl-4 space-y-1">
                    {#each spacesSummary.rows as row, index (index)}
                      <li><span class="font-medium">{row.label}</span>: {row.servers.join(', ')}</li>
                    {/each}
                  </ul>
                {:else if spacesSummary}
                  <span>{spacesSummary.text}</span>
                {/if}
              </dd>
            </div>

            <div data-testid="registry-record-encryption">
              <dt class="text-[11px] font-semibold uppercase tracking-wide text-surface-500">{REGISTRY_RECORD_COPY.labels.encryptionServer}</dt>
              <dd class="m-0 mt-0.5 font-mono text-surface-900">{registryRecordEncryptionServer(parsedRecord)}</dd>
            </div>
          {/if}

          <div data-testid="registry-record-step">
            <dt class="text-[11px] font-semibold uppercase tracking-wide text-surface-500">{REGISTRY_RECORD_COPY.labels.recordVersion}</dt>
            <dd class="m-0 mt-0.5 text-surface-900">{registryRecordStepLabel(parsedRecord.sequence)}</dd>
          </div>
        </dl>

        <p class="m-0 mb-4 text-[12px] leading-[1.5] text-surface-600" data-testid="registry-record-public-note">
          <strong>{REGISTRY_RECORD_COPY.labels.publicRecord}:</strong> {REGISTRY_RECORD_COPY.publicRecordNote}
        </p>

        {#if error}
          <p class="m-0 mb-3 text-[13px] text-[#b42318]" role="alert">{error}</p>
        {/if}

        {#if !matchedKey}
          <div class="mb-4 rounded-xl border border-amber-300 bg-amber-50 p-3.5 text-[13px] text-amber-950">
            This request is for account <span class="font-mono">{subjectAddress ? shortWallet(subjectAddress) : 'another account'}</span>, which is not in your signed-in OpenKey account. Switch accounts to sign it.
          </div>
          <div class="grid w-full gap-2.5">
            <Button class="w-full" onclick={switchAccount}>Switch account</Button>
            <Button variant="ghost" class="w-full" disabled={busy} onclick={decline}>Decline</Button>
          </div>
        {:else}
          <ApprovalSkipStatus class="mb-3" need={passkeyOffer} onstopped={() => fetchPasskeyOffer(matchedKey.id)} />
          <div class="grid w-full gap-2.5">
            <Button class="w-full" disabled={busy} onclick={approve}>
              {busy ? 'Signing...' : 'Approve and sign'}
            </Button>
            <Button variant="ghost" class="w-full" disabled={busy} onclick={decline}>Decline</Button>
          </div>
        {/if}
      {/if}
    </div>
  </Slip>
{/if}
