<script lang="ts">
  import { goto } from '$app/navigation';
  import { page } from '$app/stores';
  import { authClient } from '$lib/auth-client';
  import { api, type EthereumKey } from '$lib/api';
  import {
    answerApprovalPasskey, approvalPasskeyGate, isPasskeyApprovalRefusal, passkeyApprovalCopy, resolveApprovalPasskey,
    type ApprovalPasskeyNeed, type PasskeyOfferFetch,
  } from '$lib/approval-passkey';
  import { passkeysSupportedInRuntime } from '$lib/passkey-support';
  import { copyText } from '$lib/clipboard';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Input from '$lib/components/ui/input.svelte';

  const session = authClient.useSession();

  let key = $state<EthereumKey | null>(null);
  let loading = $state(true);
  let error = $state('');

  // Signing state
  let message = $state('');
  let signature = $state('');
  let signing = $state(false);
  // TC-3442: whether Sign needs the passkey, with the challenge for exactly this key and message. Fetched once typing
  // pauses; a passkey refusal spends the challenge, so the revision fetches a new one. Sign sends nothing until the
  // offer for the current key and message has landed: it waits while the fetch is in flight and fetches again after a
  // failure.
  const passkeysSupported = passkeysSupportedInRuntime($page.url.searchParams);
  const passkeyOfferInput = $derived(
    passkeysSupported && key && !key.archivedAt && key.keyType === 'MANAGED' && message.trim() ? JSON.stringify([key.id, message]) : null,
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
    if (input === null) {
      passkeyOfferFetch = 'idle';
      return;
    }
    const [offerKeyId, offerMessage] = JSON.parse(input) as [string, string];
    let current = true;
    passkeyOfferFetch = 'pending';
    const timer = setTimeout(() => {
      api.signMessagePasskey(offerKeyId, offerMessage).then(
        (need) => {
          if (!current) return;
          passkeyOffer = { input, need };
          passkeyOfferFetch = 'idle';
        },
        () => { if (current) passkeyOfferFetch = 'failed'; },
      );
    }, 300);
    return () => { current = false; clearTimeout(timer); };
  });
  const offerFailure = $derived(passkeyOfferFetch === 'failed' ? passkeyApprovalCopy.offerFailed : '');

  // TC-1441: export is offered only for an active key OpenKey holds; an external or archived key has nothing to export.
  const exportable = $derived(!!key && !key.archivedAt && key.keyType === 'MANAGED');
  const exported = $derived(!!key && ((key.exportCount ?? 0) > 0 || !!key.lastExportedAt));

  // Label editing
  let editingLabel = $state(false);
  let newLabel = $state('');
  let savingLabel = $state(false);
  let archiving = $state(false);
  let restoring = $state(false);
  let settingPrimary = $state(false);

  // Load key when session is ready
  $effect(() => {
    if (!$session.isPending) {
      if (!$session.data) {
        goto('/auth/login');
      } else if (!key && loading) {
        loadKey();
      }
    }
  });

  async function loadKey() {
    loading = true;
    error = '';
    try {
      const keyId = $page.params.id;
      if (!keyId) {
        error = 'Key not found';
        return;
      }
      const result = await api.getKey(keyId);
      key = result.key;
      newLabel = key.label || '';
    } catch (e: any) {
      error = e.message || 'Failed to load key';
    } finally {
      loading = false;
    }
  }

  async function signMessage() {
    if (!key || !message.trim()) return;
    const keyId = key.id;
    const signedText = message;
    // Without the offer for this key and message nothing is sent: Sign waits for the fetch in flight, or fetches again.
    const gate = passkeyOfferGate;
    if (gate.action === 'retry') passkeyOfferRevision++;
    if (gate.action !== 'send') return;
    const passkeyNeed = gate.need;
    signing = true;
    error = '';
    signature = '';
    try {
      // TC-3442: the passkey prompt comes first, straight from the tap. A dismissed prompt sends nothing; the same
      // offer stays for the next tap. Intentional behavior: skip the passkey prompt in runtimes without passkeys.
      const { passkeyAssertion, passkeyUnsupported } = await resolveApprovalPasskey(passkeyNeed, {
        passkeysSupported,
        answer: answerApprovalPasskey,
      });
      const result = await api.signMessage(keyId, signedText, undefined, undefined, passkeyAssertion, undefined, passkeyUnsupported);
      signature = result.signature;
    } catch (e: any) {
      error = e.message || 'Failed to sign message';
      // TC-3442: the API refused over the passkey; its text is shown and the spent challenge is replaced.
      if (isPasskeyApprovalRefusal(e)) {
        passkeyOffer = null;
        passkeyOfferRevision++;
      }
    } finally {
      signing = false;
    }
  }

  async function saveLabel() {
    if (!key) return;
    savingLabel = true;
    error = '';
    try {
      await api.updateKey(key.id, newLabel);
      key.label = newLabel;
      editingLabel = false;
    } catch (e: any) {
      error = e.message || 'Failed to update label';
    } finally {
      savingLabel = false;
    }
  }

  async function archiveKey() {
    if (!key) return;

    const confirmed = window.confirm('Archive this key? It will no longer appear during sign-in.');
    if (!confirmed) return;

    archiving = true;
    error = '';
    try {
      await api.archiveKey(key.id);
      goto('/dashboard');
    } catch (e: any) {
      error = e.message || 'Failed to archive key';
    } finally {
      archiving = false;
    }
  }

  async function restoreKey() {
    if (!key) return;

    restoring = true;
    error = '';
    try {
      await api.unarchiveKey(key.id);
      await loadKey();
    } catch (e: any) {
      error = e.message || 'Failed to restore key';
    } finally {
      restoring = false;
    }
  }

  async function makePrimary() {
    if (!key || key.archivedAt || key.keyType !== 'MANAGED' || key.isPrimary || settingPrimary) return;

    const confirmed = window.confirm(
      `Make ${key.label || `Key ${key.keyIndex}`} (${key.address}) your primary key?\n\n` +
      'Apps using tinycloud:manage-key for canonical sessions, such as coordinationOS and web-sdk, will switch to this owner and its spaces from their next token.\n\n' +
      'Old data stays with the previous owner. No data moves. Existing sessions may still reference the old owner.'
    );
    if (!confirmed) return;

    settingPrimary = true;
    error = '';
    try {
      const result = await api.setPrimaryKey(key.id);
      // The primary route answers the public key fields; the export record stays as it was.
      key = { ...key, ...result.key };
      newLabel = key.label || '';
    } catch (e: unknown) {
      error = e instanceof Error ? e.message : 'Failed to change primary key. Try again.';
    } finally {
      settingPrimary = false;
    }
  }

  async function copyToClipboard(text: string) {
    if (!(await copyText(text))) {
      error = 'Failed to copy value. Select the value and copy it manually.';
      return;
    }

    error = '';
  }
</script>

<div class="mx-auto max-w-3xl px-4 py-8">
  <div class="mb-6">
    <a href="/dashboard" class="text-sm text-surface-500 hover:text-surface-700 transition-colors">
      &larr; Back to Dashboard
    </a>
  </div>

  {#if error || offerFailure}
    <div role="alert" class="mb-6 rounded-xl border border-red-200 bg-red-50 p-4 text-red-600 text-sm">
      {error || offerFailure}
    </div>
  {/if}

  {#if loading}
    <Card>
      <div class="py-12 text-center text-surface-400">
        <p>Loading key...</p>
      </div>
    </Card>
  {:else if key}
    <Card class="mb-6">
      <div class="mb-6">
        {#if editingLabel}
          <div class="flex items-center gap-2">
            <Input
              bind:value={newLabel}
              placeholder="Key label"
              class="flex-1"
            />
            <Button onclick={saveLabel} disabled={savingLabel}>
              {savingLabel ? 'Saving...' : 'Save'}
            </Button>
            <Button variant="secondary" onclick={() => { editingLabel = false; newLabel = key?.label || ''; }}>
              Cancel
            </Button>
          </div>
        {:else}
          <div class="flex flex-wrap items-center justify-between gap-3">
            <h1 class="text-2xl font-bold text-surface-900">
              {key.label || `Key ${key.keyIndex}`}
            </h1>
            <div class="flex flex-wrap items-center gap-2">
              {#if key.isPrimary}
                <span class="rounded-full bg-surface-100 px-2 py-1 text-xs font-medium text-surface-500">
                  Primary
                </span>
              {/if}
              {#if key.archivedAt}
                <span class="rounded-full bg-surface-100 px-2 py-1 text-xs font-medium text-surface-500">
                  Archived
                </span>
              {/if}
              {#if exported}
                <span class="rounded-full bg-amber-100 px-2 py-1 text-xs font-medium text-amber-800" data-testid="key-exported-badge">
                  Exported
                </span>
              {/if}
              {#if key.archivedAt}
                <Button variant="secondary" onclick={restoreKey} disabled={restoring}>
                  {restoring ? 'Restoring...' : 'Restore Key'}
                </Button>
              {:else}
                {#if key.keyType === 'MANAGED' && !key.isPrimary}
                  <Button variant="secondary" onclick={makePrimary} disabled={settingPrimary || archiving}>
                    {settingPrimary ? 'Making primary...' : 'Make primary'}
                  </Button>
                {/if}
                <Button variant="secondary" onclick={() => editingLabel = true} disabled={settingPrimary}>
                  Edit Label
                </Button>
                {#if exportable}
                  <Button variant="secondary" href={`/dashboard/keys/${encodeURIComponent(key.id)}/export`}>
                    Export Private Key
                  </Button>
                {/if}
                <Button
                  variant="secondary"
                  onclick={archiveKey}
                  disabled={archiving || settingPrimary}
                  class="border-red-200 text-red-600 hover:bg-red-50 hover:text-red-700"
                >
                  {archiving ? 'Archiving...' : 'Archive Key'}
                </Button>
              {/if}
            </div>
          </div>
        {/if}
      </div>

      <div class="space-y-4">
        <div>
          <p class="mb-1 block text-sm text-surface-500">Address</p>
          <div class="flex items-center gap-2">
            <code class="min-w-0 flex-1 break-all rounded-xl bg-surface-50 border border-surface-200 p-3 font-mono text-sm text-surface-900">
              {key.address}
            </code>
            <Button variant="secondary" onclick={() => copyToClipboard(key!.address)}>
              Copy
            </Button>
          </div>
        </div>

        <div>
          <p class="mb-1 block text-sm text-surface-500">Public Key</p>
          <div class="flex items-center gap-2">
            <code class="flex-1 truncate rounded-xl bg-surface-50 border border-surface-200 p-3 font-mono text-sm text-surface-900">
              {key.publicKey}
            </code>
            <Button variant="secondary" onclick={() => copyToClipboard(key!.publicKey)}>
              Copy
            </Button>
          </div>
        </div>

        <div>
          <p class="mb-1 block text-sm text-surface-500">Created</p>
          <p class="text-surface-900">
            {new Date(key.createdAt).toLocaleDateString(undefined, {
              year: 'numeric',
              month: 'long',
              day: 'numeric',
              hour: '2-digit',
              minute: '2-digit'
            })}
          </p>
        </div>

        {#if exported}
          <div data-testid="key-exported-on">
            <p class="mb-1 block text-sm text-surface-500">Exported</p>
            <p class="text-surface-900">
              {#if key.lastExportedAt}
                Exported on {new Date(key.lastExportedAt).toLocaleDateString(undefined, {
                  year: 'numeric',
                  month: 'long',
                  day: 'numeric',
                  hour: '2-digit',
                  minute: '2-digit'
                })}{(key.exportCount ?? 0) > 1 ? ` (${key.exportCount} times)` : ''}
              {:else}
                Exported
              {/if}
            </p>
            <p class="mt-1 text-sm text-surface-500">
              A copy of this private key now exists outside OpenKey. To keep using an OpenKey-only key, create a new key and
              make it your primary key.
            </p>
          </div>
        {/if}

        {#if key.archivedAt}
          <div>
            <p class="mb-1 block text-sm text-surface-500">Archived</p>
            <p class="text-surface-900">
              {new Date(key.archivedAt).toLocaleDateString(undefined, {
                year: 'numeric',
                month: 'long',
                day: 'numeric',
                hour: '2-digit',
                minute: '2-digit'
              })}
            </p>
          </div>
        {/if}
      </div>
    </Card>

    {#if !key.archivedAt}
    <Card>
      <h2 class="mb-4 text-xl font-semibold text-surface-900">Sign Message</h2>

      <div class="space-y-4">
        <div>
          <label for="message" class="mb-1 block text-sm text-surface-500">Message</label>
          <textarea
            id="message"
            bind:value={message}
            placeholder="Enter message to sign..."
            rows={3}
            class="w-full rounded-xl border border-surface-200 bg-white px-3 py-2 text-sm text-surface-900 placeholder:text-surface-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-surface-300 focus-visible:border-surface-400"
          ></textarea>
        </div>

        <Button onclick={signMessage} disabled={signing || !message.trim() || passkeyOfferGate.action === 'wait'}>
          {signing ? 'Signing...' : 'Sign Message'}
        </Button>

        {#if signature}
          <div>
            <p class="mb-1 block text-sm text-surface-500">Signature</p>
            <div class="flex items-start gap-2">
              <code class="flex-1 break-all rounded-xl bg-surface-50 border border-surface-200 p-3 font-mono text-xs text-surface-900">
                {signature}
              </code>
              <Button variant="secondary" onclick={() => copyToClipboard(signature)}>
                Copy
              </Button>
            </div>
          </div>
        {/if}
      </div>
    </Card>
    {/if}
  {:else}
    <Card>
      <div class="py-12 text-center text-surface-400">
        <p>Key not found</p>
      </div>
    </Card>
  {/if}
</div>
