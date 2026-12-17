<script lang="ts">
  import { page } from '$app/stores';
  import { startAuthentication } from '@simplewebauthn/browser';
  import { authClient } from '$lib/auth-client';
  import { api } from '$lib/api';
  import { copyText } from '$lib/clipboard';
  import { Button, Card, Input } from '$lib/components/ui';
  import {
    allowedSigningOriginsForOrgKey,
    buildPlainConsentView,
    formatOrgDate,
    normalizeAdminInviteEmail,
    orgKeyErrorMessage,
    type OrgKeyGrantItem,
    type OrgKeyPickerItem,
    type OrgSignChallengeResponse,
    type OrgSignResponse,
  } from '$lib/org-keys';

  const session = authClient.useSession();
  const keyId = $derived($page.params.keyId);
  const loginHref = $derived(`/auth/login?redirect=${encodeURIComponent(`/org-keys/${keyId}`)}`);

  let loading = $state(true);
  let loadError = $state<string | null>(null);
  let orgKey = $state<OrgKeyPickerItem | null>(null);
  let grants = $state<OrgKeyGrantItem[]>([]);
  let grantsError = $state<string | null>(null);
  let loadedFor = $state<string | null>(null);

  let inviteEmail = $state('');
  let inviting = $state(false);
  let inviteMessage = $state<string | null>(null);
  let inviteError = $state<string | null>(null);
  let revokingId = $state<string | null>(null);

  let selectedOrigin = $state('');
  let statement = $state('');
  let signingPhase = $state<'compose' | 'review' | 'signed'>('compose');
  let reviewing = $state(false);
  let signing = $state(false);
  let signError = $state<string | null>(null);
  let pendingReview = $state<{
    challenge: OrgSignChallengeResponse;
    message: string;
    requestOrigin: string;
  } | null>(null);
  let signResult = $state<OrgSignResponse | null>(null);

  let copiedAddress = $state(false);
  let copiedSignature = $state(false);

  const allowedOrigins = $derived(orgKey ? allowedSigningOriginsForOrgKey(orgKey) : []);
  const normalizedInviteEmail = $derived(normalizeAdminInviteEmail(inviteEmail));
  const consentView = $derived(pendingReview ? buildPlainConsentView(pendingReview.challenge.consent) : null);

  async function loadOrgKeyData(currentKeyId: string, userId: string) {
    loading = true;
    loadError = null;
    grantsError = null;
    loadedFor = `${userId}:${currentKeyId}`;
    try {
      const { key } = await api.orgKeys.get(currentKeyId);
      orgKey = key;
      const origins = allowedSigningOriginsForOrgKey(key);
      if (!selectedOrigin || !origins.includes(selectedOrigin)) {
        selectedOrigin = origins[0];
      }
      if (key.role === 'OWNER') {
        try {
          const list = await api.orgKeys.listGrants(currentKeyId);
          grants = list.grants;
        } catch (err) {
          grantsError = orgKeyErrorMessage(err, 'Could not load admin access list.');
        }
      } else {
        grants = [];
      }
    } catch (err) {
      orgKey = null;
      loadError = orgKeyErrorMessage(err, 'Organization key not found or access has been removed.');
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    if ($session.isPending) return;
    const userId = $session.data?.user?.id;
    if (!userId || !keyId) {
      loading = false;
      return;
    }
    const target = `${userId}:${keyId}`;
    if (loadedFor !== target) {
      void loadOrgKeyData(keyId, userId);
    }
  });

  async function refreshGrants() {
    if (!orgKey || orgKey.role !== 'OWNER') return;
    const list = await api.orgKeys.listGrants(orgKey.keyId);
    grants = list.grants;
  }

  async function sendInvite(event: SubmitEvent) {
    event.preventDefault();
    if (!orgKey || orgKey.role !== 'OWNER' || !normalizedInviteEmail || inviting) return;
    inviting = true;
    inviteError = null;
    inviteMessage = null;
    try {
      const result = await api.orgKeys.inviteAdmin(orgKey.keyId, normalizedInviteEmail);
      inviteEmail = '';
      inviteMessage = `Invite sent to ${result.grant.invitedEmail}. It expires on ${formatOrgDate(result.invite.expiresAt)}.`;
      await refreshGrants();
    } catch (err) {
      inviteError = orgKeyErrorMessage(err, 'Could not send admin invite.');
    } finally {
      inviting = false;
    }
  }

  async function revokeGrant(grantId: string) {
    if (!orgKey || orgKey.role !== 'OWNER' || revokingId) return;
    revokingId = grantId;
    inviteError = null;
    inviteMessage = null;
    try {
      await api.orgKeys.revokeGrant(orgKey.keyId, grantId);
      await refreshGrants();
    } catch (err) {
      inviteError = orgKeyErrorMessage(err, 'Could not revoke admin access.');
    } finally {
      revokingId = null;
    }
  }

  async function startSigningReview(event: SubmitEvent) {
    event.preventDefault();
    if (!orgKey || !statement.trim() || reviewing) return;
    const origin = allowedOrigins.includes(selectedOrigin) ? selectedOrigin : allowedOrigins[0];
    reviewing = true;
    signError = null;
    try {
      const challenge = await api.orgKeys.signChallenge(orgKey.keyId, {
        message: statement,
        requestOrigin: origin,
      });
      pendingReview = { challenge, message: statement, requestOrigin: origin };
      signingPhase = 'review';
    } catch (err) {
      signError = orgKeyErrorMessage(err, 'This request could not be reviewed.');
    } finally {
      reviewing = false;
    }
  }

  async function confirmSignWithPasskey() {
    if (!orgKey || !pendingReview || signing) return;
    signing = true;
    signError = null;
    try {
      const { challenge, message, requestOrigin } = pendingReview;
      const assertion = await startAuthentication({
        optionsJSON: {
          challenge: challenge.challenge,
          allowCredentials: challenge.allowCredentials,
          rpId: window.location.hostname || 'openkey.so',
          userVerification: 'required',
          timeout: 120000,
        },
      });
      signResult = await api.orgKeys.sign(orgKey.keyId, {
        nonce: challenge.nonce,
        message,
        assertion,
        requestOrigin,
        approvedConsentDigest: challenge.consentDigest,
      });
      signingPhase = 'signed';
      pendingReview = null;
      statement = '';
    } catch (err) {
      signError = orgKeyErrorMessage(err, 'Passkey verification failed. Review and try again.');
    } finally {
      signing = false;
    }
  }

  function cancelReview() {
    pendingReview = null;
    signError = null;
    signingPhase = 'compose';
  }

  function resetSigning() {
    signResult = null;
    pendingReview = null;
    signError = null;
    copiedSignature = false;
    signingPhase = 'compose';
  }

  async function copyAddress() {
    if (!orgKey) return;
    if (await copyText(orgKey.address)) {
      copiedAddress = true;
      setTimeout(() => { copiedAddress = false; }, 2000);
    }
  }

  async function copySignature() {
    if (!signResult) return;
    if (await copyText(signResult.signature)) {
      copiedSignature = true;
      setTimeout(() => { copiedSignature = false; }, 2000);
    }
  }
</script>

<svelte:head>
  <title>{orgKey ? `${orgKey.orgName || orgKey.orgId} · Organization Key · OpenKey` : 'Organization Key · OpenKey'}</title>
  <meta name="referrer" content="no-referrer" />
</svelte:head>

<div class="mx-auto max-w-4xl px-4 py-8">
  <div class="mb-6">
    <a href="/dashboard" class="text-sm font-medium text-surface-600 hover:text-surface-900">← Back to dashboard</a>
  </div>

  {#if $session.isPending || loading}
    <Card>
      <p class="text-sm text-surface-600">Loading organization key…</p>
    </Card>
  {:else if !$session.data}
    <Card>
      <h1 class="text-xl font-semibold text-surface-950">Sign in to manage this organization key</h1>
      <p class="mt-2 text-sm text-surface-600">
        Your OpenKey session is required to review admin access and authorize organization key signatures.
      </p>
      <div class="mt-5">
        <Button href={loginHref}>Sign in</Button>
      </div>
    </Card>
  {:else if loadError || !orgKey}
    <Card>
      <h1 class="text-xl font-semibold text-surface-950">Organization key unavailable</h1>
      <p class="mt-2 text-sm text-surface-600">{loadError || 'This organization key was not found.'}</p>
      <div class="mt-5">
        <Button href="/dashboard" variant="secondary">Return to dashboard</Button>
      </div>
    </Card>
  {:else}
    <Card>
      <div class="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div class="flex flex-wrap items-center gap-2">
            <span class="rounded-full border border-primary-200 bg-primary-50 px-2.5 py-0.5 text-xs font-medium text-primary-700">
              {orgKey.badge.text}
            </span>
            <span class="rounded-full border border-surface-200 bg-surface-50 px-2.5 py-0.5 text-xs font-medium text-surface-700">
              {orgKey.role === 'OWNER' ? 'Owner' : 'Admin'}
            </span>
          </div>
          <h1 class="mt-2 text-2xl font-semibold text-surface-950">{orgKey.orgName || orgKey.orgId}</h1>
          <p class="mt-1 font-mono text-sm text-surface-600 break-all">{orgKey.address}</p>
        </div>
        <Button variant="secondary" size="sm" onclick={copyAddress}>
          {copiedAddress ? 'Copied address' : 'Copy address'}
        </Button>
      </div>

      <dl class="mt-5 grid grid-cols-1 gap-3 border-t border-surface-200 pt-4 text-sm sm:grid-cols-3">
        <div>
          <dt class="text-surface-500">Organization ID</dt>
          <dd class="mt-0.5 font-mono text-xs text-surface-900">{orgKey.orgId}</dd>
        </div>
        <div>
          <dt class="text-surface-500">Handle</dt>
          <dd class="mt-0.5 text-surface-900">{orgKey.handle || 'Not assigned'}</dd>
        </div>
        <div>
          <dt class="text-surface-500">Origin tier</dt>
          <dd class="mt-0.5 capitalize text-surface-900">{orgKey.tier}</dd>
        </div>
      </dl>
    </Card>

    {#if orgKey.role === 'OWNER'}
      <Card class="mt-6">
        <div class="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 class="text-lg font-semibold text-surface-950">Organization admins</h2>
            <p class="mt-1 text-sm text-surface-600">
              Invite trusted members by email to co-sign organization statements with their own passkey. Remove an admin at any time.
            </p>
          </div>
        </div>

        <form onsubmit={sendInvite} class="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center">
          <div class="flex-1">
            <Input
              type="email"
              bind:value={inviteEmail}
              placeholder="teammate@company.com"
              aria-label="Admin email address"
              disabled={inviting}
            />
          </div>
          <Button type="submit" disabled={!normalizedInviteEmail || inviting}>
            {inviting ? 'Sending invite…' : 'Send admin invite'}
          </Button>
        </form>

        {#if inviteMessage}
          <div class="mt-3 rounded-xl border border-green-200 bg-green-50 px-4 py-2.5 text-sm text-green-900">
            {inviteMessage}
          </div>
        {/if}
        {#if inviteError || grantsError}
          <div class="mt-3 rounded-xl border border-red-200 bg-red-50 px-4 py-2.5 text-sm text-red-800">
            {inviteError || grantsError}
          </div>
        {/if}

        <div class="mt-5 divide-y divide-surface-200 rounded-xl border border-surface-200">
          {#each grants as grant (grant.id)}
            <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
              <div>
                <div class="flex flex-wrap items-center gap-2">
                  <span class="font-medium text-surface-900">{grant.email || grant.invitedEmail || 'Pending user'}</span>
                  <span class="rounded-full bg-surface-100 px-2 py-0.5 text-xs font-medium text-surface-700">
                    {grant.role === 'OWNER' ? 'Owner' : 'Admin'}
                  </span>
                  {#if grant.status === 'pending'}
                    <span class="rounded-full bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-800">
                      Pending invite
                    </span>
                  {:else}
                    <span class="rounded-full bg-green-50 px-2 py-0.5 text-xs font-medium text-green-800">
                      Active
                    </span>
                  {/if}
                </div>
                <p class="mt-0.5 text-xs text-surface-500">
                  {grant.status === 'active'
                    ? `Active since ${formatOrgDate(grant.acceptedAt)}`
                    : `Invited ${formatOrgDate(grant.invitedAt)}`}
                </p>
              </div>

              {#if grant.role === 'ADMIN'}
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={revokingId === grant.id}
                  onclick={() => revokeGrant(grant.id)}
                >
                  {#if revokingId === grant.id}
                    Removing…
                  {:else if grant.status === 'pending'}
                    Cancel invite
                  {:else}
                    Remove admin
                  {/if}
                </Button>
              {/if}
            </div>
          {/each}
        </div>
      </Card>
    {/if}

    <Card class="mt-6">
      <h2 class="text-lg font-semibold text-surface-950">Authorize organization signature</h2>
      <p class="mt-1 text-sm text-surface-600">
        Every signature is reviewed in plain words, verified with your passkey, audited, and emailed to owners and active admins.
      </p>

      {#if signError}
        <div class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          {signError}
        </div>
      {/if}

      {#if signingPhase === 'compose'}
        <form onsubmit={startSigningReview} class="mt-5 space-y-4">
          <div>
            <label for="org-signing-origin" class="block text-sm font-medium text-surface-800">Requesting site</label>
            {#if allowedOrigins.length === 1}
              <p
                id="org-signing-origin"
                class="mt-1.5 inline-flex items-center rounded-xl border border-surface-200 bg-surface-50 px-3 py-2 text-sm text-surface-800"
              >
                {allowedOrigins[0]}
              </p>
            {:else}
              <select
                id="org-signing-origin"
                bind:value={selectedOrigin}
                class="mt-1.5 flex h-10 w-full rounded-xl border border-surface-200 bg-white px-3 text-sm text-surface-900"
              >
                {#each allowedOrigins as originOption}
                  <option value={originOption}>{originOption}</option>
                {/each}
              </select>
            {/if}
          </div>

          <div>
            <label for="org-signing-statement" class="block text-sm font-medium text-surface-800">Statement from credentials.org</label>
            <textarea
              id="org-signing-statement"
              bind:value={statement}
              rows="5"
              placeholder="Paste an issuer authorization statement or organization space SIWE request to review in plain words."
              class="mt-1.5 w-full rounded-xl border border-surface-200 bg-white p-3 font-mono text-xs text-surface-900 placeholder:font-sans placeholder:text-surface-400 focus:border-primary-500 focus:outline-none focus:ring-2 focus:ring-primary-200"
              disabled={reviewing}
            ></textarea>
          </div>

          <div class="flex flex-wrap gap-3">
            <Button type="submit" disabled={!statement.trim() || reviewing}>
              {reviewing ? 'Reviewing request…' : 'Review request'}
            </Button>
          </div>
        </form>
      {:else if signingPhase === 'review' && pendingReview && consentView}
        <div class="mt-5 rounded-xl border border-surface-200 bg-surface-50 p-5">
          <span class="rounded-full border border-primary-200 bg-primary-50 px-2.5 py-0.5 text-xs font-medium text-primary-700">
            {consentView.badge}
          </span>
          <h3 class="mt-2 text-lg font-semibold text-surface-950">{consentView.title}</h3>
          <p class="mt-1 text-sm text-surface-700">{consentView.summary}</p>

          {#if consentView.notice}
            <div class="mt-3 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
              {consentView.notice}
            </div>
          {/if}

          <dl class="mt-4 divide-y divide-surface-200 rounded-xl border border-surface-200 bg-white px-4 text-sm">
            {#each consentView.details as detail}
              <div class="flex flex-wrap items-center justify-between gap-2 py-2.5">
                <dt class="text-surface-500">{detail.label}</dt>
                <dd class="font-medium text-surface-900 break-all">{detail.value}</dd>
              </div>
            {/each}
          </dl>

          {#if consentView.permissions.length > 0}
            <div class="mt-4">
              <p class="text-xs font-semibold uppercase tracking-wider text-surface-500">Permissions included</p>
              <ul class="mt-2 space-y-2">
                {#each consentView.permissions as permission}
                  <li class="rounded-lg border border-surface-200 bg-white px-3 py-2 text-sm">
                    <p class="font-medium text-surface-900">{permission.summary}</p>
                    <p class="mt-0.5 font-mono text-xs text-surface-500 break-all">{permission.target}</p>
                  </li>
                {/each}
              </ul>
            </div>
          {/if}

          {#if pendingReview.challenge.allowCredentials.length === 0}
            <div class="mt-4 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900">
              Register a passkey in Security settings before signing for this organization key.
            </div>
            <div class="mt-4 flex flex-wrap gap-3">
              <Button href="/dashboard/settings">Open Security settings</Button>
              <Button variant="secondary" onclick={cancelReview}>Cancel</Button>
            </div>
          {:else}
            <div class="mt-5 flex flex-wrap gap-3">
              <Button onclick={confirmSignWithPasskey} disabled={signing}>
                {signing ? 'Signing with passkey…' : 'Sign with passkey'}
              </Button>
              <Button variant="secondary" onclick={cancelReview} disabled={signing}>Cancel</Button>
            </div>
          {/if}
        </div>
      {:else if signingPhase === 'signed' && signResult}
        <div class="mt-5 rounded-xl border border-green-200 bg-green-50 px-4 py-3 text-sm text-green-900">
          Signature complete ({signResult.action}). Audit log updated and notification emails queued for organization members.
        </div>
        <div class="mt-4 rounded-xl border border-surface-200 bg-surface-50 p-4">
          <div class="flex items-center justify-between gap-3">
            <span class="text-xs font-medium uppercase tracking-wider text-surface-500">Signature</span>
            <Button variant="secondary" size="sm" onclick={copySignature}>
              {copiedSignature ? 'Copied signature' : 'Copy signature'}
            </Button>
          </div>
          <p class="mt-2 font-mono text-xs text-surface-900 break-all">{signResult.signature}</p>
        </div>
        <div class="mt-4">
          <Button variant="secondary" onclick={resetSigning}>Sign another request</Button>
        </div>
      {/if}
    </Card>
  {/if}
</div>
