<script lang="ts">
  import { onMount } from 'svelte';
  import { startAuthentication } from '@simplewebauthn/browser';
  import { authClient } from '$lib/auth-client';
  import { api } from '$lib/api';
  import { Button, Card } from '$lib/components/ui';
  import {
    clearStoredOrgInviteToken,
    formatOrgDate,
    orgKeyErrorMessage,
    parseOrgInviteFragment,
    readStoredOrgInviteToken,
    storeOrgInviteToken,
    type OrgInviteAcceptResponse,
    type OrgInviteChallengeResponse,
  } from '$lib/org-keys';

  const session = authClient.useSession();
  const returnPath = '/org/invites/accept';
  const loginHref = `/auth/login?redirect=${encodeURIComponent(returnPath)}`;
  const registerHref = `/auth/register?returnTo=${encodeURIComponent(returnPath)}`;

  type PageState = 'loading' | 'signed-out' | 'missing-token' | 'invalid-link' | 'ready' | 'error' | 'accepted';

  let token = $state<string | null>(null);
  let stateName = $state<PageState>('loading');
  let errorCode = $state<string | null>(null);
  let errorMessage = $state<string | null>(null);
  let challengeData = $state<OrgInviteChallengeResponse | null>(null);
  let acceptedData = $state<OrgInviteAcceptResponse | null>(null);
  let accepting = $state(false);
  let challengeStartedForUser = $state<string | null>(null);

  function scrubUrlHash() {
    if (typeof window !== 'undefined' && window.location.hash) {
      history.replaceState(history.state, '', returnPath);
    }
  }

  onMount(() => {
    const parsed = parseOrgInviteFragment(window.location.hash);
    if (parsed.ok) {
      storeOrgInviteToken(sessionStorage, parsed.token);
      scrubUrlHash();
      token = parsed.token;
      return;
    }

    if (parsed.reason === 'invalid') {
      scrubUrlHash();
      clearStoredOrgInviteToken(sessionStorage);
      stateName = 'invalid-link';
      return;
    }

    const stored = readStoredOrgInviteToken(sessionStorage);
    if (stored.state === 'ready') {
      token = stored.token;
      return;
    }

    stateName = 'missing-token';
    if (stored.state === 'expired') {
      errorMessage = 'Your invite link expired before confirmation. Re-open the invite link from your email.';
    }
  });

  async function loadInviteChallenge(currentToken: string, userId: string) {
    stateName = 'loading';
    errorCode = null;
    errorMessage = null;
    challengeStartedForUser = userId;
    try {
      challengeData = await api.orgKeys.inviteAcceptChallenge(currentToken);
      stateName = 'ready';
    } catch (error) {
      const code = (error as { code?: string })?.code ?? null;
      const status = (error as { status?: number })?.status;
      errorCode = code;
      if (status === 404) {
        errorMessage = 'Organization key invitations are not currently enabled.';
        stateName = 'error';
        return;
      }
      if (code === 'invite_invalid' || code === 'invite_consumed' || code === 'invite_revoked' || code === 'invite_expired') {
        clearStoredOrgInviteToken(sessionStorage);
      }
      errorMessage = orgKeyErrorMessage(error, 'Could not load this organization admin invite.');
      stateName = 'error';
    }
  }

  $effect(() => {
    if (stateName === 'invalid-link' || stateName === 'accepted') return;
    if ($session.isPending) return;
    if (!$session.data) {
      if (token) stateName = 'signed-out';
      else if (stateName === 'loading') stateName = 'missing-token';
      return;
    }
    const userId = $session.data.user?.id;
    if (!token || !userId) return;
    if (challengeStartedForUser !== userId) {
      void loadInviteChallenge(token, userId);
    }
  });

  async function acceptWithPasskey() {
    if (!token || !challengeData || accepting) return;
    accepting = true;
    errorMessage = null;
    errorCode = null;
    try {
      const assertion = await startAuthentication({
        optionsJSON: {
          challenge: challengeData.challenge,
          allowCredentials: challengeData.allowCredentials,
          rpId: window.location.hostname || 'openkey.so',
          userVerification: 'required',
          timeout: 120000,
        },
      });
      const accepted = await api.orgKeys.acceptInvite({
        token,
        challengeNonce: challengeData.nonce,
        assertion,
        ...(challengeData.terms?.version ? { acceptedTermsVersion: challengeData.terms.version } : {}),
      });
      clearStoredOrgInviteToken(sessionStorage);
      acceptedData = accepted;
      stateName = 'accepted';
    } catch (error) {
      const code = (error as { code?: string })?.code ?? null;
      errorCode = code;
      errorMessage = orgKeyErrorMessage(error, 'Passkey verification failed. Try again to accept the invite.');
      if ((code === 'challenge_expired' || code === 'challenge_consumed' || code === 'assertion_consumed' || code === 'terms_version_mismatch') && $session.data?.user?.id) {
        await loadInviteChallenge(token, $session.data.user.id);
        if (code === 'terms_version_mismatch' && stateName === 'ready') {
          errorCode = code;
          errorMessage = orgKeyErrorMessage({ code }, 'The Terms were updated. Review the latest terms and try again.');
        }
      }
    } finally {
      accepting = false;
    }
  }
</script>

<svelte:head>
  <title>Accept Organization Admin Invite · OpenKey</title>
  <meta name="referrer" content="no-referrer" />
</svelte:head>

<div class="mx-auto max-w-xl px-4 py-12">
  <Card>
    <p class="text-xs font-medium uppercase tracking-wider text-surface-500">Organization Key Access</p>
    <h1 class="mt-2 text-2xl font-semibold text-surface-950">Accept admin invite</h1>

    {#if stateName === 'loading'}
      <p class="mt-4 text-sm text-surface-600">Checking your invite and OpenKey session…</p>
    {:else if stateName === 'signed-out'}
      <p class="mt-4 text-sm text-surface-600">
        Sign in to OpenKey with the verified email address that received this invite, then confirm with your passkey.
      </p>
      <div class="mt-6 flex flex-wrap gap-3">
        <Button href={loginHref}>Sign in to accept</Button>
        <Button href={registerHref} variant="secondary">Create an account</Button>
      </div>
    {:else if stateName === 'invalid-link' || stateName === 'missing-token'}
      <p class="mt-4 text-sm text-surface-600">
        {errorMessage || 'No active admin invite link was found in this window. Open the link from your invitation email.'}
      </p>
      <div class="mt-6 flex flex-wrap gap-3">
        <Button href="/dashboard" variant="secondary">Go to dashboard</Button>
      </div>
    {:else if stateName === 'error'}
      <div class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
        {errorMessage}
      </div>
      {#if errorCode === 'invite_email_mismatch' && $session.data?.user?.email}
        <p class="mt-3 text-sm text-surface-600">
          You are currently signed in as <span class="font-medium text-surface-900">{$session.data.user.email}</span>.
        </p>
        <div class="mt-5 flex flex-wrap gap-3">
          <Button href={loginHref}>Switch account</Button>
          <Button href="/dashboard" variant="secondary">Back to dashboard</Button>
        </div>
      {:else if errorCode === 'email_not_verified'}
        <div class="mt-5 flex flex-wrap gap-3">
          <Button href={loginHref}>Sign in again</Button>
          <Button href="/dashboard" variant="secondary">Back to dashboard</Button>
        </div>
      {:else if errorCode === 'already_has_grant'}
        <div class="mt-5 flex flex-wrap gap-3">
          <Button href="/dashboard">View organization keys</Button>
        </div>
      {:else}
        <div class="mt-5 flex flex-wrap gap-3">
          <Button href="/dashboard" variant="secondary">Back to dashboard</Button>
        </div>
      {/if}
    {:else if stateName === 'ready' && challengeData}
      <p class="mt-3 text-sm text-surface-600">
        You were invited to join as an <span class="font-medium text-surface-900">Admin</span> for this organization key.
      </p>

      <dl class="mt-5 divide-y divide-surface-200 rounded-xl border border-surface-200 bg-surface-50 px-4 text-sm">
        <div class="flex items-center justify-between gap-4 py-3">
          <dt class="text-surface-500">Organization</dt>
          <dd class="font-medium text-surface-900">{challengeData.invite.orgName || challengeData.invite.orgId}</dd>
        </div>
        {#if challengeData.invite.handle}
          <div class="flex items-center justify-between gap-4 py-3">
            <dt class="text-surface-500">Handle</dt>
            <dd class="font-mono text-xs text-surface-900">{challengeData.invite.handle}</dd>
          </div>
        {/if}
        <div class="flex items-center justify-between gap-4 py-3">
          <dt class="text-surface-500">Invited email</dt>
          <dd class="text-surface-900">{challengeData.invite.invitedEmail}</dd>
        </div>
        <div class="flex items-center justify-between gap-4 py-3">
          <dt class="text-surface-500">Role</dt>
          <dd class="font-medium text-surface-900">Admin</dd>
        </div>
        <div class="flex items-center justify-between gap-4 py-3">
          <dt class="text-surface-500">Expires</dt>
          <dd class="text-surface-700">{formatOrgDate(challengeData.invite.expiresAt)}</dd>
        </div>
      </dl>

      {#if errorMessage}
        <div class="mt-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          {errorMessage}
        </div>
      {/if}

      {#if challengeData.allowCredentials.length === 0}
        <div class="mt-5 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900">
          Register a passkey in Security settings first, then return to this page to accept the invite.
        </div>
        <div class="mt-5 flex flex-wrap gap-3">
          <Button href="/dashboard/settings">Open Security settings</Button>
          <Button href="/dashboard" variant="secondary">Back to dashboard</Button>
        </div>
      {:else}
        <p class="mt-4 text-xs text-surface-600" data-testid="org-invite-group-terms-notice">
          By accepting, you confirm you have permission to represent this group and agree to the
          <a
            href={challengeData.terms?.url?.startsWith('https://') ? challengeData.terms.url : 'https://tinycloud.xyz/terms#running-a-group'}
            target="_blank"
            rel="noopener noreferrer"
            class="underline underline-offset-2 hover:text-surface-900"
          >Group Terms</a>: no impersonation, false or misleading credentials, unwanted invites, or illegal, fraudulent, or harmful activity.
        </p>
        <div class="mt-6 flex flex-wrap gap-3">
          <Button onclick={acceptWithPasskey} disabled={accepting}>
            {accepting ? 'Confirming with passkey…' : 'Accept admin invite with passkey'}
          </Button>
          <Button href="/dashboard" variant="secondary" disabled={accepting}>Cancel</Button>
        </div>
      {/if}
    {:else if stateName === 'accepted' && acceptedData}
      <div class="mt-4 rounded-xl border border-green-200 bg-green-50 px-4 py-3 text-sm text-green-900">
        Admin access is now active for <span class="font-medium">{acceptedData.key.orgName || acceptedData.key.orgId}</span>.
      </div>
      <div class="mt-6 flex flex-wrap gap-3">
        <Button href={`/org-keys/${encodeURIComponent(acceptedData.key.keyId)}`}>Open organization key</Button>
        <Button href="/dashboard" variant="secondary">Back to dashboard</Button>
      </div>
    {/if}
  </Card>
</div>
