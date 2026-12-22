<script lang="ts">
  import { onMount } from 'svelte';
  import { startAuthentication } from '@simplewebauthn/browser';
  import type { AuthenticationResponseJSON, PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/browser';
  import { API_BASE, authClient } from '$lib/auth-client';
  import { passkeysSupportedInRuntime } from '$lib/passkey-support';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Input from '$lib/components/ui/input.svelte';

  const storageKey = 'openkey.org-registration.draft.v2';
  const path = '/org-registration/consent';
  const loginRedirectUrl = '/auth/login?redirect=%2Forg-registration%2Fconsent';
  const credentialsStartUrl = 'https://credentials.org/organizations/new';
  const apiBase = API_BASE || 'https://api.openkey.so';
  const forbiddenDisplayChars = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;
  const orgIdShape = /^o[a-z2-7]{26}$/;

  const copy = {
    checkingSession: 'Checking your OpenKey session...',
    preparingOrg: 'Preparing your organization...',
    wrongOrigin: 'Organization registration is only available at https://openkey.so.',
    framed: 'Open this page in its own browser tab to continue.',
    missingOrInvalid: 'Start organization registration from credentials.org.',
    expired: 'This registration expired. Start over at credentials.org.',
    unavailableStorage: 'Your browser blocked temporary storage for this tab. Enable site storage and start over at credentials.org.',
    handleReserved: "That handle isn't available. Choose a different one.",
    invalidInput: 'Check the handle and display name and try again.',
    handleTaken: 'That handle is already taken. Choose a different one.',
    rateLimited: 'Organization registration is busy right now. Wait a moment and try again.',
    serviceUnavailable: "OpenKey couldn't reach credentials.org right now. Try again in a moment.",
    passkeyRequired: 'You need a passkey on your OpenKey account to register an organization. Add one in Settings, then come back here and try again.',
    unsupportedBrowser: "This browser can't use passkeys. Open credentials.org in a browser that supports passkeys to finish.",
    passkeyCancelled: 'Passkey confirmation was cancelled. Tap Approve with passkey to try again.',
    passkeyFailed: "Your passkey couldn't be verified. Tap Approve with passkey to try again.",
    termsUpdated: 'The Terms were updated. Tap Try again to review the latest version.',
    cancelled: 'Registration cancelled.',
  } as const;

  interface IntentPublic {
    registrationId: string;
    orgId: string;
    nonce: string;
    handle: string;
    displayName: string;
    expiresAt: string;
  }

  interface StoredDraft {
    handle: string;
    displayName: string;
    capturedAt: number;
    expiresAt: number;
    intent?: IntentPublic;
  }

  interface Challenge {
    challengeNonce: string;
    challenge: string;
    expiresAt: string;
    allowCredentials: PublicKeyCredentialRequestOptionsJSON['allowCredentials'];
  }

  interface Registration {
    registrationId: string;
    orgId: string;
    handle: string;
    displayName: string;
    controllerDid: string;
    issuerDid: string;
    tier: string;
  }

  let redirectTimer: number | undefined;

  function groupManageUrl(reg: Registration): string {
    return `https://credentials.org/groups/${encodeURIComponent(reg.handle)}?org=${encodeURIComponent(reg.orgId)}&created=1`;
  }

  interface GroupTerms {
    version: string;
    url: string;
  }

  let draft = $state<StoredDraft | null>(null);
  let pending = $state<{ intent: IntentPublic; challenge: Challenge; terms: GroupTerms | null } | null>(null);
  let registration = $state<Registration | null>(null);
  let issuerReady = $state(true);
  let busy = $state(false);
  let loadingLabel = $state<string>(copy.checkingSession);
  let editing = $state(false);
  let editHandle = $state('');
  let editDisplayName = $state('');
  let retryable = $state(false);
  let passkeyRequired = $state(false);
  let passkeysUnsupported = $state(false);
  let terminalRecovery = $state(false);
  let error = $state('');
  let statusHint = $state('');

  function saveDraft(next: StoredDraft) {
    try {
      sessionStorage.setItem(storageKey, JSON.stringify(next));
      draft = next;
    } catch {
      draft = null;
      pending = null;
      editing = false;
      retryable = false;
      passkeyRequired = false;
      terminalRecovery = true;
      error = copy.unavailableStorage;
    }
  }

  function clearDraft() {
    try {
      sessionStorage.removeItem(storageKey);
    } catch {
      /* Never fall back to a URL or broader storage scope. */
    }
    draft = null;
    pending = null;
    editing = false;
    retryable = false;
    passkeyRequired = false;
  }

  function clearDraftIntent() {
    if (!draft) return;
    const withoutIntent: StoredDraft = {
      handle: draft.handle,
      displayName: draft.displayName,
      capturedAt: draft.capturedAt,
      expiresAt: draft.expiresAt,
    };
    saveDraft(withoutIntent);
    pending = null;
  }

  function readStoredDraft(): StoredDraft | null {
    const raw = sessionStorage.getItem(storageKey);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredDraft>;
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      'intentJws' in parsed ||
      typeof parsed.handle !== 'string' ||
      typeof parsed.displayName !== 'string' ||
      !Number.isSafeInteger(parsed.capturedAt) ||
      !Number.isSafeInteger(parsed.expiresAt) ||
      (parsed.intent && (typeof parsed.intent !== 'object' || 'intentJws' in parsed.intent))
    ) {
      return null;
    }
    return parsed as StoredDraft;
  }

  function setTerminalError(message: string, withStartOver = true) {
    clearDraft();
    terminalRecovery = withStartOver;
    error = message;
  }

  function hasLiveCachedIntent(current: StoredDraft): current is StoredDraft & { intent: IntentPublic } {
    const intent = current.intent;
    if (!intent) return false;
    if ('intentJws' in intent) return false;
    return (
      intent.handle === current.handle &&
      intent.displayName === current.displayName &&
      Date.parse(intent.expiresAt) > Date.now()
    );
  }

  function enterInlineEdit(message: string) {
    clearDraftIntent();
    if (draft) {
      editHandle = draft.handle;
      editDisplayName = draft.displayName;
      editing = true;
    }
    retryable = false;
    passkeyRequired = false;
    error = message;
  }

  function validHandleLocal(handle: string): boolean {
    return (
      /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(handle) &&
      !handle.startsWith('xn--') &&
      handle.slice(2, 4) !== '--' &&
      !orgIdShape.test(handle)
    );
  }

  function validDisplayNameLocal(name: string): boolean {
    const bytes = new TextEncoder().encode(name).length;
    return bytes >= 1 && bytes <= 256 && !forbiddenDisplayChars.test(name);
  }

  onMount(() => {
    if (location.origin !== 'https://openkey.so') {
      setTerminalError(copy.wrongOrigin, false);
      return;
    }
    const navigation = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined;
    if ((navigation && new URL(navigation.name).pathname !== path) || !document.documentElement.dataset.orgRegistration) {
      location.replace(path);
      return;
    }

    let timer: number | undefined;
    let unsubscribe: (() => void) | undefined;

    try {
      if (window.top !== window.self) {
        setTerminalError(copy.framed, false);
        return;
      }
      const datasetState = document.documentElement.dataset.orgRegistration;
      if (datasetState === 'unavailable') {
        setTerminalError(copy.unavailableStorage);
        return;
      }
      if (datasetState === 'expired') {
        setTerminalError(copy.expired);
        return;
      }
      if (datasetState === 'missing' || datasetState === 'invalid') {
        setTerminalError(copy.missingOrInvalid);
        return;
      }
      if (datasetState !== 'ready') {
        setTerminalError(copy.missingOrInvalid);
        return;
      }
      const stored = readStoredDraft();
      if (!stored) {
        setTerminalError(copy.missingOrInvalid);
        return;
      }
      if (stored.expiresAt <= Date.now()) {
        setTerminalError(copy.expired);
        return;
      }
      draft = stored;
      editHandle = stored.handle;
      editDisplayName = stored.displayName;
      timer = window.setTimeout(() => {
        if (!registration && !busy) {
          setTerminalError(copy.expired);
        } else {
          clearDraft();
        }
      }, stored.expiresAt - Date.now());

      let started = false;
      loadingLabel = copy.checkingSession;
      unsubscribe = authClient.useSession().subscribe((session) => {
        if (session.isPending || started) return;
        started = true;
        if (!session.data) {
          location.replace(loginRedirectUrl);
          return;
        }
        if (!passkeysSupportedInRuntime()) {
          passkeysUnsupported = true;
          error = copy.unsupportedBrowser;
          return;
        }
        void prepare();
      });
    } catch {
      setTerminalError(copy.unavailableStorage);
    }

    return () => {
      if (timer !== undefined) window.clearTimeout(timer);
      if (redirectTimer !== undefined) window.clearTimeout(redirectTimer);
      unsubscribe?.();
    };
  });

  async function requestIntent(current: StoredDraft): Promise<IntentPublic | null> {
    loadingLabel = copy.preparingOrg;
    let response: Response;
    try {
      response = await fetch(`${apiBase}/api/org-registration/intents`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ handle: current.handle, displayName: current.displayName }),
      });
    } catch {
      retryable = true;
      error = copy.serviceUnavailable;
      return null;
    }

    const result = await response.json().catch(() => ({})) as {
      error?: string;
      code?: string;
      registrationId?: string;
      orgId?: string;
      nonce?: string;
      handle?: string;
      displayName?: string;
      expiresAt?: string;
    };

    if (response.status === 401) {
      location.replace(loginRedirectUrl);
      return null;
    }
    if (response.status === 400) {
      enterInlineEdit(result.code === 'handle_reserved' ? copy.handleReserved : copy.invalidInput);
      return null;
    }
    if (response.status === 409) {
      enterInlineEdit(copy.handleTaken);
      return null;
    }
    if (response.status === 429) {
      retryable = true;
      error = copy.rateLimited;
      return null;
    }
    if (!response.ok) {
      retryable = true;
      error = copy.serviceUnavailable;
      return null;
    }
    if (
      typeof result.registrationId !== 'string' ||
      typeof result.orgId !== 'string' ||
      typeof result.nonce !== 'string' ||
      typeof result.handle !== 'string' ||
      typeof result.displayName !== 'string' ||
      typeof result.expiresAt !== 'string' ||
      'intentJws' in result
    ) {
      retryable = true;
      error = copy.serviceUnavailable;
      return null;
    }

    const intent: IntentPublic = {
      registrationId: result.registrationId,
      orgId: result.orgId,
      nonce: result.nonce,
      handle: result.handle,
      displayName: result.displayName,
      expiresAt: result.expiresAt,
    };
    saveDraft({
      handle: current.handle,
      displayName: current.displayName,
      capturedAt: current.capturedAt,
      expiresAt: current.expiresAt,
      intent,
    });
    return intent;
  }

  async function submitOrgKeys(
    intent: IntentPublic,
    consent?: { challengeNonce: string; assertion: AuthenticationResponseJSON; acceptedTermsVersion?: string },
  ): Promise<boolean> {
    let response: Response;
    try {
      response = await fetch(`${apiBase}/api/org-keys`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          registrationId: intent.registrationId,
          orgId: intent.orgId,
          nonce: intent.nonce,
          handle: intent.handle,
          orgName: intent.displayName,
          ...consent,
        }),
      });
    } catch {
      retryable = !pending;
      error = copy.serviceUnavailable;
      return false;
    }

    const result = await response.json().catch(() => ({})) as {
      error?: string;
      code?: string;
      registration?: Registration;
      issuerReady?: boolean;
      registrationChallenge?: Challenge;
      terms?: GroupTerms | null;
    };

    if (response.status === 401) {
      location.replace(loginRedirectUrl);
      return false;
    }
    if (response.status === 403 && result.code === 'registration_passkey_required') {
      passkeyRequired = true;
      retryable = false;
      pending = null;
      error = copy.passkeyRequired;
      return false;
    }
    if (response.status === 410 || result.code === 'registration_intent_expired') {
      setTerminalError(copy.expired);
      return false;
    }
    if (response.status === 409 && result.code === 'terms_version_mismatch') {
      pending = null;
      retryable = true;
      error = copy.termsUpdated;
      return false;
    }
    if (response.status === 409) {
      enterInlineEdit(copy.handleTaken);
      return false;
    }
    if (response.status === 400) {
      enterInlineEdit(result.code === 'handle_reserved' ? copy.handleReserved : copy.invalidInput);
      return false;
    }
    if (response.status === 403 && consent && result.code === 'registration_passkey_invalid') {
      error = copy.passkeyFailed;
      return false;
    }
    if (response.status === 403 && consent && (result.code === 'registration_challenge_used' || result.code === 'registration_challenge_invalid')) {
      pending = null;
      retryable = true;
      error = copy.passkeyFailed;
      return false;
    }
    if (!response.ok) {
      retryable = !pending || response.status >= 500;
      error = copy.serviceUnavailable;
      return false;
    }

    if (result.registration) {
      registration = result.registration;
      issuerReady = result.issuerReady !== false;
      clearDraft();
      const target = groupManageUrl(result.registration);
      redirectTimer = window.setTimeout(() => {
        window.location.assign(target);
      }, 1500);
      return true;
    }
    if (result.registrationChallenge) {
      pending = { intent, challenge: result.registrationChallenge, terms: result.terms ?? null };
      editing = false;
      retryable = false;
      passkeyRequired = false;
      return true;
    }
    retryable = true;
    error = copy.serviceUnavailable;
    return false;
  }

  async function prepare() {
    const current = draft;
    if (!current || busy) return;
    if (current.expiresAt <= Date.now()) {
      setTerminalError(copy.expired);
      return;
    }
    busy = true;
    error = '';
    statusHint = '';
    retryable = false;
    passkeyRequired = false;
    editing = false;
    try {
      const intent = hasLiveCachedIntent(current) ? current.intent : await requestIntent(current);
      if (!intent) return;
      await submitOrgKeys(intent);
    } finally {
      busy = false;
    }
  }

  async function submitInlineEdit(event: SubmitEvent) {
    event.preventDefault();
    const current = draft;
    if (!current || busy) return;
    if (current.expiresAt <= Date.now()) {
      setTerminalError(copy.expired);
      return;
    }
    if (!validHandleLocal(editHandle) || !validDisplayNameLocal(editDisplayName)) {
      error = copy.invalidInput;
      return;
    }
    const updated: StoredDraft = {
      handle: editHandle,
      displayName: editDisplayName,
      capturedAt: current.capturedAt,
      expiresAt: current.expiresAt,
    };
    saveDraft(updated);
    if (!draft) return;
    await prepare();
  }

  async function approve() {
    const bound = pending;
    if (!bound || busy) return;
    if (!passkeysSupportedInRuntime()) {
      passkeysUnsupported = true;
      error = copy.unsupportedBrowser;
      return;
    }
    if ((draft && draft.expiresAt <= Date.now()) || Date.parse(bound.challenge.expiresAt) <= Date.now()) {
      setTerminalError(copy.expired);
      return;
    }
    busy = true;
    error = '';
    statusHint = '';
    let assertion: AuthenticationResponseJSON;
    try {
      assertion = await startAuthentication({
        optionsJSON: {
          challenge: bound.challenge.challenge,
          rpId: 'openkey.so',
          userVerification: 'required',
          allowCredentials: bound.challenge.allowCredentials,
        },
      });
    } catch (cause) {
      const name = (cause as { name?: string } | null)?.name;
      if (name === 'NotSupportedError') {
        passkeysUnsupported = true;
        error = copy.unsupportedBrowser;
      } else if (name === 'NotAllowedError') {
        statusHint = copy.passkeyCancelled;
      } else {
        error = copy.passkeyFailed;
      }
      busy = false;
      return;
    }

    try {
      await submitOrgKeys(bound.intent, {
        challengeNonce: bound.challenge.challengeNonce,
        assertion,
        ...(bound.terms?.version ? { acceptedTermsVersion: bound.terms.version } : {}),
      });
    } finally {
      busy = false;
    }
  }

  function cancel() {
    setTerminalError(copy.cancelled);
  }
</script>

<svelte:head>
  <title>Register organization · OpenKey</title>
  <meta name="referrer" content="no-referrer" />
</svelte:head>

<div class="mx-auto max-w-lg py-8 sm:py-12">
  <Card>
    {#if registration}
      <h1 class="text-2xl font-semibold text-surface-900">Group registered</h1>
      <p class="mt-3 text-surface-600">
        {issuerReady
          ? 'Your group is ready on credentials.org. Taking you to add members…'
          : 'Your group is registered. Taking you to credentials.org to add members…'}
      </p>
      <dl class="mt-6 space-y-4 text-sm">
        {#each [['Name', registration.displayName], ['Handle', registration.handle], ['Org ID', registration.orgId], ['Controller', registration.controllerDid], ['Issuer', registration.issuerDid], ['Tier', registration.tier], ['Registration', registration.registrationId]] as [label, value]}
          <div>
            <dt class="font-medium text-surface-600">{label}</dt>
            <dd class="mt-1 break-words whitespace-pre-wrap text-surface-900">{value}</dd>
          </div>
        {/each}
      </dl>
      <Button href={groupManageUrl(registration)} class="mt-8 w-full">Add members on credentials.org</Button>
    {:else}
      <h1 class="text-2xl font-semibold text-surface-900">Register organization</h1>

      {#if passkeysUnsupported}
        <p class="mt-5 break-words text-sm text-red-700" role="alert">{error || copy.unsupportedBrowser}</p>
        <Button href={credentialsStartUrl} class="mt-6 w-full">Back to credentials.org</Button>
      {:else if editing && draft}
        {#if error}<p class="mt-5 break-words text-sm text-red-700" role="alert">{error}</p>{/if}
        <form class="mt-5 space-y-4" onsubmit={submitInlineEdit}>
          <div>
            <label for="org-edit-handle" class="block text-sm font-medium text-surface-700">Handle</label>
            <Input
              id="org-edit-handle"
              class="mt-1"
              bind:value={editHandle}
              disabled={busy}
              autocomplete="off"
              autocapitalize="none"
              spellcheck={false}
            />
          </div>
          <div>
            <label for="org-edit-display-name" class="block text-sm font-medium text-surface-700">Display name</label>
            <Input
              id="org-edit-display-name"
              class="mt-1"
              bind:value={editDisplayName}
              disabled={busy}
            />
          </div>
          <Button type="submit" disabled={busy} class="w-full">{busy ? 'Checking...' : 'Continue'}</Button>
          <Button variant="secondary" href={credentialsStartUrl} class="w-full">Back to credentials.org</Button>
        </form>
      {:else if passkeyRequired}
        <p class="mt-5 break-words text-sm text-red-700" role="alert">{error || copy.passkeyRequired}</p>
        <Button href="/dashboard/settings" target="_blank" rel="noopener" class="mt-6 w-full">Add a passkey in Settings</Button>
        <Button variant="secondary" onclick={prepare} disabled={busy} class="mt-3 w-full">Try again</Button>
      {:else if pending}
        <p class="mt-4 break-words whitespace-pre-wrap text-surface-900">
          Register <strong>{pending.intent.displayName}</strong> (@{pending.intent.handle}) on credentials.org.
        </p>
        <p class="mt-3 text-sm text-surface-600">
          Confirm with your passkey to create this organization under your OpenKey account. This doesn't turn on automatic signing.
        </p>
        {#if statusHint}<p class="mt-4 break-words text-sm text-surface-700" role="status">{statusHint}</p>{/if}
        {#if error}<p class="mt-4 break-words text-sm text-red-700" role="alert">{error}</p>{/if}
        <p class="mt-4 text-xs text-surface-600" data-testid="org-group-terms-notice">
          By approving, you confirm you have permission to represent this group and agree to the
          <a
            href={pending.terms?.url?.startsWith('https://') ? pending.terms.url : 'https://tinycloud.xyz/terms#running-a-group'}
            target="_blank"
            rel="noopener noreferrer"
            class="underline underline-offset-2 hover:text-surface-900"
          >Group Terms</a>: no impersonation, false or misleading credentials, unwanted invites, or illegal, fraudulent, or harmful activity.
        </p>
        <Button onclick={approve} disabled={busy} class="mt-6 w-full">
          {busy ? 'Completing registration...' : 'Approve with passkey'}
        </Button>
        <Button variant="secondary" onclick={cancel} disabled={busy} class="mt-3 w-full">Cancel</Button>
      {:else if error}
        <p class="mt-5 break-words text-sm text-red-700" role="alert">{error}</p>
        {#if retryable}
          <Button onclick={prepare} disabled={busy} class="mt-6 w-full">Try again</Button>
          <Button variant="secondary" href={credentialsStartUrl} class="mt-3 w-full">Back to credentials.org</Button>
        {:else if terminalRecovery}
          <Button href={credentialsStartUrl} class="mt-6 w-full">Start over at credentials.org</Button>
        {/if}
      {:else}
        <p class="mt-4 text-surface-600" role="status">{loadingLabel}</p>
        {#if draft}<Button variant="secondary" onclick={cancel} disabled={busy} class="mt-6 w-full">Cancel</Button>{/if}
      {/if}
    {/if}
  </Card>
</div>
