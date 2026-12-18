<script lang="ts">
  import { goto } from '$app/navigation';
  import { page } from '$app/stores';
  import { onMount } from 'svelte';
  import { authClient, API_BASE, authErrorMessage, confirmEmailSignUp } from '$lib/auth-client';
  import { sendCodeErrorMessage } from '$lib/send-code-error';
  import { api } from '$lib/api';
  import { readSignedSessionToken, setSessionToken } from '$lib/embed-passkey';
  import { newAccountSignupToken } from '$lib/email-signup';
  import {
    loadConfiguredSocialProviders,
    signInWithSocialPopup,
    type SocialProviderId,
  } from '$lib/social-auth';
  import SocialButtons from '$lib/components/auth/social-buttons.svelte';
  import PasskeyStepUpDialog from '$lib/components/auth/passkey-step-up-dialog.svelte';
  import { passkeyStepUpMethods, type PasskeyStepUpMethod } from '$lib/passkey-step-up';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Input from '$lib/components/ui/input.svelte';
  import TermsCheckFailed from '$lib/components/auth/terms-check-failed.svelte';
  import TermsStep from '$lib/components/auth/terms-step.svelte';
  import { checkTerms, type TermsStatus } from '$lib/terms';
  import { termsCheckedFirst } from '$lib/terms-release';

  let { data } = $props();

  let email = $state('');
  let otp = $state('');
  let step = $state<'email' | 'otp' | 'passkey' | 'success'>(getInitialStep());
  const initialReturnTo = getInitialReturnTo();
  let loading = $state(false);
  let error = $state('');
  let registeredSessionToken = $state<string | null>(null);
  let providers = $state<SocialProviderId[]>([]);
  let loadingProvider = $state<SocialProviderId | null>(null);
  // TC-3232: a new account accepts the Terms before the passkey offer or anything else.
  let terms = $state<{ status: TermsStatus; email: string; next: () => void | Promise<void> } | null>(null);
  // The status couldn't be read: Try again runs the check again, then `next`. Sign-up never continues past it.
  let termsRetry = $state<(() => void | Promise<void>) | null>(null);

  async function askTermsFirst(next: () => void | Promise<void>): Promise<boolean> {
    if (!termsCheckedFirst()) return false;
    const result = await checkTerms();
    if (result.state === 'accepted') return false;
    if (result.state !== 'required') {
      termsRetry = next;
      return true;
    }
    const session = await authClient.getSession().catch(() => null);
    terms = { status: result.status, email: session?.data?.user.email ?? email, next };
    return true;
  }

  async function retryTermsCheck() {
    const next = termsRetry;
    termsRetry = null;
    if (next && !await askTermsFirst(next)) await next();
  }

  async function termsAccepted() {
    const next = terms?.next;
    terms = null;
    await next?.();
  }

  // Detect if opened as a popup from the embed SDK flow
  const isEmbedPopup = $derived(typeof window !== 'undefined' && !!window.opener && data.isEmbed);

  function getInitialStep() {
    return data.initialStep;
  }

  function getInitialReturnTo() {
    return data.returnTo;
  }

  // Persist OAuth params in sessionStorage so the OAuth authorization can be
  // resumed after passkey registration (mirrors the login page logic)
  const OAUTH_STORAGE_KEY = 'openkey:pending_oauth';
  const RETURN_TO_STORAGE_KEY = 'openkey:pending_register_return';
  if (typeof window !== 'undefined' && $page.url.searchParams.has('client_id')) {
    const oauthParams = new URLSearchParams($page.url.searchParams);
    oauthParams.delete('sig');
    oauthParams.delete('exp');
    oauthParams.delete('prompt');
    sessionStorage.setItem(OAUTH_STORAGE_KEY, oauthParams.toString());
  }
  if (typeof window !== 'undefined' && initialReturnTo) {
    sessionStorage.setItem(RETURN_TO_STORAGE_KEY, initialReturnTo);
    sessionStorage.removeItem(OAUTH_STORAGE_KEY);
  }

  onMount(async () => {
    if (!data.isEmbed) {
      providers = await loadConfiguredSocialProviders().catch(() => []);
    }
  });

  function takeReturnTo() {
    const returnTo = sessionStorage.getItem(RETURN_TO_STORAGE_KEY) || initialReturnTo;
    if (returnTo) {
      sessionStorage.removeItem(RETURN_TO_STORAGE_KEY);
    }
    return returnTo;
  }

  async function readSessionToken() {
    const sessionToken = await readSignedSessionToken();
    if (!sessionToken) {
      throw new Error('Passkey registered, but no session token was returned.');
    }
    return sessionToken;
  }

  async function sendOTP() {
    loading = true;
    error = '';
    try {
      const result = await authClient.emailOtp.sendVerificationOtp({ email, type: 'sign-in' });
      if (result.error) {
        error = sendCodeErrorMessage(result.error, { email, passkey: false, fallback: 'Failed to send code' });
      } else {
        step = 'otp';
      }
    } catch (e: any) {
      error = e.message || 'Failed to send code';
    } finally {
      loading = false;
    }
  }

  async function verifyOTP() {
    loading = true;
    error = '';
    try {
      const result = await authClient.signIn.emailOtp({ email, otp });
      // This page is the explicit "create an account" choice, so a verified
      // code for a new email confirms the sign-up straight away (TC-1114).
      const signupToken = newAccountSignupToken(result.error);
      const outcome = signupToken
        ? await confirmEmailSignUp({ email, signupToken })
        : result;
      if (outcome.error) {
        error = authErrorMessage(outcome.error, 'Invalid code');
      } else if (!await askTermsFirst(() => { step = 'passkey'; })) {
        step = 'passkey';
      }
    } catch (e: any) {
      error = e.message || 'Invalid code';
    } finally {
      loading = false;
    }
  }

  // Ensure the user has at least one Ethereum key (the databaseHook auto-generates
  // one on user creation, but if it failed we create one here so the user isn't
  // stuck on an empty dashboard or sent back to an app with no key).
  async function ensureKeyExists() {
    try {
      const { keys } = await api.listKeys();
      if (keys.length === 0) {
        await api.generateKey();
      }
    } catch (e) {
      // Non-blocking — key can be created later from the dashboard
      console.error('[Register] Failed to ensure key exists:', e);
    }
  }

  async function signInWithSocial(provider: SocialProviderId) {
    loading = true;
    loadingProvider = provider;
    error = '';
    try {
      // Explicit sign-up intent: the popup creates the account without asking again, unless Apple hides the email.
      await signInWithSocialPopup(provider, undefined, 'signup');
      if (await askTermsFirst(async () => { await ensureKeyExists(); await continueAfterRegistration(); })) return;
      await ensureKeyExists();
      await continueAfterRegistration();
    } catch (e: any) {
      error = e.message || `${provider === 'google' ? 'Google' : 'Apple'} sign-up failed`;
    } finally {
      loading = false;
      loadingProvider = null;
    }
  }

  // TC-1198: sign-up grants a five-minute, single-use passkey enrolment; past
  // it, the API asks for a fresh step-up first.
  let passkeyStepUpOffered = $state<PasskeyStepUpMethod[] | null>(null);

  async function registerPasskey() {
    loading = true;
    error = '';
    try {
      const result = await authClient.passkey.addPasskey();
      const methods = passkeyStepUpMethods(result?.error);
      if (methods) {
        passkeyStepUpOffered = methods;
      } else if (result?.error) {
        error = authErrorMessage(result.error, 'Failed to register passkey');
      } else {
        // Ensure the user has a key before proceeding
        await ensureKeyExists();
        if (data.isEmbed) {
          try {
            registeredSessionToken = await readSessionToken();
          } catch (e: any) {
            error = e.message || 'Passkey registered, but we could not prepare the embedded session.';
          }
        } else {
          registeredSessionToken = null;
        }
        step = 'success';
      }
    } catch (e: any) {
      error = e.message || 'Failed to register passkey';
    } finally {
      loading = false;
    }
  }

  async function skipPasskey() {
    loading = true;
    error = '';
    try {
      // Email verification already established the session. A passkey is an
      // encouraged security upgrade, not a prerequisite for using OpenKey.
      await ensureKeyExists();
      await continueAfterRegistration();
    } catch (e: any) {
      error = e.message || 'Failed to continue';
    } finally {
      loading = false;
    }
  }

  async function continueAfterRegistration() {
    loading = true;
    error = '';
    try {
      if (data.isEmbed) {
        const sessionToken = registeredSessionToken || await readSessionToken();
        registeredSessionToken = sessionToken;

        if (isEmbedPopup) {
          window.opener.postMessage(
            { type: 'openkey:register:complete', sessionToken },
            window.location.origin
          );
          window.close();
        } else {
          setSessionToken(sessionToken);
          await goto(takeReturnTo() || '/widget/embed/connect');
        }
        return;
      }

      const returnTo = takeReturnTo();
      if (returnTo) {
        if (returnTo === '/org-registration/consent') {
          window.location.replace(returnTo);
        } else {
          await goto(returnTo);
        }
        return;
      }

      // Resume pending OAuth authorization flow if the user came from an OAuth client
      const pendingOAuth = sessionStorage.getItem(OAUTH_STORAGE_KEY);
      if (pendingOAuth) {
        sessionStorage.removeItem(OAUTH_STORAGE_KEY);
        window.location.href = API_BASE + '/api/auth/oauth2/authorize?' + pendingOAuth;
      } else {
        await goto('/dashboard');
      }
    } catch (e: any) {
      error = e.message || 'Failed to continue';
    } finally {
      loading = false;
    }
  }

  async function returnToEmbedSignIn() {
    const returnTo = takeReturnTo() || '/widget/embed/connect';
    if (isEmbedPopup) {
      window.close();
    } else if (returnTo === '/org-registration/consent') {
      window.location.replace(returnTo);
    } else {
      await goto(returnTo);
    }
  }

</script>

{#if passkeyStepUpOffered}
  <PasskeyStepUpDialog
    purpose="passkey_register"
    methods={passkeyStepUpOffered}
    onverified={() => { passkeyStepUpOffered = null; void registerPasskey(); }}
    oncancel={() => { passkeyStepUpOffered = null; }}
  />
{/if}

{#if terms}
  <TermsStep
    status={terms.status}
    surface="web"
    returnTo={initialReturnTo}
    email={terms.email}
    onaccepted={termsAccepted}
    onsignin={() => { terms = null; otp = ''; error = ''; step = 'email'; }}
  />
{:else if termsRetry}
  <TermsCheckFailed onretry={retryTermsCheck} />
{:else}
<div class="flex min-h-screen items-center justify-center bg-surface-50 px-4 py-12">
  <div class="w-full max-w-md">
    <!-- Logo mark -->
    <div class="mb-8 flex justify-center">
      <div class="inline-flex h-12 w-12 items-center justify-center rounded-2xl bg-surface-900">
        <svg class="h-6 w-6 text-white" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" />
        </svg>
      </div>
    </div>

    <Card class="w-full">
      {#if step === 'email'}
        <h1 class="text-2xl font-bold text-surface-900 text-center mb-2">Create an account</h1>
        <p class="text-surface-500 text-center mb-6">Get started with OpenKey</p>

        {#if error}
          <div class="bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-xl mb-6 text-sm" role="alert">
            {error}
          </div>
        {/if}

        <div class="flex flex-col gap-4">
          <form onsubmit={(e) => { e.preventDefault(); sendOTP(); }} class="flex flex-col gap-4">
            <div>
              <label for="email" class="sr-only">Email address</label>
              <Input
                id="email"
                type="email"
                bind:value={email}
                placeholder="you@example.com"
                autocomplete="email"
                autocapitalize="none"
                spellcheck={false}
                required
                disabled={loading}
              />
            </div>
            <Button type="submit" disabled={loading} class="w-full">
              {loading ? 'Sending...' : 'Continue with Email'}
            </Button>
          </form>

          {#if providers.length > 0}
            <SocialButtons
              {providers}
              {loadingProvider}
              disabled={loading}
              onsignin={signInWithSocial}
            />
          {/if}

          {#if data.isEmbed}
            <p class="text-center text-sm text-surface-500 mt-2">
              Already have an account?
              <button
                type="button"
                onclick={returnToEmbedSignIn}
                class="text-surface-900 font-medium hover:underline bg-transparent border-none p-0 cursor-pointer"
              >
                Back to sign in
              </button>
            </p>
          {:else}
            <p class="text-center text-sm text-surface-500 mt-2">
              Already have an account? <a href="/auth/login" class="text-surface-900 font-medium hover:underline">Sign in</a>
            </p>
          {/if}
        </div>
      {/if}

      {#if step === 'otp'}
        <h1 class="text-2xl font-bold text-surface-900 text-center mb-2">Check your email</h1>
        <p class="text-surface-500 text-center mb-6">
          Enter the 6-digit code sent to <span class="text-surface-900 font-medium">{email}</span>
        </p>

        {#if error}
          <div class="bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-xl mb-6 text-sm" role="alert">
            {error}
          </div>
        {/if}

        <form onsubmit={(e) => { e.preventDefault(); verifyOTP(); }} class="flex flex-col gap-4">
          <div>
            <label for="otp" class="sr-only">Verification code</label>
            <Input
              id="otp"
              type="text"
              bind:value={otp}
              placeholder="000000"
              maxlength={6}
              inputmode="numeric"
              autocomplete="one-time-code"
              required
              disabled={loading}
              class="text-center text-2xl tracking-widest font-mono"
            />
          </div>
          <Button type="submit" disabled={loading} class="w-full">
            {loading ? 'Verifying...' : 'Verify'}
          </Button>
        </form>
        <Button variant="ghost" onclick={() => { step = 'email'; error = ''; }} class="w-full mt-2">
          Back
        </Button>
      {/if}

      {#if step === 'passkey'}
        <h1 class="text-2xl font-bold text-surface-900 text-center mb-2">Secure your account</h1>
        <p class="text-surface-500 text-center mb-6">
          Create a passkey for faster, phishing-resistant sign-in. You can skip this and keep using email codes.
        </p>

        {#if error}
          <div class="bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-xl mb-6 text-sm" role="alert">
            {error}
          </div>
        {/if}

        <div class="flex flex-col gap-4">
          <Button onclick={registerPasskey} disabled={loading} class="w-full">
            {loading ? 'Creating passkey…' : 'Create a passkey'}
          </Button>
          <Button variant="ghost" onclick={skipPasskey} disabled={loading} class="w-full">
            Skip for now
          </Button>
        </div>
      {/if}

      {#if step === 'success'}
        <div class="flex flex-col items-center text-center">
          <div class="mb-5 inline-flex h-12 w-12 items-center justify-center rounded-full bg-green-50 text-green-700 ring-1 ring-green-200">
            <svg class="h-6 w-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M20 6 9 17l-5-5" />
            </svg>
          </div>
          <h1 class="text-2xl font-bold text-surface-900 mb-2">Passkey registered</h1>
          <p class="text-surface-500 mb-6 max-w-sm">
            Your account is secured. Continue to finish signing in with OpenKey.
          </p>

          {#if error}
            <div class="w-full bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-xl mb-6 text-sm" role="alert">
              {error}
            </div>
          {/if}

          <Button onclick={continueAfterRegistration} disabled={loading} class="w-full">
            {loading ? 'Continuing...' : 'Continue'}
          </Button>
        </div>
      {/if}
    </Card>
  </div>
</div>
{/if}
