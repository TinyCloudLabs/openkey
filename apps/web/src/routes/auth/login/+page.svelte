<script lang="ts">
  import { goto } from '$app/navigation';
  import { page } from '$app/stores';
  import { onMount, onDestroy, tick } from 'svelte';
  import { authClient, API_BASE, authErrorMessage, confirmEmailSignUp } from '$lib/auth-client';
  import { sendCodeErrorMessage } from '$lib/send-code-error';
  import { consoleOrigin } from '$lib/console-host';
  import { holdOAuthRedirect, normalizeAuthReturnTo, safeOAuthAuthorizeQuery } from '$lib/auth-flow';
  import {
    loadConfiguredSocialProviders,
    signInWithSocialPopup,
    signInWithSocialRedirect,
    type SocialProviderId,
  } from '$lib/social-auth';
  import {
    nativeOtpSentKey,
    nativeReentryKey,
    nativeSignIn,
    nativeSocialReturnUrls,
    type NativeSocialProvider,
  } from '$lib/native-mode';
  import { popupSignFlowForLogin, webSignFlowHeaders } from '$lib/web-sign-flow';
  import {
    accountExistsMessage,
    confirmSocialContinuation,
    loadSocialContinuation,
    relayNotice,
    socialErrorMessage,
    socialProviderName,
    type SocialContinuation,
  } from '$lib/social-continuation';
  import NativeShell from '$lib/components/auth/native-shell.svelte';
  import { api } from '$lib/api';
  import SocialButtons from '$lib/components/auth/social-buttons.svelte';
  import { passkeysSupportedInRuntime } from '$lib/passkey-support';
  import { newAccountSignupToken } from '$lib/email-signup';
  import NewAccountConfirmation from '$lib/components/auth/new-account-confirmation.svelte';
  import PasskeyStepUpDialog from '$lib/components/auth/passkey-step-up-dialog.svelte';
  import { passkeyStepUpMethods, type PasskeyStepUpMethod } from '$lib/passkey-step-up';
  import { PASSKEY_FALLBACK_COPY } from '$lib/passkey-fallback-copy';
  import {
    accountHasNoPasskeys,
    browserPasskeyAutofill,
    ceremonyAfterAutofill,
    enrolmentDecision,
    isNoPasskeyError,
    isPasskeyEnrolmentDismissed,
    markPasskeyEnrolmentDismissed,
    startPasskeyAutofill,
    supersedePasskeyAutofill,
  } from '$lib/passkey-sign-in';
  import Button from '$lib/components/ui/button.svelte';
  import Card from '$lib/components/ui/card.svelte';
  import Input from '$lib/components/ui/input.svelte';
  import TermsCheckFailed from '$lib/components/auth/terms-check-failed.svelte';
  import TermsStep from '$lib/components/auth/terms-step.svelte';
  import { checkTerms, oauthClientName, type TermsStatus } from '$lib/terms';
  import { termsCheckedFirst } from '$lib/terms-release';

  // 'passkey' is the enrolment offer; 'passkeySignIn' and 'social' are native-mode landing steps.
  // 'social' is the frame shown while opening a provider or checking its return.
  // 'newAccount' follows a verified code for an email with no account (TC-1114).
  type Step = 'reviewer' | 'email' | 'otp' | 'newAccount' | 'socialNewAccount' | 'socialAccountExists' | 'passkey' | 'passkeySignIn' | 'social';

  // Native mode: the signed authorize query carries `tinycloud_request`, so the
  // sign-in is running in a system sheet opened by a native app.
  const native = nativeSignIn($page.url.searchParams);
  // Where this sign-in is headed, for the Terms step: an approval link or device sign-in it declines too.
  const termsReturnTo = normalizeAuthReturnTo($page.url.searchParams.get('redirect'), $page.url.origin, undefined, { consoleOrigin: consoleOrigin() || undefined });
  // A window without passkeys (e.g. Electron / missing WebAuthn) shows no passkey prompts.
  const passkeysSupported = passkeysSupportedInRuntime();

  function initialStep(): Step {
    if (!native) return 'email';
    if (native.socialError) return native.socialError.continuation ? 'social' : 'email';
    if (native.method === 'email' && native.hint?.trim().toLowerCase() === 'appreview@tinycloud.xyz') return 'email';
    if (native.method === 'email' && native.hint) return 'otp';
    if (native.method === 'passkey' && passkeysSupported) return 'passkeySignIn';
    if (native.method === 'google' || native.method === 'apple') return 'social';
    return 'email';
  }

  // The provider the 'social' step and the confirmation steps are about.
  let socialProvider = $state<NativeSocialProvider | null>(
    native?.socialError ? native.socialError.provider
      : native?.method === 'google' || native?.method === 'apple' ? native.method : null,
  );
  let socialChecking = $state(Boolean(native?.socialError?.continuation));

  let email = $state(native?.hint ?? '');
  let otp = $state('');
  let reviewCode = $state('');
  let step = $state<Step>(initialStep());
  // The native passkey step ended with no passkey used; it offers an email code instead.
  let passkeyFallback = $state(false);
  // The email step was reached from that fallback, so the passkey offer follows the email-code sign-in.
  let afterNoPasskey = false;
  // User id of the account that signed in by email code, used to remember passkey-offer dismissal on this device.
  let signedInUserId: string | null = null;
  // A passkey sign-in completed; the autofill request must not start again while the page leaves.
  let passkeySignedIn = $state(false);
  // Bumped when a modal passkey attempt ends without signing in, so the autofill request starts again.
  let autofillRestart = $state(0);
  let codeSent = $state(false);
  // A code was requested by an earlier load of this page; delivery is unconfirmed.
  let codeRequested = $state(false);
  let verifying = $state(false);
  let loading = $state(false);
  let error = $state('');
  // Native code step: a wrong code is one plain line (no alert box) and a single shake.
  let wrongCode = $state(false);
  let shaking = $state(false);
  let otpInput = $state<HTMLInputElement | null>(null);
  // Seconds until another code may be requested; the API allows 3 sends per 60 s.
  const RESEND_SECONDS = 30;
  let resendIn = $state(0);
  let resendTimer: ReturnType<typeof setInterval> | undefined;
  let providers = $state<SocialProviderId[]>([]);
  let appReviewEnabled = $state(false);
  let loadingProvider = $state<SocialProviderId | null>(null);
  // In OAuth flows the API answers sign-in/email-otp with its own redirect
  // URL (the consent page, or the client's redirect_uri when consent can be
  // skipped). The URL is captured during the sign-in response and replayed
  // verbatim by handlePostSignIn so the passkey step can run first.
  let oauthRedirectUrl: string | undefined;
  // Proof of the verified code, spent only if the user creates the account.
  let signupToken = $state<string | null>(null);
  let creating = $state(false);
  // A native Google or Apple return that needs a choice (TC-1188 R3/R5).
  let socialConfirmation = $state<SocialContinuation | null>(null);
  const socialName = $derived(socialProvider ? socialProviderName(socialProvider) : null);
  // TC-3232: an account that has not accepted the current Terms sees them right after signing in,
  // before the passkey offer or anything else; `afterTerms` is where sign-in was headed. When the
  // status can't be read, Try again; sign-in never continues past an unread status.
  let terms = $state<{ status: TermsStatus; email: string; appName: string | null } | null>(null);
  let termsCheckFailed = $state(false);
  let afterTerms: (() => void | Promise<void>) | null = null;
  // This sign-in's account is known to have agreed: later steps don't read the status again.
  let termsSettled = false;

  async function askTermsFirst(next: () => void | Promise<void>): Promise<boolean> {
    if (termsSettled || !termsCheckedFirst()) return false;
    const result = await checkTerms();
    if (result.state === 'accepted') {
      termsSettled = true;
      return false;
    }
    afterTerms = next;
    if (result.state !== 'required') {
      termsCheckFailed = true;
      return true;
    }
    const session = await authClient.getSession().catch(() => null);
    const clientId = getOAuthQuery() ? new URLSearchParams(getOAuthQuery()).get('client_id') : null;
    terms = { status: result.status, email: session?.data?.user.email ?? email, appName: clientId ? await oauthClientName(clientId) : null };
    return true;
  }

  async function retryTermsCheck() {
    const next = afterTerms;
    termsCheckFailed = false;
    afterTerms = null;
    if (next && !await askTermsFirst(next)) await next();
  }

  async function termsAccepted() {
    const next = afterTerms;
    // Held while the Terms were pending, it can only be the provider's own Terms step: authorize
    // again from the signed query instead, now that the account has accepted.
    oauthRedirectUrl = undefined;
    terms = null;
    afterTerms = null;
    termsSettled = true;
    await next?.();
  }

  function signInAgain() {
    terms = null;
    termsCheckFailed = false;
    afterTerms = null;
    termsSettled = false;
    signedInUserId = null;
    otp = '';
    error = '';
    step = 'email';
    passkeySignedIn = false;
    oauthRedirectUrl = undefined;
  }

  function getOAuthQuery(): string | undefined {
    return safeOAuthAuthorizeQuery($page.url.searchParams);
  }

  /**
   * Navigate to the OAuth redirect URL returned by the server, unchanged.
   * The URL comes from the signed oauth_query the API verified, so the only
   * client-side guard is against script-execution schemes. Returns false when
   * the URL is missing or unsafe so the caller can fall back.
   */
  function navigateToOAuthRedirect(url: string): boolean {
    try {
      const parsed = new URL(url, $page.url.origin);
      if (parsed.protocol === 'javascript:' || parsed.protocol === 'data:') return false;
    } catch {
      return false;
    }
    window.location.assign(url);
    return true;
  }

  async function handlePostSignIn() {
    if (await askTermsFirst(leaveSignIn)) return;
    leaveSignIn();
  }

  function leaveSignIn() {
    if (oauthRedirectUrl && navigateToOAuthRedirect(oauthRedirectUrl)) return;
    const oauthQuery = getOAuthQuery();
    const redirect = normalizeAuthReturnTo(
      $page.url.searchParams.get('redirect'),
      $page.url.origin,
      undefined,
      { consoleOrigin: consoleOrigin() || undefined },
    );
    if (oauthQuery) {
      window.location.href = API_BASE + '/api/auth/oauth2/authorize?' + oauthQuery;
    } else if (redirect) {
      if (redirect === '/org-registration/consent') {
        window.location.replace(redirect);
      } else if (new URL(redirect, $page.url.origin).origin === $page.url.origin) {
        goto(redirect);
      } else {
        window.location.assign(redirect);
      }
    } else {
      goto('/dashboard');
    }
  }

  onMount(() => {
    const providersLoaded = loadConfiguredSocialProviders(undefined, (enabled) => {
      appReviewEnabled = enabled;
      if (enabled && native?.method === 'email' && native.hint === 'appreview@tinycloud.xyz') step = 'reviewer';
    }).catch((): SocialProviderId[] => []);
    providersLoaded.then((loaded) => { providers = loaded; });
    // A page restored from the back-forward cache (Back from the authorize URL, or from the provider
    // mid-redirect) is a fresh sign-in, possibly by another account: clear the busy state and everything the
    // finished sign-in left (the passkey flag, the Terms state, the held OAuth redirect).
    const onPageShow = (event: PageTransitionEvent) => {
      if (!event.persisted) return;
      loading = false;
      loadingProvider = null;
      signInAgain();
    };
    window.addEventListener('pageshow', onPageShow);
    if (native) startNative(native, providersLoaded);
    return () => window.removeEventListener('pageshow', onPageShow);
  });

  // Automatic first action for the requested login method. It runs once per
  // page load, and the code send is also keyed to the request in sessionStorage
  // so a reload never mails a second code.
  async function startNative(request: NonNullable<typeof native>, providersLoaded: Promise<SocialProviderId[]>) {
    const socialError = request.socialError;
    if (socialError?.continuation && (socialError.code === 'new_account' || socialError.code === 'account_exists')) {
      try {
        // Bound to this sheet's cookie and to the signed authorize query it came back with.
        const loaded = await loadSocialContinuation({
          token: socialError.continuation, outcome: socialError.code, provider: socialError.provider, oauthQuery: request.signedQuery,
        });
        socialProvider = loaded.provider;
        socialConfirmation = loaded;
        step = loaded.outcome === 'new_account' ? 'socialNewAccount' : 'socialAccountExists';
      } catch (cause) {
        error = cause instanceof Error ? cause.message : socialErrorMessage(socialError.provider, 'failed');
        step = 'email';
      } finally {
        socialChecking = false;
      }
      return;
    }
    if (socialError) {
      error = socialErrorMessage(socialError.provider, socialError.code);
      return;
    }

    const existing = await authClient.getSession();
    if (existing.error) {
      error = authErrorMessage(existing.error, 'Could not check your session');
      step = 'email';
      return;
    }
    if (existing.data) {
      // Already signed in (for example straight back from Google or Apple): continue the
      // authorize request instead of signing in again. Once per request, so an
      // authorize that sends us back here cannot loop.
      const key = nativeReentryKey(request.requestId);
      if (!sessionStorage.getItem(key)) {
        sessionStorage.setItem(key, '1');
        handlePostSignIn();
        return;
      }
      step = 'email';
      return;
    }

    if (request.method === 'google' || request.method === 'apple') {
      // Only a provider OpenKey has turned on can finish; otherwise stay on email.
      if ((await providersLoaded).includes(request.method)) {
        await signInWithSocialTopLevel(request.method);
      } else {
        error = `${socialProviderName(request.method)} sign-in isn't available. Choose another way to sign in below.`;
        step = 'email';
      }
    } else if (request.method === 'email' && request.hint && step === 'otp') {
      // Claimed before dispatch, and kept on a failed or unanswered send: a
      // reload while the send is in flight must not mail a second code. Resend
      // is the retry.
      const key = nativeOtpSentKey(request.requestId);
      if (sessionStorage.getItem(key)) {
        codeRequested = true;
        return;
      }
      sessionStorage.setItem(key, '1');
      await sendOTP();
    }
  }

  async function signInReviewer() {
    loading = true;
    error = '';
    try {
      const result = await authClient.$fetch('/sign-in/reviewer', {
        method: 'POST',
        body: { email, code: reviewCode, oauth_query: getOAuthQuery() },
        onSuccess: keepOAuthRedirect,
      });
      reviewCode = '';
      if (result.error) {
        error = "Couldn't sign in with those details. Check the review account and code, then try again.";
        return;
      }
      authClient.$store.notify('$sessionSignal');
      handlePostSignIn();
    } catch {
      reviewCode = '';
      error = "Couldn't sign in with those details. Check the review account and code, then try again.";
    } finally {
      loading = false;
    }
  }

  async function sendOTP(): Promise<boolean> {
    // A page that has signed in with a passkey sends no code: the person is leaving, and a code is for a sign-in.
    if (passkeySignedIn) return false;
    if (appReviewEnabled && email.trim().toLowerCase() === 'appreview@tinycloud.xyz') {
      if (!native && $page.url.searchParams.get('redirect') === '/dashboard/settings/delete-account') {
        await goto('/auth/review/delete');
      } else { step = 'reviewer'; error = ''; }
      return true;
    }
    if (!native && ['openai-review@tinycloud.xyz', 'google-review@tinycloud.xyz'].includes(email.trim().toLowerCase())) {
      // Review sign-in is refused without a signed OAuth authorize query, and no code is ever emailed.
      if (!getOAuthQuery()) {
        error = "Review accounts sign in from the app's own connect window. Start from the app's Connect button, then try again.";
        return false;
      }
      step = 'reviewer';
      error = '';
      return true;
    }
    loading = true;
    error = '';
    try {
      const result = await authClient.emailOtp.sendVerificationOtp({ email, type: 'sign-in' });
      if (result.error) {
        error = sendCodeErrorMessage(result.error, { email, passkey: passkeysSupported, fallback: 'Failed to send code' });
        return false;
      }
      codeSent = true;
      step = 'otp';
      if (native) startResendCountdown();
      return true;
    } catch (e: any) {
      error = e.message || 'Failed to send code';
      return false;
    } finally {
      loading = false;
    }
  }

  function startResendCountdown() {
    clearInterval(resendTimer);
    const deadline = Date.now() + RESEND_SECONDS * 1000;
    resendIn = RESEND_SECONDS;
    resendTimer = setInterval(() => {
      resendIn = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
      if (resendIn === 0) clearInterval(resendTimer);
    }, 250);
  }
  onDestroy(() => clearInterval(resendTimer));

  const resendLabel = (seconds: number) => `Resend in 0:${String(seconds).padStart(2, '0')}`;

  // Keeps the server's OAuth redirect so the key/passkey checks run first.
  function keepOAuthRedirect(context: { data: unknown }) {
    oauthRedirectUrl = holdOAuthRedirect(context.data) ?? oauthRedirectUrl;
  }

  function responseUserId(data: unknown): string | null {
    if (!data || typeof data !== 'object' || !('user' in data)) return null;
    const user = (data as { user?: unknown }).user;
    if (!user || typeof user !== 'object' || !('id' in user)) return null;
    const id = (user as { id?: unknown }).id;
    return typeof id === 'string' && id.trim() ? id.trim() : null;
  }

  async function verifyOTP() {
    // One verification at a time, however it was triggered (sixth digit, Enter, Continue).
    if (native && (verifying || loading || otp.length !== 6)) return;
    loading = true;
    verifying = true;
    error = '';
    wrongCode = false;
    try {
      const result = await authClient.signIn.emailOtp(
        {
          email,
          otp,
          oauth_query: getOAuthQuery(),
        },
        { onSuccess: keepOAuthRedirect },
      );
      if (result.error) {
        const token = newAccountSignupToken(result.error);
        if (token) {
          // The code is verified but no account exists: ask before creating one.
          signupToken = token;
          otp = '';
          step = 'newAccount';
        } else if (native && result.error.code === 'INVALID_OTP') {
          wrongCode = true;
          shaking = true;
          otp = '';
        } else {
          error = authErrorMessage(result.error, 'Invalid code');
        }
        return;
      }
      signedInUserId = responseUserId(result.data);
      await continueAfterEmailSignIn();
    } catch (e: any) {
      error = e.message || 'Invalid code';
    } finally {
      loading = false;
      verifying = false;
      if (native) tick().then(() => otpInput?.focus());
    }
  }

  async function createAccount() {
    if (!signupToken) return;
    loading = true;
    creating = true;
    error = '';
    try {
      const result = await confirmEmailSignUp({ email, signupToken, oauth_query: getOAuthQuery() }, keepOAuthRedirect);
      signupToken = null;
      if (result.error) {
        // Expired or already used: the user starts again with a new code.
        error = authErrorMessage(result.error, 'Could not create your account');
        step = 'email';
        return;
      }
      signedInUserId = responseUserId(result.data);
      await continueAfterEmailSignIn();
    } catch (e: any) {
      error = e.message || 'Could not create your account';
    } finally {
      loading = false;
      creating = false;
    }
  }

  async function createSocialAccount() {
    if (!socialConfirmation || !native) return;
    loading = true;
    creating = true;
    error = '';
    try {
      await confirmSocialContinuation({
        token: socialConfirmation.token, provider: socialConfirmation.provider, oauthQuery: native.signedQuery,
      });
      authClient.$store.notify('$sessionSignal');
      handlePostSignIn();
    } catch (cause) {
      error = cause instanceof Error ? cause.message : 'Could not create your account.';
    } finally {
      loading = false;
      creating = false;
    }
  }

  // Recovery is email sign-in plus a new passkey; it continues the OAuth
  // request or redirect this login page was serving.
  function recoverAccount() {
    const oauthQuery = getOAuthQuery();
    const redirect = $page.url.searchParams.get('redirect');
    const params: Record<string, string> = oauthQuery ? { oauth_query: oauthQuery } : redirect ? { returnTo: redirect } : {};
    window.location.href = `/auth/recover?${new URLSearchParams(params)}`;
  }

  async function continueAfterEmailSignIn() {
    if (await askTermsFirst(continueAfterEmailSignIn)) return;
    // The API normally provisions a key in its user hook; this keeps the user
    // moving if that non-critical hook needs to be retried.
    try {
      const { keys } = await api.listKeys();
      if (keys.length === 0) await api.generateKey();
    } catch (keyError) {
      console.error('[Login] Failed to ensure key exists:', keyError);
    }

    // Encourage passkey setup for accounts that do not have one, but never
    // make it a condition of continuing. Passkey discovery is best-effort:
    // any failure (network, API unavailable) falls through to handlePostSignIn()
    // so that OTP sign-in works independently of passkey availability.
    // Clients without WebAuthn skip the prompt entirely.
    // Native mode skips it unless the sheet reached the email step because the passkey step found
    // no passkey: that path always offers one, whatever other passkeys the account has.
    // Once dismissed for an account on this device, subsequent sign-ins go straight through.
    const baseEnrolment = enrolmentDecision({ passkeysSupported, native: Boolean(native), afterNoPasskey });
    if (baseEnrolment !== 'skip' && !signedInUserId) {
      const session = await authClient.getSession().catch(() => null);
      signedInUserId = session?.data?.user?.id ?? session?.data?.session?.userId ?? null;
    }
    const enrolment = enrolmentDecision({
      passkeysSupported,
      native: Boolean(native),
      afterNoPasskey,
      dismissedOnDevice: isPasskeyEnrolmentDismissed(signedInUserId),
    });
    if (enrolment === 'offer') {
      step = 'passkey';
      return;
    }
    if (enrolment === 'check') {
      try {
        if (accountHasNoPasskeys(await authClient.passkey.listUserPasskeys())) {
          step = 'passkey';
          return;
        }
      } catch (passkeyError) {
        console.error('[Login] Failed to check passkeys, continuing without prompt:', passkeyError);
      }
    }
    handlePostSignIn();
  }

  function skipPasskeyEnrolment() {
    markPasskeyEnrolmentDismissed(signedInUserId);
    void handlePostSignIn();
  }

  // One passkey per interaction: a passkey sign-in opened from a native request names it, so Approve for that
  // request asks for nothing more (TC-3596). The API accepts it only for a resolved request and a verified passkey.
  // A sign-in that returns the user to the web sign pop-up names that pop-up's own flow instead, so its Approve
  // asks for nothing more. The API accepts it only for a verified passkey that counts for step-up.
  function passkeyFlow() {
    if (native) return { fetchOptions: { headers: { 'x-openkey-passkey-flow': native.requestId } } };
    const webFlow = popupSignFlowForLogin($page.url.searchParams.get('redirect'), $page.url.origin);
    return webFlow ? { fetchOptions: { headers: webSignFlowHeaders(webFlow) } } : undefined;
  }

  async function signInWithPasskey() {
    // A passkey sign-in that completed is the sign-in: the page is leaving, and a click in that gap starts no
    // second ceremony. Otherwise the modal ceremony replaces the autofill request, and starts only once that
    // request has settled: the browser keeps one ceremony at a time, so a late autofill ceremony would abort this
    // one. An autofill sign-in the server was already verifying when this click arrived is the sign-in: its
    // onSignedIn runs once and no second ceremony starts.
    if (passkeySignedIn) return;
    loading = true;
    error = '';
    try {
      const outcome = await ceremonyAfterAutofill(() => authClient.signIn.passkey(passkeyFlow()));
      if (outcome.adopted) return;
      const { result } = outcome;
      if (!result.error) {
        passkeySignedIn = true;
        handlePostSignIn();
      } else if (step === 'passkeySignIn' && isNoPasskeyError(result.error)) {
        passkeyFallback = true;
      } else {
        error = authErrorMessage(result.error, 'Passkey sign-in failed');
      }
    } catch (e: any) {
      if (step === 'passkeySignIn' && isNoPasskeyError(e)) passkeyFallback = true;
      else error = e.message || 'Passkey sign-in failed';
    } finally {
      loading = false;
      if (!passkeySignedIn) autofillRestart++;
    }
  }

  function useEmailCode() {
    passkeyFallback = false;
    afterNoPasskey = true;
    error = '';
    step = 'email';
  }

  // Passkey autofill on the email step: the browser lists the device's passkeys in the email field's
  // suggestions. Only the email step runs it, never the review-code step, and it ends when that step
  // goes away, when the modal passkey button takes over, and when the page is destroyed.
  const autofillWanted = $derived(passkeysSupported && step === 'email' && !terms && !passkeySignedIn);
  $effect(() => {
    if (!autofillWanted) return;
    void autofillRestart;
    const autofill = startPasskeyAutofill({
      ...browserPasskeyAutofill,
      signIn: ({ onVerify }) => {
        const flow = passkeyFlow();
        return authClient.signIn.passkey({ autoFill: true, fetchOptions: { ...flow?.fetchOptions, onRequest: onVerify } });
      },
      onSignedIn: () => {
        passkeySignedIn = true;
        handlePostSignIn();
      },
    });
    return () => autofill.stop();
  });

  async function signInWithSocial(provider: SocialProviderId) {
    if (passkeySignedIn) return;
    loading = true;
    loadingProvider = provider;
    error = '';
    try {
      await signInWithSocialPopup(provider);
      handlePostSignIn();
    } catch (e: any) {
      error = e.message || `${provider === 'google' ? 'Google' : 'Apple'} sign-in failed`;
    } finally {
      loading = false;
      loadingProvider = null;
    }
  }

  async function signInWithSocialTopLevel(provider: NativeSocialProvider) {
    if (!native || passkeySignedIn) return;
    socialProvider = provider;
    step = 'social';
    loading = true;
    loadingProvider = provider;
    error = '';
    try {
      await signInWithSocialRedirect(provider, nativeSocialReturnUrls(window.location.origin, native.signedQuery, provider));
    } catch {
      error = socialErrorMessage(provider, 'failed');
      step = 'email';
      loading = false;
      loadingProvider = null;
    }
  }

  // TC-1198: the email sign-in that led here is a five-minute, single-use
  // proof; past it, the API asks for a fresh step-up before enrolment.
  let passkeyStepUpOffered = $state<PasskeyStepUpMethod[] | null>(null);

  async function registerPasskey() {
    loading = true;
    error = '';
    await supersedePasskeyAutofill();
    try {
      const result = await authClient.passkey.addPasskey();
      const methods = passkeyStepUpMethods(result?.error);
      if (methods) {
        passkeyStepUpOffered = methods;
      } else if (result?.error) {
        error = authErrorMessage(result.error, 'Failed to create passkey');
      } else {
        handlePostSignIn();
      }
    } catch (e: any) {
      error = e.message || 'Failed to create passkey';
    } finally {
      loading = false;
    }
  }

  function useDifferentEmail() {
    step = 'email';
    otp = '';
    error = '';
    signupToken = null;
    signedInUserId = null;
    if (native) email = '';
  }

  function setOtp(value: string) {
    otp = value.replace(/\D/g, '').slice(0, 6);
    if (native) wrongCode = false;
    if (native && otp.length === 6 && !loading) verifyOTP();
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

<svelte:head>
  <meta name="referrer" content="no-referrer" />
</svelte:head>

{#if terms}
  <TermsStep
    status={terms.status}
    surface={native ? 'native' : 'web'}
    email={terms.email}
    clientId={native?.clientId ?? null}
    appName={terms.appName}
    returnTo={termsReturnTo}
    onaccepted={termsAccepted}
    onsignin={signInAgain}
  />
{:else if termsCheckFailed}
  <TermsCheckFailed onretry={retryTermsCheck} />
{:else if native}
  <NativeShell clientId={native.clientId} heading={(name) => `Sign in to ${name}`}>
    {#if error}
      <div class="nb-error" role="alert">{error}</div>
    {/if}

    {#if step === 'socialNewAccount' && socialConfirmation}
      {@const notice = relayNotice(socialConfirmation)}
      <p class="nb-lede">No OpenKey account for <strong class="break-words">{socialConfirmation.email}</strong>.</p>
      {#if notice}
        <p class="nb-lede" data-testid="new-account-notice">{notice}</p>
      {:else}
        <p class="nb-lede">Create a new account, or use your existing sign-in method?</p>
      {/if}
      <div class="nb-stack">
        <button type="button" class="nb-button nb-primary" onclick={createSocialAccount} disabled={loading}>
          {creating ? 'Creating account…' : 'Create a new account'}
        </button>
        {#if passkeysSupported}
          <button type="button" class="nb-button" onclick={signInWithPasskey} disabled={loading}>Sign in with a passkey</button>
          <button type="button" class="nb-button" onclick={recoverAccount} disabled={loading}>Recover your account</button>
        {/if}
        <button type="button" class="nb-link" onclick={() => { step = 'email'; email = ''; }} disabled={loading}>Use email instead</button>
      </div>
    {:else if step === 'socialAccountExists' && socialConfirmation}
      <p class="nb-lede" data-testid="social-account-exists">{accountExistsMessage(socialConfirmation.provider, socialConfirmation.email)}</p>
      <div class="nb-stack">
        <button type="button" class="nb-button nb-primary" onclick={() => { email = socialConfirmation!.email; step = 'email'; }}>
          Sign in to your account
        </button>
        {#if passkeysSupported}
          <button type="button" class="nb-button" onclick={signInWithPasskey}>Sign in with a passkey</button>
        {/if}
      </div>
    {:else if step === 'reviewer'}
      <p class="nb-lede">Enter the review code for <strong>{email}</strong>.</p>
      {#if error}<p class="nb-error" role="alert">{error}</p>{/if}
      <form onsubmit={(event) => { event.preventDefault(); signInReviewer(); }} class="nb-stack">
        <label for="native-review-code">Review code</label>
        <input id="native-review-code" class="nb-input" type="password" bind:value={reviewCode}
          autocomplete="current-password" maxlength={128} required disabled={loading} />
        <button type="submit" class="nb-button nb-primary" disabled={loading}>Sign in</button>
        <button type="button" class="nb-link" onclick={() => { reviewCode = ''; error = ''; email = ''; step = 'email'; }} disabled={loading}>Use a different email</button>
      </form>
    {:else if step === 'otp'}
      <p class="nb-lede">
        {#if codeSent}
          We sent a 6-digit code to <strong>{email}</strong>.
        {:else if loading}
          Sending a 6-digit code to <strong>{email}</strong>…
        {:else if codeRequested}
          A 6-digit code was requested for <strong>{email}</strong>. Enter it below, or resend if it has not arrived.
        {:else}
          We couldn't send a code to <strong>{email}</strong>.
        {/if}
      </p>
      <form onsubmit={(event) => { event.preventDefault(); verifyOTP(); }} class="nb-stack">
        <div class="otp">
          <label for="otp" class="sr-only">Verification code</label>
          <input
            id="otp"
            class="otp-input"
            type="text"
            value={otp}
            oninput={(event) => { setOtp(event.currentTarget.value); event.currentTarget.value = otp; }}
            maxlength={6}
            inputmode="numeric"
            autocomplete="one-time-code"
            required
            disabled={verifying}
            bind:this={otpInput}
            autofocus
          />
          <div class="otp-boxes" class:shake={shaking} onanimationend={() => { shaking = false; }} aria-hidden="true">
            {#each [0, 1, 2, 3, 4, 5] as index}
              <span class="otp-box" class:otp-box-gap={index === 3} class:otp-box-active={index === Math.min(otp.length, 5)}>{otp[index] ?? ''}</span>
            {/each}
          </div>
        </div>
        {#if wrongCode}
          <p class="wrong-code" role="alert">That code didn't match. Check the latest email.</p>
        {/if}
        <button type="submit" class="nb-button nb-primary" disabled={loading || otp.length < 6}>
          {verifying ? 'Verifying…' : 'Continue'}
        </button>
      </form>
      <div class="nb-row">
        <button type="button" class="nb-link nb-quiet" onclick={sendOTP} disabled={loading || resendIn > 0}>
          {resendIn > 0 ? resendLabel(resendIn) : 'Resend code'}
        </button>
        <span aria-hidden="true">·</span>
        <button type="button" class="nb-link nb-quiet" onclick={useDifferentEmail} disabled={loading}>Use a different email</button>
      </div>
    {:else if step === 'newAccount'}
      <p class="nb-lede">No OpenKey account for <strong>{email}</strong>.</p>
      <p class="nb-lede">
        Create a new account{passkeysSupported ? ', or sign in with your passkey or recover your account' : ''}?
      </p>
      <div class="nb-stack">
        <button type="button" class="nb-button nb-primary" onclick={createAccount} disabled={loading}>
          {creating ? 'Creating account…' : 'Create a new account'}
        </button>
        {#if passkeysSupported}
          <button type="button" class="nb-button" onclick={signInWithPasskey} disabled={loading}>
            Sign in with a passkey
          </button>
          <button type="button" class="nb-button" onclick={recoverAccount} disabled={loading}>
            Recover your account
          </button>
        {/if}
      </div>
      <div class="nb-center">
        <button type="button" class="nb-link" onclick={useDifferentEmail} disabled={loading}>Use a different email</button>
      </div>
    {:else if step === 'passkeySignIn'}
      {#if passkeyFallback}
        <p class="nb-lede" role="status" data-testid="passkey-fallback">{PASSKEY_FALLBACK_COPY.message}</p>
      {:else}
        <p class="nb-lede">Use the passkey saved on this device to sign in.</p>
      {/if}
      <div class="nb-stack">
        {#if passkeyFallback}
          <button type="button" class="nb-button nb-primary" onclick={useEmailCode} disabled={loading}>{PASSKEY_FALLBACK_COPY.emailButton}</button>
        {/if}
        <button type="button" class="nb-button" class:nb-primary={!passkeyFallback} onclick={signInWithPasskey} disabled={loading}>
          {loading ? 'Waiting for passkey…' : 'Continue with passkey'}
        </button>
      </div>
      {#if !passkeyFallback}
        <div class="nb-center">
          <button type="button" class="nb-link" onclick={() => { step = 'email'; error = ''; }} disabled={loading}>Use email instead</button>
        </div>
      {/if}
    {:else if step === 'passkey'}
      <p class="nb-lede">Create a passkey for faster, phishing-resistant sign-in. You can skip this and keep using email codes.</p>
      <div class="nb-stack">
        <button type="button" class="nb-button nb-primary" onclick={registerPasskey} disabled={loading}>
          {loading ? 'Creating passkey…' : 'Create a passkey'}
        </button>
      </div>
      <div class="nb-center">
        <button type="button" class="nb-link" onclick={skipPasskeyEnrolment} disabled={loading}>Skip for now</button>
      </div>
    {:else if step === 'social'}
      <p class="nb-lede" role="status">
        {#if socialChecking}
          {socialName ? `Checking your ${socialName} sign-in…` : 'Checking your sign-in…'}
        {:else}
          {socialName ? `Opening ${socialName}…` : 'Opening sign-in…'}
        {/if}
      </p>
    {:else}
      <p class="nb-lede">Enter your email and we'll send you a sign-in code.</p>
      <form onsubmit={(event) => { event.preventDefault(); sendOTP(); }} class="nb-stack">
        <label for="email" class="sr-only">Email address</label>
        <input
          id="email"
          class="nb-input"
          type="email"
          bind:value={email}
          placeholder="you@example.com"
          autocomplete={passkeysSupported ? 'username webauthn' : 'email'}
          autocapitalize="none"
          spellcheck={false}
          required
          disabled={loading}
        />
        <button type="submit" class="nb-button nb-primary" disabled={loading}>
          {loading && !loadingProvider ? 'Sending code…' : 'Continue'}
        </button>
      </form>

      {#if providers.length > 0 || passkeysSupported}
        <div class="nb-or" aria-hidden="true">or</div>
        <div class="nb-stack">
          {#each providers as provider}
            <button
              type="button"
              class="nb-button"
              onclick={() => signInWithSocialTopLevel(provider)}
              disabled={loading}
              aria-label={`Continue with ${socialProviderName(provider)}`}
            >
              {#if provider === 'google'}
              <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true">
                <path fill="#4285F4" d="M17.64 9.205c0-.638-.057-1.252-.164-1.841H9v3.482h4.844a4.14 4.14 0 0 1-1.797 2.716v2.258h2.909c1.703-1.568 2.684-3.879 2.684-6.615Z"/>
                <path fill="#34A853" d="M9 18c2.43 0 4.468-.806 5.956-2.18l-2.909-2.258c-.806.54-1.835.859-3.047.859-2.344 0-4.328-1.585-5.037-3.714H.956v2.333A9 9 0 0 0 9 18Z"/>
                <path fill="#FBBC05" d="M3.963 10.707A5.41 5.41 0 0 1 3.682 9c0-.592.102-1.167.281-1.707V4.96H.956A9 9 0 0 0 0 9c0 1.452.347 2.827.956 4.04l3.007-2.333Z"/>
                <path fill="#EA4335" d="M9 3.579c1.321 0 2.507.454 3.441 1.346l2.581-2.581C13.464.892 11.426 0 9 0A9 9 0 0 0 .956 4.96l3.007 2.333C4.672 5.164 6.656 3.579 9 3.579Z"/>
              </svg>
              {:else}
              <svg width="15" height="18" viewBox="0 0 15 18" fill="currentColor" aria-hidden="true">
                <path d="M12.55 9.55c.02-2.02 1.65-2.99 1.73-3.04a3.7 3.7 0 0 0-2.91-1.57c-1.23-.13-2.43.74-3.05.74-.64 0-1.6-.73-2.64-.71a3.86 3.86 0 0 0-3.25 1.98c-1.42 2.46-.36 6.07 1 8.06.68.97 1.47 2.06 2.51 2.02 1.02-.04 1.4-.65 2.63-.65 1.22 0 1.58.65 2.64.63 1.09-.02 1.78-.98 2.43-1.96a8.05 8.05 0 0 0 1.11-2.26 3.49 3.49 0 0 1-2.2-3.24ZM10.57 3.63A3.55 3.55 0 0 0 11.38 1a3.63 3.63 0 0 0-2.35 1.25 3.4 3.4 0 0 0-.83 2.53 3 3 0 0 0 2.37-1.15Z"/>
              </svg>
              {/if}
              {loadingProvider === provider ? `Connecting to ${socialProviderName(provider)}…` : `Continue with ${socialProviderName(provider)}`}
            </button>
          {/each}
          {#if passkeysSupported}
            <button type="button" class="nb-button" onclick={signInWithPasskey} disabled={loading}>
              {loading && !loadingProvider ? 'Waiting for passkey…' : 'Use a passkey'}
            </button>
          {/if}
        </div>
      {/if}
    {/if}
  </NativeShell>
{:else}
<div class="flex min-h-screen items-center justify-center bg-surface-50 px-4 py-12">
  <div class="w-full max-w-md">
    <div class="mb-8 flex justify-center">
      <div class="inline-flex h-12 w-12 items-center justify-center rounded-2xl bg-surface-900">
        <svg class="h-6 w-6 text-white" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" />
        </svg>
      </div>
    </div>

    <Card class="w-full p-8 sm:p-10">
      {#if step === 'email'}
        <h1 class="mb-2 text-center text-2xl font-bold text-surface-900">Welcome to OpenKey</h1>
        <p class="mb-7 text-center text-sm text-surface-500">Sign in with your email. We'll ask before creating a new account.</p>

        {#if error}
          <div class="mb-6 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700" role="alert">
            {error}
          </div>
        {/if}

        <form onsubmit={(event) => { event.preventDefault(); sendOTP(); }} class="flex flex-col gap-4">
          <div>
            <label for="email" class="mb-2 block text-sm font-medium text-surface-700">Email address</label>
            <Input
              id="email"
              type="email"
              bind:value={email}
              placeholder="you@example.com"
              autocomplete={passkeysSupported ? 'username webauthn' : 'email'}
              autocapitalize="none"
              spellcheck={false}
              required
              disabled={loading}
              autofocus
            />
          </div>
          <Button type="submit" disabled={loading} class="w-full">
            {loading ? 'Sending code…' : 'Continue with email'}
          </Button>
        </form>

        {#if providers.length > 0}
          <div class="mt-4">
            <SocialButtons
              {providers}
              {loadingProvider}
              disabled={loading}
              onsignin={signInWithSocial}
            />
          </div>
        {/if}

        {#if passkeysSupported}
        <div class="my-6 flex items-center gap-4 text-surface-400" aria-hidden="true">
          <div class="h-px flex-1 bg-surface-200"></div>
          <span class="text-sm">or</span>
          <div class="h-px flex-1 bg-surface-200"></div>
        </div>

        <Button variant="secondary" onclick={signInWithPasskey} disabled={loading} class="w-full">
          <svg class="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M2 18v3c0 .6.4 1 1 1h4v-3h3v-3h2l1.4-1.4a6.5 6.5 0 1 0-4-4Z" />
            <circle cx="16.5" cy="7.5" r=".5" fill="currentColor" />
          </svg>
          {loading ? 'Waiting for passkey…' : 'Use a passkey instead'}
        </Button>
        {/if}
        {#if !native && getOAuthQuery()}
        <button type="button" class="mt-5 w-full text-center text-sm text-surface-500 hover:text-surface-900"
          onclick={() => { step = 'reviewer'; error = ''; }} disabled={loading}>Use a review code</button>
        {/if}
      {:else if step === 'reviewer'}
        <h1 class="mb-7 text-center text-2xl font-bold text-surface-900">App review sign-in</h1>
        {#if error}
          <p class="mb-6 text-sm text-red-700" role="alert">{error}</p>
        {/if}
        <form onsubmit={(event) => { event.preventDefault(); signInReviewer(); }} class="flex flex-col gap-4">
          <div>
            <label for="review-email" class="mb-2 block text-sm font-medium text-surface-700">Review account</label>
            <Input id="review-email" type="email" bind:value={email} autocomplete="username"
              autocapitalize="none" spellcheck={false} required disabled={loading} />
          </div>
          <div>
            <label for="review-code" class="mb-2 block text-sm font-medium text-surface-700">Review code</label>
            <Input id="review-code" type="password" bind:value={reviewCode} autocomplete="current-password"
              maxlength={128} required disabled={loading} />
          </div>
          <Button type="submit" disabled={loading} class="w-full">Sign in</Button>
        </form>
        <button type="button" class="mt-4 w-full text-center text-sm text-surface-500 hover:text-surface-900"
          onclick={() => { reviewCode = ''; error = ''; step = 'email'; }} disabled={loading}>Back</button>
      {:else if step === 'otp'}
        <h1 class="mb-2 text-center text-2xl font-bold text-surface-900">Check your email</h1>
        <p class="mb-7 text-center text-sm text-surface-500">
          Enter the 6-digit code sent to <span class="font-medium text-surface-900">{email}</span>
        </p>

        {#if error}
          <div class="mb-6 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700" role="alert">
            {error}
          </div>
        {/if}

        <form onsubmit={(event) => { event.preventDefault(); verifyOTP(); }} class="flex flex-col gap-4">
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
              autofocus
              class="text-center font-mono text-2xl tracking-widest"
            />
          </div>
          <Button type="submit" disabled={loading} class="w-full">
            {loading ? 'Verifying…' : 'Verify and continue'}
          </Button>
        </form>
        <button
          type="button"
          onclick={useDifferentEmail}
          disabled={loading}
          class="mt-4 w-full text-center text-sm font-medium text-surface-600 transition-colors hover:text-surface-900 disabled:opacity-50"
        >
          Use a different email
        </button>
      {:else if step === 'newAccount'}
        {#if error}
          <div class="mb-6 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700" role="alert">
            {error}
          </div>
        {/if}
        <NewAccountConfirmation
          {email}
          busy={loading}
          {creating}
          oncreate={createAccount}
          ondifferentemail={useDifferentEmail}
          onpasskey={passkeysSupported ? signInWithPasskey : undefined}
          onrecover={passkeysSupported ? recoverAccount : undefined}
        />
      {:else}
        <div class="mb-5 flex justify-center">
          <div class="inline-flex h-12 w-12 items-center justify-center rounded-full bg-primary-50 text-primary-700 ring-1 ring-primary-200">
            <svg class="h-6 w-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M2 18v3c0 .6.4 1 1 1h4v-3h3v-3h2l1.4-1.4a6.5 6.5 0 1 0-4-4Z" />
              <circle cx="16.5" cy="7.5" r=".5" fill="currentColor" />
            </svg>
          </div>
        </div>
        <h1 class="mb-2 text-center text-2xl font-bold text-surface-900">Secure your account</h1>
        <p class="mb-7 text-center text-sm text-surface-500">
          Create a passkey for faster, phishing-resistant sign-in. You can skip this and keep using email codes.
        </p>

        {#if error}
          <div class="mb-6 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700" role="alert">
            {error}
          </div>
        {/if}

        <div class="flex flex-col gap-3">
          <Button onclick={registerPasskey} disabled={loading} class="w-full">
            {loading ? 'Creating passkey…' : 'Create a passkey'}
          </Button>
          <Button variant="ghost" onclick={skipPasskeyEnrolment} disabled={loading} class="w-full">
            Skip for now
          </Button>
        </div>
      {/if}
    </Card>

    <div class="mt-6 flex items-center justify-center gap-2 text-xs text-surface-500">
      <svg class="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      </svg>
      Protected by TEE hardware security
    </div>
  </div>
</div>
{/if}

<style>
  .otp {
    position: relative;
  }

  .otp-input {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    opacity: 0;
    font-size: 16px;
  }

  .otp-boxes {
    display: flex;
    justify-content: center;
    gap: 8px;
    pointer-events: none;
  }

  .otp-box {
    display: flex;
    flex: none;
    align-items: center;
    justify-content: center;
    width: 44px;
    height: 52px;
    border-radius: 12px;
    border: 1px solid var(--nb-border);
    background: var(--nb-field);
    font-size: 24px;
    font-weight: 600;
  }

  .otp-box-gap {
    margin-left: 8px;
  }

  .otp-input:focus ~ .otp-boxes .otp-box-active {
    border-color: var(--nb-ring);
    box-shadow: 0 0 0 1px var(--nb-ring);
  }

  .wrong-code {
    margin: 0;
    text-align: center;
    font-size: 15px;
    line-height: 1.4;
    color: var(--nb-fg);
  }

  .shake {
    animation: otp-shake 0.35s ease-in-out 1;
  }

  @keyframes otp-shake {
    20% { transform: translateX(-8px); }
    40% { transform: translateX(7px); }
    60% { transform: translateX(-5px); }
    80% { transform: translateX(3px); }
  }

  @media (prefers-reduced-motion: reduce) {
    .shake { animation: none; }
  }
</style>
