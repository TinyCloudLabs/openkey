<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { afterNavigate } from '$app/navigation';
  import { page } from '$app/stores';
  import { authClient, authErrorMessage } from '$lib/auth-client';
  import { api, type EthereumKey } from '$lib/api';
  import Button from '$lib/components/ui/button.svelte';
  import CloseTabButton from '$lib/components/ui/close-tab-button.svelte';
  import CodeBox from '$lib/components/approval/code-box.svelte';
  import CodeTiles from '$lib/components/approval/code-tiles.svelte';
  import DonePage, { type ReceiptRow } from '$lib/components/approval/done-page.svelte';
  import { focusHeading } from '$lib/components/approval/focus-heading';
  import Icon from '$lib/components/approval/icon.svelte';
  import Loader from '$lib/components/approval/loader.svelte';
  import SignInCard from '$lib/components/approval/sign-in-card.svelte';
  import Slip from '$lib/components/approval/slip.svelte';
  import StopPage from '$lib/components/approval/stop-page.svelte';
  import { APPROVAL_EXPIRY, CODE, DEVICE, DONE, ONE_SECRET, OWN_PAGE_APPROVAL, STOPS, STOP_PARTS, UNVERIFIED_REQUESTER, approvalStop, codeDestinationWord, fill, safeCode, stopForReply, supportLine, type StopView } from '@openkey/sdk/approval-copy';
  import { formatLocalAccessEnd } from '$lib/access-end';
  import { classifyDelegateError } from '$lib/delegate-error-classification';
  import {
    delegateFailureText,
    delegateResponseFailureText,
    delegateServerMessage,
    deviceRelayFailureText,
    DeviceRelayDeliveryError,
    OwnerMessageError,
    biometricRefusalText,
    biometricReleaseHref,
    isBiometricRefusalCode,
  } from '$lib/delegate-failure-text';
  import { apiBusyOrEndedMessage } from '$lib/api-busy-or-ended';
  import { PasskeyPromptError, approvalNeedsPasskeyPrompt, approvalPasskeyOfferStale, isPasskeyApprovalRefusal, passkeyPromptCopy, resolveApprovalPasskey, tapStillCounts, type ApprovalPasskeyNeed } from '$lib/approval-passkey';
  import ApprovalSkipStatus from '$lib/components/approval/ApprovalSkipStatus.svelte';
  import KeyPicker from '$lib/components/keys/KeyPicker.svelte';
  import SiweMessage from '$lib/components/ui/siwe-message.svelte';
  import CliSigningAdapter from '$lib/components/signing/cli-signing-adapter.svelte';
  import BiometricPermissionView from '$lib/components/biometrics/BiometricPermissionView.svelte';
  import { biometricDelegateDurations, biometricExpiryNeedsPrepare } from '$lib/biometrics-consent';
  import PreparedHandoff from './PreparedHandoff.svelte';
  import OwnerRevocationHandoff from './OwnerRevocationHandoff.svelte';
  import RegistryPublishApproval, { type RegistryPublishApprovalState } from './RegistryPublishApproval.svelte';
  import SpaceHostApproval, { type SpaceHostApprovalState } from './SpaceHostApproval.svelte';
  import DeviceRequestNotice from '$lib/components/device/device-request-notice.svelte';
  import { publicDelegationForCode } from '$lib/delegation-code-body';
  import {
    approvedDevicePermissions,
    cleanConsentText,
    delegationPasteCode,
    readDelegatePermissionsParam,
    DeviceLinkError,
    deviceRequestDefaultSeconds,
    deviceRequestReason,
    deviceRequestTtlSeconds,
    formatDeviceUserCode,
    loadVerifiedDeviceRequest,
    type DeviceRequestRecord,
  } from '$lib/device-authorization';
  import DelegateLinkNotice from '$lib/components/delegate/delegate-link-notice.svelte';
  import {
    CLI_REQUESTER,
    KNOWN_NODE_ORIGINS,
    REGISTERED_CALLBACK_ENDPOINTS,
    checkDelegateCallback,
    verifiedApprovalRequester,
    delegateRequester,
    checkDelegateHost,
    isCanonicalHttpsEndpoint,
    isCanonicalHttpsOrigin,
    isLoopbackHostname,
    TINYCLOUD_ONE_VERIFIED_REQUESTERS,
    VERIFIED_REQUESTERS,
    withConfiguredEntries,
  } from '$lib/delegate-link-policy';
  import { signedScopeOfMessage, type RequesterScopeRequest } from '$lib/requester-scope-policy';
  import { withLiveRequester } from '$lib/live-requester-model';
  import { requesterRefusalLine } from '$lib/requester-refusal-line';
  import { preparedMatchesSelection, reviewSelectionToActionKeys, selectedServerActionIds } from '$lib/delegate-review-selection';
  import { expectedSigner } from '$lib/delegate-expected-signer';
  import { delegateActivationPlan } from '$lib/delegate-activation-hosts';
  import { activeKeys, autoSelectKey } from '$lib/delegate-key-selection';
  import DelegateSigningHint from '$lib/components/signing/delegate-signing-hint.svelte';
  import { shouldShowLoopbackHint } from '$lib/delegate-signing-hint';
  import { startCodeCountdown, remainingFromServerClock, CODE_AND_APPROVAL_EXPIRED_TEXT,
    CODE_EXPIRED_APPROVAL_SAVED_TEXT, type CodeCountdownSnapshot } from '$lib/delegate-code-countdown';
  import { MAX_LEASE_MS, MIN_EXPIRY_MS, SENSITIVE_RENEWAL_DEFAULT_WINDOW_MS, SENSITIVE_RENEWAL_WINDOW_MS, accessLastsLine, approvalRequestStartSeconds, defaultLeaseMs, formatDuration, leaseCapMs, remainingAccessMs, requestedExpiryMs, sensitiveRenewalWindowMs } from '$lib/approval-expiry';
  import { selectedGrantsOf } from '$lib/widget-selection';
  import {
    parseSpaceSetup,
    spaceReadinessResult,
    spaceSetupNoticeText,
    type SpaceSetupNotice,
  } from '$lib/delegate-space-setup';
  import { ownFolderOnlyLine } from '$lib/delegate-own-folder';
  import {
    approvalLifetimeCapSeconds,
    biometricEntryOfGrant,
    classifyBiometricCapabilities,
    parseCapabilityReview,
    parseSiweFields,
    defaultSelection,
    oneNamedSecret,
    siweExpirationTime,
    type CapabilityReviewModel,
  } from '@openkey/capability-review';
  import { renewalNeedsSensitiveConfirm, renewalStartsTicked, initialApprovalRenewalStartsTicked } from '$lib/renewal-default';
  import { ServerReplyError } from '$lib/server-reply';
  import { compareWallets, shortWallet, stopKeyName } from '$lib/approval-stop';
  import { isTermsRequired, SIGN_IN_AGAIN_TO_AGREE } from '$lib/terms';
  import { clearApprovalPreload, consumeApprovalPreload } from '$lib/approval-preload';
  import { termsGate, termsRefused } from '$lib/terms-gate';
  import { parseAccountBootstrapPayload, type AccountBootstrapSession } from '$lib/account-bootstrap';
  import {
    hasUnexpectedApprovalQuery,
    parseDelegateEmbedChannel,
    postDelegateEmbedMessage,
    type DelegateEmbedMessage,
  } from '$lib/delegate-embed';
  import { presetLinkHasPreparedFragment, presetLinkStop, presetRequestFields, presetRequestedPermissions, readPresetLink } from '$lib/delegate-preset';
  import {
    clearSessionToken,
    getSessionToken,
    isEmbedContext,
    readSignedSessionToken,
    revokeEmbeddedSession,
    setSessionToken,
    withSessionCredential,
  } from '$lib/embed-passkey';
  import { passkeysSupportedInRuntime } from '$lib/passkey-support';
  import EmbeddedSignIn from '$lib/components/auth/embedded-sign-in.svelte';
  import TermsGate from '$lib/components/auth/terms-gate.svelte';

  interface Props {
    /** Pre-verified device request passed directly by `/device` when the owner is already signed in. */
    deviceRecord?: DeviceRequestRecord | null;
    /** Called when the owner chooses "No, it’s different" on a merged device review. */
    onDeviceCodeMismatch?: () => void;
  }

  let { deviceRecord = null, onDeviceCodeMismatch }: Props = $props();

  interface EIP6963ProviderInfo {
    uuid: string;
    name: string;
    icon: string;
    rdns: string;
  }

  interface EIP6963ProviderDetail {
    info: EIP6963ProviderInfo;
    provider: any;
  }

  interface DelegatePermissionAction {
    key: string;
    action: string;
    ability: string;
    required: boolean;
  }

  interface DelegatePermission {
    key: string;
    label: string;
    resourcePath: string;
    actions: DelegatePermissionAction[];
  }

  class DelegateResponseError extends Error {
    readonly code: unknown;
    readonly status: number;
    readonly serverMessage: string | undefined;
    readonly requestedSpaceOwner: string | undefined;
    constructor(message: string, code: unknown, status: number, serverMessage?: string, requestedSpaceOwner?: string) {
      super(message);
      this.code = code;
      this.status = status;
      this.serverMessage = serverMessage;
      this.requestedSpaceOwner = requestedSpaceOwner;
    }
  }
  function delegateErrorClassification(cause: unknown, refreshAttempted = false) {
    return cause instanceof DelegateResponseError
      ? classifyDelegateError(cause.status, cause.code, refreshAttempted)
      : 'error';
  }

  async function readDelegateSuccess(response: Response, valid: (data: any) => boolean) {
    const body = await response.json().catch(() => null);
    if (!body || !valid(body)) throw new ServerReplyError(response.status);
    return body;
  }

  function stopApproval(view: StopView, retry?: () => void | Promise<void>, wantedWallet?: string) {
    if (view.placement === 'sign-in') {
      sessionEnded = true;
      if (embedded) {
        clearSessionToken();
        embedSession = null;
        embedBootstrapKeys = null;
        termsGate.follow(null);
      }
    } else if (view.placement === 'inline') {
      return [view.title, view.body].filter(Boolean).join('. ');
    } else {
      failure = { view, retry, wantedWallet };
    }
    return '';
  }

  function isDeviceRenewalSetupFailure(code: unknown) {
    return Boolean(deviceTransactionId) && (code === 'renewal_failed' || code === 'renewal_disabled');
  }

  function delegateErrorMessage(cause: unknown, retry?: () => void | Promise<void>, editingReview = false) {
    if (cause instanceof DeviceRelayDeliveryError) {
      if (cause.status === 409 || cause.status === 410 || cause.status === 401) {
        return stopApproval(stopForReply({ status: cause.status, code: cause.code }));
      }
      return deviceRelayFailureText(cause.status, cause.code);
    }
    // TC-3442: a dismissed passkey prompt and the API's passkey refusals each carry the words to show.
    if (cause instanceof PasskeyPromptError) {
      passkeyInAppBrowser = cause.kind === 'in-app-browser';
      return cause.message;
    }
    if (cause instanceof DelegateResponseError && isPasskeyApprovalRefusal(cause)) return cause.message;
    // TC-4607: a biometric guard refusal (403 `biometric_*`) is the request's answer, not a crash: it is shown
    // inline (on the biometric screen when there is one), and a missing release links to the release page.
    if (cause instanceof DelegateResponseError && isBiometricRefusalCode(cause.code)) {
      const message = biometricRefusalText(cause.code, cause.serverMessage);
      biometricRefusal = { code: cause.code, message };
      return message;
    }
    if (cause instanceof DelegateResponseError) {
      if (isDeviceRenewalSetupFailure(cause.code) && cause.serverMessage) return cause.serverMessage;
      const refusedOwner = cause.requestedSpaceOwner ? shortWallet(cause.requestedSpaceOwner) : '';
      const options = {
        status: cause.status, code: cause.code, values: { ...stopValues, wanted: refusedOwner || wanted }, requester: expiredRequesterName,
        permissionsEditable: reviewEditing,
        expiryChangeable: expiryChangeControlVisible,
        renewalChangeable: renewalMaxLeaseMs !== null,
        detail: cause.serverMessage,
      };
      const wrongOwner = selectedKey && cause.code === 'invalid_permissions' &&
        (refusedOwner || (expectedAddress && !selectedMatchesExpected) || cause.serverMessage === 'Requested spaces must belong to the signing account');
      if (wrongOwner) return stopApproval(approvalStop('S18', options), undefined, refusedOwner || wanted);
      const view = stopForReply(options);
      if (editingReview && view.id === 'S26') return delegateResponseFailureText(cause.status, cause.code);
      return stopApproval(view, retry);
    }
    if (cause instanceof ServerReplyError) return stopApproval(approvalStop('S27', { status: cause.status }), retry);
    if (retry && !editingReview && !(cause instanceof OwnerMessageError)) return stopApproval(approvalStop('S26'), retry);
    return delegateFailureText(cause);
  }

  async function readDelegateFailure(response: Response) {
    const body = await response.json().catch(() => null);
    if (isTermsRequired(response.status, body)) termsRefused();
    const owner = body?.requestedSpaceOwner;
    const passkeyMessage = isPasskeyApprovalRefusal(body) && typeof body?.error === 'string' ? body.error : undefined;
    return new DelegateResponseError(
      passkeyMessage ?? apiBusyOrEndedMessage(response.status) ?? `HTTP ${response.status}`,
      body?.code, response.status,
      isDeviceRenewalSetupFailure(body?.code) && typeof body?.error === 'string' ? body.error : delegateServerMessage(body),
      typeof owner === 'string' && /^0x[0-9a-fA-F]{40}$/.test(owner) ? owner : undefined,
    );
  }

  const session = authClient.useSession();
  const inIframe = typeof window !== 'undefined' && isEmbedContext();
  const embedChannel = typeof window !== 'undefined'
    && !($page.route.id === '/a/[id]' && hasUnexpectedApprovalQuery(window.location.search, true))
    ? parseDelegateEmbedChannel($page.url.searchParams, {
        inFrame: inIframe,
        pageHostname: window.location.hostname,
        extraOrigins: import.meta.env.VITE_DELEGATE_EMBED_ORIGINS,
        ancestorOrigins: window.location.ancestorOrigins,
      })
    : null;
  const embedded = embedChannel !== null;
  const sessionFetchInit = (init: RequestInit = {}): RequestInit =>
    inIframe ? withSessionCredential(init) : { ...init, credentials: 'include' };

  let embedSession = $state<AccountBootstrapSession | null>(null);
  let embedSessionPending = $state(embedded);
  let embedBootstrapKeys = $state<{ token: string; keys: EthereumKey[] } | null>(null);
  let embedResultSent = false;
  let initiallyApproved = $state(false);
  let embedRootEl: HTMLDivElement | null = $state(null);

  function emitEmbedResult(payload: Extract<DelegateEmbedMessage, { type: 'openkey:approval:result' }> extends infer R ? Omit<R, 'type'> : never) {
    if (!embedChannel || embedResultSent) return;
    embedResultSent = true;
    postDelegateEmbedMessage(window.parent, embedChannel, { type: 'openkey:approval:result', ...payload });
  }

  function postEmbedClose() {
    if (!embedChannel) return;
    postDelegateEmbedMessage(window.parent, embedChannel, { type: 'openkey:approval:close' });
  }

  function handleEmbedSignedOut(again: boolean) {
    clearSessionToken();
    embedSession = null;
    embedBootstrapKeys = null;
    embedSessionPending = false;
    keys = [];
    keysLoaded = false;
    loading = true;
    preselectAttempted = false;
    sessionEnded = again;
    termsGate.follow(null);
    goBack();
  }

  async function refreshEmbedSession() {
    if (!embedded) return;
    embedSessionPending = true;
    let token = getSessionToken();
    if (!token) {
      token = await readSignedSessionToken().catch(() => null);
      if (token) setSessionToken(token);
    }
    if (!token) {
      embedSession = null;
      embedBootstrapKeys = null;
      embedSessionPending = false;
      termsGate.follow(null);
      return;
    }
    const apiBase = import.meta.env.VITE_API_URL || '';
    try {
      const response = await fetch(`${apiBase}/api/account/bootstrap`, {
        credentials: 'omit',
        headers: { Accept: 'application/json', Authorization: `Bearer ${token}` },
      });
      if (response.status === 401) {
        clearSessionToken();
        embedSession = null;
        embedBootstrapKeys = null;
        embedSessionPending = false;
        termsGate.follow(null);
        return;
      }
      if (!response.ok) {
        embedSession = null;
        embedSessionPending = false;
        error = 'Could not check your OpenKey session. Try again.';
        return;
      }
      const parsed = parseAccountBootstrapPayload(await response.json().catch(() => null));
      if (!parsed) {
        embedSession = null;
        embedSessionPending = false;
        error = 'Could not check your OpenKey session. Try again.';
        return;
      }
      if (!parsed.authenticated) {
        clearSessionToken();
        embedSession = null;
        embedBootstrapKeys = null;
        embedSessionPending = false;
        termsGate.follow(null);
        return;
      }
      embedSession = parsed.session;
      embedBootstrapKeys = parsed.keys ? { token, keys: parsed.keys } : null;
      sessionEnded = false;
      embedSessionPending = false;
      termsGate.follow(
        token,
        () => handleEmbedSignedOut(false),
        async () => parsed.terms.requiresAcceptance ? { state: 'required', status: parsed.terms } : { state: 'accepted' },
      );
    } catch {
      embedSession = null;
      embedSessionPending = false;
      error = 'Could not check your OpenKey session. Try again.';
    }
  }

  let bootstrapSession = $state<{ user: { id: string; email: string; name?: string }; session: { id: string; userId: string; expiresAt: string } } | null>(null);
  let bootstrapSessionKnown = $state(false);

  let keys = $state<EthereumKey[]>([]);
  let loading = $state(true);
  let selectedKey = $state<EthereumKey | null>(null);
  let error = $state('');
  let passkeyNotice = $state('');
  let failure = $state<{ view: StopView; retry?: () => void | Promise<void>; wantedWallet?: string } | null>(null);
  // TC-4607: the last biometric guard refusal; its notice shows while its words are the error on screen.
  let biometricRefusal = $state<{ code: string; message: string } | null>(null);
  let requestExpired = $state(false);
  let approveBlockedByFailure = $state(false);
  let keysLoaded = $state(false);
  let initialized = $state(false);
  let signingIn = $state(false);
  // The server answered 401 to an approval call: the sign-in card comes back with the signed-out heading.
  let sessionEnded = $state(false);
  const effectiveSession = $derived(
    embedded
      ? (sessionEnded ? null : embedSession)
      : (sessionEnded ? null : (!$session.isPending ? $session.data : bootstrapSession)),
  );
  const effectiveSessionPending = $derived(
    embedded ? embedSessionPending : (!bootstrapSessionKnown && $session.isPending),
  );
  let delegating = $state(false);
  let done = $state(false);
  let pasteCode = $state('');
  let shortCode = $state('');
  // The approval request collects its answer with a code the person pastes back (`resultDelivery: "code"`), so the
  // approved page shows that code. Any other request is waiting for the answer and shows nothing to copy.
  let codeHandoff = $state(false);
  let shortCodeFailure = $state<{ status: number; code: unknown } | null>(null);
  let spaceSetup = $state<SpaceSetupNotice | null>(null);
  let ownFolderLine = $state<string | null>(null);
  let spaceReadiness = $state<ReturnType<typeof spaceReadinessResult>>(null);
  let callbackFailed = $state(false);
  let callbackInFlight = $state(false);
  let step = $state<'select-key' | 'link-wallet' | 'consent' | 'choose-wallet' | 'done'>('select-key');
  let preparedData = $state<any>(null);
  // TC-3442: from the latest /prepare, whether Approve needs the passkey, with the challenge for that preview.
  let passkeyNeed = $state<ApprovalPasskeyNeed | null>(null);
  // When `passkeyNeed` was prepared (ms), so an offer kept on screen too long is fetched again before the tap.
  let passkeyNeedFetchedAt = 0;
  // Set when the passkey prompt could not open in this app's built-in browser, to offer a copy of the link.
  let passkeyInAppBrowser = $state(false);
  let passkeyLinkCopyState = $state<'idle' | 'copied' | 'failed'>('idle');
  let siweMessage = $state('');
  let preparing = $state(false);
  let permissionOptions = $state<DelegatePermission[]>([]);
  let selectedActionKeys = $state<string[]>([]);
  let editingPermissions = $state(false);
  let codeDeadline = $state<number | null>(null);
  let codeCountdown = $state<CodeCountdownSnapshot | null>(null);
  let codeAnnouncement = $state('');
  let delegationPayload = $state.raw<any>(null);
  let codeRenewing = $state(false);
  let codeRenewFailed = $state(false);
  let approvalExpiryNow = $state(Date.now());
  const delegationExpiry = $derived(Date.parse(delegationPayload?.expirationTime ?? delegationPayload?.expiresAt ?? delegationPayload?.expiry ?? ''));
  const delegationExpired = $derived(!Number.isFinite(delegationExpiry) || delegationExpiry <= approvalExpiryNow);

  // Countdown for the short code. Stopped when the deadline changes or the page is destroyed.
  $effect(() => {
    const deadline = codeDeadline;
    if (deadline === null) return;
    codeAnnouncement = '';
    return startCodeCountdown({
      deadline,
      ...(codeHandoff ? { expiredText: CODE_EXPIRED_APPROVAL_SAVED_TEXT } : {}),
      onUpdate: (snapshot) => {
        codeCountdown = snapshot;
        if (snapshot.announcement) {
          // Read at expiry: the approval-expiry effect below updates `delegationExpired` only after this tick.
          const approvalEnded = !codeHandoff && snapshot.expired && !(Number.isFinite(delegationExpiry) && delegationExpiry > Date.now());
          codeAnnouncement = approvalEnded ? CODE_AND_APPROVAL_EXPIRED_TEXT : snapshot.announcement;
        }
      },
    });
  });

  $effect(() => {
    if (!codeCountdown?.expired) return;
    const now = Date.now();
    approvalExpiryNow = now;
    if (!Number.isFinite(delegationExpiry) || delegationExpiry <= now) return;
    const timer = setTimeout(() => { approvalExpiryNow = Date.now(); }, Math.min(delegationExpiry - now, 2_147_483_647));
    return () => clearTimeout(timer);
  });
  let updatingPermissions = $state(false);
  let permissionsEdited = $state(false);
  let authorizationContextToken = $state<string | null>(null);
  // Sol MAJOR-9: `reviewModel` is the STABLE baseline model built from
  // the ORIGINAL prepared SIWE. It never gets re-derived from a later
  // narrowed SIWE — otherwise removed optional actions would silently
  // disappear from the review UI. `reviewSelection` is the effective
  // subset the user picked; only that changes when the user narrows.
  let reviewModel = $state<CapabilityReviewModel | null>(null);
  // TC-4607: a request that touches biometric data is reviewed on its own biometric screen, never the shared card.
  const biometricClassification = $derived(reviewModel ? classifyBiometricCapabilities(reviewModel.permissions.map(biometricEntryOfGrant)) : null);
  let baselineSiweForReview = $state<string | null>(null);
  let reviewSelection = $state(new Set<string>());
  let reviewEditing = $state(false);
  const expiryChangeControlVisible = $derived(
    reviewModel?.protocol === 'tinycloud-siwe-recap' &&
    requestedExpiryMs(reviewModel.immutable?.issuedAt, reviewModel.immutable?.expirationTime) !== null,
  );
  const approvalRequestMode = $page.route.id === '/a/[id]';
  // TC-4607: the length the signed message carries as prepared (what SigningApproval shows as requested).
  const immutableRequestedMs = $derived(
    reviewModel?.immutable ? requestedExpiryMs(reviewModel.immutable.issuedAt, reviewModel.immutable.expirationTime) : null,
  );
  const approvalRequestId = approvalRequestMode ? $page.params.id || '' : '';
  const delegateReturnTo = $derived(approvalRequestMode ? $page.url.pathname : $page.url.pathname + $page.url.search + $page.url.hash);
  const registerHref = $derived(`/auth/register?returnTo=${encodeURIComponent(delegateReturnTo)}`);
  const emailSignInHref = $derived(`/auth/login?redirect=${encodeURIComponent(delegateReturnTo)}`);
  const biometricReleaseLink = $derived(
    biometricRefusal?.code === 'biometric_release_required' && error === biometricRefusal.message
      ? biometricReleaseHref(delegateReturnTo)
      : null,
  );
  let actionRow: HTMLDivElement | null = $state(null);
  let showScrollToApprove = $state(false);

  // Link wallet state
  let wallets = $state<EIP6963ProviderDetail[]>([]);
  let selectedWallet = $state<EIP6963ProviderDetail | null>(null);
  let linking = $state(false);

  // Parse query params
  let approvalRequestLoading = $state(approvalRequestMode);
  let approvalRequestLoaded = $state(false);
  let registryPublishRequest = $state<RegistryPublishApprovalState | null>(null);
  let spaceHostRequest = $state<SpaceHostApprovalState | null>(null);
  /** A typed request has its own page, which loads the keys and picks the one it names: the key steps below don't run. */
  const typedRequest = $derived(registryPublishRequest !== null || spaceHostRequest !== null);
  // The owner declined this request (TC-2459): from the Decline button, or the link was declined before.
  let declined = $state(false);
  let declining = $state(false);
  let deviceCodeMismatch = $state(false);
  function handleDeviceCodeMismatch() {
    if (onDeviceCodeMismatch) {
      onDeviceCodeMismatch();
    } else {
      deviceCodeMismatch = true;
    }
  }
  // The complete link, in memory only (the page scrubs it from the URL); Decline sends it in the body, never a URL.
  let approvalReference = '';
  // svelte-ignore state_referenced_locally
  const preparedTransport = !approvalRequestMode && !deviceRecord && $page.url.searchParams.has('transportVersion');
  // svelte-ignore state_referenced_locally
  let preparedStorageError = $state(!approvalRequestMode && !deviceRecord && $page.url.searchParams.get('transportVersion') === 'storage-error');
  let dispatchReady = $state(false);
  let preparedMode = $state(false);
  let preparedFragment = $state('');
  let ownerRevocationSelected = $state(false);
  const ownerRevocationMode = $derived.by(() => {
    if (!preparedFragment.startsWith('#tv2=') || preparedFragment.length > 8192) return false;
    try {
      const value: unknown = JSON.parse(atob(preparedFragment.slice(5).replace(/-/g, '+').replace(/_/g, '/')));
      return !!value && typeof value === 'object' && 'request' in value &&
        !!value.request && typeof value.request === 'object' && 'kind' in value.request &&
        value.request.kind === 'owner-revocation';
    } catch { return false; }
  });
  let reloadingFragment = false;
  // The open address is a preset link with a prepared-request fragment, which stops with S1 (see `presetStop`).
  let presetFragment = $state(false);
  function captureClientFragment(): boolean {
    if (reloadingFragment) return true;
    if (!location.hash.startsWith('#tv')) return false;
    reloadingFragment = true;
    dispatchReady = false;
    const fragment = location.hash;
    // The document-head bootstrap does not run during SvelteKit navigation.
    // Scrub before persisting, then reload so the existing auth continuation
    // starts without ever entering the legacy delegation branch.
    history.replaceState(history.state, '', location.pathname);
    try {
      sessionStorage.setItem('openkey.delegate.tv2.pending', fragment);
    } catch {
      try { sessionStorage.removeItem('openkey.delegate.tv2.pending'); } catch { /* No stale request is resumed from the error route. */ }
      delete document.documentElement.dataset.preparedHandoff;
      history.replaceState(history.state, '', `${location.pathname}?transportVersion=storage-error`);
      location.reload();
      return true;
    }
    history.replaceState(history.state, '', `${location.pathname}?transportVersion=2`);
    location.reload();
    return true;
  }
  function dispatchClientNavigation(): boolean {
    if (approvalRequestMode || deviceRecord) return false;
    presetFragment = presetLinkHasPreparedFragment(location);
    if (!presetFragment && captureClientFragment()) return true;
    if (location.search === '?transportVersion=storage-error') {
      preparedStorageError = true;
      try { sessionStorage.removeItem('openkey.delegate.tv2.pending'); } catch { /* The error route cannot claim a stale request. */ }
      delete document.documentElement.dataset.preparedHandoff;
      return false;
    }
    // The bare route is the only auth return that resumes tab-scoped v2.
    // A newly opened explicit legacy link wins over an older pending request.
    if (!location.search || location.search === '?transportVersion=2') return false;
    let stored: string | null = null;
    try { stored = sessionStorage.getItem('openkey.delegate.tv2.pending'); } catch { /* No persistent fallback. */ }
    if (stored === null && !preparedMode && document.documentElement.dataset.preparedHandoff !== '1') return false;
    try { sessionStorage.removeItem('openkey.delegate.tv2.pending'); } catch { /* No persistent fallback. */ }
    delete document.documentElement.dataset.preparedHandoff;
    dispatchReady = false;
    // Reinitialize the legacy query-bound state even for same-route SPA links.
    location.reload();
    return true;
  }
  afterNavigate(() => { if (typeof window !== 'undefined') dispatchClientNavigation(); });
  $effect(() => {
    if (!embedChannel || !embedRootEl) return;
    const node = embedRootEl;
    const report = () => {
      const height = Math.ceil(node.scrollHeight);
      if (height > 0) postDelegateEmbedMessage(window.parent, embedChannel, { type: 'openkey:approval:resize', height });
    };
    report();
    const observer = new ResizeObserver(report);
    observer.observe(node);
    return () => observer.disconnect();
  });

  onMount(() => {
    if (embedChannel) {
      postDelegateEmbedMessage(window.parent, embedChannel, { type: 'openkey:approval:ready' });
      void refreshEmbedSession();
    }
    if (approvalRequestMode) {
      dispatchReady = true;
      void loadApprovalRequest();
      return;
    }
    if (deviceRecord) {
      dispatchReady = true;
      return;
    }
    if (dispatchClientNavigation()) return;
    const onHashChange = () => { dispatchClientNavigation(); };
    window.addEventListener('hashchange', onHashChange);
    if (document.documentElement.dataset.preparedHandoffStorageError === '1') preparedStorageError = true;
    let stored: string | null = null;
    try { stored = sessionStorage.getItem('openkey.delegate.tv2.pending'); } catch { /* The approval page reports unavailable tab storage. */ }
    if (!preparedStorageError && (document.documentElement.dataset.preparedHandoff === '1' || stored !== null)) {
      preparedMode = true;
      preparedFragment = stored ?? '';
    }
    dispatchReady = true;
    return () => window.removeEventListener('hashchange', onHashChange);
  });
  // A preset link (`?preset=<id>&did=<did:key>`) names its permissions by preset ID and its session key by `did`.
  // It carries only the preset parameters; anything else stops the page with S1 before sign-in or key loading.
  // svelte-ignore state_referenced_locally
  const presetLink = !deviceRecord && !approvalRequestMode ? readPresetLink($page.url.searchParams, { embedActive: embedded }) : null;
  const presetGrant = presetLink?.ok ? presetLink : null;
  const presetStop = $derived(presetLink && !presetLink.ok ? presetLinkStop(presetLink.problem)
    : presetFragment ? presetLinkStop('garbled') : null);
  // svelte-ignore state_referenced_locally
  let did = $state(deviceRecord?.sessionDid ?? ($page.url.searchParams.get('did') || ''));
  const jwkB64 = $page.url.searchParams.get('jwk') || '';
  const callback = $page.url.searchParams.get('callback') || '';
  // svelte-ignore state_referenced_locally
  let host = $state(deviceRecord?.nodeOrigin ?? ($page.url.searchParams.get('host') || 'https://node.tinycloud.xyz'));
  const reasonParam = $page.url.searchParams.get('reason') || '';
  // Optional caller-supplied delegation lifetime. The CLI encodes this as
  // an ms-format string ("7d", "30m") or a millisecond integer. Validation
  // and clamping (30 days at most) are owned by the API to keep the source
  // of truth in one place; we just forward it.
  // svelte-ignore state_referenced_locally
  let expiryParam = $state(deviceRecord
    ? `${deviceRequestDefaultSeconds(deviceRecord)}s`
    : presetGrant ? (presetGrant.expiry || presetGrant.preset.defaultExpiry) : ($page.url.searchParams.get('expiry') || ''));
  // `expiryChangeable=true` on a /delegate link: the CLI that built it accepts a delegation longer than the
  // link's `expiry`. Without it a pick can only be shorter (a CLI refuses a longer one and saves nothing).
  const linkExpiryChangeable = $page.url.searchParams.get('expiryChangeable') === 'true';
  // TC-2272: the time the user picked on the approval screen (ms from approval), or null for the
  // requested one. A pick is sent as `expiry` with `expiryChosen`, which skips the 30-day clamp meant
  // for link parameters; a signed request or device approval still bounds it to what was signed.
  let expiryChoiceMs = $state<number | null>(null);
  let expiryChosen = $state(false);
  let requestedExpiryParam: string | null = null;
  // The longest the requester signed (a signed approval request or a device request); null on a plain link.
  let expiryMaxMs = $state<number | null>(null);
  let approvalRequestStartMs = $state<number | null>(null);
  // What the request asked for before the 7-day limit on secrets and decrypt cut it.
  let approvalRequestAskedMs = $state<number | null>(null);
  // TC-2933: the renewal checkbox, offered only when the approval request signed a renewal request
  // (its longest lease). `renewalLeaseMs` is the owner's lease, null while the box is unticked.
  let renewalMaxLeaseMs = $state<number | null>(null);
  let deviceRenewalMaxLeaseMs = $state<number | null>(null);
  let deviceRenewalSuggestedMs = $state<number | null>(null);
  let renewalPurpose: unknown = undefined;
  let renewalDefaulted = false;
  let renewalLeaseMs = $state<number | null>(null);
  // TC-4627: the selected grants decide the renewal caps: on access to secrets or encrypted data the lease lasts at
  // most 30 days, and so does each renewal.
  const selectedReviewGrants = $derived(selectedGrantsOf(reviewModel, reviewSelection));
  const renewalSensitive = $derived(renewalNeedsSensitiveConfirm(selectedReviewGrants));
  const effectiveRenewalMaxLeaseMs = $derived(renewalMaxLeaseMs === null ? null : leaseCapMs(renewalMaxLeaseMs, renewalSensitive));
  // A renewed grant repeats this window. Use the device suggestion while the owner leaves the window at its default.
  const deviceRenewalDefaultMs = $derived(renewalLeaseMs !== null && !expiryChosen ? deviceRenewalSuggestedMs : null);
  const reviewedExpiryParam = $derived(deviceRenewalDefaultMs === null ? expiryParam : `${deviceRenewalDefaultMs / 1000}s`);
  // Spec D12: standing access starts ticked; D7: never in the Once tier (secrets or decrypt); D11: no purpose is a task.
  // Ticking it re-prepares, so the preview the owner approves is the one that carries the lease.
  $effect(() => {
    if (renewalDefaulted || renewalMaxLeaseMs === null || !reviewModel) return;
    renewalDefaulted = true;
    // Biometric access never renews on its own (TC-4607).
    const shouldTick = renewalStartsTicked(renewalPurpose, reviewModel.permissions) && !biometricClassification?.hasBiometric;
    if (shouldTick && renewalLeaseMs === null) {
      void changeRenewal(defaultLeaseMs(leaseCapMs(renewalMaxLeaseMs, renewalNeedsSensitiveConfirm(reviewModel.permissions))));
    } else if (!shouldTick && renewalLeaseMs !== null) {
      void changeRenewal(null);
    }
  });
  // The owner's choice as /prepare binds it into the preview; null when the request did not ask for renewal.
  function renewalChoiceBody(forceFinite = false) {
    if (deviceRenewalMaxLeaseMs === null && renewalMaxLeaseMs === null) return null;
    if (forceFinite || renewalLeaseMs === null) return { choice: 'finite' };
    const leaseMs = Math.min(renewalLeaseMs, effectiveRenewalMaxLeaseMs ?? renewalLeaseMs);
    return { choice: 'leased', leaseLifetimeSeconds: Math.round(leaseMs / 1000) };
  }
  const RENEWAL_NOT_SET_UP = "OpenKey couldn't set up renewal. Nothing was approved. Try again.";
  // While an external wallet signs the lease: how long renewal lasts, shown in the prompt.
  let renewalSigningMs = $state<number | null>(null);
  // A changed lease (and, for sensitive grants, the proposed 7-day window) is a new preview: prepare once with both.
  async function changeRenewal(leaseMs: number | null, windowMs?: number | null) {
    if (!selectedKey || !jwk) {
      error = 'Missing key or JWK parameter.';
      return;
    }
    // TC-4627: never past the caps of the selected grants (30 days of lease, 30 days each renewal on a sensitive grant).
    if (leaseMs !== null && effectiveRenewalMaxLeaseMs !== null) leaseMs = Math.min(leaseMs, effectiveRenewalMaxLeaseMs);
    if (renewalSensitive && windowMs !== undefined && windowMs !== null && windowMs > SENSITIVE_RENEWAL_WINDOW_MS) windowMs = SENSITIVE_RENEWAL_WINDOW_MS;
    const previous = { lease: renewalLeaseMs, choice: expiryChoiceMs, chosen: expiryChosen, param: expiryParam, requested: requestedExpiryParam };
    renewalLeaseMs = leaseMs;
    if (windowMs !== undefined) {
      requestedExpiryParam ??= expiryParam;
      expiryChoiceMs = windowMs;
      expiryChosen = windowMs !== null;
      expiryParam = windowMs === null ? requestedExpiryParam : `${Math.round(windowMs / 1000)}s`;
    }
    updatingPermissions = true;
    error = '';
    passkeyNotice = '';
    try {
      const data = await prepareDelegation(selectedKey, permissionsEdited ? selectedActionKeys : undefined);
      applyPreparedDelegation(data);
    } catch (e: any) {
      renewalLeaseMs = previous.lease;
      expiryChoiceMs = previous.choice;
      expiryChosen = previous.chosen;
      expiryParam = previous.param;
      requestedExpiryParam = previous.requested;
      error = delegateErrorMessage(e, () => changeRenewal(leaseMs, windowMs), true);
    } finally {
      updatingPermissions = false;
    }
  }
  // After the owner stops skipping checks for this app, prepare again so the approval asks for a passkey.
  async function reloadPasskeyOffer() {
    if (!selectedKey || !jwk) return;
    updatingPermissions = true;
    error = '';
    passkeyNotice = '';
    try {
      const data = await prepareDelegation(selectedKey, permissionsEdited ? selectedActionKeys : undefined);
      applyPreparedDelegation(data);
    } catch (e: any) {
      error = delegateErrorMessage(e, () => reloadPasskeyOffer(), true);
    } finally {
      updatingPermissions = false;
    }
  }
  async function changeApprovalExpiry(ms: number | null) {
    if (!selectedKey || !jwk) {
      error = 'Missing key or JWK parameter.';
      return;
    }
    requestedExpiryParam ??= expiryParam;
    const previous = { chosen: expiryChosen, param: expiryParam };
    expiryChosen = ms !== null;
    expiryParam = ms === null ? requestedExpiryParam : `${Math.round(ms / 1000)}s`;
    updatingPermissions = true;
    error = '';
    passkeyNotice = '';
    try {
      const data = await prepareDelegation(selectedKey, permissionsEdited ? selectedActionKeys : undefined);
      applyPreparedDelegation(data);
      expiryChoiceMs = ms;
    } catch (e: any) {
      expiryChosen = previous.chosen;
      expiryParam = previous.param;
      error = delegateErrorMessage(e, () => changeApprovalExpiry(ms), true);
    } finally {
      updatingPermissions = false;
    }
  }
  // svelte-ignore state_referenced_locally
  const deviceTransactionId = approvalRequestMode || presetLink ? '' : (deviceRecord?.id ?? ($page.url.searchParams.get('deviceTransactionId') || ''));
  // svelte-ignore state_referenced_locally
  const deviceShareOrigin = deviceRecord?.shareOrigin ?? ($page.url.searchParams.get('deviceShareOrigin') || '');
  // svelte-ignore state_referenced_locally
  const deviceUserCode = deviceRecord ? formatDeviceUserCode(deviceRecord.userCode) : ($page.url.searchParams.get('deviceUserCode') || '');
  const deviceCodeFormatted = $derived(deviceUserCode ? formatDeviceUserCode(deviceUserCode) : '');
  const deviceMerged = $derived(Boolean(deviceTransactionId && deviceCodeFormatted));
  // TC-4607: the biometric screen's starting length and its cap. A signed approval request starts on its
  // (possibly cut) start length; any other request on the owner's pick, the signed cap, or the length the
  // prepared message carries. A plain link whose CLI accepts a longer delegation has no cap here (the screen
  // still caps at 12 months); every other request is bounded by what was signed or prepared.
  const biometricDurations = $derived(biometricDelegateDurations({
    approvalRequestStartMs,
    approvalRequestAskedMs,
    expiryChoiceMs,
    expiryMaxMs,
    immutableRequestedMs,
    bounded: approvalRequestMode || Boolean(deviceTransactionId) || !linkExpiryChangeable,
  }));
  const relayJwkB64 = $page.url.searchParams.get('relayJwk') || '';

  // Decode JWK from base64url (or use the verified device record directly).
  // svelte-ignore state_referenced_locally
  let jwk = $state<object | null>(deviceRecord?.publicJwk ?? (presetGrant ? { ...presetGrant.jwk } : null));
  // svelte-ignore state_referenced_locally
  if (!deviceRecord && !presetLink && jwkB64 && !approvalRequestMode) {
    try {
      jwk = JSON.parse(atob(jwkB64.replace(/-/g, '+').replace(/_/g, '/')));
    } catch {
      // Will show error in UI
    }
  }
  const incompleteLegacyRequest = $derived(!approvalRequestMode && !deviceTransactionId && !jwk);

  // svelte-ignore state_referenced_locally
  let relayPublicJwk: JsonWebKey | null = deviceRecord ? (deviceRecord.relayPublicJwk as JsonWebKey) : null;
  let relayInvalid = false;
  // svelte-ignore state_referenced_locally
  if (!deviceRecord && relayJwkB64 && !approvalRequestMode) {
    try {
      relayPublicJwk = JSON.parse(atob(relayJwkB64.replace(/-/g, '+').replace(/_/g, '/'))) as JsonWebKey;
    } catch {
      relayInvalid = true;
    }
  }

  function encodeBase64Url(bytes: ArrayBuffer | Uint8Array): string {
    const value = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let binary = '';
    for (const byte of value) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  async function encryptDeviceRelay(payload: unknown) {
    if (!relayPublicJwk || !deviceTransactionId) throw new Error('The CLI relay encryption binding is missing.');
    const recipient = await crypto.subtle.importKey(
      'jwk',
      relayPublicJwk,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      [],
    );
    const ephemeral = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveBits'],
    );
    const sharedSecret = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: recipient },
      ephemeral.privateKey,
      256,
    );
    const material = await crypto.subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: new TextEncoder().encode(deviceTransactionId),
        info: new TextEncoder().encode('openkey-device-relay-v1'),
      },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: new TextEncoder().encode(deviceTransactionId) },
      key,
      new TextEncoder().encode(JSON.stringify(payload)),
    );
    return {
      version: 1,
      algorithm: 'ECDH-P256-A256GCM',
      ephemeralPublicJwk: await crypto.subtle.exportKey('jwk', ephemeral.publicKey),
      nonce: encodeBase64Url(nonce),
      ciphertext: encodeBase64Url(ciphertext),
    };
  }

  // Decode the optional permissions request from base64url JSON. The CLI's
  // `tc auth request` flow encodes a `{ permissions: PermissionEntry[] }`
  // payload here so the user can grant just the missing capabilities — see
  // packages/cli/src/auth/browser-auth.ts in tinycloudlabs/js-sdk.
  interface RequestedPermission {
    service: string;
    space: string;
    path: string;
    actions: string[];
  }
  // svelte-ignore state_referenced_locally
  let requestedPermissions = $state<RequestedPermission[]>(deviceRecord
    ? deviceRecord.permissions
    : presetGrant ? presetRequestedPermissions(presetGrant) : []);
  // svelte-ignore state_referenced_locally
  let requestReason = $state(deviceRecord
    ? normalizeReason(deviceRequestReason(deviceRecord))
    : presetGrant ? normalizeReason(presetGrant.preset.reason) : normalizeReason(reasonParam));
  // The signer of a one-tap request, as the API checked it at /load; it alone can name the requester.
  let approvalIssuer = $state('');
  // What the loaded request asks for, as `/load` returned it; a listed signer is named only for a request inside its policy.
  let approvalRequestScope = $state<RequesterScopeRequest | null>(null);
  // Set when a `permissions` parameter is present (even empty) but
  // unreadable: the request is refused rather than falling back to the
  // default abilities, which apply only when the parameter is absent.
  let permissionsParamError = '';
  // svelte-ignore state_referenced_locally
  if (!deviceRecord && !approvalRequestMode && !presetLink) {
    try {
      // UTF-8 JSON: `atob` alone would mangle non-ASCII reasons.
      const payload = readDelegatePermissionsParam($page.url.searchParams);
      if (payload) {
        requestedPermissions = payload.permissions;
        const payloadReason = normalizeReason(payload.reason);
        if (payloadReason) {
          requestReason = payloadReason;
        }
      }
    } catch {
      permissionsParamError = 'This link looks garbled and caused this error. Get a fresh link from the app or agent that sent it.';
      error = permissionsParamError;
    }
  }

  // TC-547: an ordinary link (no device transaction) may only return the
  // delegation to this device or a registered app, and a node OpenKey does
  // not recognize must be acknowledged. Device links are bound by the
  // server-verified device request instead.
  const callbackCheck = $derived(approvalRequestMode || deviceTransactionId
    ? null
    : checkDelegateCallback(callback, withConfiguredEntries(REGISTERED_CALLBACK_ENDPOINTS, import.meta.env.VITE_DELEGATE_CALLBACK_URLS, isCanonicalHttpsEndpoint)));
  const hostCheck = $derived(deviceTransactionId
    ? null
    : checkDelegateHost(host, withConfiguredEntries(KNOWN_NODE_ORIGINS, import.meta.env.VITE_DELEGATE_NODE_ORIGINS, isCanonicalHttpsOrigin)));
  const linkPolicyError = $derived(callbackCheck?.ok === false
    ? callbackCheck.reason
    : hostCheck?.ok === false ? hostCheck.reason : '');
  const approvedCallback = $derived(callbackCheck?.ok ? callbackCheck.callback : null);
  // What is signed: the grants and lifetime of the prepared message, read from the bytes the key will sign. A listed
  // signer is named only when this and the loaded request both stay inside its policy; before a message is prepared,
  // and for a message that adds or widens anything, no signer is named.
  const signedScope = $derived(approvalRequestMode && siweMessage && selectedKey
    ? signedScopeOfMessage(siweMessage, {
        label: selectedKey.label ?? `Key ${selectedKey.keyIndex}`,
        address: selectedKey.address,
        chainId: 1,
        provenance: selectedKey.keyType === 'EXTERNAL' ? 'external' : 'managed',
      })
    : null);
  // The key-only TinyCloud One list does not name a requester here: a key with no policy would be named for any
  // request it signs.
  const requester = $derived(approvalRequestMode
    ? verifiedApprovalRequester(approvalIssuer, TINYCLOUD_ONE_VERIFIED_REQUESTERS, VERIFIED_REQUESTERS, approvalRequestScope, signedScope)
    : delegateRequester(approvedCallback));
  // When a listed signer is shown as not verified because its request or prepared message is outside its policy, the
  // one line saying why; any other unverified link has none.
  const requesterRefusalText = $derived(approvalRequestMode && !requester
    ? requesterRefusalLine(approvalIssuer, TINYCLOUD_ONE_VERIFIED_REQUESTERS, VERIFIED_REQUESTERS, approvalRequestScope, signedScope)
    : null);
  // The names below read the live requester, not the one the review model was built with: the model is kept while
  // the owner narrows the request, and a name frozen into it would stay after a later message stops being named.
  const expiredRequesterName = $derived(reviewModel ? requester?.displayName?.trim() || '' : '');
  const reviewModelShown = $derived(withLiveRequester(reviewModel, requester));
  // Only an ordinary, standalone signed link whose full request and prepared recap agree on one named secret.
  const hostedNamedSecret = $derived.by(() => {
    if (!approvalRequestMode || inIframe || !approvalIssuer || !approvalRequestScope ||
        approvalRequestScope.renewal !== undefined || approvalRequestScope.context !== undefined ||
        reviewModel?.protocol !== 'tinycloud-siwe-recap' || oneNamedSecret(reviewModel.permissions) === null ||
        requestedPermissions.length !== 2) return false;
    return reviewModel.permissions.every((grant) => requestedPermissions.some((permission) =>
      permission.service === grant.service && permission.actions.length === 1 &&
      permission.actions[0] === grant.actions[0]?.ability &&
      (grant.service === 'tinycloud.encryption'
        ? permission.space === 'encryption' && permission.path === grant.space
        : permission.path === grant.path && (permission.space === grant.space || permission.space === 'secrets')),
    ));
  });
  const hostedPreparedLength = $derived.by(() => {
    if (!hostedNamedSecret) return null;
    const parsed = parseSiweFields(siweMessage);
    if (!parsed.ok || !parsed.fields.expirationTime) return null;
    const { issuedAt, expirationTime } = parsed.fields;
    const windowMs = requestedExpiryMs(issuedAt, expirationTime);
    return windowMs === null ? null : { windowMs, endsAt: expirationTime };
  });
  // A one-tap request for one named secret names its verified signer in its heading.
  const oneSecretWords = $derived(approvalRequestMode
    ? {
        headline: requester ? fill(ONE_SECRET.heading, { requester: requester.displayName }) : ONE_SECRET.headingUnnamed,
        hint: ONE_SECRET.hint,
        decryptNote: ONE_SECRET.decryptNote,
      }
    : null);
  const showLoopbackHint = $derived(
    shouldShowLoopbackHint({ delegating, approvedCallback, deviceTransactionId, callbackInFlight, pasteCode }),
  );
  const hostNeedsAcknowledgment = $derived(hostCheck?.ok === true && !hostCheck.recognized);
  let hostAcknowledged = $state(false);
  const delegationExpiresAt = $derived(siweExpirationTime(siweMessage) ?? '');
  // The raw-SIWE fallback signs the message as written, so the access lasts until its own Expiration Time.
  const fallbackAccessMs = $derived(remainingAccessMs(delegationExpiresAt));

  // Device approvals never trust the link: the reason and every binding it
  // carries must come from (or equal) the server's pending request. Key
  // selection waits for this check (already done when `/device` hands in `deviceRecord`).
  function applyVerifiedDeviceRecord(record: DeviceRequestRecord) {
    requestReason = normalizeReason(deviceRequestReason(record));
    expiryMaxMs = deviceRequestTtlSeconds(record) * 1000;
    expiryParam = `${deviceRequestDefaultSeconds(record)}s`;
    if (record.renewal?.version === 1) {
      deviceRenewalMaxLeaseMs = Math.min(record.renewal.leaseLifetimeSeconds * 1000, MAX_LEASE_MS);
      const suggestedSeconds = record.suggestedTtlSeconds;
      if (typeof suggestedSeconds === 'number' && Number.isSafeInteger(suggestedSeconds) && suggestedSeconds >= 60) {
        // The renewed window the device suggests, kept to the 7-day default so it stays shorter than the lease.
        deviceRenewalSuggestedMs = Math.min(suggestedSeconds * 1000, expiryMaxMs, SENSITIVE_RENEWAL_DEFAULT_WINDOW_MS);
      }
    }
  }
  // True while a device link is checked against the server's own record.
  let deviceLinkPending = $state(false);
  let deviceRequestVerified = Promise.resolve();
  async function verifyDeviceRequest() {
    const record = await loadVerifiedDeviceRequest(import.meta.env.VITE_API_URL || '', deviceUserCode, {
      transactionId: deviceTransactionId,
      sessionDid: did,
      publicJwk: jwk,
      relayPublicJwk,
      nodeOrigin: host,
      shareOrigin: deviceShareOrigin,
      permissions: requestedPermissions,
      expiry: expiryParam,
    });
    applyVerifiedDeviceRecord(record);
  }
  function startDeviceVerification() {
    deviceLinkPending = true;
    deviceRequestVerified = verifyDeviceRequest();
    void deviceRequestVerified.then(
      () => { deviceLinkPending = false; },
      (cause: unknown) => {
        if (cause instanceof DeviceLinkError) stopApproval(approvalStop(cause.stopId));
        else stopApproval(approvalStop('S26'), startDeviceVerification);
        deviceLinkPending = false;
      },
    );
  }
  // svelte-ignore state_referenced_locally
  if (deviceRecord) {
    applyVerifiedDeviceRecord(deviceRecord);
  } else if (deviceTransactionId) {
    requestReason = '';
    if (!relayInvalid && !permissionsParamError) startDeviceVerification();
  }

  // The wallet the CLI requested: the one owner (chain and address) every
  // requested space and raw encryption network resolves to. Owners that
  // disagree make the request unsignable for any wallet, so it is refused
  // like an unreadable one (see expectedSigner).
  const requestSigner = $derived(expectedSigner(requestedPermissions));
  const expectedAddress = $derived(requestSigner.kind === 'owner' ? requestSigner.address : null);
  const requestOwnerError = $derived(requestSigner.kind === 'conflict'
    ? `This request names more than one account (${requestSigner.owners.join(', ')}). Restart the CLI command to get a new link.`
    : '');
  const expectedAddressShort = $derived(
    expectedAddress
      ? `${expectedAddress.slice(0, 6)}...${expectedAddress.slice(-4)}`
      : '',
  );
  // True once we've completed the auto-select attempt for the expected wallet.
  // Used to avoid showing the "wallet not connected" warning before keys load.
  let preselectAttempted = $state(false);
  // With no wallet named, KeyPicker offers the primary key; the other keys
  // (separate account owners) stay hidden until the user asks for them.
  let showOtherKeys = $state(false);
  const selectedMatchesExpected = $derived(
    !expectedAddress ||
      (selectedKey?.address?.toLowerCase() === expectedAddress),
  );

  function normalizeReason(value: unknown): string {
    if (typeof value !== 'string') return '';
    return cleanConsentText(value).slice(0, 500);
  }

  async function loadApprovalRequest() {
    approvalRequestLoading = true;
    try {
      let fragment = location.hash;
      const hasQuery = hasUnexpectedApprovalQuery(location.search, embedded);
      // Scrub even when storage is blocked or the reference is malformed.
      history.replaceState(history.state, '', location.pathname);
      if (hasQuery || !/^[a-z2-7]{26}$/.test(approvalRequestId)) {
        stopApproval(approvalStop('S1'));
        return;
      }
      const storageKey = `openkey.approval.${approvalRequestId}`;
      try {
        if (document.documentElement.dataset.approvalStorageError === '1') throw new Error();
        fragment ||= sessionStorage.getItem(storageKey) || '';
        if (fragment) sessionStorage.setItem(storageKey, fragment);
      } catch {
        stopApproval(approvalStop('S2'));
        return;
      }
      if (!fragment) {
        stopApproval(approvalStop('S3'));
        return;
      }
      const reference = location.pathname + fragment;
      approvalReference = reference;
      const loadSentToken = embedded ? getSessionToken() : null;
      const preloaded = consumeApprovalPreload(approvalRequestId, reference);
      let ok: boolean;
      let status: number;
      let result: any;
      if (preloaded) {
        const loaded = await preloaded;
        ok = loaded.ok;
        status = loaded.status;
        result = loaded.data;
      } else {
        const response = await fetch(
          `${import.meta.env.VITE_API_URL || ''}/api/approval-requests/${approvalRequestId}/load`,
          sessionFetchInit({
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            redirect: 'error',
            cache: 'no-store',
            referrerPolicy: 'no-referrer',
            body: JSON.stringify({ reference }),
          }),
        );
        ok = response.ok;
        status = response.status;
        result = await response.json().catch(() => null);
      }
      if (!ok) {
        const view = stopForReply({ status, code: result?.code, phase: 'load' });
        if (view.id === 'S4') sessionStorage.removeItem(storageKey);
        stopApproval(view, loadApprovalRequest);
        return;
      }
      if (!result?.request) throw new ServerReplyError(status);
      if (result.approved) {
        initiallyApproved = true;
        done = true;
        step = 'done';
      }
      if (result.denied === true) {
        // Older API responses carry no `denied`; they read as an open request, as before.
        declined = true;
        done = true;
        sessionStorage.removeItem(storageKey);
      }
      const request = result.request;
      codeHandoff = request.resultDelivery === 'code';
      // The signed-in account's Terms answer seeds the page's Terms gate for every kind of request, typed ones included.
      const bootSession = result.bootstrap && typeof result.bootstrap === 'object' ? result.bootstrap.session : null;
      if (bootSession && typeof bootSession === 'object' && bootSession.user?.id && result.bootstrap.terms && typeof result.bootstrap.terms === 'object') {
        termsGate.seed(bootSession.user.id, result.bootstrap.terms);
      }
      if (request.context?.kind === 'registry-publish' && request.context?.version === 1 && request.context?.payload) {
        registryPublishRequest = {
          requestId: approvalRequestId,
          reference,
          payload: request.context.payload,
          approved: Boolean(result.approved),
          denied: result.denied === true,
          bootstrap: result.bootstrap && typeof result.bootstrap === 'object' ? result.bootstrap : null,
        };
        if (result.approved || result.denied === true) {
          sessionStorage.removeItem(storageKey);
        }
        approvalRequestLoaded = true;
        loading = false;
        return;
      }
      if (request.context?.kind === 'space-host' && request.context?.version === 1 && request.context?.payload) {
        if (typeof result.spaceHost?.message !== 'string') throw new ServerReplyError(status);
        spaceHostRequest = {
          requestId: approvalRequestId,
          reference,
          payload: request.context.payload,
          message: result.spaceHost.message,
          approved: Boolean(result.approved),
          denied: result.denied === true,
          bootstrap: result.bootstrap && typeof result.bootstrap === 'object' ? result.bootstrap : null,
        };
        if (result.approved || result.denied === true) {
          sessionStorage.removeItem(storageKey);
        }
        approvalRequestLoaded = true;
        loading = false;
        return;
      }
      did = request.targetDid;
      jwk = request.targetPublicJwk;
      host = request.nodeOrigin;
      requestedPermissions = request.permissions;
      approvalIssuer = typeof request.issuer === 'string' ? request.issuer : '';
      approvalRequestScope = { permissions: request.permissions, grantLifetimeSeconds: request.grantLifetimeSeconds, renewal: request.renewal, context: request.context };
      requestReason = normalizeReason(request.reason);
      // A request that decrypts secrets lasts 7 days at most, whatever it signed; the server refuses more.
      const maxSeconds = approvalLifetimeCapSeconds(request.permissions, request.grantLifetimeSeconds);
      expiryMaxMs = maxSeconds * 1000;
      const startSeconds = approvalRequestStartSeconds(maxSeconds, request.suggestedLifetimeSeconds);
      approvalRequestStartMs = Math.max(MIN_EXPIRY_MS, startSeconds * 1000);
      approvalRequestAskedMs = Math.max(MIN_EXPIRY_MS, approvalRequestStartSeconds(request.grantLifetimeSeconds, request.suggestedLifetimeSeconds) * 1000);
      expiryParam = `${startSeconds}s`;
      // The box only shows where this OpenKey has leases on (`renewalAvailable`); otherwise the plain line, and finite.
      if (request.renewal && result.renewalAvailable === true) {
        renewalMaxLeaseMs = Math.min(request.renewal.leaseLifetimeSeconds * 1000, MAX_LEASE_MS);
        renewalPurpose = request.purpose;
      }
      const boot = result.bootstrap && typeof result.bootstrap === 'object' ? result.bootstrap : null;
      let hydratedPrepared = false;
      if (boot) {
        if (boot.session === null) {
          bootstrapSession = null;
          bootstrapSessionKnown = true;
          if (embedded && loadSentToken !== null && getSessionToken() === loadSentToken) {
            clearSessionToken();
            embedSession = null;
            embedBootstrapKeys = null;
            embedSessionPending = false;
            termsGate.follow(null);
          }
        } else if (boot.session && typeof boot.session === 'object' && boot.session.user?.id) {
          bootstrapSession = boot.session;
          bootstrapSessionKnown = true;
          if (embedded && !embedSession) {
            embedSession = boot.session;
            embedSessionPending = false;
          }
          if (!done && !declined && Array.isArray(boot.keys)) {
            keys = activeKeys(boot.keys);
            keysLoaded = true;
            loading = false;
            if (
              boot.prepared &&
              typeof boot.prepared === 'object' &&
              typeof boot.prepared.prepared?.siwe === 'string' &&
              typeof boot.preparedKeyId === 'string'
            ) {
              const matched = keys.find((key) => key.id === boot.preparedKeyId) ?? null;
              if (
                matched &&
                !linkStop &&
                !permissionsParamError &&
                !linkPolicyError &&
                !requestOwnerError &&
                (!expectedAddress || matched.address.toLowerCase() === expectedAddress)
              ) {
                selectedKey = matched;
                preselectAttempted = true;
                approvalRequestLoaded = true;
                if (renewalMaxLeaseMs !== null) {
                  if (
                    boot.preparedRenewal?.choice === 'leased' &&
                    typeof boot.preparedRenewal.leaseLifetimeSeconds === 'number'
                  ) {
                    renewalLeaseMs = Math.min(boot.preparedRenewal.leaseLifetimeSeconds * 1000, renewalMaxLeaseMs);
                  } else {
                    renewalLeaseMs = null;
                  }
                }
                applyPreparedDelegation(boot.prepared);
                editingPermissions = false;
                hydratedPrepared = true;
                // Keep the signed suggestion (or maximum if absent) as the default. A mismatched load preview
                // needs an ordinary bounded prepare, not a synthetic owner choice.
                if (hostedNamedSecret && hostedPreparedLength?.windowMs !== approvalRequestStartMs) {
                  await onKeySelect(matched);
                } else {
                  step = 'consent';
                }
              }
            }
          }
        }
      }
      if (!hydratedPrepared && renewalMaxLeaseMs !== null && initialApprovalRenewalStartsTicked(renewalPurpose, request.permissions)) {
        renewalLeaseMs = defaultLeaseMs(renewalMaxLeaseMs);
      }
      approvalRequestLoaded = true;
    } catch (cause) {
      stopApproval(cause instanceof ServerReplyError ? approvalStop('S27', { status: cause.status }) : approvalStop('S6'), loadApprovalRequest);
    } finally {
      approvalRequestLoading = false;
    }
  }

  function shortService(service: string): string {
    return service.startsWith('tinycloud.') ? service.slice('tinycloud.'.length) : service;
  }
  function shortSpace(space: string): string {
    return space.startsWith('tinycloud:') ? space.slice(space.lastIndexOf(':') + 1) : space;
  }
  function shortAction(service: string, action: string): string {
    return action.startsWith(`${service}/`) ? action.slice(service.length + 1) : action;
  }

  $effect(() => {
    if (typeof window !== 'undefined' && !initialized) {
      initialized = true;

      // Discover wallets via EIP-6963
      window.addEventListener('eip6963:announceProvider', ((event: CustomEvent<EIP6963ProviderDetail>) => {
        const detail = event.detail;
        if (!wallets.find(w => w.info.uuid === detail.info.uuid)) {
          wallets = [...wallets, detail];
        }
      }) as EventListener);
      window.dispatchEvent(new Event('eip6963:requestProvider'));
    }
  });

  $effect(() => {
    if (typeof window === 'undefined') return;

    const updateScrollAffordance = () => {
      if (step !== 'consent' || !actionRow) {
        showScrollToApprove = false;
        return;
      }

      const documentElement = document.documentElement;
      const pageCanScroll = documentElement.scrollHeight > window.innerHeight + 8;
      const actionRect = actionRow.getBoundingClientRect();
      showScrollToApprove = pageCanScroll && actionRect.bottom > window.innerHeight - 24;
    };

    const scheduleUpdate = () => requestAnimationFrame(updateScrollAffordance);

    scheduleUpdate();
    window.addEventListener('scroll', scheduleUpdate, { passive: true });
    window.addEventListener('resize', scheduleUpdate);

    return () => {
      window.removeEventListener('scroll', scheduleUpdate);
      window.removeEventListener('resize', scheduleUpdate);
    };
  });

  function scrollToApprove() {
    if (typeof window === 'undefined' || !actionRow) return;

    const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    actionRow.scrollIntoView({
      behavior: prefersReducedMotion ? 'auto' : 'smooth',
      block: 'end',
    });
  }

  // Reactively load keys when session becomes available
  $effect(() => {
    if (dispatchReady && (!approvalRequestMode || approvalRequestLoaded) && !typedRequest && !declined && !linkStop && !deviceLinkPending && !failure && !preparedMode && effectiveSession && (!embedded || $termsGate.phase === 'open') && !keysLoaded) {
      keysLoaded = true;
      loadKeys();
    }
  });

  async function loadKeys() {
    loading = true;
    try {
      const reviewEmail = effectiveSession?.user.email.trim().toLowerCase();
      if (reviewEmail && ['openai-review@tinycloud.xyz', 'google-review@tinycloud.xyz'].includes(reviewEmail)) {
        const response = await fetch(`${import.meta.env.VITE_API_URL || ''}/api/delegate/prepare`, sessionFetchInit());
        if (!response.ok) throw new Error('Could not load the review account.');
        const { key } = await response.json() as { key: { address: string; did: string } };
        keys = [{
          id: 'reviewer', address: key.address, publicKey: key.address, keyIndex: 0,
          label: null, keyType: 'MANAGED', createdAt: '', isPrimary: true,
        }];
      } else {
        const currentToken = embedded ? getSessionToken() : null;
        if (embedded && embedBootstrapKeys && currentToken && embedBootstrapKeys.token === currentToken) {
          keys = activeKeys(embedBootstrapKeys.keys);
          embedBootstrapKeys = null;
        } else {
          const result = await api.listKeys();
          keys = activeKeys(result.keys);
        }
      }
    } catch (e: any) {
      error = delegateErrorMessage(e, loadKeys);
    } finally {
      loading = false;
    }
  }

  // Auto-select the CLI-requested wallet, otherwise the user's only active
  // key. With several keys the owner chooses, with the primary offered first.
  // Only runs on the initial 'select-key' step so revisiting the picker
  // doesn't trap the user in an auto-advance loop.
  $effect(() => {
    if (!dispatchReady || (approvalRequestMode && !approvalRequestLoaded) || typedRequest || linkStop || deviceLinkPending || failure || done || preparedMode || loading || preselectAttempted || !effectiveSession) return;
    if (step !== 'select-key') return;
    preselectAttempted = true;
    const match = autoSelectKey(keys, expectedAddress);
    if (match) {
      onKeySelect(match);
    }
  });

  async function generateAndSelect() {
    loading = true;
    error = '';
    try {
      const { key } = await api.generateKey();
      if (!keys.some((k) => k.id === key.id)) keys = [...keys, key];
      loading = false;
      await onKeySelect(key);
    } catch (e: any) {
      error = delegateErrorMessage(e, generateAndSelect);
      loading = false;
    }
  }

  async function onKeySelect(key: EthereumKey) {
    if (!jwk) {
      stopApproval(approvalStop('S1'));
      return;
    }

    selectedKey = key;
    if (expectedAddress && !selectedMatchesExpected) {
      stopApproval(approvalStop('S18', { values: stopValues }));
      return;
    }
    error = '';
    preparing = true;

    try {
      await deviceRequestVerified;
      if (deviceTransactionId) {
        renewalMaxLeaseMs = key.keyType === 'MANAGED' ? deviceRenewalMaxLeaseMs : null;
        renewalPurpose = 'standing';
        renewalDefaulted = false;
        renewalLeaseMs = null;
      }
      const data = await prepareDelegation(key);
      applyPreparedDelegation(data);
      editingPermissions = false;
      step = 'consent';
    } catch (e: any) {
      error = delegateErrorMessage(e, () => onKeySelect(key));
      if (!failure) selectedKey = null;
    } finally {
      preparing = false;
    }
  }

  async function prepareDelegation(key: EthereumKey, actionKeys?: string[], forceFinite = false) {
    // Every signing path starts here: never prepare the default abilities
    // for a request whose permissions could not be read.
    if (permissionsParamError) throw new OwnerMessageError(permissionsParamError);
    if (presetStop) throw new OwnerMessageError(presetStop.body);
    if (approvalRequestMode && !approvalRequestLoaded) throw new OwnerMessageError('Open the approval link again.');
    if (linkPolicyError) throw new OwnerMessageError(linkPolicyError);
    if (requestOwnerError) throw new OwnerMessageError(requestOwnerError);
    const API_URL = import.meta.env.VITE_API_URL || '';
    const body: Record<string, unknown> = {
      keyId: key.id,
      jwk,
      host,
      prefix: 'default',
    };
    if (approvalRequestMode) body.approvalRequestId = approvalRequestId;
    if (actionKeys) {
      body.actionKeys = actionKeys;
    }
    // CLI-driven flow (e.g. tc auth request): forward the requested caps
    // verbatim. The API uses these instead of the default abilities, so the
    // baseline-edit UI surface is bypassed for CLI requests. A preset link sends
    // its preset ID and `did` instead, and the API expands the same preset.
    if (presetGrant) {
      Object.assign(body, presetRequestFields(presetGrant));
    } else {
      if (requestedPermissions.length > 0) {
        body.permissions = requestedPermissions;
      }
      if (requestReason) {
        body.reason = requestReason;
      }
    }
    const reviewedExpiry = forceFinite ? expiryParam : reviewedExpiryParam;
    if (reviewedExpiry) {
      body.expiry = reviewedExpiry;
      if (expiryChosen) {
        body.expiryChosen = true;
        body.linkExpiry = requestedExpiryParam ?? '';
        if (linkExpiryChangeable) body.expiryChangeable = true;
      }
    }
    // TC-2933: the renewal choice is bound into this preview; approving reads it from there.
    const renewal = renewalChoiceBody(forceFinite);
    if ((approvalRequestMode || deviceTransactionId) && renewal) body.renewal = renewal;
    // The API refuses a device delegation outside the transaction's lifetime.
    if (deviceTransactionId) body.deviceTransactionId = deviceTransactionId;
    // A plain link says how it returns the delegation. The API classifies this itself (a loopback callback or a code
    // to copy); it is a compatibility allowance, not a check of who made the link.
    if (!approvalRequestMode && !deviceTransactionId) {
      if (callback) {
        body.linkDelivery = 'callback';
        body.linkCallback = callback;
      } else {
        body.linkDelivery = 'paste';
      }
    }

    const res = await fetch(
      `${API_URL}/api/delegate/prepare`,
      sessionFetchInit({
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      }),
    );

    if (!res.ok) throw await readDelegateFailure(res);

    return readDelegateSuccess(res, (data) => typeof data.prepared?.siwe === 'string');
  }

  function applyPreparedDelegation(data: any) {
    const permissions = Array.isArray(data.permissions)
      ? (data.permissions as DelegatePermission[])
      : [];
    preparedData = data.prepared;
    passkeyNeed = data.passkey && typeof data.passkey === 'object' ? data.passkey as ApprovalPasskeyNeed : null;
    passkeyNeedFetchedAt = Date.now();

    siweMessage = data.prepared?.siwe || '';
    spaceSetup = parseSpaceSetup(data.spaceSetup);
    ownFolderLine = ownFolderOnlyLine(data);
    permissionOptions = permissions;
    selectedActionKeys = Array.isArray(data.selectedActionKeys)
      ? data.selectedActionKeys.filter((key: unknown): key is string => typeof key === 'string')
      : permissions.flatMap((permission) => permission.actions.map((action) => action.key));
    permissionsEdited = Boolean(data.edited);
    // Versioned protocol: capture the opaque single-use token so /complete
    // can re-validate every bound invariant server-side.
    authorizationContextToken =
      typeof data.authorizationContext?.token === 'string'
        ? data.authorizationContext.token
        : null;
    // Sol MAJOR-9: build the STABLE baseline review model from the FIRST
    // prepared SIWE only. Re-derivation on every narrowing would drop
    // optional actions the user removed and make them un-selectable
    // again — which silently changes the presented authority. Later
    // /prepare responses are used only for `siweMessage`,
    // `authorizationContextToken`, and `selectedActionKeys`; the review
    // model itself is frozen at the first prepare so the user retains
    // the full add/remove surface.
    if (baselineSiweForReview === null && siweMessage && selectedKey) {
      try {
        const model = parseCapabilityReview({
          message: siweMessage,
          signer: {
            label: selectedKey.label ?? `Key ${selectedKey.keyIndex}`,
            address: selectedKey.address,
            chainId: siweChainId(siweMessage),
            provenance: selectedKey.keyType === 'EXTERNAL' ? 'external' : 'managed',
          },
          editable: true,
          metadataTrust: { status: 'unsigned', reason: 'no manifest supplied' },
          reason: { text: requestReason, source: requestReason ? 'caller' : 'none' },
          requester: {
            displayName: requester?.displayName ?? '',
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
        reviewModel = model;
        reviewSelection = defaultSelection(model);
        baselineSiweForReview = siweMessage;
      } catch {
        reviewModel = null;
      }
    } else if (!siweMessage) {
      reviewModel = null;
    } else if (reviewModel && siweMessage && siweMessage !== reviewModel.rawMessage) {
      // The stable baseline (grant selection surface) is kept from the
      // first prepared SIWE. But the displayed raw bytes MUST reflect the
      // CURRENT preparedData.siwe — after a narrowing round-trip the
      // server returned new bytes, and those are the bytes the signer
      // will produce a signature over. Rendering the stale first-prepare
      // bytes here means the user reviews text that no longer matches
      // what will be signed. Assign a fresh model object so Svelte
      // reactivity picks up the change.
      reviewModel = { ...reviewModel, rawMessage: siweMessage, expiry: siweExpirationTime(siweMessage) ?? reviewModel.expiry };
    }
    approveBlockedByFailure = false;
  }

  // The chain the prepared message names (1 when it does not parse), so the review shows the signer on that chain.
  function siweChainId(message: string): number {
    const parsed = parseSiweFields(message);
    const chainId = parsed.ok ? Number(parsed.fields.chainId) : NaN;
    return Number.isSafeInteger(chainId) && chainId > 0 ? chainId : 1;
  }

  function resetDelegationState() {
    preparedData = null;
    siweMessage = '';
    spaceSetup = null;
    ownFolderLine = null;
    spaceReadiness = null;
    permissionOptions = [];
    selectedActionKeys = [];
    editingPermissions = false;
    updatingPermissions = false;
    permissionsEdited = false;
    // Sol MAJOR-9: clear the stable baseline so the next selectKey()
    // start-fresh flow rebuilds it from the new prepared SIWE.
    baselineSiweForReview = null;
    reviewModel = null;
    reviewSelection = new Set<string>();
    // TC-2272: the next prepare starts again from what the request asked for, so the picker's
    // requested window (and the signed-request maximum) is not the previous pick.
    expiryChoiceMs = null;
    expiryChosen = false;
    if (requestedExpiryParam !== null) expiryParam = requestedExpiryParam;
    requestedExpiryParam = null;
    // The next key starts the renewal box afresh (its default tick included).
    renewalDefaulted = false;
    renewalLeaseMs = null;
    passkeyNotice = '';
    passkeyInAppBrowser = false;
    passkeyLinkCopyState = 'idle';
  }

  function showLinkWallet() {
    step = 'link-wallet';
    error = '';
    passkeyNotice = '';
    selectedWallet = null;
  }

  function goBack() {
    selectedKey = null;
    step = 'select-key';
    error = '';
    passkeyNotice = '';
    resetDelegationState();
  }

  const DECLINE_FAILED = 'Could not decline right now. Nothing was changed. Try again.';
  async function declineRequest() {
    if (declining || declined || !approvalRequestMode || !approvalReference) return;
    declining = true;
    error = '';
    passkeyNotice = '';
    try {
      const response = await fetch(
        `${import.meta.env.VITE_API_URL || ''}/api/approval-requests/${approvalRequestId}/deny`,
        sessionFetchInit({
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          redirect: 'error',
          cache: 'no-store',
          referrerPolicy: 'no-referrer',
          body: JSON.stringify({ reference: approvalReference }),
        }),
      );
      if (response.ok) {
        sessionStorage.removeItem(`openkey.approval.${approvalRequestId}`);
        approvalReference = '';
        declined = true;
        done = true;
        emitEmbedResult({ outcome: 'declined' });
      } else if (response.status === 409) {
        stopApproval(approvalStop('S13', { status: response.status }));
      } else if (response.status === 410) {
        // Same end as /load answering expired: the request is gone, so the page shows the expired message alone.
        sessionStorage.removeItem(`openkey.approval.${approvalRequestId}`);
        approvalReference = '';
        approvalRequestLoaded = false;
        stopApproval(approvalStop('S4', { status: response.status, requester: expiredRequesterName }));
      } else {
        error = DECLINE_FAILED;
      }
    } catch {
      error = DECLINE_FAILED;
    } finally {
      declining = false;
    }
  }

  function selectWallet(wallet: EIP6963ProviderDetail) {
    selectedWallet = wallet;
    error = '';
  }

  function getProvider(): any {
    if (selectedWallet) return selectedWallet.provider;
    return (window as any).ethereum;
  }

  async function connectAndLink() {
    const provider = getProvider();
    if (!provider) {
      error = 'No wallet detected. Please install a browser wallet and try again.';
      return;
    }

    linking = true;
    error = '';

    try {
      const accounts: string[] = await provider.request({ method: 'eth_requestAccounts' });
      if (!accounts || accounts.length === 0) {
        throw new OwnerMessageError('No accounts returned from wallet');
      }
      const account = accounts[0];

      const challenge = await api.getLinkChallenge();

      const signature: string = await provider.request({
        method: 'personal_sign',
        params: [challenge.message, account],
      });

      await api.linkWallet({
        address: account,
        signature,
        message: challenge.message,
      });

      // Reload keys and go back to selection
      await loadKeys();
      step = 'select-key';
    } catch (e: any) {
      if (e.code === 4001) {
        error = 'Wallet connection was rejected.';
      } else {
        error = delegateErrorMessage(e);
      }
    } finally {
      linking = false;
    }
  }

  // Wallet chosen by user for external key signing (distinct from selectedWallet used in link-wallet flow)
  let signingWallet = $state<EIP6963ProviderDetail | null>(null);

  function getSigningProvider(): any {
    if (signingWallet) return signingWallet.provider;
    return (window as any).ethereum;
  }

  // TC-4607: Allow on the biometric screen. Renewal is turned off and the chosen length is prepared into the
  // message before it is signed, so what is signed is exactly what was shown.
  async function allowBiometricAccess(durationMs: number) {
    passkeyNotice = '';
    let waited = false;
    if (renewalLeaseMs !== null) {
      await changeRenewal(null);
      if (error || renewalLeaseMs !== null) return;
      waited = true;
    }
    // A fixed plain link already carries the requested length: picking that same length is not a change, and
    // must not re-prepare it as an owner's pick (`expiryChosen`).
    const fixedPlainLink = !linkExpiryChangeable && !approvalRequestMode && !deviceTransactionId;
    if (biometricExpiryNeedsPrepare({ durationMs, expiryChoiceMs, immutableRequestedMs, fixedPlainLink })) {
      await changeApprovalExpiry(durationMs);
      if (error || expiryChoiceMs !== durationMs) return;
      waited = true;
    }
    // The passkey prompt needs the tap that started it. If preparing took that tap away, ask for one more.
    if (waited && passkeyPromptNeeded() && !tapStillCounts()) {
      askForOneMoreTap();
      return;
    }
    approveDelegate();
  }

  // True when Approve will open the passkey prompt.
  function passkeyPromptNeeded() {
    return approvalNeedsPasskeyPrompt(passkeyNeed);
  }

  // Keeps the request on screen and moves focus back to Approve, so the next tap opens the passkey prompt.
  function askForOneMoreTap() {
    error = '';
    passkeyNotice = passkeyPromptCopy.tapAgain;
    void focusApproveControl();
  }

  async function focusApproveControl() {
    await tick();
    if (!actionRow) return;
    const approve = actionRow.querySelector<HTMLButtonElement>('[data-testid="biometric-allow"], button.approve')
      ?? [...actionRow.querySelectorAll<HTMLButtonElement>('button')].at(-1)
      ?? null;
    approve?.focus();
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

  function approveDelegate() {
    passkeyNotice = '';
    if (approveBlockedByFailure) return;
    if (hostNeedsAcknowledgment && !hostAcknowledged) {
      error = 'Confirm that you run or trust this TinyCloud node.';
      return;
    }
    if (!selectedKey || !jwk) {
      error = 'Missing key or JWK parameter.';
      return;
    }
    if (updatingPermissions) {
      error = 'Permissions are still updating.';
      return;
    }
    if (approveBlockedReason) {
      error = approveBlockedReason;
      return;
    }
    if (permissionOptions.length > 0 && selectedActionKeys.length === 0) {
      error = 'At least one permission is required.';
      return;
    }
    // Defense-in-depth: the Approve button is already disabled in this case,
    // but block here too so a stray invocation can't slip through.
    if (walletMismatchReason) {
      stopApproval(approvalStop('S18', { values: stopValues }));
      return;
    }

    if (selectedKey.keyType === 'MANAGED') {
      doManagedDelegate();
    } else {
      // External key: need a wallet to sign
      if (wallets.length > 1 && !signingWallet) {
        // Multiple wallets detected — let user choose
        step = 'choose-wallet';
        error = '';
      } else {
        doExternalDelegate();
      }
    }
  }

  function onSigningWalletSelect(wallet: EIP6963ProviderDetail) {
    signingWallet = wallet;
    error = '';
  }

  function confirmSigningWallet() {
    if (!signingWallet && wallets.length > 0) {
      error = 'Please select a wallet.';
      return;
    }
    doExternalDelegate();
  }

  function backToConsent() {
    step = 'consent';
    error = '';
  }

  function isActionSelected(key: string): boolean {
    return selectedActionKeys.includes(key);
  }

  function selectedActions(permission: DelegatePermission): DelegatePermissionAction[] {
    return permission.actions.filter((action) => isActionSelected(action.key));
  }

  // Translate a capability-review selection into the server's actionKey
  // strings (see reviewSelectionToActionKeys for the ID correlation).
  function mapReviewSelectionToActionKeys(selection: Set<string>): string[] {
    return reviewModel ? reviewSelectionToActionKeys(reviewModel, permissionOptions, selection) : [];
  }

  // Approve signs the last prepared SIWE. If the visible selection differs
  // from it (a narrowing /prepare failed or never ran), block approval until
  // a /prepare for the visible selection succeeds. While one is in flight,
  // `approving` already disables Approve.
  const walletMismatchReason = $derived(
    expectedAddress && !selectedMatchesExpected
      ? `This request is for wallet ${expectedAddressShort}. Choose a key for that wallet, or ask the app or command for a new request.`
      : null,
  );
  const approveBlockedReason = $derived(
    walletMismatchReason ??
    (reviewModel && !updatingPermissions &&
      !preparedMatchesSelection(reviewModel, permissionOptions, reviewSelection, selectedActionKeys)
      ? 'The permissions shown have not been prepared for signing. Change a permission or Reset to try again.'
      : null),
  );

  async function toggleAction(action: DelegatePermissionAction) {
    if (action.required) return;

    const nextKeys = isActionSelected(action.key)
      ? selectedActionKeys.filter((selectedKey) => selectedKey !== action.key)
      : [...selectedActionKeys, action.key];

    if (nextKeys.length === 0) {
      error = 'At least one permission is required.';
      return;
    }

    await updatePermissions(nextKeys);
  }

  async function updatePermissions(nextKeys: string[], forceFinite = false) {
    if (!selectedKey || !jwk) {
      error = 'Missing key or JWK parameter.';
      return;
    }

    updatingPermissions = true;
    error = '';
    passkeyNotice = '';

    try {
      const data = await prepareDelegation(selectedKey, nextKeys, forceFinite);
      if (forceFinite) {
        renewalLeaseMs = null;
      }
      applyPreparedDelegation(data);
      editingPermissions = true;
    } catch (e: any) {
      error = delegateErrorMessage(e, () => updatePermissions(nextKeys, forceFinite), true);
    } finally {
      updatingPermissions = false;
    }
  }

  async function resetPermissions() {
    if (!selectedKey || !jwk) {
      error = 'Missing key or JWK parameter.';
      return;
    }

    updatingPermissions = true;
    error = '';
    passkeyNotice = '';

    try {
      const data = await prepareDelegation(selectedKey);
      applyPreparedDelegation(data);
      editingPermissions = false;
    } catch (e: any) {
      error = delegateErrorMessage(e, resetPermissions, true);
    } finally {
      updatingPermissions = false;
    }
  }

  async function refreshAuthorizationContext(key: EthereumKey, actions: string[]) {
    const data = await prepareDelegation(key, actions);
    const expected = new Set(actions);
    if (!reviewModel || !Array.isArray(data.selectedActionKeys) ||
      data.selectedActionKeys.length !== expected.size ||
      new Set(data.selectedActionKeys).size !== expected.size ||
      !data.selectedActionKeys.every((action: unknown) => typeof action === 'string' && expected.has(action)) ||
      typeof data.authorizationContext?.token !== 'string' || !data.authorizationContext.token ||
      typeof data.prepared?.siwe !== 'string' || !data.prepared.siwe.trim() ||
      !Array.isArray(data.permissions) ||
      !preparedMatchesSelection(reviewModel, data.permissions, reviewSelection, data.selectedActionKeys)) {
      throw new OwnerMessageError('The request could not be prepared with the approved selection.');
    }
    const refreshed = parseCapabilityReview({
      message: data.prepared.siwe,
      signer: reviewModel.signer,
      requester: withLiveRequester(reviewModel, requester)!.requester,
      reason: reviewModel.reason,
      metadataTrust: reviewModel.metadataTrust,
      editable: true,
    });
    const signedActions = selectedServerActionIds(refreshed,
      new Set(refreshed.permissions.flatMap(grant => grant.actions.map(action => action.id))));
    if (refreshed.protocol !== 'tinycloud-siwe-recap' || !refreshed.immutable ||
      refreshed.parseWarnings.some(warning => warning.code !== 'unknown-service') ||
      refreshed.immutable.address.toLowerCase() !== key.address.toLowerCase() ||
      signedActions.length !== expected.size || !signedActions.every(action => expected.has(action))) {
      throw new OwnerMessageError('The refreshed message does not match the approved selection.');
    }
    applyPreparedDelegation(data);
  }

  async function doManagedDelegate(refreshAttempted = false) {
    delegating = true;
    error = '';
    passkeyNotice = '';
    passkeyInAppBrowser = false;
    passkeyLinkCopyState = 'idle';
    const key = selectedKey;
    const actions = [...selectedActionKeys];

    try {
      // Blocker 1: the widget MUST forward the prepared SIWE bytes and the
      // opaque /prepare token to the server so the managed-approval path
      // signs the exact bytes the review UI displayed. Without them the
      // server would regenerate a fresh preview with new
      // issuedAt/expirationTime — different bytes than the user just
      // reviewed. We entered this flow by way of applyPreparedDelegation
      // (see step === 'consent'), so both fields MUST be present. Fail
      // closed rather than silently degrading to the legacy regenerate path.
      if (!preparedData) {
        throw new OwnerMessageError('No prepared session data. Please go back and try again.');
      }
      if (!authorizationContextToken) {
        throw new OwnerMessageError('Missing authorization context token from /prepare. Please restart the delegation.');
      }

      // An offer kept on screen too long is prepared again before the passkey prompt or the step-up dialog opens: the
      // dialog starts its step-up with the same challenge.
      if (key && approvalPasskeyOfferStale(passkeyNeed, passkeyNeedFetchedAt)) {
        await refreshAuthorizationContext(key, actions);
        if (passkeyPromptNeeded() && !tapStillCounts()) {
          askForOneMoreTap();
          return;
        }
      }

      const API_URL = import.meta.env.VITE_API_URL || '';
      // A window without passkeys confirms with an email code or a phone instead.
      const { passkeyAssertion, approvalStepUpId } = await resolveApprovalPasskey(passkeyNeed);
      const body: Record<string, unknown> = {
        keyId: selectedKey!.id,
        jwk,
        host,
        prefix: 'default',
        // Blocker 1: bind the caller-echoed prepared block + selected
        // action set + token so the server signs the exact preview bytes
        // instead of regenerating a new SIWE.
        prepared: preparedData,
        authorizationContextToken,
        selectedActionIds: selectedActionKeys,
        protocolVersion: 1,
        ...(passkeyAssertion ? { passkeyAssertion } : {}),
        ...(approvalStepUpId ? { approvalStepUpId } : {}),
      };
      if (approvalRequestMode) body.approvalRequestId = approvalRequestId;
      if (permissionsEdited) {
        body.actionKeys = selectedActionKeys;
      }
      if (presetGrant) {
        Object.assign(body, presetRequestFields(presetGrant));
      } else {
        if (requestedPermissions.length > 0) {
          body.permissions = requestedPermissions;
        }
        if (requestReason) {
          body.reason = requestReason;
        }
      }
      if (reviewedExpiryParam) {
        body.expiry = reviewedExpiryParam;
        if (expiryChosen) {
          body.expiryChosen = true;
          body.linkExpiry = requestedExpiryParam ?? '';
          if (linkExpiryChangeable) body.expiryChangeable = true;
        }
      }
      if (deviceTransactionId) body.deviceTransactionId = deviceTransactionId;

      const res = await fetch(
        `${API_URL}/api/delegate`,
        sessionFetchInit({
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        }),
      );

      if (!res.ok) throw await readDelegateFailure(res);

      const data = await readDelegateSuccess(res, (body) => body.hostActivated === true || typeof body.delegationHeader?.Authorization === 'string');
      await activateDelegation(data);
      await finishDelegate(data, res.headers.get('date'));
    } catch (cause) {
      const classification = delegateErrorClassification(cause, refreshAttempted);
      if (classification === 'panel-after-failed-refresh') {
        requestExpired = true;
      } else if (classification === 'refresh-once') {
        if (!key) {
          error = delegateErrorMessage(cause);
          return;
        }
        try {
          await refreshAuthorizationContext(key, actions);
        } catch (refreshCause) {
          const refreshClassification = delegateErrorClassification(refreshCause, true);
          if (refreshClassification === 'panel-after-failed-refresh') requestExpired = true;
          else error = delegateErrorMessage(refreshCause, () => doManagedDelegate());
          return;
        }
        // The passkey prompt needs a fresh tap: keep the refreshed request on screen and ask for one.
        if (passkeyPromptNeeded()) {
          askForOneMoreTap();
          return;
        }
        await doManagedDelegate(true);
      } else {
        error = delegateErrorMessage(cause, () => doManagedDelegate());
        // The refused challenge is spent: prepare again for a new one, and keep the API's words on screen.
        if (key && isPasskeyApprovalRefusal(cause)) {
          const refusal = error;
          try { await refreshAuthorizationContext(key, actions); } catch { /* the next Approve is refused with the API's words */ }
          error = refusal;
        }
      }
    } finally {
      delegating = false;
    }
  }

  async function doExternalDelegate(refreshAttempted = false) {
    if (!preparedData) {
      error = 'No prepared session data. Please go back and try again.';
      return;
    }
    if (approveBlockedReason) {
      error = approveBlockedReason;
      return;
    }
    // Sign and complete exactly what is prepared now: a /prepare response
    // landing during the wallet prompts must not change the signed bytes or
    // the selection reported with them.
    const prepared = preparedData;
    const contextToken = authorizationContextToken;
    const selectedActionIds = [...selectedActionKeys];
    const edited = permissionsEdited;
    const key = selectedKey;

    delegating = true;
    error = '';
    passkeyNotice = '';

    try {
      const provider = getSigningProvider();
      if (!provider) {
        throw new OwnerMessageError(STOPS.S32.lines.noWallet);
      }

      // Try each wallet to find the matching account
      let matchingAccount: string | undefined;
      let matchingProvider = provider;

      // If multiple wallets and no explicit choice, try all of them
      const providersToTry = signingWallet
        ? [signingWallet.provider]
        : wallets.length > 0
          ? wallets.map(w => w.provider)
          : [provider];

      for (const p of providersToTry) {
        try {
          const accounts: string[] = await p.request({ method: 'eth_requestAccounts' });
          const found = accounts.find(
            (a: string) => a.toLowerCase() === selectedKey!.address.toLowerCase()
          );
          if (found) {
            matchingAccount = found;
            matchingProvider = p;
            break;
          }

          // Try requesting more accounts
          try {
            await p.request({
              method: 'wallet_requestPermissions',
              params: [{ eth_accounts: {} }],
            });
            const moreAccounts: string[] = await p.request({ method: 'eth_accounts' });
            const found2 = moreAccounts.find(
              (a: string) => a.toLowerCase() === selectedKey!.address.toLowerCase()
            );
            if (found2) {
              matchingAccount = found2;
              matchingProvider = p;
              break;
            }
          } catch {
            // wallet_requestPermissions not supported or rejected
          }
        } catch {
          // This provider failed, try next
        }
      }

      if (!matchingAccount) {
        throw new OwnerMessageError(
          fill(STOPS.S32.lines.walletLacks, { short: shortWallet(selectedKey!.address) }),
        );
      }

      const signature: string = await matchingProvider.request({
        method: 'personal_sign',
        params: [prepared.siwe, matchingAccount],
      });

      const API_URL = import.meta.env.VITE_API_URL || '';
      const compRes = await fetch(
        `${API_URL}/api/delegate/complete`,
        sessionFetchInit({
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
          prepared,
          signature,
          host,
          jwk,
          edited,
          // Forward the requested baseline so the server checks the signed
          // SIWE against it; without it the server checks the own folder. A
          // preset link sends its preset ID and `did`, which the server expands.
          ...(presetGrant
            ? presetRequestFields(presetGrant)
            : {
                reason: requestReason || undefined,
                ...(requestedPermissions.length > 0 ? { permissions: requestedPermissions } : {}),
              }),
          // Versioned protocol: echo the /prepare token so the server can
          // re-verify every bound invariant (user, key, JWK, host, immutable
          // SIWE fields, allowed action set, required action set).
          ...(contextToken
            ? {
                authorizationContextToken: contextToken,
                selectedActionIds,
              }
            : {}),
          ...(deviceTransactionId ? { deviceTransactionId } : {}),
          ...(approvalRequestMode ? { approvalRequestId } : {}),
          }),
        }),
      );

      if (!compRes.ok) throw await readDelegateFailure(compRes);

      let serverDate = compRes.headers.get('date');
      let data = await readDelegateSuccess(compRes, (body) =>
        body.hostActivated === true || typeof body.delegationHeader?.Authorization === 'string' || !!body.renewalSignature,
      );
      if (data.renewalSignature) {
        // TC-2933: the wallet signs the renewal lease too; declining it approves nothing.
        renewalSigningMs = data.renewalSignature.leaseLifetimeSeconds * 1000;
        let leaseSignature: string;
        try {
          leaseSignature = await matchingProvider.request({
            method: 'personal_sign',
            params: [data.renewalSignature.message, matchingAccount],
          });
        } catch {
          throw new OwnerMessageError(RENEWAL_NOT_SET_UP);
        } finally {
          renewalSigningMs = null;
        }
        const leaseRes = await fetch(
          `${API_URL}/api/approval-requests/${approvalRequestId}/renewal-signature`,
          sessionFetchInit({
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ signature: leaseSignature }),
          }),
        );
        if (!leaseRes.ok) throw new OwnerMessageError(RENEWAL_NOT_SET_UP);
        serverDate = leaseRes.headers.get('date');
        data = await leaseRes.json();
      }
      await activateDelegation(data);
      await finishDelegate(data, serverDate);
    } catch (cause) {
      const classification = delegateErrorClassification(cause, refreshAttempted);
      if (classification === 'panel-after-failed-refresh') {
        requestExpired = true;
      } else if (classification === 'refresh-once') {
        if (!key) {
          error = delegateErrorMessage(cause);
          return;
        }
        try {
          await refreshAuthorizationContext(key, selectedActionIds);
        } catch (refreshCause) {
          const refreshClassification = delegateErrorClassification(refreshCause, true);
          if (refreshClassification === 'panel-after-failed-refresh') requestExpired = true;
          else error = delegateErrorMessage(refreshCause, () => doExternalDelegate());
          return;
        }
        // A fresh prepare changes the signed bytes; obtain a fresh wallet signature.
        await doExternalDelegate(true);
      } else if (cause && typeof cause === 'object' && 'code' in cause && cause.code === 4001) {
        error = STOPS.S32.lines.walletDeclined;
      } else {
        error = delegateErrorMessage(cause, () => doExternalDelegate());
      }
    } finally {
      delegating = false;
    }
  }

  // Shows a code from the API and starts its countdown; false, and nothing shown, when the reply holds no code.
  function showShortCode(minted: any, serverDate: string | null): boolean {
    if (typeof minted?.code !== 'string' || !/^[a-z2-7]{4}-[a-z2-7]{4}$/i.test(minted.code)) return false;
    const remainingMs = typeof minted.expiresAt === 'string' ? remainingFromServerClock(minted.expiresAt, serverDate) : null;
    shortCode = minted.code.toUpperCase();
    codeCountdown = null;
    // Read at receipt: the countdown runs on the monotonic clock from here.
    codeDeadline = performance.now() + (remainingMs ?? 300_000);
    return true;
  }

  // Mints a short code for this delegation. The first mint records a refusal for the
  // fallback text; a renewal (reportError) shows its own retry line instead.
  async function mintShortCode(payload: any, reportError = false) {
    codeRenewFailed = false;
    try {
      const API_URL = import.meta.env.VITE_API_URL || '';
      const response = await fetch(
        `${API_URL}/api/delegation-codes`,
        sessionFetchInit({
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ delegation: publicDelegationForCode(payload) }),
        }),
      );
      if (!response.ok) {
        if (!reportError) {
          const body: unknown = await response.json().catch(() => null);
          const code = typeof body === 'object' && body !== null && 'code' in body ? body.code : undefined;
          shortCodeFailure = { status: response.status, code };
        }
        throw new Error('Mint request failed');
      }
      if (!showShortCode(await response.json(), response.headers.get('date'))) throw new Error('Invalid code response');
    } catch {
      // The full delegation remains available when the broker is unreachable.
      if (reportError) codeRenewFailed = true;
    }
  }

  async function getNewCode() {
    if (!codeCountdown?.expired || codeRenewing || delegationExpired || !delegationPayload) return;
    codeRenewing = true;
    try {
      await mintShortCode(delegationPayload, true);
    } finally {
      codeRenewing = false;
    }
  }
  async function finishDelegate(data: any, serverDate: string | null = null) {
    const payload = permissionsEdited ? { ...data, edited: true } : data;
    spaceReadiness = spaceReadinessResult(payload, spaceSetup);
    if (approvalRequestMode) {
      // The authenticated API has durably encrypted and saved this exact
      // delegation before returning; the CLI independently verifies and ACKs.
      if (codeHandoff) showShortCode(data.approvalCode, serverDate);
      done = true;
      step = 'done';
      sessionStorage.removeItem(`openkey.approval.${approvalRequestId}`);
      if (codeHandoff) {
        if (shortCode) emitEmbedResult({ outcome: 'approved', code: shortCode, shortCode });
      } else {
        emitEmbedResult({ outcome: 'approved' });
      }
      return;
    }

    if (deviceTransactionId) {
      const API_URL = import.meta.env.VITE_API_URL || '';
      const delegationExpiresAt = payload.expiresAt ?? payload.expirationTime ?? payload.expiry;
      if (typeof delegationExpiresAt !== 'string') throw new OwnerMessageError('The approved delegation has no expiry binding.');
      // The owner may have unchecked capabilities: bind and relay exactly
      // what the signed delegation grants, in the request's manifest form.
      const approvedPermissions = approvedDevicePermissions(requestedPermissions, payload.permissions);
      const relay = await encryptDeviceRelay({ ...payload, permissions: approvedPermissions });
      let response: Response;
      try {
        response = await fetch(
          `${API_URL}/api/device-authorizations/${encodeURIComponent(deviceTransactionId)}/approve`,
          sessionFetchInit({
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
            relay,
            binding: {
              transactionId: deviceTransactionId,
              sessionDid: did,
              nodeOrigin: host,
              shareOrigin: deviceShareOrigin,
              permissions: approvedPermissions,
              delegationExpiresAt,
            },
            }),
          }),
        );
      } catch {
        throw new DeviceRelayDeliveryError(null, undefined);
      }
      if (!response.ok) {
        const body: unknown = await response.json().catch(() => null);
        if (isTermsRequired(response.status, body)) termsRefused();
        const fields = body && typeof body === 'object' ? body as { error?: unknown; code?: unknown } : null;
        const code = safeCode(fields?.error) ?? fields?.code;
        throw new DeviceRelayDeliveryError(response.status, code);
      }
      done = true;
      step = 'done';
      return;
    }

    if (approvedCallback) {
      callbackInFlight = true;
      try {
        const cbRes = await fetch(approvedCallback, {
          method: 'POST',
          // A redirect must not carry the delegation to another address.
          redirect: 'error',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });

        if (!cbRes.ok) {
          throw new Error('Failed to send delegation data to CLI');
        }

        done = true;
        step = 'done';
        return;
      } catch {
        callbackFailed = true;
      } finally {
        callbackInFlight = false;
      }
    }

    pasteCode = delegationPasteCode(payload);
    delegationPayload = Object.freeze(payload);
    await mintShortCode(payload);
    done = true;
    step = 'done';
    const bestCode = shortCode || pasteCode;
    if (bestCode) {
      emitEmbedResult({
        outcome: 'approved',
        code: bestCode,
        ...(shortCode ? { shortCode } : {}),
        ...(pasteCode ? { fullCode: pasteCode } : {}),
      });
    }
  }

  async function signInWithPasskey() {
    signingIn = true;
    error = '';
    try {
      const result = await authClient.signIn.passkey();
      if (result.error) {
        error = authErrorMessage(result.error, 'Passkey sign-in failed');
      } else {
        resumeSignIn();
      }
    } catch (e: any) {
      error = delegateErrorMessage(e);
    } finally {
      signingIn = false;
    }
  }

  // Activates on the nodes the owner's signed location record lists read-write for the requested space (both, when
  // the owner's own node and TinyCloud hosting sync); with no record, the requested host as before.
  async function activateDelegation(data: { hostActivated?: boolean; spaceId?: unknown; delegationHeader?: { Authorization: string } }): Promise<void> {
    const hostActivated = data.hostActivated === true;
    const plan = await delegateActivationPlan({
      spaceId: typeof data.spaceId === 'string' ? data.spaceId : preparedData?.spaceId,
      requestedHost: host,
      hostActivated,
      apiUrl: import.meta.env.VITE_API_URL || '',
    });
    if (plan.hosts.length === 0) return;
    if (!data.delegationHeader) {
      console.warn('[Delegate] Browser activation skipped: no delegation header');
      return;
    }
    const delegationHeader = data.delegationHeader;
    await Promise.all(plan.hosts.map((target) => activateWithHost(target, delegationHeader)));
  }

  async function activateWithHost(
    targetHost: string,
    delegationHeader: { Authorization: string }
  ): Promise<void> {
    try {
      const res = await fetch(`${targetHost}/delegate`, {
        method: 'POST',
        headers: delegationHeader,
      });
      if (!res.ok) {
        const errorText = await res.text().catch(() => res.statusText);
        console.warn(`[Delegate] Browser activation warning: ${errorText}`);
      }
    } catch (e) {
      console.warn(`[Delegate] Browser activation failed:`, e);
    }
  }

  // The end pages. `requesterName` is the app or command named now, by the live requester.
  const requesterName = $derived(requester?.displayName ?? '');
  // The full code was opened in place of the short one; its countdown no longer ends the page.
  let fullCodeOpen = $state(false);
  const codeExpired = $derived(!!shortCode && !!codeCountdown?.expired && !fullCodeOpen);
  // The page ends on a code to copy, not on the receipt.
  const codeStep = $derived(!!pasteCode || (codeHandoff && !!shortCode));
  const codeLine = $derived(
    callbackFailed ? fill(CODE.lineNotReached, { destination: codeDestinationWord() })
      : !shortCode ? CODE.lineNoShortCode
      : !requesterName ? fill(CODE.lineUnnamed, { destination: codeDestinationWord() })
      : fill(CODE.line, { requester: requesterName }),
  );
  const codeSupport = $derived(!shortCode && shortCodeFailure ? supportLine(shortCodeFailure) : '');
  // Only what this page knows for certain: what was signed, with which key, and where it went.
  const receiptRows = $derived.by(() => {
    const words = DONE.receipt;
    const rows: ReceiptRow[] = [];
    const count = selectedActionKeys.length;
    if (count > 0) {
      const permissions = fill(count === 1 ? words.permissions.one : words.permissions.other, { n: count });
      const spaces = new Set(selectedActionKeys.map((key) => key.split('\0')[1]));
      const spaceId = typeof preparedData?.spaceId === 'string' ? preparedData.spaceId : '';
      const space = spaces.size === 1 && spaces.has(spaceId) ? spaceId.split(':').at(-1) : '';
      rows.push({ label: words.access, value: space ? fill(words.inSpace, { permissions, space }) : permissions });
    }
    if (delegationExpiresAt) rows.push({ label: words.ends, value: formatLocalAccessEnd(delegationExpiresAt) });
    if (selectedKey && keys.length > 1) {
      rows.push({ label: words.signedWith, value: `${selectedKey.label ?? `Key ${selectedKey.keyIndex}`} ${formatAddress(selectedKey.address)}` });
    }
    const sentTo = approvalRequestMode ? (requesterName && !codeHandoff ? fill(words.sentToValues.requester, { requester: requesterName }) : '')
      : deviceTransactionId ? words.sentToValues.terminalThatShowedCode
      : approvedCallback ? (isLoopbackHostname(new URL(approvedCallback).hostname)
        ? words.sentToValues.terminalThisDevice
        : fill(words.sentToValues.host, { host: new URL(approvedCallback).host }))
      : '';
    if (sentTo) rows.push({ label: words.sentTo, value: sentTo });
    return rows;
  });

  function formatAddress(address: string): string {
    return `${address.slice(0, 6)}...${address.slice(-4)}`;
  }

  const wanted = $derived(expectedAddress ? shortWallet(expectedAddress) : '');
  const stopValues: Record<string, string> = $derived({
    email: effectiveSession?.user.email ?? '',
    wanted,
    keyName: selectedKey ? stopKeyName(selectedKey) : '',
  });
  const linkStop = $derived.by(() => {
    if (presetStop) return presetStop;
    if (preparedStorageError) return approvalStop('S2');
    if (preparedMode) return null;
    if (preparedTransport) {
      if ($page.url.search === '?transportVersion=2') return approvalStop('S3');
      const version = safeCode($page.url.searchParams.get('transportVersion'));
      return approvalStop('S12', { values: version ? { value: version } : {} });
    }
    if (incompleteLegacyRequest || relayInvalid) return approvalStop('S1', { legacy: incompleteLegacyRequest });
    if (permissionsParamError) return approvalStop('S11');
    if (callbackCheck?.ok === false) {
      return approvalStop('S9', { unsafeCallback: !callbackCheck.endpoint, values: { originPath: callbackCheck.endpoint ?? '' } });
    }
    if (hostCheck?.ok === false) return approvalStop('S10', { values: { host: hostCheck.hostname ?? '' } });
    if (requestSigner.kind === 'conflict') return approvalStop('S8', { values: { owners: requestSigner.owners.join(', ') } });
    return null;
  });
  const walletMissing = $derived(step === 'select-key' && preselectAttempted && !effectiveSessionPending && effectiveSession &&
    expectedAddress && !keys.some((key) => key.address.toLowerCase() === expectedAddress));
  const stop = $derived(linkStop ?? failure?.view
    ?? (requestExpired ? approvalStop('S4', { requester: expiredRequesterName }) : null)
    ?? (walletMissing ? approvalStop('S17', { values: { ...stopValues, wanted: fill(STOP_PARTS.wantsWallet, { short: wanted }) } }) : null));

  async function retryStop() {
    const retry = failure?.retry;
    failure = null;
    await retry?.();
  }

  function resumeSignIn() {
    if (sessionEnded) {
      bootstrapSession = null;
      bootstrapSessionKnown = false;
      clearApprovalPreload();
      keys = [];
      keysLoaded = false;
      loading = true;
      preselectAttempted = false;
      goBack();
    }
    sessionEnded = false;
  }

  async function switchAccount() {
    if (embedded) {
      await revokeEmbeddedSession().catch(() => null);
      clearSessionToken();
      embedSession = null;
      embedBootstrapKeys = null;
      termsGate.follow(null);
      bootstrapSession = null;
      bootstrapSessionKnown = false;
      clearApprovalPreload();
      keys = [];
      keysLoaded = false;
      loading = true;
      preselectAttempted = false;
      failure = null;
      goBack();
      return;
    }
    const result = await authClient.signOut().catch(() => null);
    if (!result || result.error) return;
    bootstrapSession = null;
    bootstrapSessionKnown = false;
    clearApprovalPreload();
    keys = [];
    keysLoaded = false;
    loading = true;
    preselectAttempted = false;
    failure = null;
    goBack();
  }

  // What the page shows while it waits, and where it is in the three steps.
  type LoaderPhase = 'link' | 'session' | 'keys' | 'prepare';
  // svelte-ignore state_referenced_locally
  const loaderPhases: readonly LoaderPhase[] = approvalRequestMode || (deviceTransactionId && !deviceRecord)
    ? ['link', 'session', 'keys', 'prepare']
    : ['session', 'keys', 'prepare'];
  const embedTermsBlocking = $derived(embedded && !!effectiveSession && !sessionEnded && $termsGate.phase !== 'open');
  const showLoader = $derived(
    step !== 'done' && !embedTermsBlocking && (deviceLinkPending || effectiveSessionPending || (!!effectiveSession && !sessionEnded && (loading || preparing))),
  );
  const showSignIn = $derived(step !== 'done' && !showLoader && (!effectiveSession || sessionEnded));
  const loaderLit: LoaderPhase = $derived(
    deviceLinkPending || (approvalRequestMode && approvalRequestLoading) ? 'link'
      : !dispatchReady || effectiveSessionPending ? 'session'
      : preparing ? 'prepare' : 'keys',
  );
  const slipAt = $derived(showLoader ? 0 : showSignIn ? 1 : step === 'done' ? (codeStep ? 3 : 4) : 2);
  const slipLast = $derived(step === 'done' && codeStep ? 'code' : deviceTransactionId ? 'terminal' : 'agent');
  const chipEmail = $derived(!showLoader && !showSignIn && step !== 'done' ? (effectiveSession?.user.email ?? null) : null);
</script>

<div bind:this={embedRootEl} class={embedded ? 'w-full' : 'contents'}>
{#if approvalRequestMode && !approvalRequestLoaded && approvalRequestLoading}
  <Slip {embedded} at={0} center>
    <Loader phases={loaderPhases} lit="link" />
  </Slip>
{:else if !dispatchReady}
  <Slip {embedded} at={0} center>
    <Loader phases={loaderPhases} lit={loaderLit} />
  </Slip>
{:else if stop}
  <Slip {embedded} at={linkStop || !approvalRequestLoaded && approvalRequestMode ? 1 : 2} last={slipLast} stopped
    email={linkStop ? null : effectiveSession?.user.email} onSignOut={switchAccount}>
    {#key stop}
      <StopPage {stop}
        wanted={stop.id === 'S18' ? (failure?.wantedWallet ?? wanted) : stop.id === 'S17' ? wanted : ''}
        compared={stop.id === 'S17' ? compareWallets(keys) : stop.id === 'S18' && selectedKey ? compareWallets([selectedKey]) : []}
        retry={failure?.retry ? retryStop : undefined}
        {switchAccount}
        linkWallet={showLinkWallet}
        chooseKey={() => { failure = null; goBack(); }}
      />
    {/key}
  </Slip>
{:else if declined}
  <Slip {embedded} at={3} last="agent" center>
    <DonePage outcome="declined" requester={requesterName} line={requester ? '' : UNVERIFIED_REQUESTER.declinedLine} />
  </Slip>
{:else if deviceCodeMismatch}
  <Slip {embedded} at={2} last="terminal" center email={effectiveSession?.user.email ?? null} onSignOut={switchAccount}>
    <div class="mt-1 mb-[18px] grid h-[52px] w-[52px] place-items-center rounded-full border border-red-line bg-red-wash text-[#b42318]" aria-hidden="true">
      <Icon name="x" class="h-[26px] w-[26px] [stroke-width:2.2]" />
    </div>
    <h1 use:focusHeading class="m-0 mb-2.5 text-[25px] leading-[1.17] font-bold tracking-[-0.012em] text-balance text-surface-950">{DEVICE.noHeading}</h1>
    <p class="m-0 mb-3.5 text-pretty">{DEVICE.noLine}</p>
    <div class="grid w-full gap-2.5">
      <CloseTabButton />
      <Button variant="ghost" class="w-full" onclick={() => { deviceCodeMismatch = false; }}>{DEVICE.noMisread}</Button>
    </div>
  </Slip>
{:else if registryPublishRequest}
  <RegistryPublishApproval
    request={registryPublishRequest}
    {embedded}
    {embedSession}
    {embedSessionPending}
    onEmbedAuthenticated={refreshEmbedSession}
    onEmbedSignOut={switchAccount}
    onEmbedClose={postEmbedClose}
    onApproved={() => {
      sessionStorage.removeItem(`openkey.approval.${approvalRequestId}`);
      registryPublishRequest = { ...registryPublishRequest!, approved: true };
      emitEmbedResult({ outcome: 'approved' });
    }}
    onDeclined={() => {
      sessionStorage.removeItem(`openkey.approval.${approvalRequestId}`);
      registryPublishRequest = { ...registryPublishRequest!, denied: true };
      emitEmbedResult({ outcome: 'declined' });
    }}
  />
{:else if spaceHostRequest}
  <SpaceHostApproval
    request={spaceHostRequest}
    {embedded}
    {embedSession}
    {embedSessionPending}
    onEmbedAuthenticated={refreshEmbedSession}
    onEmbedSignOut={switchAccount}
    onEmbedClose={postEmbedClose}
    onApproved={() => {
      sessionStorage.removeItem(`openkey.approval.${approvalRequestId}`);
      spaceHostRequest = { ...spaceHostRequest!, approved: true };
      emitEmbedResult({ outcome: 'approved' });
    }}
    onDeclined={() => {
      sessionStorage.removeItem(`openkey.approval.${approvalRequestId}`);
      spaceHostRequest = { ...spaceHostRequest!, denied: true };
      emitEmbedResult({ outcome: 'declined' });
    }}
  />
{:else if preparedMode}
  {#if ownerRevocationMode || ownerRevocationSelected}
    <OwnerRevocationHandoff encoded={preparedFragment} onClear={() => { ownerRevocationSelected = true; preparedFragment = ''; }} />
  {:else}
    <PreparedHandoff encoded={preparedFragment} onClear={() => { preparedFragment = ''; }} />
  {/if}
{:else}
<Slip {embedded} at={slipAt} last={slipLast} stopped={!codeHandoff && codeExpired && delegationExpired} center={showLoader || step === 'done'} email={chipEmail} onSignOut={switchAccount}>
      {#if step === 'done' && pasteCode}
        <CodeBox
          {shortCode}
          fullCode={pasteCode}
          eyebrow={CODE.eyebrow}
          line={codeLine}
          countdown={codeCountdown}
          announcement={codeAnnouncement}
          expired={codeExpired}
          approvalEnded={delegationExpired}
          onNewCode={getNewCode}
          newCodeBusy={codeRenewing}
          newCodeFailed={codeRenewFailed}
          bind:showFull={fullCodeOpen}
          support={codeSupport}
          spaceNote={spaceReadiness}
        />
      {:else if step === 'done' && codeStep}
        <CodeBox
          savedApproval
          {shortCode}
          eyebrow={CODE.eyebrow}
          line={codeLine}
          countdown={codeCountdown}
          announcement={codeAnnouncement}
          expired={codeExpired}
          spaceNote={spaceReadiness}
        />
      {:else if step === 'done'}
        <DonePage outcome="approved" requester={requesterName} returnTo={requester?.returnTo} line={codeHandoff ? CODE.savedLine : requester ? '' : UNVERIFIED_REQUESTER.approvedLine} rows={receiptRows} spaceNote={spaceReadiness} />
        {#if embedded && initiallyApproved}
          <div class="mt-3 grid w-full gap-2">
            {#if !codeHandoff}
              <Button class="w-full" onclick={() => emitEmbedResult({ outcome: 'approved' })}>Confirm in TinyCloud One</Button>
            {/if}
            <Button variant="secondary" class="w-full" onclick={postEmbedClose}>Return to app</Button>
          </div>
        {/if}

      {:else if embedTermsBlocking}
        <TermsGate surface="embed" layoutReady={true} onsignedout={() => handleEmbedSignedOut(true)} />

      {:else if showLoader}
        <Loader phases={loaderPhases} lit={loaderLit} />

      {:else if showSignIn}
        {#if embedded}
          <EmbeddedSignIn
            prompt="Sign in to OpenKey to review and approve this request."
            note={sessionEnded ? SIGN_IN_AGAIN_TO_AGREE : (error || null)}
            passkeysSupported={passkeysSupportedInRuntime()}
            onauthenticated={() => void refreshEmbedSession()}
          />
        {:else}
          <SignInCard
            emailHref={emailSignInHref}
            {registerHref}
            {error}
            {signingIn}
            signedOut={sessionEnded}
            onPasskey={signInWithPasskey}
            onBegin={() => { error = ''; }}
            onSignedIn={resumeSignIn}
          />
        {/if}

      {:else if step === 'link-wallet'}
        <!-- Link external wallet -->
        <header class="mb-5">
          <h1 class="text-lg font-semibold text-surface-900">Link External Wallet</h1>
          <p class="text-surface-500 text-sm mt-1">Connect a browser wallet to your account</p>
        </header>

        {#if error}
          <div class="w-full bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-xl mb-4 text-sm" role="alert">
            {error}
            {#if biometricReleaseLink}
              <a class="ml-1 font-medium underline" href={biometricReleaseLink} data-testid="biometric-release-link">Sign the voiceprint release</a>
            {/if}
          </div>
        {/if}

        <div class="flex flex-col gap-4">
          <p class="text-surface-500 text-sm">
            Select a wallet to link. You'll sign a verification message.
          </p>

          {#if wallets.length > 0}
            <div class="flex flex-col gap-2">
              {#each wallets as wallet}
                <button
                  class="flex items-center gap-3 p-3 bg-white border rounded-xl w-full text-left cursor-pointer transition-all hover:bg-surface-50"
                  class:border-surface-900={selectedWallet?.info.uuid === wallet.info.uuid}
                  class:bg-surface-50={selectedWallet?.info.uuid === wallet.info.uuid}
                  class:border-surface-200={selectedWallet?.info.uuid !== wallet.info.uuid}
                  onclick={() => selectWallet(wallet)}
                >
                  <img src={wallet.info.icon} alt={wallet.info.name} class="w-8 h-8 rounded" />
                  <span class="text-surface-900 font-medium text-sm">{wallet.info.name}</span>
                </button>
              {/each}
            </div>
          {:else}
            <div class="bg-amber-50 border border-amber-200 text-amber-700 px-4 py-3 rounded-xl text-sm">
              No wallet detected. Please install a browser wallet.
            </div>
          {/if}

          <div class="flex gap-3 mt-1">
            <Button variant="secondary" onclick={goBack} disabled={linking} class="flex-1 rounded-xl">
              Back
            </Button>
            <Button onclick={connectAndLink} disabled={linking || (wallets.length > 0 && !selectedWallet) || wallets.length === 0} class="flex-1 rounded-xl">
              {linking ? 'Linking...' : 'Connect Wallet'}
            </Button>
          </div>
        </div>

      {:else if step === 'choose-wallet' && selectedKey}
        <!-- Wallet selection for external key signing -->
        <header class="mb-5">
          <h1 class="text-lg font-semibold text-surface-900">Choose Wallet</h1>
          <p class="text-surface-500 text-sm mt-1">Select the wallet that holds <code class="font-mono text-xs">{formatAddress(selectedKey.address)}</code></p>
        </header>

        {#if error}
          <div class="w-full bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-xl mb-4 text-sm" role="alert">
            {error}
            {#if biometricReleaseLink}
              <a class="ml-1 font-medium underline" href={biometricReleaseLink} data-testid="biometric-release-link">Sign the voiceprint release</a>
            {/if}
          </div>
        {/if}

        <div class="flex flex-col gap-3">
          {#each wallets as wallet}
            <button
              class="flex items-center gap-3 p-3 bg-white border rounded-xl w-full text-left cursor-pointer transition-all hover:bg-surface-50"
              class:border-surface-900={signingWallet?.info.uuid === wallet.info.uuid}
              class:bg-surface-50={signingWallet?.info.uuid === wallet.info.uuid}
              class:border-surface-200={signingWallet?.info.uuid !== wallet.info.uuid}
              onclick={() => onSigningWalletSelect(wallet)}
            >
              <img src={wallet.info.icon} alt={wallet.info.name} class="w-8 h-8 rounded" />
              <span class="text-surface-900 font-medium text-sm">{wallet.info.name}</span>
              {#if signingWallet?.info.uuid === wallet.info.uuid}
                <svg class="w-5 h-5 text-surface-900 ml-auto" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                  <path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
              {/if}
            </button>
          {/each}

          <div class="flex gap-3 mt-1">
            <Button variant="secondary" onclick={backToConsent} disabled={delegating} class="flex-1 rounded-xl">
              Back
            </Button>
            <Button onclick={confirmSigningWallet} disabled={delegating || !signingWallet} class="flex-1 rounded-xl">
              {#if delegating}
                Signing...
              {:else}
                Continue
              {/if}
            </Button>
          </div>
        </div>

      {:else if step === 'consent' && selectedKey}
        {#snippet deviceCodeBanner()}
          <section
            class="flex flex-col items-center rounded-xl border border-surface-200 bg-surface-50/60 px-2.5 py-3 text-center"
            aria-label={DEVICE.eyebrow}
          >
            <p class="m-0 mb-1 text-[11px] font-semibold tracking-[0.09em] text-surface-500 uppercase">{DEVICE.eyebrow}</p>
            <p class="m-0 mb-1 text-[15px] font-semibold text-surface-950">{DEVICE.headingCode}</p>
            <CodeTiles code={deviceCodeFormatted} compact />
          </section>
        {/snippet}

        <!--
          CLI-only facts. With a review model they render in the shared
          SigningApproval context slot, which also owns the header, reason,
          signer line and the single error display (TC-659).
        -->
        {#snippet cliContext()}
        {#if selectedKey}
        {#if expectedAddress && !selectedMatchesExpected}
          <div class="w-full bg-amber-50 border border-amber-200 text-amber-800 px-4 py-3 rounded-xl text-sm" role="alert">
            <div class="font-medium mb-1">Wallet mismatch</div>
            <p class="leading-relaxed">
              This request is for wallet
              <code class="font-mono text-xs">{expectedAddressShort}</code>,
              but the key you picked is for
              <code class="font-mono text-xs">{formatAddress(selectedKey.address)}</code>.
              Choose a key for
              <code class="font-mono text-xs">{expectedAddressShort}</code>,
              or ask the app or command for a new request.
            </p>
            <button
              type="button"
              class="mt-2 text-xs text-amber-900 underline bg-transparent border-none cursor-pointer p-0"
              onclick={goBack}
            >
              Choose a different wallet
            </button>
          </div>
        {/if}

        {#if deviceTransactionId}
          <DeviceRequestNotice nodeOrigin={host} shareOrigin={deviceShareOrigin} expiry={reviewedExpiryParam} />
        {:else}
          <DelegateLinkNotice {host} hostRecognized={!hostNeedsAcknowledgment} callback={approvedCallback} requesterRelay={approvalRequestMode} relayTo={requester?.displayName} expiresAt={delegationExpiresAt} showExpires={!(reviewModel?.immutable && reviewModel.protocol === 'tinycloud-siwe-recap')} bind:acknowledged={hostAcknowledged} />
        {/if}

        {#if selectedKey.keyType === 'EXTERNAL'}
          <div class="p-3 bg-blue-50 border border-blue-200 rounded-xl text-sm text-blue-700" role={renewalSigningMs !== null ? 'status' : undefined}>
            {#if renewalSigningMs !== null}
              Sign once more to turn on renewal for up to {formatDuration(renewalSigningMs)}
            {:else}
              Your browser wallet will prompt you to sign a message to authorize this delegation.
            {/if}
            {#if deviceRenewalMaxLeaseMs !== null}
              <p>Your wallet signs in for a set time, so this device's access ends at the time shown.</p>
            {/if}
          </div>
        {/if}
        {#if ownFolderLine}
          <div role="note" class="p-3 border rounded-xl text-sm bg-surface-50 border-surface-200 text-surface-700">{ownFolderLine}</div>
        {/if}
        {#if spaceSetup?.plan === 'setup'}
          <!-- The server says the account has no space and this approval sets it up: said once, in place of the generic setup note. -->
          <div role="note" class="p-3 border rounded-xl text-sm bg-blue-50 border-blue-200 text-blue-700">
            {OWN_PAGE_APPROVAL.creates}
          </div>
        {:else if spaceSetup}
          <div role="note" class="p-3 border rounded-xl text-sm bg-surface-50 border-surface-200 text-surface-700">
            {spaceSetupNoticeText(spaceSetup)}
          </div>
        {/if}
        <DelegateSigningHint show={showLoopbackHint} />
        {/if}
        {/snippet}

        {#if reviewModel && biometricClassification?.hasBiometric}
          <!-- TC-4607: biometric access has its own screen: match-only, unbundled, at most 12 months, no renewal. -->
          <!-- The same link, node and wallet facts as the shared card, including the node acknowledgment. -->
          {#if deviceMerged}
            <div class="mb-4">{@render deviceCodeBanner()}</div>
          {/if}
          <div class="mb-4 flex flex-col gap-3">{@render cliContext()}</div>
          <div bind:this={actionRow}>
            <BiometricPermissionView
              reviewModel={reviewModelShown ?? reviewModel}
              requester={requester ? { displayName: requester.displayName } : null}
              verifiedRequester={Boolean(requester) && requester?.displayName !== CLI_REQUESTER.displayName}
              requestedDurationMs={biometricDurations.requestedMs}
              maxDurationMs={biometricDurations.maxMs}
              approving={delegating || updatingPermissions}
              {declining}
              notice={passkeyNotice || null}
              error={error || null}
              releaseHref={biometricReleaseLink}
              onallow={(choice) => void allowBiometricAccess(choice.durationMs)}
              ondeny={() => (approvalRequestMode ? void declineRequest() : deviceMerged ? handleDeviceCodeMismatch() : goBack())}
            />
          </div>
          <ApprovalSkipStatus need={passkeyNeed} onstopped={reloadPasskeyOffer} class="mt-4" />
        {:else if reviewModel}
          <!--
            Shared authorization view: the same SigningApproval content as the
            widget popup and iframe. CliSigningAdapter owns the review
            selection/editing state, the delegate approve path, and the
            selection-change → prepare re-issue glue; toggling an action maps
            back to the server's actionKeys and re-issues /prepare so subset
            validation still runs on the API.
          -->
          <div bind:this={actionRow}>
            <CliSigningAdapter
              model={reviewModelShown!}
              initialSelection={reviewSelection}
              topContext={deviceMerged ? deviceCodeBanner : undefined}
              context={cliContext}
              onEditingStateChange={(editing) => { reviewEditing = editing; }}
              showSigner={keys.length > 1}
              oneSecret={oneSecretWords}
              unverifiedRequester={!requester ? { name: UNVERIFIED_REQUESTER.name, line: UNVERIFIED_REQUESTER.line, reason: requesterRefusalText } : null}
              recipientKey={approvalRequestMode && did ? did : null}
              requesterKey={approvalRequestMode && approvalIssuer ? approvalIssuer : null}
              signInApp={requester?.displayName ?? null}
              transport={{
                approving: delegating || updatingPermissions,
                notice: passkeyNotice || null,
                error,
                approveBlockedReason,
                approveBlockedByFailure,
                approveDelegate,
                goBack,
                ...(approvalRequestMode
                  ? { decline: declineRequest, declining }
                  : deviceMerged
                    ? { approveText: DEVICE.approveMerged, decline: handleDeviceCodeMismatch, declineText: DEVICE.no }
                    : {}),
                updateSelection: (next) => {
                  reviewSelection = next;
                  const nextServerKeys = mapReviewSelectionToActionKeys(next);
                  if (nextServerKeys.length === 0) {
                    error = 'At least one permission is required.';
                    return;
                  }
                  // Require a fresh confirmation if the owner changes which sensitive permissions renew.
                  const selected = reviewModel?.permissions.flatMap((grant) => {
                    const actions = grant.actions.filter((action) => next.has(action.id));
                    return actions.length ? [{ ...grant, actions }] : [];
                  });
                  const forceFinite = Boolean(deviceTransactionId) && renewalLeaseMs !== null
                    && selected !== undefined && renewalNeedsSensitiveConfirm(selected);
                  // TC-4627: elsewhere renewal stays on, within the caps the added access to secrets or encrypted data
                  // brings: the lease, and a window longer than each renewal may last, come down before the prepare.
                  if (!forceFinite && renewalLeaseMs !== null && selected !== undefined && renewalNeedsSensitiveConfirm(selected)) {
                    renewalLeaseMs = Math.min(renewalLeaseMs, leaseCapMs(renewalMaxLeaseMs ?? renewalLeaseMs, true));
                    const windowMs = sensitiveRenewalWindowMs(
                      expiryChoiceMs,
                      approvalRequestStartMs ?? requestedExpiryMs(reviewModel?.immutable?.issuedAt, reviewModel?.immutable?.expirationTime),
                    );
                    if (windowMs !== null) {
                      requestedExpiryParam ??= expiryParam;
                      expiryChoiceMs = windowMs;
                      expiryChosen = true;
                      expiryParam = `${Math.round(windowMs / 1000)}s`;
                    }
                  }
                  return updatePermissions(nextServerKeys, forceFinite);
                },
                expiry: {
                  chosenMs: expiryChoiceMs ?? deviceRenewalDefaultMs,
                  onceDefault: !hostedNamedSecret,
                  preparedNamedSecretLength: hostedPreparedLength,
                  // The requester signed its longest time (signed request, device), or the link asked for exactly
                  // this much: a link without `expiryChangeable=true` is shorter-only.
                  bounded: approvalRequestMode || Boolean(deviceTransactionId) || !linkExpiryChangeable,
                  // The most the requester signed; the default shown can be shorter (its suggestion).
                  maxMs: expiryMaxMs,
                  shortenOnly: approvalRequestStartMs === null || approvalRequestAskedMs === null ? null : {
                    startMs: approvalRequestStartMs,
                    askedMs: approvalRequestAskedMs,
                    limitNote: (ms) => fill(APPROVAL_EXPIRY.shortenLimit, { duration: formatDuration(ms) }),
                    lengthNote: (startMs, maxMs) => startMs < maxMs
                      ? fill(APPROVAL_EXPIRY.lengthen, { start: formatDuration(startMs), max: formatDuration(maxMs) })
                      : fill(APPROVAL_EXPIRY.lengthFixed, { max: formatDuration(maxMs) }),
                  },
                  onChange: changeApprovalExpiry,
                },
                ...(renewalMaxLeaseMs !== null ? {
                  renewal: {
                    leaseMs: renewalLeaseMs === null || effectiveRenewalMaxLeaseMs === null ? renewalLeaseMs : Math.min(renewalLeaseMs, effectiveRenewalMaxLeaseMs),
                    maxLeaseMs: effectiveRenewalMaxLeaseMs ?? renewalMaxLeaseMs,
                    ...(deviceTransactionId ? { deviceSignIn: true } : {}),
                    onChange: (ms: number | null, windowMs?: number | null) => { void changeRenewal(ms, windowMs); },
                  },
                } : {}),
              }}
            />
          </div>
          <ApprovalSkipStatus need={passkeyNeed} onstopped={reloadPasskeyOffer} class="mt-4" />
        {:else}
        {#if deviceMerged}
          <div class="mb-4">{@render deviceCodeBanner()}</div>
        {/if}

        <!-- Legacy raw-SIWE fallback when the request does not parse into a review model. -->
        <header class="mb-5">
          <h1 class="text-lg font-semibold text-surface-900">Authorize CLI Access</h1>
          <p class="text-surface-500 text-sm mt-1">Review what the CLI will be able to do</p>
        </header>

        {#if passkeyNotice}
          <div class="w-full bg-surface-50 border border-surface-200 text-surface-700 px-4 py-3 rounded-xl mb-4 text-sm" role="status">
            {passkeyNotice}
          </div>
        {/if}

        <ApprovalSkipStatus need={passkeyNeed} onstopped={reloadPasskeyOffer} class="mb-4" />

        {#if error}
          <div class="w-full bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-xl mb-4 text-sm" role="alert">
            {error}
            {#if biometricReleaseLink}
              <a class="ml-1 font-medium underline" href={biometricReleaseLink} data-testid="biometric-release-link">Sign the voiceprint release</a>
            {/if}
          </div>
        {/if}

        <div class="mb-4 flex flex-col gap-4">
          {@render cliContext()}
        </div>

        <div class="flex flex-col gap-4">
          <div class="p-3 bg-surface-50 border border-surface-200 rounded-xl">
            <div class="text-xs text-surface-400 mb-1">Reason provided by CLI</div>
            <p class="text-sm text-surface-700 leading-relaxed">
              {requestReason || 'No additional context was provided by the CLI.'}
            </p>
          </div>

          <!-- Signing key -->
          <div class="p-3 bg-surface-50 border border-surface-200 rounded-xl">
            <div class="text-xs text-surface-400 mb-1">Signing key</div>
            <div class="flex justify-between items-center">
              <span class="font-medium text-sm text-surface-900 flex items-center gap-2">
                {selectedKey.label || `Key ${selectedKey.keyIndex}`}
                {#if selectedKey.keyType === 'EXTERNAL'}
                  <span class="text-xs font-medium px-1.5 py-0.5 rounded-md bg-surface-100 text-surface-500">(External)</span>
                {/if}
              </span>
              <code class="font-mono text-surface-500 text-xs">{formatAddress(selectedKey.address)}</code>
            </div>
          </div>

          {#if siweMessage}
            <div class="flex flex-col gap-3">
              {#if fallbackAccessMs !== null}
                <p class="text-sm text-surface-700" data-testid="approval-access-line">{accessLastsLine('app', fallbackAccessMs)}</p>
              {/if}
              <SiweMessage message={siweMessage} theme="light" hidePermissions={permissionOptions.length > 0} />
            </div>

            <!-- Actions (legacy raw-SIWE fallback) -->
            <div class="flex gap-3 mt-1" bind:this={actionRow}>
              <Button variant="secondary" onclick={deviceMerged ? handleDeviceCodeMismatch : goBack} disabled={delegating} class="flex-1 rounded-xl">
                {deviceMerged ? DEVICE.no : 'Back'}
              </Button>
              <Button onclick={approveDelegate} disabled={delegating || updatingPermissions || approveBlockedByFailure || selectedActionKeys.length === 0 || !selectedMatchesExpected || (hostNeedsAcknowledgment && !hostAcknowledged)} class="flex-1 rounded-xl">
                {#if delegating}
                  Signing...
                {:else if updatingPermissions}
                  Updating...
                {:else if !selectedMatchesExpected}
                  Wallet mismatch
                {:else}
                  {deviceMerged ? DEVICE.approveMerged : 'Approve'}
                {/if}
              </Button>
            </div>
          {/if}
        </div>
        {/if}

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

        {#if showScrollToApprove}
          <button
            type="button"
            data-testid="scroll-to-approve"
            aria-label="Scroll to approve"
            onclick={scrollToApprove}
            class="fixed bottom-[max(1rem,env(safe-area-inset-bottom))] right-[max(1rem,env(safe-area-inset-right))] z-40 inline-flex items-center gap-1.5 rounded-full bg-surface-900 px-3 py-2 text-xs font-medium text-white shadow-lg shadow-surface-900/15 transition-all hover:bg-surface-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-surface-400 focus-visible:ring-offset-2 focus-visible:ring-offset-white"
          >
            <span>Scroll to approve</span>
            <svg class="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round" d="M12 5v14m0 0l-5-5m5 5l5-5" />
            </svg>
          </button>
        {/if}

      {:else}
        <!-- Key selection -->
        <header class="mb-5">
          <h1 class="text-lg font-semibold text-surface-900">TinyCloud access request</h1>
            <p class="text-surface-500 text-sm mt-1">Select a key to review the requested access</p>
        </header>

        {#if error}
          <div class="w-full bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-xl mb-4 text-sm" role="alert">
            {error}
            {#if biometricReleaseLink}
              <a class="ml-1 font-medium underline" href={biometricReleaseLink} data-testid="biometric-release-link">Sign the voiceprint release</a>
            {/if}
          </div>
        {/if}

        {#if keys.length === 0}
          <div class="flex flex-col items-center justify-center text-center py-4">
            <p class="text-surface-500 text-sm mb-5">No keys found. Generate your first key to connect.</p>
            <Button onclick={generateAndSelect} class="w-full rounded-xl">
              Generate Key
            </Button>
            <Button variant="secondary" onclick={showLinkWallet} class="w-full rounded-xl mt-3">
              Link External Wallet
            </Button>
          </div>
        {:else}
          <KeyPicker
            {keys}
            {expectedAddress}
            bind:showOtherKeys
            onselect={onKeySelect}
            primaryHeading="Sign in with your primary key:"
            listHeading="Select a key to authorize:"
            otherKeysWarning="Each key is a separate account owner, with its own data and spaces. Signing in with a different key does not give the CLI the data in your primary key."
          >
            {#snippet actions()}
              <Button variant="secondary" onclick={showLinkWallet} class="rounded-xl">
                Link External Wallet
              </Button>
            {/snippet}
          </KeyPicker>
        {/if}
      {/if}
</Slip>
{/if}
</div>
