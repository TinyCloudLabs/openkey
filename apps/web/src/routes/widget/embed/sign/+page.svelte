<script lang="ts">
  import { page } from '$app/stores';
  import { legacySignOrigin, legacySignReadyOrigin } from '$lib/legacy-sign-origin';
  import { tick, untrack } from 'svelte';
  import { authClient } from '$lib/auth-client';
  import { api, type EthereumKey } from '$lib/api';
  import {
    answerApprovalPasskey, approvalPasskeyGate, isPasskeyApprovalRefusal, passkeyApprovalCopy, resolveApprovalPasskey, approvalNeedsPasskeyPrompt,
    type ApprovalPasskeyAssertion, type ApprovalPasskeyNeed, type PasskeyOfferFetch,
  } from '$lib/approval-passkey';
  import { ARCHIVED_KEY_MESSAGE, autoSelectKey, signingKeyChoices } from '$lib/delegate-key-selection';
  import { parseSIWE } from '$lib/siwe-parser';
  import KeyPicker from '$lib/components/keys/KeyPicker.svelte';
  import SigningKeyRefusal from '$lib/components/signing/signing-key-refusal.svelte';
  import { clearSessionToken, getSessionToken, isEmbedContext, withSessionCredential } from '$lib/embed-passkey';
  import EmbeddedSignIn from '$lib/components/auth/embedded-sign-in.svelte';
  import TermsGate from '$lib/components/auth/terms-gate.svelte';
  import { termsGate } from '$lib/terms-gate';
  import { SIGN_IN_AGAIN_TO_AGREE, isTermsRequired } from '$lib/terms';
  import { passkeysSupportedInRuntime } from '$lib/passkey-support';
  import { newWebSignFlowId, releaseWebSignFlow, webSignFlowHeaders } from '$lib/web-sign-flow';
  import {
    coverNotHonoured, createApproveVisibility, offersCover, reviewSnapshot, sameReview, type ReviewSnapshot,
  } from '$lib/approve-visibility';
  import Button from '$lib/components/ui/button.svelte';
  import IframeSigningAdapter from '$lib/components/signing/iframe-signing-adapter.svelte';
  import ApprovalSkipStatus from '$lib/components/approval/ApprovalSkipStatus.svelte';
  import { claimedPresentation, claimedPresentationView } from '$lib/claimed-presentation';
  import { originAuthority, requesterDisplayName } from '$lib/requester-display';
  import { requestedActionIds, selectedGrantsOf, selectionFromPreview } from '$lib/widget-selection';
  import { serverActionId } from '$lib/delegate-review-selection';
  import { expiryAt, renewalWindowExpiryAt } from '$lib/approval-expiry';
  import { MAX_LEASE_MS, SENSITIVE_RENEWAL_WINDOW_MS, defaultLeaseMs, leaseCapMs, requestedExpiryMs, sensitiveRenewalWindowMs } from '$lib/approval-expiry';
  import { isOnceTier, renewalNeedsSensitiveConfirm, renewalStartsTicked } from '$lib/renewal-default';
  import { PREVIEW_EXPIRED_MESSAGE, signingPreviewDeadline, type SigningPreview } from '$lib/signing-preview';
  import {
    parseCapabilityReview,
    RENEWAL_ONLY_COPY,
    parseSiweChainId,
    defaultSelection,
    annotateAppScopedGrants,
    type CapabilityReviewModel,
    type DeclaredAppScope,
    checkSiweOrigin,
    messageAsksSiteErase,
    REGISTRY_RECORD_SIGN_REFUSED,
    registryRecordSignRefusal,
    SITE_ERASE_SIGN_REFUSED,
    isSiweShaped,
    siweExpirationTime,
    parseCredentialSigningMessage,
    credentialSigningHeadline,
  } from '@openkey/capability-review';
  import SiweOriginRefusal from '$lib/components/signing/siwe-origin-refusal.svelte';
  import RegistryRecordRefusal from '$lib/components/signing/registry-record-refusal.svelte';
  import ServerReplyRefusal from '$lib/components/signing/server-reply-refusal.svelte';
  import AccountSetupCard from '$lib/components/signing/account-setup-card.svelte';
  import { ACCOUNT_SETUP_COMPLETED, ACCOUNT_SETUP_SKIPPED, hostSigningRefusal } from '$lib/account-setup';
  import { hasSignResult, hasText, readReply, ServerRefusalError, ServerReplyError, SERVER_REPLY_ERROR, terminalRefusal } from '$lib/server-reply';
  import { createFrameSettleGate, type FrameSettleGate } from '$lib/frame-settle-gate';
  import {
    createIframeLayoutGate,
    type IframeLayoutGate,
    createWidgetTransport,
    type WidgetRequest,
    type WidgetTransport,
  } from '$lib/widget-transport';
  import type { WidgetRenewalAsk } from '$lib/widget-transport';
  import BiometricSessionGrantScreen from '$lib/components/biometrics/BiometricSessionGrantScreen.svelte';
  import { readBiometricsAsk, requestBiometricsGrant, type BiometricsAnswer, type BiometricsAsk, type BiometricsCopy } from '$lib/biometrics-session-grant';

  const session = authClient.useSession();
  const inIframe = typeof window !== 'undefined' && isEmbedContext();

  let message = $state('');
  let messageProtocolVersion = $state<number | null>(null);
  let authorizationProtocolVersion = $state<number | null>(null);
  let messageJwk = $state<Record<string, unknown> | null>(null);
  // Sol MAJOR-2: bind the TinyCloud host into /authorize-sign-prepare
  // so /authorize-sign cannot swap hosts.
  let messageHost = $state<string>('');
  let keyId = $state<string | null>(null);
  // The key the request named; null when the app named none and the account's keys decide.
  let requestedKeyId: string | null = null;
  let key = $state<EthereumKey | null>(null);
  let keyChoices = $state<EthereumKey[]>([]);
  let keyChoicesLoaded = $state(false);
  const expectedAddress = $derived(parseSIWE(message)?.message.address.toLowerCase() ?? null);
  const claimedView = $derived.by(() => {
    const claimed = claimedPresentation({ presentation: plainPresentation, origin });
    return claimed ? claimedPresentationView(claimed) : null;
  });
  let loading = $state(true);
  let signing = $state(false);
  let error = $state('');
  // The HTTP status of a reply that could not be read; shown in Advanced details only.
  let replyFailureStatus = $state<number | null>(null);
  let sessionChecked = $state(false);
  let initialized = $state(false);
  let keyFetched = $state(false);
  let keyError = $state('');
  // Why no key could be used. 'missing': no key of this account fits (Sign out continues the request in another
  // account; the app is told NO_KEY). 'transient': the key, key list or session could not be read (Try again; the app
  // is told USER_CANCELLED, so it keeps its connection).
  let keyProblem = $state<'missing' | 'transient' | null>(null);
  let contentEl = $state<HTMLDivElement | undefined>(undefined);
  // A stored token is a credential, not yet a signed-in account: the Terms check reads it first (and drops it if it
  // no longer signs anyone in).
  let embedAuthenticated = $state(typeof window !== 'undefined' && !!getSessionToken());
  let signInNote = $state<string | null>(null);
  let reviewModel = $state<CapabilityReviewModel | null>(null);
  let reviewSourceMessage = $state<string | null>(null);
  let reviewSelection = $state(new Set<string>());
  let reviewEditing = $state(false);
  let currentRequestId = $state<string | null>(null);
  let transport: WidgetTransport | null = null;
  let legacyOrigin = $state<string | null>(null);
  let layoutGate: IframeLayoutGate | null = null;
  // v1 has no layout-ready handshake with the host: Approve waits until this frame's own size has been quiet (TC-2320).
  let frameSettled = $state(false);
  let frameSettle: FrameSettleGate | null = null;
  // A content change that does not change the posted height does not move the frame, so it does not re-block Approve.
  let lastPostedHeight = -1;
  let pendingLayoutAck: { height: number; layoutId: number } | null = null;
  let keyReadGeneration = 0;
  let keyOwnerToken: string | null = null;
  let keyOwnerSessionId: string | undefined;
  let keyReadToken: string | null = null;
  let keyReadSessionId: string | null | undefined;
  // Presentation envelope forwarded by the SDK. Display-only. Trust is
  // set only from the server prepare response (see below).
  let requestPresentation = $state<Record<string, unknown> | null>(null);
  // The `presentation` of a plain signMessage() request: what the app says about itself. Display-only; read only by
  // `claimedView`, which decides what may be shown. It is not sent to the API, the signer or the host page.
  let plainPresentation = $state<unknown>(null);
  let serverMetadataTrust = $state<
    { status: 'verified' | 'origin-bound' | 'unsigned'; reason: string } | null
  >(null);
  let serverVerifiedManifest = $state<
    | {
        name?: string;
        appId?: string;
        manifestId?: string;
        manifestDigest?: string;
        reportedOrigin?: string;
        // Sol MAJOR-2: origin-bound app-scope declarations. Display-only
        // enrichment for KV/secret grants; never widens authority. The
        // widget forwards these to `annotateAppScopedGrants` — a match
        // becomes a compact metadata label, never a severity change.
        declaredAppScope?: DeclaredAppScope;
      }
    | null
  >(null);
  // Sol MAJOR-9 (per-request immutable state): a second transport request
  // must NOT overwrite an in-flight one — the response would escape to
  // the wrong parent.
  let requestSealed = $state(false);
  // Background previews seal the current selection and exact bytes before Approve is enabled. TC-3442: each carries
  // the API's passkey offer for those bytes (null when the reply had none: Approve then goes without an assertion).
  type HeldPreview = SigningPreview & { passkey: ApprovalPasskeyNeed | null };
  let heldPreview = $state<HeldPreview | null>(null);
  // TC-3442: a passkey refusal's text stays on screen while the next preview fetches a new offer.
  let keepPasskeyRefusal = false;
  const previewSignedMessage = $derived(heldPreview?.signedMessage ?? null);
  let previewToken = $state<string | null>(null);
  let contextDeadline = 0;
  let previewRevision = $state(0);
  let previewStopped = false;
  let previewing = $state(false);
  // TC-2272: how long from approval the user chose; null keeps the app's own expiry.
  let expiryChoiceMs = $state<number | null>(null);
  // TC-2933: the app's renewal ask (only ever with expiryChangeable), sent at prepare. The box shows only where the
  // prepare answer offers it (`renewalMaxLeaseMs`); `renewalLeaseMs` is the owner's lease, null while unticked.
  let renewalAsk: WidgetRenewalAsk | null = null;
  // The site's voiceprint ask, shown as a second screen once the sign-in is signed. `biometricsHeld` is the signed
  // sign-in reply, held until the person agrees or declines; it is then sent with the `biometrics` answer.
  let biometricsAsk = $state.raw<BiometricsAsk | null>(null);
  let biometricsHeld = $state.raw<Record<string, unknown> | null>(null);
  let biometricsBusy = $state(false);
  let renewalOnlyResources: string[] | undefined;
  let renewalTurnedOff = $state(false);
  let renewalMaxLeaseMs = $state<number | null>(null);
  let renewalLeaseMs = $state<number | null>(null);
  // The app asked for renewal and the prepare answer has not arrived: the face holds its access line until it does.
  let renewalAnswerPending = $state(false);
  let renewalDefaulted = false;
  // TC-4627: the selected grants decide the renewal caps: on access to secrets or encrypted data the lease lasts at
  // most 30 days, and so does each renewal.
  const selectedReviewGrants = $derived(selectedGrantsOf(reviewModel, reviewSelection));
  const renewalSensitive = $derived(renewalNeedsSensitiveConfirm(selectedReviewGrants));
  const effectiveRenewalMaxLeaseMs = $derived(renewalMaxLeaseMs === null ? null : leaseCapMs(renewalMaxLeaseMs, renewalSensitive));
  // An edit that adds access to secrets or encrypted data while renewal is on brings the lease, and a window longer
  // than each renewal may last, within the caps before the next preview.
  function capRenewalForSelection(next: ReadonlySet<string>) {
    if (renewalLeaseMs === null || !renewalNeedsSensitiveConfirm(selectedGrantsOf(reviewModel, next))) return;
    renewalLeaseMs = Math.min(renewalLeaseMs, leaseCapMs(renewalMaxLeaseMs ?? renewalLeaseMs, true));
    const windowMs = sensitiveRenewalWindowMs(
      expiryChoiceMs,
      requestedExpiryMs(reviewModel?.immutable?.issuedAt, reviewModel?.immutable?.expirationTime),
    );
    if (windowMs !== null) expiryChoiceMs = windowMs;
  }
  // The owner's choice as the preview seals it; null when the box is not offered.
  function renewalChoiceBody() {
    if (renewalMaxLeaseMs === null) return null;
    if (renewalLeaseMs === null) return { choice: 'finite' };
    const leaseMs = Math.min(renewalLeaseMs, effectiveRenewalMaxLeaseMs ?? renewalLeaseMs);
    return { choice: 'leased', leaseLifetimeSeconds: Math.round(leaseMs / 1000) };
  }
  // Adopt the prepare answer's offer. The first offer sets the default tick (spec D11/D12, never the Once tier).
  function adoptRenewalOffer(offer: unknown) {
    renewalAnswerPending = false;
    const seconds = renewalAsk && offer && typeof offer === 'object' && 'leaseLifetimeSeconds' in offer
      ? offer.leaseLifetimeSeconds
      : undefined;
    if (typeof seconds !== 'number' || !Number.isSafeInteger(seconds) || seconds <= 0) {
      renewalMaxLeaseMs = null;
      renewalLeaseMs = null;
      return;
    }
    const maxLeaseMs = Math.min(seconds * 1000, MAX_LEASE_MS);
    renewalMaxLeaseMs = maxLeaseMs;
    if (renewalLeaseMs !== null) renewalLeaseMs = Math.min(renewalLeaseMs, leaseCapMs(maxLeaseMs, renewalSensitive));
    applyRenewalDefault();
  }
  // The default tick, once there is both an offer and a review model to judge it by (the prepare answer can arrive
  // before the model is built). TC-4627: a default lease is never over the cap of the selected grants.
  function applyRenewalDefault() {
    if (renewalDefaulted || renewalMaxLeaseMs === null || reviewModel === null) return;
    renewalDefaulted = true;
    if (renewalStartsTicked(renewalAsk?.purpose, reviewModel.permissions)) {
      renewalLeaseMs = defaultLeaseMs(leaseCapMs(renewalMaxLeaseMs, renewalSensitive));
    }
  }
  $effect(() => {
    if (renewalMaxLeaseMs !== null && reviewModel !== null && !renewalDefaulted) applyRenewalDefault();
  });
  // A changed lease (and, for sensitive grants, the 7-day window) is a new preview carrying both.
  function changeRenewal(leaseMs: number | null, windowMs?: number | null) {
    renewalTurnedOff = leaseMs === null;
    // TC-4627: never past the caps of the selected grants (30 days of lease, 30 days each renewal on a sensitive grant).
    renewalLeaseMs = leaseMs === null || effectiveRenewalMaxLeaseMs === null ? leaseMs : Math.min(leaseMs, effectiveRenewalMaxLeaseMs);
    if (windowMs !== undefined) {
      expiryChoiceMs = renewalSensitive && windowMs !== null && windowMs > SENSITIVE_RENEWAL_WINDOW_MS ? SENSITIVE_RENEWAL_WINDOW_MS : windowMs;
    }
    invalidatePreviewForSelectionEdit();
  }
  // TC-2927: the extra permissions (decrypt, key creation, or blocking and unblocking keys on the encryption network
  // or on keys outside the app's own area) the owner allowed on the warning screen. The preview records them and
  // signing refuses an undecided one.
  let elevatedAllowed = $state<string[]>([]);
  // Sol MAJOR-3 (continuation): external-key review mode. See widget/sign.
  let externalSignMode = $state(false);
  let expiryChangeable = $state(false);

  // A request in the one-hour tier (a grant that reaches all secrets or all encrypted data) offers the lifetime
  // control whatever the app sent: the server treats it as expiry-changeable and defaults the signature to one
  // hour when the owner picks nothing.
  const onceTierRequest = $derived(reviewModel !== null && isOnceTier(reviewModel.permissions));

  const signedIn = $derived(inIframe ? embedAuthenticated : !!$session.data);
  // In the frame the request is read only once the account is known to have agreed to the Terms (a window's layout
  // holds its pages the same way).
  const isAuthenticated = $derived(signedIn && (!inIframe || $termsGate.phase === 'open'));
  // A step the person acts on before the review: sign in, the Terms, or a Terms check that failed. While the Terms are
  // only being read the frame is not ready to show, so the host never sizes to the passing check.
  const personStep = $derived(
    !signedIn || (inIframe && ($termsGate.phase === 'required' || $termsGate.phase === 'failed')),
  );
  $effect(() => {
    if (inIframe) termsGate.follow(embedAuthenticated ? getSessionToken() : null, () => termsSignedOut(false));
  });
  // Key selection that ran into a fresh Terms check (a refused call) starts again once the account has agreed.
  let wasAuthenticated = false;
  $effect(() => {
    const now = isAuthenticated;
    if (wasAuthenticated && !now && signedIn) untrack(retryKey);
    wasAuthenticated = now;
  });
  function termsSignedOut(again: boolean) {
    clearSessionToken();
    embedAuthenticated = false;
    signInNote = again ? SIGN_IN_AGAIN_TO_AGREE : null;
    retryKey();
  }

  const origin = $page.url.searchParams.get('origin') || '*';
  // This page's own flow id for one sign request, drawn here and never taken from the app's request.
  const webFlowId = newWebSignFlowId();
  // The flow id is named on offers and approvals only while the cover can be honoured here: not in a frame without
  // observer v2, and not after a tap reached a covered offer before it counted.
  const approveVisibility = createApproveVisibility();
  let coverWithdrawn = $state(false);
  // Set while the offer is fetched again without the flow id, so a second tap cannot start a second approval.
  let coverRefetch = $state<'preview' | 'exact' | null>(null);
  const coverFlowId = $derived(approveVisibility.coverUsable && !coverWithdrawn ? webFlowId : undefined);
  const coverHeaders = () => (coverFlowId ? webSignFlowHeaders(coverFlowId) : {});
  // The request the owner saw when the cover was withdrawn: the continued tap signs only that.
  let coverShown: ReviewSnapshot | null = null;
  function withdrawCover(approved: HeldPreview | null) {
    coverShown = approved
      ? reviewSnapshot(approved.input, approved.signedMessage, renewalLeaseMs)
      : reviewSnapshot(exactBytePasskeyInput, '', renewalLeaseMs);
    coverWithdrawn = true;
    error = '';
    coverRefetch = approved ? 'preview' : 'exact';
    if (approved) invalidatePreviewForSelectionEdit();
    else exactBytePasskey = null;
  }
  const requester = originAuthority(origin);
  const reconnectHint = `Go back to ${requester || 'the requesting app'} and connect again to choose a key.`;
  const v2 = $page.url.searchParams.get('protocolVersion') === '2';
  const frameResized = () => frameSettle?.resized();
  if (!v2 && typeof window !== 'undefined') {
    frameSettle = createFrameSettleGate({
      schedule: (run, ms) => {
        const id = setTimeout(run, ms);
        return () => clearTimeout(id);
      },
      nextFrame: (run) => {
        const id = requestAnimationFrame(run);
        return () => cancelAnimationFrame(id);
      },
      // The frame size and Approve's box (the window size alone while Approve is not in the DOM yet).
      sample: () => {
        const approve = document.querySelector('button.approve');
        if (!approve) return [window.innerWidth, window.innerHeight];
        const box = approve.getBoundingClientRect();
        return [window.innerWidth, window.innerHeight, box.top, box.left, box.width, box.height];
      },
      onChange: (settled) => { frameSettled = settled; },
    });
    // The frame's own size is what the SDK modal animates; each change restarts the quiet period.
    window.addEventListener('resize', frameResized);
  }
  // Start waiting once the review is actually rendered (the template's own conditions: not while signing in, loading or
  // reading the key), so the clock cannot run out behind a sign-in screen (the first call only).
  $effect(() => {
    if (!v2 && !siweRefusal && replyFailureStatus === null && isAuthenticated && !loading &&
        ((reviewModel && key) || keyChoices.length > 1)) frameSettle?.show();
  });
  const phaseRequestId = v2 ? $page.url.searchParams.get('requestId') : null;
  const phaseKeyId = v2 ? $page.url.searchParams.get('keyId') : null;
  const passkeysSupported = passkeysSupportedInRuntime();

  function applyPendingLayout() {
    const ack = pendingLayoutAck;
    if (!ack) return;
    if (!layoutGate?.isCurrent(ack.layoutId)) {
      pendingLayoutAck = null;
      return;
    }
    if (window.innerHeight + 1 < ack.height) return;
    pendingLayoutAck = null;
    layoutGate.applied(ack.height, ack.layoutId);
  }

  $effect(() => {
    if (typeof window !== 'undefined' && !initialized) {
      initialized = true;

      // V2 phases must be pinned to their URL identity before ready is sent.
      if (origin !== '*' && (!v2 || (phaseRequestId && phaseKeyId))) {
        try {
          if (v2) {
            layoutGate = createIframeLayoutGate(
              (height, layoutId) => transport?.emitResize(height, layoutId, biometricsHeld ? 'biometrics' : undefined),
              (ready, layoutId) => {
                transport?.emitLayoutSignal(ready, layoutId);
              },
              () => {
                pendingLayoutAck = null;
                console.warn('[embed sign widget] review layout not confirmed by the host within 5s; Approve is not blocked');
              },
            );
          }
          transport = createWidgetTransport({
            origin,
            container: 'iframe',
            showsPresentation: true,
            protocolVersion: v2 ? 2 : 1,
            requestId: phaseRequestId ?? undefined,
            onRequest: handleTransportRequest,
            onClose: handleTransportClose,
            onLayoutApplied: (height, layoutId) => {
              // A valid ACK may arrive before the iframe observes its new viewport.
              // Apply only the current revision once that viewport catches up.
              if (!layoutGate?.isCurrent(layoutId)) return;
              pendingLayoutAck = { height, layoutId };
              applyPendingLayout();
            },
            onInvalid: (reason, event) => {
              console.warn('[embed sign widget] invalid message:', reason, event.origin);
            },
          });
          if (v2) {
            window.addEventListener('resize', applyPendingLayout);
            window.visualViewport?.addEventListener('resize', applyPendingLayout);
          }
          transport.emitReady();
        } catch (e) {
          console.warn('[embed sign widget] transport init failed:', e);
        }
      }

      window.addEventListener('message', handleMessage);

      // Emit legacy ready only under wildcard compat path so pre-
      // consolidation SDKs still bootstrap.
      if (origin === '*') {
        const targetOrigin = legacySignReadyOrigin();
        if (targetOrigin) window.parent.postMessage({ type: 'openkey:ready' }, targetOrigin);
      }
    }
  });

  // Cleanup transport when the component unmounts.
  $effect(() => {
    return () => {
      previewStopped = true;
      transport?.destroy();
      window.removeEventListener('message', handleMessage);
      window.removeEventListener('resize', applyPendingLayout);
      window.removeEventListener('resize', frameResized);
      window.visualViewport?.removeEventListener('resize', applyPendingLayout);
      layoutGate?.destroy();
      frameSettle?.destroy();
      transport = null;
    };
  });

  function handleTransportRequest(request: WidgetRequest) {
    // Sol MAJOR-9: refuse overlapping requests.
    if (requestSealed) {
      console.warn(
        '[embed sign widget] refusing overlapping request; existing:',
        currentRequestId,
        'new:',
        request.requestId,
      );
      transport?.respond({
        type: 'openkey:sign:response',
        requestId: request.requestId,
        protocolVersion: request.protocolVersion,
        success: false,
        error: {
          code: 'UNKNOWN',
          message:
            'A signing request is already in progress in this widget instance. Cancel it before starting another.',
        },
      });
      return;
    }
    if (v2 && request.data.keyId !== phaseKeyId) {
      transport?.respond({
        type: 'openkey:sign:response',
        requestId: request.requestId,
        protocolVersion: 2,
        success: false,
        error: { code: 'UNKNOWN', message: 'Selected key does not match this signing phase.' },
      });
      return;
    }
    const sameRead = v2 && keyFetched && request.data.keyId === phaseKeyId &&
      keyReadToken === getSessionToken() &&
      keyReadSessionId === (inIframe ? null : $session.data?.session?.id);
    // An early key result may have been measured before transport bound its
    // request ID. Reissue the layout after binding this request.
    pendingLayoutAck = null;
    layoutGate?.changed();
    if (!sameRead) {
      keyReadGeneration++;
      key = null;
      keyOwnerToken = null;
      keyOwnerSessionId = undefined;
      keyError = '';
      keyFetched = false;
    }
    const data = request.data;
    currentRequestId = request.requestId;
    message = String(data.message ?? '');
    messageProtocolVersion = request.protocolVersion;
    authorizationProtocolVersion = v2
      ? (data.authorizationProtocolVersion === 1 ? 1 : null)
      : request.protocolVersion;
    messageJwk = (data.jwk as Record<string, unknown>) ?? null;
    messageHost = typeof data.host === 'string' ? data.host : '';
    keyId = typeof data.keyId === 'string' ? data.keyId : null;
    requestedKeyId = keyId;
    // Sol MAJOR-3 (continuation): capture the externalSign flag.
    externalSignMode = data.externalSign === true;
    // TC-2272: only an SDK that accepts a different signed expiry sends this; without it the
    // approval shows no expiry control and the app's own expiry is signed.
    expiryChangeable = data.expiryChangeable === true;
    renewalAsk = data.renewal && typeof data.renewal === 'object' ? (data.renewal as WidgetRenewalAsk) : null;
    biometricsAsk = readBiometricsAsk(data.biometrics);
    biometricsHeld = null;
    biometricsBusy = false;
    renewalOnlyResources = Array.isArray(data.renewalOnlyResources) ? data.renewalOnlyResources : undefined;
    renewalTurnedOff = false;
    renewalMaxLeaseMs = null;
    renewalLeaseMs = null;
    renewalDefaulted = false;
    renewalAnswerPending = renewalAsk !== null;
    // Envelope (display-only). Widget transport already validated + size-
    // bounded the object. Trust decision is deferred to /authorize-sign-
    // prepare and populated into serverMetadataTrust below. A plain signMessage()
    // (no authorization protocol) carries the app's own words in `presentation`
    // instead: shown only after `claimedPresentation` has judged them, never read
    // as a manifest envelope and never sent anywhere.
    const plain = authorizationProtocolVersion === null;
    requestPresentation =
      !plain && data.presentation && typeof data.presentation === 'object'
        ? (data.presentation as Record<string, unknown>)
        : null;
    plainPresentation = plain ? data.presentation ?? null : null;
    serverMetadataTrust = null;
    serverVerifiedManifest = null;
    reviewModel = null;
    reviewSourceMessage = null;
    reviewSelection = new Set();
    // The URL-selected key read is reused when the verified session is unchanged.
    // A sessionToken in the request is ignored: the session comes only from
    // OpenKey-origin storage or cookies (TC-688).
    // Reset preview state on a fresh request.
    heldPreview = null;
    previewToken = null;
    contextDeadline = 0;
    previewRevision++;
    requestSealed = true;
  }

  function handleTransportClose() {
    // parent already closed us
  }

  // Measure natural content height, including review text below the initial
  // iframe viewport. The host may constrain its own viewport and scroll it.
  // A mutation immediately revokes approval even if text changes without
  // changing height; layoutId prevents late same-height acks from reopening it.
  $effect(() => {
    if (!contentEl) return;
    const content = contentEl;
    let frame = 0;
    let fallback: ReturnType<typeof setTimeout> | undefined;
    const measure = () => {
      if (origin === '*') return;
      const height = Math.max(content.scrollHeight, Math.ceil(content.getBoundingClientRect().height));
      if (v2) {
        const review = content.querySelector('[role="dialog"]');
        layoutGate?.measure(
          height,
          (!!review && review.getClientRects().length > 0 && getComputedStyle(review).visibility === 'visible') ||
          ((personStep || !!keyError || accountSetupNeeded || !!biometricsHeld) && content.getClientRects().length > 0),
        );
        return;
      }
      // The host animates the frame to this height: Approve is blocked again until it is quiet (v1 only).
      if (height !== lastPostedHeight) {
        lastPostedHeight = height;
        frameSettle?.posted();
      }
      if (currentRequestId && messageProtocolVersion !== null) {
        if (transport) {
          transport.emitResize(height);
        } else {
          window.parent.postMessage(
            { type: 'openkey:resize', height, protocolVersion: messageProtocolVersion, requestId: currentRequestId },
            origin,
          );
        }
        return;
      }
      const targetOrigin = legacyOrigin ?? (origin !== '*' ? origin : null);
      if (targetOrigin) window.parent.postMessage({ type: 'openkey:resize', height }, targetOrigin);
    };
    const observer = new ResizeObserver(measure);
    observer.observe(content);
    if (v2) {
      const mutation = new MutationObserver(() => {
        pendingLayoutAck = null;
        layoutGate?.changed();
        cancelAnimationFrame(frame);
        clearTimeout(fallback);
        // Hidden iframes can suspend rAF (and ResizeObserver delivery).
        // A timer still measures the rendered review and starts the ACK gate.
        frame = requestAnimationFrame(() => {
          clearTimeout(fallback);
          fallback = undefined;
          measure();
        });
        fallback = setTimeout(() => {
          cancelAnimationFrame(frame);
          frame = 0;
          fallback = undefined;
          measure();
        }, 150);
      });
      mutation.observe(content, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ['open', 'class', 'style'] });
      return () => {
        observer.disconnect();
        mutation.disconnect();
        cancelAnimationFrame(frame);
        clearTimeout(fallback);
      };
    }
    return () => observer.disconnect();
  });

  $effect(() => {
    if (isAuthenticated && !sessionChecked) {
      sessionChecked = true;
      loading = false;
    }
  });
  // Authentication and a prefetched key error can render before transport
  // binds its request ID. Measure the current step after that binding so
  // the hidden host frame always exposes Sign In or Cancel.
  $effect(() => {
    if (!v2 || !requestSealed || !(personStep || keyError || accountSetupNeeded || biometricsHeld)) return;
    void tick().then(() => {
      if (!(personStep || keyError || accountSetupNeeded || biometricsHeld) || !contentEl) return;
      layoutGate?.measure(
        Math.max(contentEl.scrollHeight, Math.ceil(contentEl.getBoundingClientRect().height)),
        true,
      );
    });
  });

  $effect(() => {
    const selectedId = keyId ?? phaseKeyId;
    if (!isAuthenticated || !selectedId || (!v2 && !requestSealed) || keyFetched) return;
    keyFetched = true;
    const requestId = currentRequestId ?? phaseRequestId;
    const token = getSessionToken();
    const sessionId = inIframe ? null : $session.data?.session?.id;
    keyReadToken = token;
    keyReadSessionId = sessionId;
    const generation = ++keyReadGeneration;
    api.getKey(selectedId).then(({ key: found }) => {
      if (generation !== keyReadGeneration || (keyId ?? phaseKeyId) !== selectedId ||
          (currentRequestId ?? phaseRequestId) !== requestId) return;
      if (
        getSessionToken() !== token ||
        (inIframe ? null : $session.data?.session?.id) !== sessionId ||
        found.id !== selectedId
      ) {
        keyError = 'Selected key could not be loaded for this session.';
        dropPreviewContext();
        keyProblem = 'transient';
        return;
      }
      if (found.archivedAt) {
        key = null;
        keyError = ARCHIVED_KEY_MESSAGE;
        keyProblem = 'missing';
        return;
      }
      // Detail endpoint is owner-scoped and selects only public columns.
      key = {
        id: found.id, address: found.address, publicKey: found.publicKey,
        keyIndex: found.keyIndex, label: found.label, keyType: found.keyType,
        createdAt: found.createdAt, archivedAt: found.archivedAt, isPrimary: found.isPrimary,
      };
      keyOwnerToken = token;
      keyOwnerSessionId = sessionId ?? undefined;
    }).catch((failure: unknown) => {
      if (generation !== keyReadGeneration || getSessionToken() !== token) return;
      keyError = 'Selected key could not be loaded.';
      keyProblem = keyNotInAccount(failure) ? 'missing' : 'transient';
    });
  });

  function chooseSigningKey(selected: EthereumKey) {
    if (getSessionToken() !== keyReadToken ||
        (inIframe ? null : $session.data?.session?.id) !== keyReadSessionId) {
      keyError = 'Signing session changed. Reconnect to choose a key.';
      dropPreviewContext();
      keyProblem = 'transient';
      keyChoices = [];
      return;
    }
    keyFetched = true;
    keyId = selected.id;
    key = selected;
    keyOwnerToken = keyReadToken;
    keyOwnerSessionId = keyReadSessionId ?? undefined;
  }

  $effect(() => {
    if (!isAuthenticated || !requestSealed || keyId || phaseKeyId || keyChoicesLoaded) return;
    keyChoicesLoaded = true;
    loading = true;
    const token = getSessionToken();
    const sessionId = inIframe ? null : $session.data?.session?.id;
    const address = expectedAddress;
    const requestMessage = message;
    const keyType = externalSignMode ? 'EXTERNAL' : 'MANAGED';
    const generation = ++keyReadGeneration;
    api.listKeys().then(({ keys }) => {
      if (generation !== keyReadGeneration) return;
      if (getSessionToken() !== token || (inIframe ? null : $session.data?.session?.id) !== sessionId) {
        keyError = 'Signing session changed. Reconnect to choose a key.';
        dropPreviewContext();
        keyProblem = 'transient';
        return;
      }
      keyReadToken = token;
      keyReadSessionId = sessionId;
      // A SIWE names its signer; one whose address cannot be read fits no key rather than any key.
      keyChoices = !address && isSiweShaped(requestMessage) ? [] : signingKeyChoices(keys, address, keyType);
      if (!keyChoices.length) {
        keyError = 'Requested signing key is not available. Reconnect to choose a key.';
        keyProblem = 'missing';
        return;
      }
      const selected = autoSelectKey(keyChoices, address);
      if (selected) chooseSigningKey(selected);
    }).catch(() => {
      if (generation !== keyReadGeneration) return;
      keyError = 'Signing keys could not be loaded. Reconnect to choose a key.';
      keyProblem = 'transient';
    }).finally(() => { if (generation === keyReadGeneration) loading = false; });
  });

  /** A key read the server refused (404/403): the key is not this account's, so reading again cannot help. */
  function keyNotInAccount(failure: unknown): boolean {
    if (failure instanceof Error && isTermsRequired(403, { error: failure.message })) return false;
    return failure instanceof Error && 'status' in failure && (failure.status === 404 || failure.status === 403);
  }

  // A preview context is issued to the account that was signed in: a key or session reset discards it, as a new request
  // does, so the next preview is prepared for the account now signed in.
  function dropPreviewContext() {
    heldPreview = null;
    previewToken = null;
    contextDeadline = 0;
    previewRevision++;
  }

  /** Read again from the start of key selection: the named key, or the account's keys when the request named none. */
  function retryKey() {
    keyReadGeneration++;
    key = null;
    dropPreviewContext();
    keyOwnerToken = null;
    keyOwnerSessionId = undefined;
    keyError = '';
    keyProblem = null;
    keyChoices = [];
    keyId = requestedKeyId;
    keyFetched = false;
    keyChoicesLoaded = false;
    loading = false;
  }

  // Same as the connect widget's Sign out: the frame forgets its session and shows sign-in for this same request.
  // The session ends before key selection restarts, so nothing is read with the old one.
  async function signOutForKey() {
    if (inIframe) {
      clearSessionToken();
      embedAuthenticated = false;
    } else {
      await authClient.signOut();
    }
    retryKey();
  }

  function handleMessage(event: MessageEvent) {
    if (v2) return;
    // Sol continuation contract: versioned messages are handled by the
    // shared transport (when a real origin is present). This listener only
    // handles the wildcard-origin compat path and unversioned legacy
    // requests on real origins.
    const incomingProtocolVersion =
      typeof event.data?.protocolVersion === 'number' ? event.data.protocolVersion : null;
    const incomingRequestId =
      typeof event.data?.requestId === 'string' ? event.data.requestId : null;
    if (origin === '*') {
      if (incomingProtocolVersion !== null && incomingProtocolVersion >= 1) {
        console.warn('[embed sign widget] refusing versioned request with wildcard origin');
        return;
      }
      if (event.source !== window.parent) return;
    } else {
      if (incomingProtocolVersion !== null && incomingProtocolVersion >= 1 && incomingRequestId) {
        return; // transport handles versioned traffic
      }
      if (event.origin !== origin) return;
      if (event.source !== window.parent) return;
    }

    if (event.data?.type === 'openkey:sign:request') {
      const requestOrigin = legacySignOrigin(event.origin);
      if (!requestOrigin || (legacyOrigin && legacyOrigin !== requestOrigin)) return;
      // Sol MAJOR-9: refuse overlapping legacy request.
      if (requestSealed) {
        console.warn('[embed sign widget] refusing overlapping legacy request');
        return;
      }
      legacyOrigin = requestOrigin;
      keyReadGeneration++;
      key = null;
      keyOwnerToken = null;
      keyOwnerSessionId = undefined;
      keyError = '';
      message = event.data.message;
      messageProtocolVersion = incomingProtocolVersion;
      authorizationProtocolVersion = incomingProtocolVersion;
      messageJwk = event.data.jwk ?? null;
      messageHost = typeof event.data.host === 'string' ? event.data.host : '';
      keyId = event.data.keyId || null;
      requestedKeyId = keyId;
      // A plain signMessage() carries the app's own words in `presentation`; they are shown only after
      // `claimedPresentation` has judged them and are never read as a manifest envelope or sent anywhere.
      const plain = authorizationProtocolVersion === null;
      requestPresentation =
        !plain && event.data.presentation && typeof event.data.presentation === 'object'
          ? event.data.presentation
          : null;
      plainPresentation = plain ? event.data.presentation ?? null : null;
      serverMetadataTrust = null;
      serverVerifiedManifest = null;
      keyFetched = false;
      requestSealed = true;

      // The single reactive key loader handles legacy and versioned
      // requests once the current authenticated session is available.
      // reviewModel is built by a $effect below (Sol MAJOR-8) that waits
      // for `key` to be loaded before rendering a review with the real
      // signer address.
    }
  }

  // Build the capability-review model reactively. Waits for `key` so the
  // signer address is correct (Sol MAJOR-8).
  $effect(() => {
    if (!message || !key) {
      reviewModel = null;
      return;
    }
    const canEdit = authorizationProtocolVersion === 1 && origin !== '*';
    // Sol MAJOR-8: derive REAL origin/domain warning facts rather than
    // hard-coding them to false.
    let siweDomainForModel: string | null = null;
    let originHostForModel: string | null = null;
    try {
      const domainMatch = message.match(/^(.+?) wants you to sign in with your Ethereum account:$/m);
      if (domainMatch && domainMatch[1]) siweDomainForModel = domainMatch[1].trim();
    } catch { /* nothing to do; leave null */ }
    originHostForModel = originAuthority(origin);
    const domainMismatchForModel =
      !!siweDomainForModel && !!originHostForModel && siweDomainForModel !== originHostForModel;
    const originIsWildcard = origin === '*';
    // Envelope + server-decided trust wiring. Same rules as the popup
    // widget: envelope is display-only, trust is authoritative from the
    // server prepare response.
    const envelope = requestPresentation;
    const envelopeDisplayName =
      envelope && typeof envelope.displayName === 'string' && envelope.displayName
        ? envelope.displayName
        : null;
    const envelopeReasonText =
      envelope && typeof envelope.reason === 'string' && envelope.reason ? envelope.reason : '';
    const envelopeManifestId =
      envelope && typeof envelope.manifestId === 'string' && envelope.manifestId
        ? envelope.manifestId
        : null;
    const envelopeManifestDigest =
      envelope && typeof envelope.manifestDigest === 'string' && envelope.manifestDigest
        ? envelope.manifestDigest
        : null;
    const effectiveTrust = serverMetadataTrust ?? {
      status: 'unsigned' as const,
      reason: envelope
        ? 'awaiting server verification of manifest envelope'
        : 'no manifest supplied',
    };
    // Sol MAJOR-4: compute manifest name/ID provenance alongside their
    // display strings so the Advanced-details disclosure can render
    // caller-supplied fields with a visible "unverified" hint. Server
    // fields count as verified/origin-bound only when trust actually
    // reached that status; anything else falls back to the caller
    // envelope AND is labelled `caller`.
    const trustStatus = effectiveTrust.status;
    const manifestNameFromServer =
      trustStatus === 'verified' || trustStatus === 'origin-bound'
        ? serverVerifiedManifest?.name ?? null
        : null;
    const manifestName =
      manifestNameFromServer ?? envelopeDisplayName ?? null;
    const manifestNameProvenance: 'verified' | 'origin-bound' | 'caller' | 'none' =
      manifestNameFromServer && trustStatus === 'verified'
        ? 'verified'
        : manifestNameFromServer && trustStatus === 'origin-bound'
          ? 'origin-bound'
          : envelopeDisplayName
            ? 'caller'
            : 'none';
    const manifestIdFromServer =
      trustStatus === 'verified' || trustStatus === 'origin-bound'
        ? serverVerifiedManifest?.manifestId ?? null
        : null;
    const displayManifestId =
      manifestIdFromServer ?? envelopeManifestId ?? null;
    const manifestIdProvenance: 'verified' | 'origin-bound' | 'caller' | 'none' =
      manifestIdFromServer && trustStatus === 'verified'
        ? 'verified'
        : manifestIdFromServer && trustStatus === 'origin-bound'
          ? 'origin-bound'
          : envelopeManifestId
            ? 'caller'
            : 'none';
    const displayManifestDigest =
      serverVerifiedManifest?.manifestDigest ?? envelopeManifestDigest;
    const displayName = requesterDisplayName(manifestNameFromServer, origin);
    // Sol Blocker A (this iteration): derive the signer chain ID from the
    // actual SIWE bytes that will be signed, not from a hard-coded default.
    // The app-scoped-secret proof (expectedSignerSecretsSpace /
    // isSignerOwnedSecretsSpace) pins the signer's canonical secrets space
    // to `tinycloud:pkh:eip155:<chainId>:<address>:secrets`. A mismatched
    // chain ID would silently pass the ownership check for a different-
    // chain resource URI and let a wrong-chain grant escape to standard
    // severity. When the SIWE has no parseable `Chain ID:` line (legacy
    // messages, malformed input) we fall back to `0` so the ownership
    // check fails closed rather than pretending the request was on mainnet.
    const parsedChainId = parseSiweChainId(message);
    const signerChainId = parsedChainId ?? 0;
    try {
      const model = parseCapabilityReview({
        message,
        signer: {
          label: 'Selected key',
          address: key.address,
          chainId: signerChainId,
          provenance: key.keyType === 'EXTERNAL' ? 'external' : 'managed',
        },
        editable: canEdit,
        renewalOnlyResources,
        metadataTrust: effectiveTrust,
        reason: envelopeReasonText
          ? { text: envelopeReasonText, source: 'caller' }
          : { text: '', source: 'none' },
        requester: {
          displayName,
          verifiedOrigin: originIsWildcard ? null : origin,
          // Sol minor: pass origin-bound appId when the server verified
          // it. Never fall back to caller-echoed envelope data.
          appId: serverVerifiedManifest?.appId ?? null,
          // Sol MAJOR-4: manifest name + ID with honest provenance so
          // the shared component can render each caller-echoed field
          // with a visible "unverified" hint. Never mark a fall-back
          // envelope value as origin-bound.
          manifestName,
          manifestNameProvenance,
          manifestId: displayManifestId,
          manifestIdProvenance,
          manifestDigest: displayManifestDigest,
          domainWarning: domainMismatchForModel,
          originWarning: originIsWildcard,
        },
      });
      // Sol MAJOR-2: app-scoped-secret trust rule. When the SERVER
      // origin-bound the manifest (`origin-bound` or `verified` trust
      // status) AND that manifest declared a scoped secret matching the
      // grant's exact (secretName, scope, actions) triple, add a
      // compact "app-scoped" metadata label. In every other case the
      // grant is left untouched — including its severity, which
      // metadata may NEVER lower. See app-scope.ts for the rule.
      const nextReviewModel = annotateAppScopedGrants(
        model,
        serverVerifiedManifest?.declaredAppScope,
      );
      // Before the preview the access lines show the chosen time (from now); after it, the sealed bytes' own.
      reviewModel = previewSignedMessage
        ? { ...nextReviewModel, rawMessage: previewSignedMessage, expiry: siweExpirationTime(previewSignedMessage) ?? nextReviewModel.expiry }
        : expiryChoiceMs !== null
          ? { ...nextReviewModel, expiry: expiryAt(expiryChoiceMs) }
          : nextReviewModel;
      if (reviewSourceMessage !== message) {
        reviewSelection = defaultSelection(reviewModel);
        reviewSourceMessage = message;
      }
    } catch {
      reviewModel = null;
    }
  });

  function canUseAuthorizeSignFn(): boolean {
    return (
      authorizationProtocolVersion === 1 &&
      origin !== '*' &&
      reviewModel !== null &&
      reviewModel.protocol === 'tinycloud-siwe-recap'
    );
  }

  const renewalOnlyNeedsPreview = $derived(
    reviewModel?.permissions.some((grant) => grant.renewalOnly) === true && !canUseAuthorizeSignFn(),
  );

  const previewInput = $derived.by(() =>
    key && canUseAuthorizeSignFn() && !siweRefusal
      ? JSON.stringify([currentRequestId, key.id, message,
          requestedActionIds(reviewModel, reviewSelection).sort(), expiryChoiceMs, elevatedAllowed])
      : null,
  );

  $effect(() => {
    const input = previewInput;
    const revision = previewRevision;
    if (input !== null) untrack(() => { void requestPreview(input, revision); });
  });

  $effect(() => {
    const preview = heldPreview;
    if (!preview) return;
    const timer = setTimeout(() => {
      if (heldPreview === preview && !signing && !previewStopped) invalidatePreviewForSelectionEdit();
    }, Math.max(0, preview.deadline - performance.now()));
    return () => clearTimeout(timer);
  });

  // TC-3442: the exact-byte path asks whether Approve needs the passkey for exactly this key, message and site. An
  // external key never gets an offer; a passkey refusal spends the challenge, so the revision fetches a new one.
  // Approve sends nothing until the offer for the current input has landed: it waits while the fetch is in flight and
  // fetches again after a failure.
  const exactBytePasskeyInput = $derived.by(() =>
    key && key.keyType === 'MANAGED' && !externalSignMode && message && reviewModel && !siweRefusal && !canUseAuthorizeSignFn()
      ? JSON.stringify([key.id, message, origin === '*' ? null : origin])
      : null,
  );
  let exactBytePasskey = $state<{ input: string; need: ApprovalPasskeyNeed } | null>(null);
  let exactBytePasskeyRevision = $state(0);
  let exactBytePasskeyFetch = $state<PasskeyOfferFetch>('idle');
  const exactByteGate = $derived(approvalPasskeyGate({
    input: exactBytePasskeyInput, held: exactBytePasskey, fetch: exactBytePasskeyFetch,
  }));
  // Approve is watched for visibility only while the offer it answers is a flow cover.
  const coverOffered = $derived(offersCover(heldPreview?.passkey) || offersCover(exactBytePasskey?.need));
  $effect(() => {
    const input = exactBytePasskeyInput;
    void exactBytePasskeyRevision;
    if (input === null) {
      exactBytePasskeyFetch = 'idle';
      return;
    }
    const [offerKeyId, offerMessage, offerOrigin] = JSON.parse(input) as [string, string, string | null];
    let current = true;
    exactBytePasskeyFetch = 'pending';
    api.signMessagePasskey(offerKeyId, offerMessage, offerOrigin ?? undefined, coverFlowId).then(
      (need) => {
        if (!current) return;
        exactBytePasskey = { input, need };
        exactBytePasskeyFetch = 'idle';
      },
      () => { if (current) exactBytePasskeyFetch = 'failed'; },
    );
    return () => { current = false; };
  });
  const offerFailure = $derived(exactBytePasskeyFetch === 'failed' ? passkeyApprovalCopy.offerFailed : '');

  function currentPreview(): HeldPreview | null {
    const preview = heldPreview;
    return !previewStopped && !signing && !previewing && preview &&
      preview.input === previewInput && preview.revision === previewRevision &&
      performance.now() < preview.deadline ? preview : null;
  }

  function currentKeyBelongsToSession(): boolean {
    if (
      isAuthenticated &&
      key?.id === keyId &&
      getSessionToken() === keyOwnerToken &&
      (inIframe || $session.data?.session?.id === keyOwnerSessionId)
    ) return true;
    keyReadGeneration++;
    key = null;
    dropPreviewContext();
    keyError = 'Signing session changed. Cancel and try again.';
    keyProblem = 'transient';
    layoutGate?.changed();
    error = 'Signing session changed. Cancel and try again.';
    return false;
  }

  // Previewing does not need a layout ACK; only the final approval can sign.
  async function requestPreview(input: string, revision: number): Promise<void> {
    if (refused) return;
    if (!key || !message) return;
    if (siweRefusal) return;
    if (!canUseAuthorizeSignFn()) return;
    if (!currentKeyBelongsToSession()) return;
    if (signing || previewStopped) return;
    const isCurrent = () => !previewStopped && revision === previewRevision && input === previewInput;
    previewing = true;
    if (keepPasskeyRefusal) keepPasskeyRefusal = false;
    else error = '';
    try {
      let token = performance.now() < contextDeadline ? previewToken : null;
      if (!token) {
        const reportedOriginForPrepare =
          origin && origin !== '*' && origin.startsWith('https://') ? origin : undefined;
        const prepareStarted = performance.now();
        const prepareRes = await fetch(
          `${(import.meta.env.VITE_API_URL || '')}/api/delegate/authorize-sign-prepare`,
          withSessionCredential({
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              keyId: key.id,
              siwe: message,
              jwk: messageJwk,
              host: messageHost,
              presentation: requestPresentation ?? undefined,
              reportedOrigin: reportedOriginForPrepare,
              requestOrigin: origin === '*' ? undefined : origin,
              // Bound into the authorization context: the server refuses a changed expiry unless the app opted in.
              ...(expiryChangeable ? { expiryChangeable: true } : {}),
              // TC-2933: the app's renewal ask; the answer says whether the box is offered.
              ...(renewalAsk ? { renewal: { version: 1, leaseLifetimeSeconds: renewalAsk.leaseLifetimeSeconds } } : {}),
            }),
          }),
        );
        const prepareResult = await readReply(
          prepareRes,
          (body) => hasText(body, 'authorizationContextToken'),
          'authorize-sign-prepare failed',
        );
        if (!isCurrent()) return;
        contextDeadline = signingPreviewDeadline(prepareResult.expiresAt, prepareRes.headers.get('Date'), prepareStarted);
        token = typeof prepareResult.authorizationContextToken === 'string'
          ? prepareResult.authorizationContextToken
          : null;
        if (!token) throw new Error('authorize-sign-prepare did not return a context token');
        previewToken = token;
        adoptRenewalOffer(prepareResult.renewal);
        // Adopt server trust decision + verified manifest fields.
        if (
          prepareResult.metadataTrust &&
          typeof prepareResult.metadataTrust === 'object' &&
          typeof prepareResult.metadataTrust.status === 'string' &&
          typeof prepareResult.metadataTrust.reason === 'string'
        ) {
          const status = prepareResult.metadataTrust.status;
          if (status === 'verified' || status === 'origin-bound' || status === 'unsigned') {
            serverMetadataTrust = { status, reason: prepareResult.metadataTrust.reason };
          }
        }
        if (
          prepareResult.verifiedManifest &&
          typeof prepareResult.verifiedManifest === 'object'
        ) {
          const vm = prepareResult.verifiedManifest as Record<string, unknown>;
          // Sol MAJOR-2: adopt the origin-bound app-scope declarations
          // the server extracted from the ALREADY-digest-matched
          // well-known manifest. Forwarded as display-only enrichment
          // into `annotateAppScopedGrants`; never widens authority.
          let declaredAppScope: DeclaredAppScope | undefined;
          if (
            vm.declaredAppScope &&
            typeof vm.declaredAppScope === 'object' &&
            !Array.isArray(vm.declaredAppScope)
          ) {
            const das = vm.declaredAppScope as Record<string, unknown>;
            const secretsRaw = Array.isArray(das.secrets) ? das.secrets : [];
            const permsRaw = Array.isArray(das.permissions) ? das.permissions : [];
            const secrets = secretsRaw
              .filter(
                (s): s is { secretName: string; scope?: string; actions: string[] } =>
                  !!s &&
                  typeof s === 'object' &&
                  typeof (s as any).secretName === 'string' &&
                  Array.isArray((s as any).actions) &&
                  (s as any).actions.every((a: unknown) => typeof a === 'string'),
              )
              .map((s) => ({
                secretName: s.secretName,
                scope: typeof (s as any).scope === 'string' ? (s as any).scope : undefined,
                actions: s.actions,
              }));
            const permissions = permsRaw
              .filter(
                (p): p is { service: string; space?: string; path: string; actions: string[] } =>
                  !!p &&
                  typeof p === 'object' &&
                  typeof (p as any).service === 'string' &&
                  typeof (p as any).path === 'string' &&
                  Array.isArray((p as any).actions) &&
                  (p as any).actions.every((a: unknown) => typeof a === 'string'),
              )
              .map((p) => ({
                service: p.service,
                space: typeof (p as any).space === 'string' ? (p as any).space : undefined,
                path: p.path,
                actions: p.actions,
              }));
            declaredAppScope = {
              prefix: typeof das.prefix === 'string' ? das.prefix : undefined,
              defaultSpace:
                typeof das.defaultSpace === 'string' ? das.defaultSpace : undefined,
              secrets: secrets.length > 0 ? secrets : undefined,
              permissions: permissions.length > 0 ? permissions : undefined,
            };
          }
          serverVerifiedManifest = {
            name: typeof vm.name === 'string' ? vm.name : undefined,
            appId: typeof vm.appId === 'string' ? vm.appId : undefined,
            manifestId: typeof vm.manifestId === 'string' ? vm.manifestId : undefined,
            manifestDigest:
              typeof vm.manifestDigest === 'string' ? vm.manifestDigest : undefined,
            reportedOrigin:
              typeof vm.reportedOrigin === 'string' ? vm.reportedOrigin : undefined,
            declaredAppScope,
          };
        }
      }
      if (!isCurrent()) return;
      // Resolve the renewal offer before narrowing the selection for this preview.
      const selectedIds = requestedActionIds(reviewModel, reviewSelection, renewalLeaseMs !== null);
      // Sensitive renewals count the 7-day window from the message's own start, as the node renews it.
      const sensitiveRenewal = renewalNeedsSensitiveConfirm(selectedReviewGrants);
      const requestedExpiry = expiryChoiceMs === null
        ? null
        : sensitiveRenewal && renewalLeaseMs !== null ? renewalWindowExpiryAt(expiryChoiceMs, message) : expiryAt(expiryChoiceMs);
      const previewStarted = performance.now();
      const previewRes = await fetch(
        `${(import.meta.env.VITE_API_URL || '')}/api/delegate/authorize-sign-preview`,
        withSessionCredential({
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...coverHeaders() },
          body: JSON.stringify({
            authorizationContextToken: token,
            selectedActionIds: selectedIds,
            ...(elevatedAllowed.length === 0 ? {} : { elevatedDecision: { allowed: elevatedAllowed } }),
            // TC-2272: only when the user changed it; the app's own expiry stays the default.
            ...(requestedExpiry === null ? {} : { expirationTime: requestedExpiry }),
            // TC-2933: where the box is offered, its state is always sealed with the preview.
            ...(renewalMaxLeaseMs === null ? {} : { renewal: renewalChoiceBody() }),
          }),
        }),
      );
      const previewResult = await readReply(
        previewRes,
        (body) => hasText(body, 'signedMessage', 'previewApprovalToken'),
        'authorize-sign-preview failed',
      );
      if (!isCurrent()) return;
      if (typeof previewResult.signedMessage !== 'string' || !previewResult.signedMessage) {
        throw new Error('authorize-sign-preview did not return signedMessage');
      }
      // Sol CRITICAL-1: capture the preview-approval token that seals
      // the exact (selection, signedMessage) pair. /authorize-sign
      // requires this token to proceed.
      if (typeof previewResult.previewApprovalToken !== 'string' || !previewResult.previewApprovalToken) {
        throw new Error('authorize-sign-preview did not return a previewApprovalToken — server is out of date');
      }
      selectionFromPreview(previewResult, selectedIds);
      const deadline = Math.min(contextDeadline,
        signingPreviewDeadline(previewResult.previewApprovalExpiresAt, previewRes.headers.get('Date'), previewStarted));
      if (deadline <= performance.now()) throw new Error(PREVIEW_EXPIRED_MESSAGE);
      heldPreview = {
        input, revision, authorizationContextToken: token,
        previewApprovalToken: previewResult.previewApprovalToken,
        signedMessage: previewResult.signedMessage, selectedActionIds: selectedIds, deadline,
        // TC-3442: the API's passkey offer for these bytes; a reply without one leaves it unknown (null).
        passkey: typeof (previewResult.passkey as { required?: unknown } | null | undefined)?.required === 'boolean'
          ? previewResult.passkey as ApprovalPasskeyNeed
          : null,
      };
    } catch (e: any) {
      if (!isCurrent()) return;
      renewalAnswerPending = false;
      if (accountSetupRefusal(e)) { /* the card or the refusal is on screen */ }
      else if (e instanceof ServerRefusalError) refuse(e);
      else if (e instanceof ServerReplyError) unreadableReply(e.status);
      else if (!refuse(e)) error = e.message || 'Preview failed';
      previewToken = null;
      heldPreview = null;
      contextDeadline = 0;
    } finally {
      if (isCurrent()) previewing = false;
    }
  }

  async function approveAndSign() {
    if (refused || renewalOnlyNeedsPreview) return;
    if (!key || !message) return;
    if (signing || previewStopped || coverRefetch !== null) return;
    if (siweRefusal) {
      error = siweRefusal.message;
      return;
    }
    if (v2 && !layoutGate?.canApprove()) console.warn('[embed sign widget] approving while the review layout is not confirmed');
    if (!currentKeyBelongsToSession()) return;
    // Fail-closed: refuse to sign a malformed ReCap regardless of path.
    // Silently signing exact bytes for a decoded-to-nothing ReCap would
    // drop the caller's capability payload without their consent.
    if (reviewModel && reviewModel.protocol === 'malformed-recap') {
      error =
        'Refusing to sign: this SIWE carries a capability payload that could not be decoded.';
      return;
    }
    const approved = canUseAuthorizeSignFn() ? currentPreview() : null;
    if (canUseAuthorizeSignFn() && !approved) {
      if (!previewing) invalidatePreviewForSelectionEdit();
      return;
    }
    // Without the offer for these bytes nothing is sent: Approve waits for the fetch in flight, or fetches again.
    let passkeyNeed: ApprovalPasskeyNeed | null = null;
    if (!externalSignMode) {
      if (approved) passkeyNeed = approved.passkey;
      else if (exactByteGate.action === 'send') passkeyNeed = exactByteGate.need;
      else {
        if (exactByteGate.action === 'retry') exactBytePasskeyRevision++;
        return;
      }
    }
    // A covered offer counts only while Approve has been in plain view. Before that, this tap is answered with the
    // passkey: the page stops naming the flow, fetches the offer again and goes on once it lands.
    if (coverNotHonoured(passkeyNeed, approveVisibility)) {
      withdrawCover(approved);
      return;
    }
    signing = true;
    error = '';
    // TC-3442: the passkey prompt comes first, straight from the tap. A dismissed prompt reached nothing: the same
    // offer (and preview) stays for the next tap. A window without passkeys confirms with an email code or a phone.
    let passkeyAssertion: ApprovalPasskeyAssertion | undefined;
    let approvalStepUpId: string | undefined;
    try {
      ({ passkeyAssertion, approvalStepUpId } = await resolveApprovalPasskey(passkeyNeed, {
        answer: answerApprovalPasskey,
      }));
    } catch (e: unknown) {
      error = (e as Error).message;
      signing = false;
      // The step-up dialog closed because the offer's challenge expired: replace the offer (and the preview that
      // carries it) before the next tap, keeping these words on screen.
      if (isPasskeyApprovalRefusal(e)) {
        if (approved) {
          previewToken = null;
          contextDeadline = 0;
          heldPreview = null;
          keepPasskeyRefusal = true;
          invalidatePreviewForSelectionEdit();
        } else {
          exactBytePasskey = null;
          exactBytePasskeyRevision++;
        }
      }
      return;
    }
    let passkeyRefused = false;
    try {
      if (approved) {
        const { authorizationContextToken, previewApprovalToken, signedMessage } = approved;
        const selectedActionIds = [...approved.selectedActionIds];
        // Sol MAJOR-3 (continuation): external-key mode. Hand the preview
        // payload back to the SDK; the SDK invokes the user's wallet and
        // completes /authorize-sign with the resulting signature.
        if (externalSignMode) {
          sendResponse({
            type: 'openkey:externalSign:approve',
            success: true,
            authorizationContextToken,
            previewApprovalToken,
            signedMessage,
            selectedActionIds,
            address: key.address,
          });
          sendClose();
          return;
        }
        const authorizeRes = await fetch(
          `${(import.meta.env.VITE_API_URL || '')}/api/delegate/authorize-sign`,
          withSessionCredential({
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...coverHeaders() },
            body: JSON.stringify({
              authorizationContextToken,
              // Sol CRITICAL-1: /authorize-sign requires the preview
              // approval token so it cannot independently accept a
              // different selection or sign different bytes.
              previewApprovalToken,
              selectedActionIds,
              protocolVersion: 1,
              passkeyAssertion,
              ...(approvalStepUpId ? { approvalStepUpId } : {}),
            }),
          }),
        );
        const authorizeResult = await readReply(
          authorizeRes,
          hasSignResult,
          'authorize-sign failed',
        );
        if (authorizeResult.signedMessage !== signedMessage) {
          throw new Error('Server signed bytes differ from the previewed bytes — refusing to accept');
        }
        const signedReply = {
          type: 'openkey:sign:response',
          success: true,
          signature: authorizeResult.signature,
          address: authorizeResult.address,
          signedMessage: authorizeResult.signedMessage,
          selectedActionKeys: authorizeResult.selectedActionKeys,
          permissions: authorizeResult.permissions,
          ...(authorizeResult.renewalChoice === undefined ? {} : { renewalChoice: authorizeResult.renewalChoice }),
          ...(authorizeResult.renewal === undefined ? {} : { renewal: authorizeResult.renewal }),
        };
        if (biometricsAsk) {
          if (origin !== '*' && currentRequestId) {
            biometricsHeld = signedReply;
            return;
          }
          finishWithBiometrics(signedReply, { status: 'error', code: 'origin_required' });
          return;
        }
        sendResponse(signedReply);
        sendClose();
        return;
      }

      // Exact-byte signing cannot narrow the request: show every parsed
      // action and report the full set rather than a UI-only selection.
      const result = await api.signMessage(
        key.id, message, origin === '*' ? undefined : origin, elevatedAllowed.length > 0, passkeyAssertion, coverFlowId,
        ...(approvalStepUpId ? [approvalStepUpId] as const : []),
      );
      const effectivePermissions = reviewModel
        ? reviewModel.permissions.map((grant) => ({
            service: grant.service,
            space: grant.space,
            path: grant.path,
            actions: grant.actions.map((action) => action.ability),
          }))
        : undefined;
      sendResponse({
        type: 'openkey:sign:response',
        success: true,
        signature: result.signature,
        address: result.address,
        signedMessage: message,
        selectedActionKeys: reviewModel
          ? reviewModel.permissions.flatMap((grant) => grant.actions.map((action) => action.id))
          : undefined,
        permissions: effectivePermissions,
      });
      sendClose();
    } catch (e: any) {
      if (accountSetupRefusal(e)) { /* the card or the refusal is on screen */ }
      else if (e instanceof ServerRefusalError) refuse(e);
      else if (e instanceof ServerReplyError) unreadableReply(e.status);
      else if (!refuse(e)) error = e.message || 'Signing failed';
      // TC-3442: the API refused over the passkey; its text is shown and the spent challenge is replaced below.
      passkeyRefused = isPasskeyApprovalRefusal(e);
    } finally {
      signing = false;
      if (approved && !previewStopped) {
        previewToken = null;
        contextDeadline = 0;
        heldPreview = null;
        if (passkeyRefused) {
          keepPasskeyRefusal = true;
          invalidatePreviewForSelectionEdit();
        }
      }
      if (!approved && passkeyRefused) {
        exactBytePasskey = null;
        exactBytePasskeyRevision++;
      }
    }
  }

  // After the owner stops skipping checks for this app, fetch the offer again so Approve asks for a passkey.
  function stopSkippingRefetch() {
    if (heldPreview) invalidatePreviewForSelectionEdit();
    else {
      exactBytePasskey = null;
      exactBytePasskeyRevision++;
    }
  }

  function invalidatePreviewForSelectionEdit() {
    heldPreview = null;
    previewRevision++;
  }

  // The fresh offer a withdrawn cover waits for. When it lands for exactly the request the owner saw at the tap, and
  // the host has applied the review's layout, that tap goes on to the passkey prompt. A request that differs stays on
  // screen for a new tap, and a failed fetch shows the failure so that the next tap tries again.
  $effect(() => {
    const waiting = coverRefetch;
    if (waiting === null) return;
    const preview = waiting === 'preview' ? currentPreview() : null;
    const landed = waiting === 'preview' ? preview !== null : exactByteGate.action === 'send';
    const failed = waiting === 'preview' ? !previewing && (error !== '' || refused) : exactBytePasskeyFetch === 'failed';
    if (!landed && !failed) return;
    if (landed) {
      const fresh = preview
        ? reviewSnapshot(preview.input, preview.signedMessage, renewalLeaseMs)
        : reviewSnapshot(exactBytePasskey?.input, '', renewalLeaseMs);
      if (!sameReview(coverShown, fresh)) {
        coverRefetch = null;
        return;
      }
    }
    coverRefetch = null;
    if (landed) untrack(() => { void approveAndSign(); });
  });

  function retryPreview() {
    if (!canUseAuthorizeSignFn() || signing || previewing || heldPreview || previewStopped || !error) return;
    invalidatePreviewForSelectionEdit();
  }

  // TC-1486: a SIWE-shaped message that does not name the verified requesting
  // origin (or arrives unattributed) is never signed and has no override.
  // Hardening: registry record signing is refused the same way, unless the requester is TinyCloud One / Home.
  // `tinycloud.site/erase` is refused for every origin, this one included.
  // Every signing path re-checks this; the server enforces it too.
  const siweRefusal = $derived.by(() => {
    if (!message) return null;
    if (messageAsksSiteErase(message)) return { kind: 'site-erase' as const, code: SITE_ERASE_SIGN_REFUSED.code, message: SITE_ERASE_SIGN_REFUSED.embedBody };
    const registry = registryRecordSignRefusal(message, origin);
    if (registry) return { kind: 'registry' as const, code: REGISTRY_RECORD_SIGN_REFUSED.code, message: registry.message };
    const check = checkSiweOrigin(message, origin);
    return check.siwe && !check.ok ? { kind: 'origin' as const, code: check.code, message: check.message } : null;
  });
  let refusalReported = false;
  $effect(() => {
    if (!siweRefusal || refusalReported) return;
    refusalReported = true;
    sendResponse({
      type: 'openkey:sign:response',
      success: false,
      error: {
        code: 'UNKNOWN',
        message: siweRefusal.kind === 'site-erase' ? 'APP_KEY_GRANT_REFUSED'
          : siweRefusal.kind === 'registry' ? 'REGISTRY_RECORD_SIGN_REFUSED' : `SIWE_ORIGIN_REFUSED: ${siweRefusal.code}`,
      },
    });
  });

  // A reply that cannot be read leaves nothing approved: show the refusal and
  // tell the host once, without any reply content.

  let refusalMessage = $state<string | null>(null);

  // A host message refused because the owner's TinyCloud account is not set up shows the account setup card. Once the
  // owner has set the account up, the widget asks the API once more; a second host-signing refusal tells the app the
  // account is set up (ACCOUNT_SETUP_COMPLETED), so it repeats its request without hosting the account's spaces.
  let accountSetupNeeded = $state(false);
  let accountSetupDone = false;

  function accountSetupRefusal(failure: unknown): boolean {
    const refusal = hostSigningRefusal(failure, origin);
    if (!refusal) return false;
    if (accountSetupSkipped) {
      // Skipped once: the card never comes back for this request; the app already has ACCOUNT_SETUP_SKIPPED.
      accountSetupNeeded = false;
      return true;
    }
    if (accountSetupDone) {
      accountSetupNeeded = false;
      refusalMessage = 'Your TinyCloud account is set up. Return to the app to continue.';
      refused = true;
      error = refusalMessage;
      if (!refusalSent) {
        refusalSent = true;
        sendResponse({ type: 'openkey:sign:response', success: false, error: { code: 'UNKNOWN', message: ACCOUNT_SETUP_COMPLETED } });
      }
      return true;
    }
    if (refusal !== 'setup') return false;
    accountSetupNeeded = true;
    error = '';
    return true;
  }

  /**
   * The owner chose Skip on the setup card: no second window, no second sign-in, no setup. The app is told once
   * (ACCOUNT_SETUP_SKIPPED) and repeats its request without hosting the account's spaces, or goes on without them.
   */
  let accountSetupSkipped = false;
  function skipAccountSetup() {
    accountSetupNeeded = false;
    accountSetupSkipped = true;
    refusalMessage = 'Setup skipped. Return to the app to continue.';
    refused = true;
    error = refusalMessage;
    if (!refusalSent) {
      refusalSent = true;
      sendResponse({ type: 'openkey:sign:response', success: false, error: { code: 'UNKNOWN', message: ACCOUNT_SETUP_SKIPPED } });
    }
  }

  function accountSetupFinished() {
    accountSetupNeeded = false;
    accountSetupDone = true;
    previewToken = null;
    heldPreview = null;
    contextDeadline = 0;
    previewRevision++;
  }

  function unreadableReply(status: number) {
    replyFailureStatus = status;
    error = '';
    console.error(`OpenKey: unreadable server reply (HTTP ${status})`);
    sendResponse({ type: 'openkey:sign:response', success: false, error: SERVER_REPLY_ERROR });
  }

  // TC-2457: a refusal the server decides from the request itself cannot change on retry. Show the reason, keep
  // Approve disabled, and tell the host once so the app that asked does not wait for ever. Nothing else is sent: the
  // identifier carries no server text.
  let refused = $state(false);
  let refusalSent = false;
  function refuse(failure: unknown): boolean {
    const terminal = terminalRefusal(failure);
    if (!terminal) return false;
    refusalMessage = terminal.text;
    refused = true;
    error = terminal.text;
    previewToken = null;
    heldPreview = null;
    contextDeadline = 0;
    if (!refusalSent) {
      refusalSent = true;
      sendResponse({ type: 'openkey:sign:response', success: false, error: { code: 'UNKNOWN', message: terminal.hostMessage } });
    }
    return true;
  }

  // A request that ends without an approval ends the passkey cover its own sign-in recorded.
  function releaseFlow() {
    if (isAuthenticated) void releaseWebSignFlow(webFlowId);
  }

  function closeRefused() {
    releaseFlow();
    sendClose();
  }

  function reconnect() {
    keyReadGeneration++;
    releaseFlow();
    if (!refusalSent) {
      sendResponse({
        type: 'openkey:sign:response',
        success: false,
        // Only a key this account lacks drops the app's connection (NO_KEY); a read that may work later does not.
        error: { code: keyProblem === 'missing' ? 'NO_KEY' : 'USER_CANCELLED', message: `${keyError} ${reconnectHint}` },
      });
    }
    sendClose();
  }

  function finishWithBiometrics(reply: Record<string, unknown>, biometrics: BiometricsAnswer) {
    const plainReply = $state.snapshot(reply) as Record<string, unknown>;
    const plainBiometrics = $state.snapshot(biometrics) as BiometricsAnswer;
    sendResponse({ ...plainReply, biometrics: plainBiometrics });
    sendClose();
    biometricsHeld = null;
  }

  async function agreeBiometrics(copy: BiometricsCopy, storageHost: string | null) {
    const reply = biometricsHeld;
    if (!reply || !biometricsAsk || biometricsBusy) return;
    biometricsBusy = true;
    const answer = await requestBiometricsGrant({
      siwe: String(reply.signedMessage),
      signature: String(reply.signature),
      requestOrigin: origin,
      ask: biometricsAsk,
      copy,
      storageHost,
    });
    biometricsBusy = false;
    finishWithBiometrics(reply, answer);
  }

  function declineBiometrics() {
    if (biometricsHeld && !biometricsBusy) finishWithBiometrics(biometricsHeld, { status: 'declined' });
  }

  function cancel() {
    // On the voiceprint screen the sign-in is already signed: closing declines the voiceprint only.
    if (biometricsHeld) {
      declineBiometrics();
      return;
    }
    keyReadGeneration++;
    releaseFlow();
    if (!refusalSent) {
      sendResponse({
        type: 'openkey:sign:response',
        success: false,
        error: !key && keyProblem === 'missing'
          ? { code: 'NO_KEY', message: keyError }
          : { code: 'USER_CANCELLED', message: 'User cancelled' },
      });
    }
    sendClose();
  }

  function sendResponse(data: Record<string, unknown>) {
    // Sol MAJOR-3 (continuation): external-sign approvals bypass the
    // transport's `respond()` shape (which always emits
    // `openkey:sign:response`).
    const isExternalApprove = data.type === 'openkey:externalSign:approve';
    // Route through transport when this was a versioned request AND
    // this is not an external-sign approval.
    if (transport && currentRequestId && messageProtocolVersion !== null && !isExternalApprove) {
      const success = data.success === true || data.success === undefined
        ? true
        : Boolean(data.success);
      if (success && data.success !== false) {
        const { type: _t, success: _s, ...rest } = data as Record<string, unknown>;
        void _t; void _s;
        transport.respond({
          type: 'openkey:sign:response',
          requestId: currentRequestId,
          protocolVersion: messageProtocolVersion,
          success: true,
          data: rest,
        });
      } else {
        const err = (data.error && typeof data.error === 'object'
          ? data.error
          : { code: 'UNKNOWN', message: 'Unknown error' }) as { code: string; message: string };
        transport.respond({
          type: 'openkey:sign:response',
          requestId: currentRequestId,
          protocolVersion: messageProtocolVersion,
          success: false,
          error: err,
        });
      }
      return;
    }
    if (isExternalApprove && currentRequestId && messageProtocolVersion !== null) {
      const envelope = {
        ...data,
        requestId: currentRequestId,
        protocolVersion: messageProtocolVersion,
      };
      window.parent.postMessage(envelope, origin);
      return;
    }
    if (legacyOrigin) window.parent.postMessage(data, legacyOrigin);
  }

  function sendClose() {
    previewStopped = true;
    heldPreview = null;
    // Sol MAJOR-4 (continuation): correlate close messages to the active
    // request.
    const closeMsg: Record<string, unknown> = { type: 'openkey:close' };
    const targetOrigin = currentRequestId ? origin : (legacyOrigin ?? (origin !== '*' ? origin : null));
    if (currentRequestId && messageProtocolVersion !== null) {
      closeMsg.requestId = currentRequestId;
      closeMsg.protocolVersion = messageProtocolVersion;
    }
    if (targetOrigin) window.parent.postMessage(closeMsg, targetOrigin);
  }

  const showingBiometrics = $derived(Boolean(biometricsHeld && biometricsAsk));
  const showingReview = $derived(
    !showingBiometrics &&
    !siweRefusal &&
    replyFailureStatus === null &&
    !(accountSetupNeeded && key) &&
    signedIn &&
    isAuthenticated &&
    !loading &&
    !!key &&
    !!reviewModel
  );
  const credentialHeaderTitle = $derived.by(() => {
    if (!showingReview || !reviewModel) return null;
    if (reviewModel.protocol !== 'legacy-message' && reviewModel.protocol !== 'siwe-plain') return null;
    const parsed = parseCredentialSigningMessage(reviewModel.rawMessage);
    return parsed ? credentialSigningHeadline(parsed).containerTitle : null;
  });

</script>

<div bind:this={contentEl} class={showingBiometrics || showingReview ? 'flex flex-col gap-3 bg-[#fafafa] px-3.5 pt-2 pb-3.5 rounded-2xl' : 'flex flex-col gap-4 bg-[#fafafa] p-4 rounded-2xl'}>
  <!-- Header -->
  <div class={showingBiometrics || showingReview ? 'flex flex-col items-center gap-2' : 'flex flex-col items-center gap-3'}>
    <div class={showingBiometrics || showingReview ? 'w-9 h-9 rounded-xl bg-gradient-to-br from-surface-800 to-surface-900 flex items-center justify-center shadow-sm' : 'w-12 h-12 rounded-xl bg-gradient-to-br from-surface-800 to-surface-900 flex items-center justify-center shadow-sm'}>
      <svg class={showingBiometrics || showingReview ? 'w-5 h-5 text-white' : 'w-6 h-6 text-white'} fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
        <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 5.25a3 3 0 013 3m3 0a6 6 0 01-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1121.75 8.25z" />
      </svg>
    </div>
    <h1 class="text-lg font-semibold text-surface-900">
      {showingBiometrics ? 'Voiceprint access' : (credentialHeaderTitle ?? 'Sign Message')}
    </h1>
  </div>

  <!-- Card body -->
  <div class={showingReview ? '' : showingBiometrics ? 'bg-white border border-surface-200 rounded-2xl shadow-sm p-4' : 'bg-white border border-surface-200 rounded-2xl shadow-sm p-5'}>
    {#if showingBiometrics && biometricsAsk}
      <BiometricSessionGrantScreen
        ask={biometricsAsk}
        requesterHost={originAuthority(origin) ?? origin}
        busy={biometricsBusy}
        showTitle={false}
        onagree={agreeBiometrics}
        ondecline={declineBiometrics}
      />
    {:else if siweRefusal}
      {#if siweRefusal.kind !== 'origin'}
        <RegistryRecordRefusal variant="embed" siteErase={siweRefusal.kind === 'site-erase'} onclose={closeRefused} />
      {:else}
        <SiweOriginRefusal reason={siweRefusal.message} code={siweRefusal.code} onclose={closeRefused} />
      {/if}
    {:else if replyFailureStatus !== null}
      <ServerReplyRefusal status={replyFailureStatus} onclose={closeRefused} />
    {:else if accountSetupNeeded && key}
      <AccountSetupCard
        {key}
        requestOrigin={origin}
        {passkeysSupported}
        allowPopupFallback={false}
        ondone={accountSetupFinished}
        oncancel={cancel}
        onskip={skipAccountSetup}
      />
    {:else if !signedIn}
      <EmbeddedSignIn
        prompt="Sign in to review and sign this message"
        note={signInNote}
        onauthenticated={() => { signInNote = null; embedAuthenticated = true; }}
        {passkeysSupported}
        flowId={webFlowId}
      />
    {:else if !isAuthenticated}
      <TermsGate surface="embed" layoutReady={true} onsignedout={termsSignedOut} />
    {:else if loading}
      <div class="flex flex-col items-center justify-center text-center text-surface-400 py-6">
        <svg class="w-6 h-6 animate-spin text-surface-400 mb-3" fill="none" viewBox="0 0 24 24">
          <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
          <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
        </svg>
        <span class="text-sm text-surface-500">Loading...</span>
      </div>
    {:else if !key && keyChoices.length > 1}
      <KeyPicker
        keys={keyChoices}
        {expectedAddress}
        compact
        onselect={chooseSigningKey}
        listHeading="Select a key to sign:"
        primaryHeading="Sign with your primary key:"
      />
      <Button variant="secondary" class="mt-4 w-full" onclick={cancel}>Cancel</Button>
    {:else if !key && keyError}
      <SigningKeyRefusal
        message={keyError}
        {requester}
        onreconnect={reconnect}
        onsignout={keyProblem === 'missing' ? signOutForKey : undefined}
        onretry={keyProblem === 'transient' ? retryKey : undefined}
      />
    {:else if !key}
      <div class="flex flex-col items-center justify-center text-center text-surface-400 py-6" data-testid="signing-key-loading">
        <svg class="w-6 h-6 animate-spin text-surface-400 mb-3" fill="none" viewBox="0 0 24 24">
          <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
          <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path>
        </svg>
        <span class="text-sm text-surface-500 mb-3">Loading...</span>
        <Button variant="secondary" size="sm" class="rounded-xl" onclick={cancel}>Cancel</Button>
      </div>
    {:else if reviewModel}
      <!--
        Every parsed protocol renders via the shared approval content. Only
        editable TinyCloud ReCap requests enter the server-preview flow.
      -->
      <!--
        IframeSigningAdapter mirrors the popup adapter — same substantive
        widget completion logic, same transport shape. The route only
        builds the model and hands the adapter its widget transport.
      -->
      <IframeSigningAdapter
        model={reviewModel}
        initialSelection={reviewSelection}
        layoutBlocked={v2 ? false : !frameSettled}
        transport={{
          approving: signing,
          approveVisibility: coverOffered ? approveVisibility : undefined,
          passkeyPending: exactByteGate.action === 'wait',
          passkeyRequired: approvalNeedsPasskeyPrompt(currentPreview()?.passkey)
            || (exactByteGate.action === 'send' && approvalNeedsPasskeyPrompt(exactByteGate.need)),
          host: messageHost,
          error: error || offerFailure,
          approveBlockedReason: refusalMessage ?? (renewalOnlyNeedsPreview
            ? RENEWAL_ONLY_COPY.previewRequired(originAuthority(origin) ?? RENEWAL_ONLY_COPY.appFallback)
            : null),
          refused,
          canUseAuthorizeSign: canUseAuthorizeSignFn(),
          previewReady: currentPreview() !== null,
          retryPreview: canUseAuthorizeSignFn() && error && !refused && !signing && !previewing && !heldPreview ? retryPreview : undefined,
          approveAndSign,
          cancel,
          onSelectionEdited: (next) => {
            reviewSelection = next;
            capRenewalForSelection(next);
          },
          expiry: canUseAuthorizeSignFn() && (expiryChangeable || onceTierRequest)
            ? {
                chosenMs: expiryChoiceMs,
                onceDefault: true,
                oncePickCapped: true,
                onChange: (ms) => {
                  expiryChoiceMs = ms;
                  invalidatePreviewForSelectionEdit();
                },
              }
            : undefined,
          renewal: canUseAuthorizeSignFn() && renewalMaxLeaseMs !== null
            ? {
                leaseMs: renewalLeaseMs === null || effectiveRenewalMaxLeaseMs === null ? renewalLeaseMs : Math.min(renewalLeaseMs, effectiveRenewalMaxLeaseMs),
                maxLeaseMs: effectiveRenewalMaxLeaseMs ?? renewalMaxLeaseMs,
                turnedOff: renewalTurnedOff,
                onChange: changeRenewal,
              }
            : undefined,
          renewalPending: renewalAnswerPending && !refused && !siweRefusal && !error,
          // TC-2927: the warning screen for extra permissions. On the server-authoritative path the owner can reject one
          // and approve the rest; the exact-byte path cannot be narrowed, so it is all or nothing. The allowed ids go into the
          // next preview (or the exact-byte sign) and the server refuses to sign an extra permission that is not among them.
          elevated: {
            splittable: canUseAuthorizeSignFn(),
            onDecide: (allowed) => {
              elevatedAllowed = allowed.map(serverActionId).sort();
              invalidatePreviewForSelectionEdit();
            },
          },
          invalidatePreview: invalidatePreviewForSelectionEdit,
          claimedPresentation: claimedView,
        }}
      />
      <ApprovalSkipStatus
        need={currentPreview()?.passkey ?? exactBytePasskey?.need}
        onstopped={stopSkippingRefetch}
        class="mt-3"
      />
    {:else}
      <div class="flex flex-col gap-3">
        <div class="bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-xl text-sm" role="alert">
          OpenKey could not build a signing review for this message, so it will not be signed.
        </div>
        <div class="flex gap-2 mt-1">
          <Button variant="secondary" size="sm" class="flex-1 rounded-xl" onclick={cancel}>Cancel</Button>
        </div>
      </div>
    {/if}
  </div>

  <!-- Trust badge -->
  <div class="flex items-center justify-center gap-1.5 text-surface-400">
    <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5">
      <path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
    </svg>
    <span class="text-xs">Protected by TEE hardware security</span>
  </div>
</div>
