# @openkey/sdk

## 0.13.0-beta.13

### Patch Changes

- 35c2301: OpenKey sign-in and wallet selection open above an already-open app dialog or popover that covers the center of the card. Opening above an auto popover closes it.
  Disconnecting during wallet selection closes the picker and cancels the request.

## 0.13.0-beta.12

### Minor Changes

- b742561: The `passkeysSupported` option is removed: OpenKey's screens detect a window without passkeys themselves and offer an email code or a phone QR code to confirm.
- 100e51c: `@openkey/sdk/approval-copy` has the wording for an approval request that hands its answer over with a code: `CODE.lineUnnamed`, `CODE.savedLine` and `CODE.expired.lineSavedApproval`.
  
  Details: TC-4774

### Patch Changes

- Updated dependencies [8adb95b]
  - @openkey/core@0.13.0-beta.12

## 0.13.0-beta.11

### Minor Changes

- 71fde7a: Add `openkey.presentCredential(request, { mode, signal })`. In one OpenKey modal, the signed-in account shares an email credential it holds with the calling site, verifies and shares a new one, or opens the site as its owner. The request lists what the site needs: an `emailDomain` or `exactEmail` requirement from the accepted OpenCredentials issuer, or no requirements with an `ownerHint` for owner access. The site's challenge comes from `getChallenge`, which runs once after the user confirms, or from a fixed `nonce`. The audience is always the calling page's https origin. The promise resolves to a held presentation (`{ sdJwt, siwe }`) or an owner signature. It rejects with `INVALID_ORIGIN`, `ISSUER_NOT_ALLOWED` or `INVALID_REQUEST` before anything opens, with `NOT_PRESENTED` when the user cancels or nothing is shared, and with `EXTERNAL_WALLET_UNSUPPORTED` (carrying `accountDid` and `keyId`) when the user continues with a wallet account. A result counts only for the account and key the site's challenge was issued for. In an in-app browser, where no new window can open, the modal says to open the site in a browser instead.

### Patch Changes

- 56af36e: Skip doomed popup attempts in `registerSpace()` and `setupAccount()` when `navigator.userActivation.isActive` is `false`, going straight to the embedded hand-off card instead of triggering browser popup-blocked warnings, and suppress the blocked-popup error toast when those flows fall back to the embedded card.
  
  Details: TC-4752

## 0.13.0-beta.10

### Minor Changes

- 081988d: Add `openkey.registerSpace({ spaceName, keyId? })` and `OpenKeyProvider` helpers (`isOpenKeyProvider`, `getOpenKeyClient`, `getAuth`, `registerSpace`, `setupAccount`) for the self-correcting TinyCloud space registration popup flow (`/widget/space-register` and embedded fallback `/widget/embed/space-register`) using `openkey:space-register:request` / `openkey:space-register:response` v1 messages.

### Patch Changes

- 5b77d9b: The expired code page's failure line reads "Couldn’t get a new code. Try once more, or start over in the CLI." Details: TC-4446
- a79f6df: Lead the `/delegate` malformed-link and `invalid_permissions` stop screens (`S11`, `S19`) with "This link looks garbled and caused this error.", add the next step to get a fresh link from the app or agent that sent it, and relabel the copy button to "Copy error details".
  
  Details: TC-4672

## 0.13.0-beta.9

### Patch Changes

- 48c3649: Support biometric (voiceprint) session grants in embedded iframe mode (`beginTinyCloudSignIn` and `authorizeTinyCloud`) alongside popup mode, and allow post-approval biometrics resize in `IframeModal`.

## 0.13.0-beta.8

### Minor Changes

- e3378a7: `TinyCloudWeb({ openkey: { client: new OpenKey() } }).signIn()` now works with one OpenKey window. `OpenKey` adds `supportsTinyCloudSignIn()`, `getContinuationProvider()` and `beginTinyCloudSignIn()`: the window opens in the click, shows the key choice, then the app's approval (and the voiceprint screen when the manifest asks for one) in the same window. The README's TinyCloud example now uses this flow and shows the voiceprint calls.

## 0.13.0-beta.7

### Minor Changes

- 0234a55: `authorizeTinyCloud({ biometrics })` asks for voiceprint access on a second screen of the sign-in popup. The result's `biometrics` is one of three things:
  - the grant, a voiceprint-only delegation to the session key in the sign-in, with `invokeUrl` and `storageHost`;
  - `declined`;
  - an error code.
  
  Declining does not fail the sign-in. A `biometrics` ask always opens a popup.
- a65c02a: `setupAccount()` can resolve with `{ outcome: 'skipped' }` when the owner chooses Skip on OpenKey's account setup step, and a sign request whose setup step the owner skipped rejects with the refusal code `ACCOUNT_SETUP_SKIPPED` (the app asks again without hosting the account's spaces). Apps that switch on `outcome` or on refusal codes should handle the new values.

### Patch Changes

- a1a9dd8: Add `REQUESTER_KEY` to `@openkey/sdk/approval-copy`: the label of the line that names the key that signed an approval request.
  
  Details: TC-4535

## 0.13.0-beta.6

### Patch Changes

- 9404fad: Add the merged device approval button label (`DEVICE.approveMerged`).
- 037d357: The SDK modal puts its handle and close button in a strip above the embedded OpenKey frame, and nothing of the modal overlaps the frame. A sign page inside the modal can use a passkey sign-in as the approval for the request it just signed in for, so the person taps one passkey.

  Details: TC-4234

## 0.13.0-beta.5

### Minor Changes

- cc2edd2: `setupAccount()` opens OpenKey's account setup page, where the owner sets their TinyCloud account up on TinyCloud hosting with one approval. It resolves with `{ outcome: 'published' | 'present' }` and rejects with `USER_CANCELLED`, `POPUP_BLOCKED`, `ACCOUNT_SETUP_FAILED` or `ACCOUNT_SETUP_UNAVAILABLE` (with `setupUrl`). A sign request refused after the owner set the account up from the sign widget's "Finish setup" card rejects with `ACCOUNT_SETUP_COMPLETED`: the app repeats its request without hosting the account's spaces.

  Details: TC-4344

### Patch Changes

- 300a24a: Add `UNVERIFIED_REQUESTER.reasons` and `RECIPIENT_KEY` to `@openkey/sdk/approval-copy`: one text for each reason a listed requester's link is shown as not verified, and the label of the line that names the key an approval request's access goes to.

  Details: TC-4400

- 7fdc471: Add `OWN_PAGE_APPROVAL` to `@openkey/sdk/approval-copy`: the space-creation lines and the note on the requester's reason that the approval pages show. The device page's reason note uses the same sentence.

  Details: TC-4115

- b1b25a4: An embedded flow no longer opens a popup just because the OpenKey frame is slow. The popup holds a different OpenKey session than the frame, so switching made people sign in twice, and a sign-out there left the frame signed in.
  - A frame that sends nothing within 3 seconds, on an instance where no frame has loaded before, is taken as blocked. The flow falls back to a popup as before.
  - Once a frame has reported that its page is loading (`openkey:loading`), or an earlier flow on the same `OpenKey` instance ran embedded, the SDK never opens a popup by itself. If the frame is not ready after 15 seconds, the card shows "Open in a new window" with the line "You may need to sign in again there." A popup opens only when the user clicks it. Until then the card waits for ready, for the user to close it, or for the 5-minute `TIMEOUT`. An app WebView, which cannot open a popup, gets no offer.
  - The console warning gives the real cause: a Content Security Policy violation the page reported for the frame, a frame that started loading but was not ready, or no message at all.

  Details: TC-4438

- 4370699: An embedded flow opens a popup by itself only when the page reports that its Content Security Policy blocked the OpenKey frame, and then it does so at once.
  - A frame that stays silent is treated like a slow one, with no popup at 3 seconds. After 15 seconds the card offers "Open in a new window", and the user chooses. A block the page does not report, such as one from a browser extension, waits 15 seconds and needs that click.
  - Once a flow on an `OpenKey` instance runs in a popup (a fallback, the user's choice, or `mode: 'popup'`), the `'iframe'` flows after it on that instance open a popup directly, inside the app's call. An app session therefore never mixes the frame's and the popup's OpenKey sessions. `setupAccount()` does not switch the instance. A page reload starts embedded.

  Details: TC-4438

- Updated dependencies [7d256a2]
- Updated dependencies [4389d88]
  - @openkey/core@0.13.0-beta.5

## 0.13.0-beta.4

### Patch Changes

- 20f3efb: Approval pages end on one code page, where the code box copies itself and counts down, or one done page with a short receipt and nothing to copy.

  Details: TC-3441

- 911925f: Add the `@openkey/sdk/approval-copy` entry point: the texts of the approval pages, the table that maps a server reply to one of them, and `fill()` for the `{placeholders}`.

  Details: TC-3441

- 6800837: The approval copy line for requests that can open all your secrets or all your encrypted data says they start at 1 hour and can be made longer, up to what the app asked for.

  Details: TC-3111

- b7a3937: Approval copy has a line for the 1-hour start on requests that can open all your secrets or all your encrypted data, and a line for the limit in the duration picker.

  Details: TC-3510

- 4f3532d: When an approval can't continue, OpenKey shows one Stop page with the next step, for delegate approvals, prepared sign-in and revoke.

  Details: TC-3441

- 5520118: Approval copy has the heading, the line under it and the decrypt-row note for a one-tap request to use one named secret (`ONE_SECRET`).

  Details: TC-3695

- e952d08: The Google and Apple sign-in window and the revoke review match the other approval pages. The revoke review shows the full permission ID, which can be copied, with Cancel and Revoke buttons.

  Details: TC-3441

- 233c73c: `signMessage()` accepts an optional `presentation` (`SignMessagePresentationV1`: `displayName`, `reason`, `onBehalfOf`, `iconUrl`). The OpenKey window shows it under the verified origin as the app's own, unchecked words; the signed bytes don't include it. The request carries `presentation` only to an OpenKey window whose `openkey:ready` message says `presentation: 1`, and a window without that flag never receives it. `OpenKey.signMessagePresentation` is `1`, a marker that this client sends it. `OpenKey.signMessageShowsApproval` is true when `signMessage()` opens the OpenKey approval screen and false when it goes straight to the person's own wallet.

  Details: TC-3706

- 377d81f: `signOut({ onProgress })` can report when the sign-out dialog is ready and when the owner confirms.

  Details: TC-2792

- 353cfa8: Approval copy for secret keys: `ONE_SECRET.decryptNote` is "Lets it open only this secret.", and `APPROVAL_EXPIRY` has `lengthen` and `lengthFixed`, the length line of a request for a secret's own key.

  Details: TC-3800

- 98a11cf: An approval for access that can open all your secrets or all your encrypted data starts at 1 hour. Under "How long" the owner picks "1 hour" or the length the app asked for, for example "7 days (what the app asked)". When the server limits the length, that option reads "7 days (the longest allowed)". The longer length applies only once the owner picks it, and the length shown is the length signed. A request for 1 hour or less shows no choice. A line under the choice says what the access can open: "This access can open all your encrypted data.", "This access can open all your secrets." or "This access can open a wide range of your data." The choice appears on the sign-in popup, the embedded sign-in and the approval link page. Removing the broad access and adding it back sets the length to 1 hour. `@openkey/capability-review` exports `grantOnceReach` and the `OnceReach` type. `APPROVAL_EXPIRY.onceStart` in `@openkey/sdk` is deprecated.

  Details: TC-4156

- c913aad: The delegate page shows the API's `renewal_refused` words inline (approval-copy stop `renewalRefused`) when a renewal lease on a grant that reaches secrets is refused.

  Details: TC-3821

## 0.13.0-beta.3

### Minor Changes

- cb63731: Signing requests the server refuses now reject with their own error code instead of `UNKNOWN`: `APP_KEY_GRANT_REFUSED` (the request asks for an encryption key this website can't be granted), `KEY_DELETE_NOT_GRANTABLE` or `INVALID_SIWE_RECAP`. The codes are exported as the `OpenKeyRefusalCode` type, and the messages are unchanged. Apps that check `code === 'UNKNOWN'` for these refusals need to check the new codes instead.

  Details: TC-2928

### Patch Changes

- Updated dependencies [5ee1a51]
  - @openkey/core@0.13.0-beta.3

## 0.13.0-beta.2

### Minor Changes

- 4e43d91: `authorizeTinyCloud` takes `renewal: { version: 1, leaseLifetimeSeconds, purpose? }` beside `expiryChangeable: true` (TC-2872). It asks OpenKey's sign-in window to offer automatic renewal. The result carries the owner's `renewalChoice` and, when renewal was left on, the owner-signed lease as `renewal` (the approval-renewal codec). OpenKey doesn't send the lease to the node: the app registers the grant, then has the node admit the lease with `admitOwnerRenewalLease`. With an external wallet, the wallet signs the lease after the grant, and declining it fails the sign-in. A malformed ask, or one without `expiryChangeable: true`, throws before anything opens.

### Patch Changes

- ffa679d: The `expiryChangeable` doc now describes the approval screen's new line: OpenKey shows "This permission expires in …", with the time changed under "How long it lasts" (TC-2933). No code change.

## 0.13.0-beta.1

### Patch Changes

- ccccb4e: Clear the cached connection when a validated widget response reports `NO_KEY`, and surface the widget's error code and message. An explicit `connect()` selects a new key; failed signing and authorization requests are not retried automatically, and caller-bound SIWE messages and explicit key selections are preserved.

  Details: TC-1496.

- Updated dependencies [6ff72e1]
  - @openkey/core@0.13.0-beta.1

## 0.13.0-beta.0

### Minor Changes

- e7f2d42: `authorizeTinyCloud` takes an optional `expiryChangeable: true` and forwards it to the sign widget (managed and external keys), only when it is literally `true`. Set it only when your app accepts a signed message whose `Expiration Time` differs from the SIWE you sent (shorter or longer) and reads the expiry from the returned `signedMessage`: OpenKey then shows "Approval expires … (Change)" and signs the time the user picks. Without it the widget shows no expiry control and your expiry is signed. Details: TC-2272

### Patch Changes

- 1f9316e: Correct the `manifestDigest` type comment: the app-key manifest at `/.well-known/openkey-manifest.json` is fetched from the app's origin and digest-checked, not signed, and it is optional for app keys. See docs/app-keys-for-builders.md.

## 0.12.2

### Patch Changes

- 5e06b93: In popup mode `authorizeTinyCloud` opens its popup window in the call itself, blank, before the first await, and navigates it to the widget once the key is routed. The key list request and the routing that run first could outlast the click that asked for the popup, and a browser opens a popup only inside that click. The window is closed if the flow fails or takes the external-wallet route before the widget is shown. Iframe mode, `connect`, `signMessage` and the other flows are unchanged.
- @openkey/core@0.12.2

## 0.12.2-beta.0

### Patch Changes

- 5e06b93: In popup mode `authorizeTinyCloud` opens its popup window in the call itself, blank, before the first await, and navigates it to the widget once the key is routed. The key list request and the routing that run first could outlast the click that asked for the popup, and a browser opens a popup only inside that click. The window is closed if the flow fails or takes the external-wallet route before the widget is shown. Iframe mode, `connect`, `signMessage` and the other flows are unchanged.

## 0.12.1

### Patch Changes

- d95d0bb: Stabilize embedded signing review and correlate widget phases (TC-1183).
- 3102674: Keep the embedded Sign review measurable before enabling approval, and reveal a stalled frame without granting approval.
  - @openkey/core@0.12.1

## 0.12.1-beta.1

### Patch Changes

- 3102674: Keep the embedded Sign review measurable before enabling approval, and reveal a stalled frame without granting approval.

## 0.12.1-beta.0

### Patch Changes

- d95d0bb: Stabilize embedded signing review and correlate widget phases (TC-1183).

## 0.12.0

### Patch Changes

- f31b6b4: Sign-out, sign-in and signing no longer hang for 5 minutes inside an embedded app WebView. When the OpenKey iframe did not signal ready within 3 s, the SDK fell back to a popup, which Android WebView and iOS WKWebView (for example in Capacitor) cannot show, so the flow sat on a dead window until the timeout.
  - In a known embedded WebView (Capacitor native, React Native WebView, Android `wv`, iOS WKWebView without Safari) the SDK now skips the popup fallback and rejects right away with `{ code: 'POPUP_BLOCKED' }`.
  - Everywhere, a `window.open` that returns `null` or an already closed window now rejects right away with `POPUP_BLOCKED` instead of waiting on it. This also covers `mode: 'popup'` and `oauth.connect`.
  - `signOut()` rejects with that error when the remote sign-out cannot complete. It never resolves as if it had succeeded. It still clears the SDK's local auth state first, and clearing the app's own session is the caller's decision.
  - The WebView rejection carries `reason: 'embedded-webview'` so apps can tell it apart from a blocked popup without parsing the message. The field is optional and absent on ordinary popup blocks.

  No new error code was added; callers already handle `POPUP_BLOCKED`. Normal browsers behave as before: the iframe is tried first, then the popup fallback.

- Updated dependencies [5b993e2]
- Updated dependencies [5b993e2]
- Updated dependencies [5b993e2]
- Updated dependencies [9ba42fb]
  - @openkey/core@0.12.0

## 0.12.0-beta.2

### Patch Changes

- Updated dependencies [9ba42fb]
  - @openkey/core@0.12.0-beta.2

## 0.12.0-beta.1

### Patch Changes

- f31b6b4: Sign-out, sign-in and signing no longer hang for 5 minutes inside an embedded app WebView. When the OpenKey iframe did not signal ready within 3 s, the SDK fell back to a popup, which Android WebView and iOS WKWebView (for example in Capacitor) cannot show, so the flow sat on a dead window until the timeout.
  - In a known embedded WebView (Capacitor native, React Native WebView, Android `wv`, iOS WKWebView without Safari) the SDK now skips the popup fallback and rejects right away with `{ code: 'POPUP_BLOCKED' }`.
  - Everywhere, a `window.open` that returns `null` or an already closed window now rejects right away with `POPUP_BLOCKED` instead of waiting on it. This also covers `mode: 'popup'` and `oauth.connect`.
  - `signOut()` rejects with that error when the remote sign-out cannot complete. It never resolves as if it had succeeded. It still clears the SDK's local auth state first, and clearing the app's own session is the caller's decision.
  - The WebView rejection carries `reason: 'embedded-webview'` so apps can tell it apart from a blocked popup without parsing the message. The field is optional and absent on ordinary popup blocks.

  No new error code was added; callers already handle `POPUP_BLOCKED`. Normal browsers behave as before: the iframe is tried first, then the popup fallback.

## 0.12.0-beta.0

### Patch Changes

- Updated dependencies [5b993e2]
- Updated dependencies [5b993e2]
- Updated dependencies [5b993e2]
  - @openkey/core@0.12.0-beta.0

## 0.11.0

### Minor Changes

- 0a8a00e: Add a `passkeysSupported` option to `new OpenKey(...)` (default `true`). Clients where WebAuthn does not work, such as an ad-hoc-signed desktop webview, pass `false`; the SDK then opens every OpenKey widget (connect, sign, sign-typed-data, link-wallet, sign-out, Nostr, and the iframe-blocked popup fallback) with `passkeys=false`. Without the option, or with `true`, widget URLs are unchanged.

## 0.10.2

### Patch Changes

- 8435329: The SDK no longer receives, stores or forwards the OpenKey session token (TC-688). `getSessionToken()` now always returns `null`, `tinycloudSigningOptions().token` is always `null`, and connect, sign, sign-typed-data and sign-out widget messages carry no `sessionToken`. Embedded widgets read the session from OpenKey's own storage, so connect, sign and sign-typed-data work as before.

  What breaks: code that used `getSessionToken()` as a bearer for OpenKey APIs. `/api/delegate/sign` already rejected that token (it accepts only OAuth access tokens), and `/api/keys/*` and `/api/account/*` now refuse it outside OpenKey. Use the OpenKey OAuth flow for server-side signing. In popup sign-out after an iframe-only sign-in, the popup can no longer revoke the iframe's session; iframe-mode sign-out (the default) still does.

## 0.10.1

### Patch Changes

- b8e95c2: Fix (TC-647): the iframe modal now grows to fit the OpenKey widget for `connect`, `signMessage` and `signTypedData`, so Approve is visible without scrolling. In 0.10.0 these unversioned flows bound no resize correlation, so every `openkey:resize` was dropped and the modal stayed 400px tall.

  A modal with no versioned request now accepts a resize that carries no `requestId`, only from its own iframe on the OpenKey origin, and still clamps it to 85% of the viewport. A modal with a versioned request binds its `requestId` + `protocolVersion` as soon as it is created and still drops any resize that does not carry that exact pair. The `openkey.so` sign widget now sends a plain resize when its request is unversioned.

## 0.10.0

### Minor Changes

- 715b892: Consolidate the OpenKey authorization surfaces onto a single shared review
  model and add a versioned `authorizeTinyCloud()` protocol (v1) that returns
  `{ signature, address, signedMessage, selectedActionKeys, permissions }`.
  The legacy `signMessage()` remains byte-exact — OpenKey continues to sign
  the caller's original bytes for that entry point. TinyCloud consumers can
  switch to `authorizeTinyCloud()` for editable capability review flows and
  complete sessions with the returned `signedMessage`.

  SDK guarantees delivered:
  - `authorizeTinyCloud` no longer silently falls back to `request.siwe`
    when the widget omits `signedMessage`; protocol violations throw.
  - `authorizeTinyCloud` routing resolves the target key by identity before
    choosing between the managed and external branches. An explicitly
    supplied external `keyId` routes externally; an explicitly supplied
    managed `keyId` routes to the managed path; conflicting pins are
    rejected with `KEY_ID_TYPE_MISMATCH` rather than being silently
    coerced into whichever branch `lastAuth.keyType` implied.
  - External-key `authorizeTinyCloud` opens the shared widget in preview
    mode, obtains the exact bytes to sign via `/authorize-sign-preview`,
    hands them to the wallet, and finalizes with an `externalSignature`
    the server verifies against those exact bytes.
  - Iframe resize traffic is correlated by `requestId` + `protocolVersion`.
    `IframeModal.setExpectedCorrelation(requestId, protocolVersion)` binds
    the expected pair before the request is posted; incoming resizes with
    a wrong requestId, wrong protocolVersion, missing correlation, or no
    active request are dropped.

  `capability-review` guarantees delivered:
  - `splitResourceUri` returns a WASM-aligned `{ space, path }` for
    path-scoped ReCap resources; the parser matches the on-wire structure
    `<space>/<short-service>[/<sub-path>]` used by `parseRecapFromSiwe`.
  - `canonicalMultisetEqual` compares caveats by canonical-JSON multiset
    equality: object keys are sorted recursively before comparison,
    duplicates are respected, and array element order is preserved.
  - `assertBaselineSubset` enforces exact multiset equality of caveats
    for every surviving (resource, ability) pair; whole-ability and
    whole-resource removals remain allowed.
  - `classifyRecapEntry` and `buildGrants` never fall back to the signer
    address as the ownership axis. Unverified requester identity
    classifies as `cross-app-data` and `ownedBySelf` reports `null`
    rather than silently claiming own-app-data.

  What this changeset does not claim:
  - Cross-repo consumption of the js-sdk `signInWithOpenKeyResult` from
    the OpenKey test graph. That consumer's acceptance is exercised
    independently in the js-sdk repo against the exact wire shape the
    OpenKey routes emit.
  - Any change to the internal `@openkey/api` or `@openkey/web` packages
    (ignored in the release config). Route- and widget-level changes are
    described in the internal changelog and covered by their own tests.

- 9039854: Add organization-scoped managed-account registration, lifecycle, entitlement,
  and webhook management contracts.
- 6850fb9: Add the OpenKeyNostr browser API for managed identity discovery and consent-based event signing.

### Patch Changes

- 19b612d: Capture and verify the previous Better Auth session without refreshing it
  before reporting a successful OpenKey sign-out, and cancel every concurrent
  widget flow so stale authentication responses cannot restore signed-out SDK
  state.
- 0254be9: Add `OpenKey.signOut()` for correlated OpenKey-widget session revocation and
  local SDK session cleanup, enabling applications to switch OpenKey accounts
  without implementing the auth protocol themselves.
- 4439c7f: Continuation-review v2 hardening on the OpenKey authorization consolidation.

  `@openkey/sdk`:
  - `authorizeTinyCloud` resolves the caller-supplied `keyId` and routes
    by the resolved key's type, not by `lastAuth.keyType` alone. An
    explicitly supplied external `keyId` routes externally; an
    explicitly supplied managed `keyId` routes to the managed path.
    Conflicting pins (`lastAuth` type disagrees with the resolved
    target-key type) are rejected with `KEY_ID_TYPE_MISMATCH`.
  - Popup close-message correlation requires exact `requestId` +
    `protocolVersion` on `openkey:close` messages for versioned flows.
    Overlapping second requests are refused; wrong-requestId close
    messages are dropped.

  `@openkey/capability-review`:
  - `assertBaselineSubset` enforces exact multiset equality on caveats
    for every surviving (resource, ability) pair. Whole-ability and
    whole-resource removal remain allowed. Every other transformation
    surfaces as `candidate-broadens-baseline` with a message citing the
    specific change.

  The internal `@openkey/api` and `@openkey/web` packages (ignored in
  the release config) received the matching server-side narrowing-splice
  helper, the preview-approval token consume path, and the widget-transport
  correlation checks. Those are documented in the internal changelog and
  covered by their own tests.

- 0d2463b: Final Sol continuation-review hardening on the OpenKey authorization
  consolidation.

  `@openkey/capability-review`:
  - `splitResourceUri` is a module-private helper in `parse.ts` that strips
    the `<short-service>` segment from a TinyCloud resource URI and returns
    a WASM-aligned `{ space, path }`. It is used by the ReCap decoder
    (`decodeRecapUri`) in `parse.ts` so the parser matches the on-wire
    structure `<space>/<short-service>[/<sub-path>]` used by WASM's
    `parseRecapFromSiwe`. `subset.ts` does not use this helper — it operates
    on the already-parsed `CapabilityReviewModel` and uses
    `canonicalMultisetEqual` for caveat-multiset comparison.
  - `canonicalMultisetEqual` compares caveats by canonical-JSON multiset
    equality: object keys are sorted recursively before comparison,
    duplicates are respected, and array element order is preserved.
    Prior code used `JSON.stringify(caveats)` and rejected structurally
    identical baselines whose keys serialized in a different order.

  `@openkey/sdk`:
  - `authorizeTinyCloud` resolves the target key before routing and
    rejects pins whose type disagrees with the resolved key. The
    external branch is entered whenever the resolved target key is
    `EXTERNAL`, regardless of what `lastAuth.keyType` is; the managed
    branch is entered whenever the resolved target key is `MANAGED`.
  - Iframe resize correlation is exercised through the parent-side
    handler for wrong `requestId`, wrong `protocolVersion`, missing
    correlation, no active request bound, and sequential-request
    rebinding.

  What this changeset does not claim:
  - Cross-repo import of the js-sdk `signInWithOpenKeyResult` from the
    OpenKey test graph. The wire-format contract is asserted from both
    sides (mirrored validator on the OpenKey side, real consumer on the
    js-sdk side against a byte-for-byte Hono-route-shaped body).
  - Any change to the internal `@openkey/api` or `@openkey/web` packages
    (ignored in the release config). Matching server-side narrowing,
    caveat-preservation, widget-transport correlation, and preview-
    approval-token changes are documented in the internal changelog and
    covered by their own tests.

- 08c58ec: Follow-up hardening on the OpenKey authorization consolidation review.

  `@openkey/sdk`:
  - `authorizeTinyCloud` falls back to `lastAuth.keyId` when the caller
    did not pass an explicit `keyId`, so the widget receives the
    connected-key context instead of rendering `Please connect first.`

  `@openkey/capability-review`:
  - `classifyRecapEntry` no longer falls back to the signer address as
    the ownership axis when `requesterAddress` is null and
    `requesterVerified` is false. Widget-issued classifications
    fail-closed to `cross-app-data` when the requester identity is
    unverifiable.

  The internal `@openkey/api` and `@openkey/web` packages (ignored in the
  release config) received matching route, widget-transport, and preview-
  approval-token changes described in the internal changelog and covered
  by their own tests.

## 0.9.0

### Minor Changes

- 85c6417: Expose `getSessionToken()` and `tinycloudSigningOptions()` so apps can construct a TinyCloud auto-sign signing strategy against `POST /api/delegate/sign` with bearer authentication.

## 0.8.8

### Patch Changes

- f478606: Allow embedded OpenKey registration popups to escape the SDK iframe sandbox.
- Updated dependencies [f478606]
  - @openkey/core@0.8.8

## 0.8.7

### Patch Changes

- 7369be3: Remove backdrop blur from SDK modal scrims to avoid translucent background rendering artifacts under native overlays.

## 0.8.6

### Patch Changes

- e09589d: Allow SDK-created iframes to use clipboard writes so embedded OpenKey copy buttons can work.

## 0.8.5

### Patch Changes

- Updated dependencies [fe323ae]
  - @openkey/core@0.8.5

## 0.8.0

### Minor Changes

- 44bdb60: Rename OpenKeyEIP1193Provider to OpenKeyProvider. The old name is kept as a deprecated alias for backwards compatibility.

## 0.7.2

### Patch Changes

- 90f5787: Fix sequential signMessage requests failing with USER_CANCELLED

  When a dapp called signMessage twice in sequence (e.g., vault unlock deriving two keys), the second request was rejected with USER_CANCELLED. The openkey:close message from the first sign widget iframe was being received by the second modal's message handler. Added event.source checks to IframeModal and popup message handlers so each only processes messages from its own iframe/popup window.

## 0.7.1

### Patch Changes

- b87511e: Fix workspace:\* dependencies leaking to npm — resolve to concrete versions before publish
- Updated dependencies [b87511e]
  - @openkey/core@0.7.1

## 0.7.0

### Patch Changes

- bfa5806: Extract shared PKCE, OAuth URL building, token exchange, and error handling into @openkey/core. Refactor @openkey/sdk and @openkey/sdk-react-native to use @openkey/core instead of duplicated internal implementations. No public API changes to existing SDKs.
- Updated dependencies [bfa5806]
  - @openkey/core@0.7.0

## 0.6.0

### Minor Changes

- ef37d13: Support direct EOA wallet connect in non-OAuth flows. When an EOA wallet is detected (EIP-6963 or window.ethereum), the connect widget shows a muted "or use an external wallet" option below the passkey sign-in button. Selecting it routes back to the SDK's wallet picker, bypassing OpenKey authentication entirely.

## 0.5.2

### Patch Changes

- 97cfdd3: Show error toast when popup is blocked by the browser

## 0.5.1

### Patch Changes

- 2cc7e60: Fix OAuth host derivation for localhost: skip `api.` prefix for localhost/127.0.0.1 since the OAuth API is behind the same proxy in local development.

## 0.5.0

### Minor Changes

- 418e6f0: Add oauthHost config option for separate OAuth endpoint resolution. Defaults to deriving from host by prefixing 'api.' to the hostname.
- 3ba5a47: Delegate registration to popup when in iframe embed mode

  Google OAuth sends `X-Frame-Options: DENY`, preventing sign-in with Google inside an iframe. The embed connect widget now delegates registration to the parent SDK, which opens a popup window for the full registration flow (email/Google + passkey). After completion, the session token is relayed back to the iframe via postMessage.

## 0.4.0

### Minor Changes

- db03d51: Delegate registration to popup when in iframe embed mode

  Google OAuth sends `X-Frame-Options: DENY`, preventing sign-in with Google inside an iframe. The embed connect widget now delegates registration to the parent SDK, which opens a popup window for the full registration flow (email/Google + passkey). After completion, the session token is relayed back to the iframe via postMessage.

## 0.3.0

### Minor Changes

- 2b5a9d6: Add cookieless passkey authentication for iframe embed mode. Proxy endpoints replace cookie-based challenge storage with token-based flow, and bearer plugin enables session persistence without third-party cookies.

## 0.2.1

### Patch Changes

- 5ccc896: Fix iframe modal sizing and update to light theme: remove 700px height cap, use scrollHeight for accurate resize reporting, match modal card background to embed content, remove dark mode overrides

## 0.2.0

### Minor Changes

- a61310d: Add iframe modal as default UI mode, replacing popups.
  - Add `IframeModal` with responsive layout (centered card on desktop, bottom sheet on mobile)
  - Add `WalletPicker` component for parent-side wallet discovery delegation
  - Add `mode` config (`'iframe' | 'popup' | 'redirect'`) with per-operation override
  - Auto-fallback to popup when iframe is blocked by CSP
  - Add embed widget routes (`/widget/embed/connect`, `/widget/embed/sign`, `/widget/embed/sign-typed-data`)
  - Remove `usePopup` config option

## 0.1.0

### Minor Changes

- 6bec495: Fix external wallet linking and signing flow
  - Fix package.json exports map (ESM → index.mjs, CJS → index.js)
  - Add EIP-6963 wallet discovery to link-wallet widget for wallet selection
  - Navigate back to connect page after linking so auth resolves with keyType
  - Use eth_requestAccounts in findWalletProvider to authorize in app context
  - External keys now route signing directly to the user's wallet instead of OpenKey popup

## 0.0.2

### Patch Changes

- afd48ad: Add comprehensive README documentation with usage examples, API reference, and integration guides for ethers.js and TinyCloud.
