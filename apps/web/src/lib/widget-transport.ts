// Widget transport.
//
// The single implementation of the parent<->widget postMessage channel used
// by /widget/sign (popup) and /widget/embed/sign (iframe). Enforces:
//
//   1. Strict origin validation. Every incoming MessageEvent is rejected
//      unless `event.origin === configuredOrigin`. The wildcard "*" is
//      NEVER accepted.
//   2. Strict source validation. Every incoming MessageEvent must have
//      `event.source === expectedWindow` (opener for popup, parent for
//      iframe). This prevents a sibling iframe from spoofing messages.
//   3. Correlation via requestId. Every incoming request carries a
//      requestId; responses always echo it. Callers ignoring requestIds
//      cannot mix up concurrent requests.
//   4. Versioned protocol. `protocolVersion` on every request; the widget
//      rejects any protocol it does not recognize.
//   5. Resize messages are targeted at the configured origin. Never "*"
//      even for resize.
//
// The transport is DUMB: it does not interpret request payloads beyond
// the envelope. It surfaces valid requests to a caller-supplied handler.

import { coversManySecrets, parseEncryptionResource } from "@openkey/capability-review";

export interface WidgetTransportOptions {
  /**
   * The origin the widget is opened FROM. Every incoming and outgoing
   * message is validated against this origin.
   *
   * The caller resolves this from `?origin=...` in the URL. If the URL
   * did not carry an origin, the transport MUST NOT be created — refuse
   * to establish a channel with an unknown counterparty rather than
   * accepting "*" as a fallback.
   */
  origin: string;
  /**
   * The container that hosts the widget:
   *   - "popup" — expects `window.opener` to be the counterparty.
   *   - "iframe" — expects `window.parent` to be the counterparty.
   */
  container: "popup" | "iframe";
  /**
   * Called with every well-formed, correlated, in-protocol request. The
   * transport already validated origin, source, and version by the time
   * the handler runs.
   */
  onRequest: (request: WidgetRequest) => void;
  /**
   * Called if the counterparty issued `close`. The caller should reject
   * any pending completion promise as USER_CANCELLED.
   */
  onClose: () => void;
  /**
   * Called for every message that failed origin/source/version validation.
   * Useful for logging suspicious activity; the transport itself drops
   * such messages silently.
   */
  onInvalid?: (reason: InvalidReason, event: MessageEvent) => void;
  /** V2 only: acknowledged height/revision from the exact parent frame. */
  onLayoutApplied?: (height: number, layoutId: number) => void;
  /**
   * Optional protocol version override. Defaults to 1.
   */
  protocolVersion?: number;
  /** V2 iframe phase identity supplied by the URL, before the request arrives. */
  requestId?: string;
  /** Marks the `openkey:ready` message with `presentation: 1`: this window shows a `signMessage()` presentation. */
  showsPresentation?: boolean;
}

export type InvalidReason =
  | "wrong-origin"
  | "wrong-source"
  | "wrong-protocol-version"
  | "missing-request-id"
  | "unknown-message-type"
  // Sol MAJOR-8: payload-level validation. Every incoming request must
  // clear a runtime schema for `message`, `keyId`, `jwk`, `host`, and
  // `sessionToken`; unknown/malformed fields are dropped so the widget
  // handler is not asked to sign arbitrary bytes.
  | "invalid-payload"
  // Close/resize messages must also correlate to the same protocol
  // version and must not carry unknown/incorrect discriminants.
  | "invalid-close"
  | "invalid-resize"
  | "invalid-layout";

export type WidgetMessageType =
  | "openkey:ready"
  | "openkey:sign:request"
  | "openkey:sign:response"
  | "openkey:close"
  | "openkey:resize"
  | "openkey:layout-applied";

/**
 * The app's renewal ask on a sign request (TC-2933). The SDK sends it only with `expiryChangeable: true`; the
 * transport keeps it only in this exact shape, so the page can forward it as is.
 */
export interface WidgetRenewalAsk {
  version: 1;
  leaseLifetimeSeconds: number;
  purpose?: "standing" | "task";
}

const MAX_RENEWAL_LEASE_SECONDS = 365 * 24 * 60 * 60;

/** Largest `presentation` a TinyCloud authorization request may carry. */
const AUTHORIZATION_PRESENTATION_MAX_BYTES = 16 * 1024;
/** Largest `presentation` a plain `signMessage()` request may carry: an icon of 32768 characters and the claimed text. */
const SIGN_MESSAGE_PRESENTATION_MAX_BYTES = 40 * 1024;

/** The request's renewal ask, or null when it is malformed or comes without `expiryChangeable: true`. */
function readRenewalAsk(value: unknown, expiryChangeable: unknown): WidgetRenewalAsk | null {
  if (expiryChangeable !== true || value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const ask = value as Record<string, unknown>;
  const seconds = ask.leaseLifetimeSeconds;
  if (Object.keys(ask).some((key) => key !== "version" && key !== "leaseLifetimeSeconds" && key !== "purpose")) return null;
  if (ask.version !== 1 || typeof seconds !== "number" || !Number.isSafeInteger(seconds)) return null;
  if (seconds < 1 || seconds > MAX_RENEWAL_LEASE_SECONDS) return null;
  if (ask.purpose !== undefined && ask.purpose !== "standing" && ask.purpose !== "task") return null;
  return { version: 1, leaseLifetimeSeconds: seconds, ...(ask.purpose === undefined ? {} : { purpose: ask.purpose }) };
}

/**
 * Well-formed sign request as delivered to the widget. The transport
 * forwards the entire message envelope (minus the type/requestId/
 * protocolVersion header) as `data` so the widget can extract
 * application-specific fields (`message`, `keyId`, `jwk`, `sessionToken`).
 */
export interface WidgetRequest {
  /** Message type discriminant. */
  type: "openkey:sign:request";
  /** Correlation ID — every response MUST echo this. */
  requestId: string;
  /** Protocol version. */
  protocolVersion: number;
  /**
   * The full message envelope minus the versioning header. Application
   * fields like `message`, `keyId`, `jwk`, `sessionToken` live here.
   */
  data: Record<string, unknown>;
}

export interface WidgetResponseSuccess {
  type: "openkey:sign:response";
  requestId: string;
  protocolVersion: number;
  success: true;
  /**
   * Application response fields (signature, address, signedMessage,
   * selectedActionKeys, permissions). Merged into the outgoing message
   * envelope; must not include `type`, `requestId`, `protocolVersion`,
   * or `success` (transport supplies those).
   */
  data: Record<string, unknown>;
}

export interface WidgetResponseFailure {
  type: "openkey:sign:response";
  requestId: string;
  protocolVersion: number;
  success: false;
  error: { code: string; message: string };
}

export type WidgetResponse = WidgetResponseSuccess | WidgetResponseFailure;

export interface WidgetTransport {
  /** Emit the `openkey:ready` handshake to the counterparty. */
  emitReady: () => void;
  /** Send a response to a completed request. */
  respond: (response: WidgetResponse) => void;
  /** Broadcast a new content height (iframe resize hook). */
  emitResize: (height: number, layoutId?: number, step?: "biometrics") => void;
  /** V2-only layout freeze/invalidation signalling for the host. */
  emitLayoutSignal: (ready: boolean, layoutId: number) => void;
  /** Close the channel (caller-side cleanup). */
  destroy: () => void;
}

/**
 * Create a widget transport bound to `opts.origin` and `opts.container`.
 * Throws if the container's expected window is unavailable (e.g. popup
 * mode with no `window.opener`).
 */
export function createWidgetTransport(opts: WidgetTransportOptions): WidgetTransport {
  if (!opts.origin || opts.origin === "*" || opts.origin === "null") {
    throw new Error(
      `Refusing to create widget transport with insecure origin ${JSON.stringify(opts.origin)}. ` +
        "Callers must supply a fully-qualified origin.",
    );
  }
  if (typeof window === "undefined") {
    throw new Error("createWidgetTransport called outside a browser window");
  }

  const expectedWindow: Window | null =
    opts.container === "popup" ? window.opener : window.parent;
  if (!expectedWindow || expectedWindow === window) {
    throw new Error(
      `Widget container "${opts.container}" has no counterparty window.`,
    );
  }
  const protocolVersion = opts.protocolVersion ?? 1;
  if (protocolVersion === 2 && (!opts.requestId || opts.container !== "iframe")) {
    throw new Error("V2 iframe transport requires the URL phase requestId.");
  }

  // Sol MAJOR-4 (continuation): track the current active request so we can
  // correlate close messages to it. Set when a well-formed sign request
  // arrives; cleared on respond() or destroy(). A close message that
  // arrives while `activeRequestId` is non-null MUST carry the same
  // requestId or it is dropped.
  let activeRequestId: string | null = null;

  const handler = (event: MessageEvent) => {
    if (event.origin !== opts.origin) {
      opts.onInvalid?.("wrong-origin", event);
      return;
    }
    if (event.source !== expectedWindow) {
      opts.onInvalid?.("wrong-source", event);
      return;
    }
    const data = event.data;
    if (!data || typeof data !== "object") return;
    const type = (data as { type?: unknown }).type;
    if (type === "openkey:layout-applied" && protocolVersion === 2) {
      const ack = data as Record<string, unknown>;
      if (
        ack.requestId !== opts.requestId ||
        ack.requestId !== activeRequestId ||
        ack.protocolVersion !== 2 ||
        typeof ack.height !== "number" || !Number.isFinite(ack.height) || ack.height <= 0 ||
        typeof ack.layoutId !== "number" || !Number.isSafeInteger(ack.layoutId) || ack.layoutId < 1
      ) {
        opts.onInvalid?.("invalid-layout", event);
        return;
      }
      opts.onLayoutApplied?.(ack.height, ack.layoutId);
      return;
    }
    if (type !== "openkey:sign:request" && type !== "openkey:close") {
      opts.onInvalid?.("unknown-message-type", event);
      return;
    }
    if (type === "openkey:close") {
      // Sol MAJOR-4 (continuation): correlate close to the current channel
      // BOTH by requestId and by protocolVersion. A stray same-origin
      // stale close from a previous widget instance would otherwise tear
      // down the active request. When the transport is used without a
      // known-active requestId (e.g. before any sign request landed), we
      // still accept close messages that carry no requestId — but require
      // an exact protocolVersion match.
      const closeVersion = (data as { protocolVersion?: unknown }).protocolVersion;
      if (closeVersion !== protocolVersion) {
        opts.onInvalid?.("invalid-close", event);
        return;
      }
      const closeRequestId = (data as { requestId?: unknown }).requestId;
      // If we have an active request, require the close to correlate to
      // it. If we do not, accept only close messages that carry no
      // requestId at all (there is no in-flight request to correlate to).
      if (activeRequestId !== null) {
        if (typeof closeRequestId !== "string" || closeRequestId !== activeRequestId) {
          opts.onInvalid?.("invalid-close", event);
          return;
        }
      } else if (closeRequestId !== undefined) {
        opts.onInvalid?.("invalid-close", event);
        return;
      }
      opts.onClose();
      return;
    }
    const requestId = (data as { requestId?: unknown }).requestId;
    if (typeof requestId !== "string" || !requestId) {
      opts.onInvalid?.("missing-request-id", event);
      return;
    }
    const version = (data as { protocolVersion?: unknown }).protocolVersion;
    if (typeof version !== "number" || version !== protocolVersion) {
      opts.onInvalid?.("wrong-protocol-version", event);
      return;
    }
    if (protocolVersion === 2 && requestId !== opts.requestId) {
      opts.onInvalid?.("invalid-payload", event);
      return;
    }
    // Sol MAJOR-8: runtime-validate the sign-request payload before
    // handing it to the handler. Unknown/malformed fields make the
    // widget refuse to render — we do NOT let the handler run against
    // untrusted bytes.
    const payload = data as Record<string, unknown>;
    if (typeof payload.message !== "string" || !payload.message) {
      opts.onInvalid?.("invalid-payload", event);
      return;
    }
    if (
      payload.keyId !== undefined &&
      (typeof payload.keyId !== "string" || !payload.keyId)
    ) {
      opts.onInvalid?.("invalid-payload", event);
      return;
    }
    if (
      payload.jwk !== undefined &&
      (payload.jwk === null || typeof payload.jwk !== "object" || Array.isArray(payload.jwk))
    ) {
      opts.onInvalid?.("invalid-payload", event);
      return;
    }
    if (payload.host !== undefined && typeof payload.host !== "string") {
      opts.onInvalid?.("invalid-payload", event);
      return;
    }
    if (
      payload.authorizationProtocolVersion !== undefined &&
      payload.authorizationProtocolVersion !== 1
    ) {
      opts.onInvalid?.("invalid-payload", event);
      return;
    }
    if (
      payload.sessionToken !== undefined &&
      (typeof payload.sessionToken !== "string" || !payload.sessionToken)
    ) {
      opts.onInvalid?.("invalid-payload", event);
      return;
    }
    // Presentation envelope validation. Optional, but if present it MUST
    // be a plain object, size-bounded, and MUST NOT carry keys that look
    // like trust/verification overrides. Any oversized/malformed envelope
    // is dropped by clearing the field — the widget then behaves exactly
    // as if the caller had not supplied one (fail-closed to no envelope,
    // not a hard error, so a legitimate sign request still lands).
    if (payload.presentation !== undefined) {
      const drop = (why: string) => {
        // Log so operators see a suspicious envelope being dropped; the
        // sign request itself is not rejected — the widget will render
        // with `presentation === undefined` (identical to a caller that
        // did not supply one).
        // eslint-disable-next-line no-console
        console.warn(
          "[widget-transport] dropping presentation envelope:",
          why,
        );
        payload.presentation = undefined;
      };
      if (
        payload.presentation === null ||
        typeof payload.presentation !== "object" ||
        Array.isArray(payload.presentation)
      ) {
        drop("presentation must be a plain object");
      } else {
        // Serialize to measure size in bytes. 16KB is generous for a
        // manifest bundle but rejects obvious abuse. A plain `signMessage()`
        // request (a v2 phase with no authorization protocol) may also carry an
        // icon of up to 32768 characters, so its limit is larger.
        let serialized: string | null = null;
        try {
          serialized = JSON.stringify(payload.presentation);
        } catch {
          drop("presentation is not JSON-serializable");
        }
        if (serialized !== null) {
          // Use encoded byte-length to be robust to non-ASCII characters.
          const bytes = new TextEncoder().encode(serialized).byteLength;
          const maxBytes = protocolVersion === 2 && payload.authorizationProtocolVersion !== 1
            ? SIGN_MESSAGE_PRESENTATION_MAX_BYTES
            : AUTHORIZATION_PRESENTATION_MAX_BYTES;
          if (bytes > maxBytes) {
            drop(`presentation is ${bytes} bytes (>${maxBytes / 1024}KB)`);
          } else {
            // Reject keys that look like trust/verification overrides. The
            // widget MUST derive trust from the server prepare response,
            // not the caller. Any of these keys signals a hostile envelope.
            const forbiddenKeys = new Set([
              "verified",
              "trust",
              "trustStatus",
              "metadataTrust",
              "manifestTrust",
              "signature",
              "origin",
              "verifiedOrigin",
              "manifestVerified",
            ]);
            const presentationObj = payload.presentation as Record<string, unknown>;
            for (const key of Object.keys(presentationObj)) {
              if (forbiddenKeys.has(key)) {
                drop(`presentation carries forbidden override key ${key}`);
                break;
              }
            }
            // If `manifests` is present, validate each entry is a plain
            // object with only string/object fields. Same fail-closed rule.
            if (payload.presentation !== undefined) {
              const manifestsRaw = (payload.presentation as Record<string, unknown>).manifests;
              if (manifestsRaw !== undefined) {
                if (!Array.isArray(manifestsRaw)) {
                  drop("presentation.manifests must be an array");
                } else {
                  for (const [i, m] of manifestsRaw.entries()) {
                    if (
                      m === null ||
                      typeof m !== "object" ||
                      Array.isArray(m)
                    ) {
                      drop(`presentation.manifests[${i}] must be an object`);
                      break;
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
    // The renewal ask (TC-2933): kept only in its exact shape, with `expiryChangeable: true`; anything else is
    // dropped, as for the presentation envelope, and the widget behaves as if the app had not asked.
    if (payload.renewal !== undefined) {
      const renewal = readRenewalAsk(payload.renewal, payload.expiryChangeable);
      if (!renewal) {
        // eslint-disable-next-line no-console
        console.warn("[widget-transport] dropping malformed renewal ask");
      }
      payload.renewal = renewal ?? undefined;
    }
    if (payload.renewalOnlyResources !== undefined) {
      const resources = payload.renewalOnlyResources;
      payload.renewalOnlyResources = undefined;
      if (payload.renewal) {
        if (
          Array.isArray(resources) &&
          resources.length <= 64 &&
          new Set(resources).size === resources.length &&
          [...resources].every((resource) => {
            if (typeof resource !== "string" || resource.length > 512) return false;
            const parsed = parseEncryptionResource(resource);
            return parsed?.kind === "key" && !coversManySecrets(parsed);
          })
        ) {
          payload.renewalOnlyResources = resources;
        } else {
          console.warn("[widget-transport] dropping malformed renewal-only resources");
        }
      }
    }
    // Reported origin is optional. Widget flows use their configured
    // origin for the actual channel; `reportedOrigin` is a defence-in-
    // depth hint the SDK can pass so the server prepare route can
    // origin-bind a manifest. Must be a string when present.
    if (
      payload.reportedOrigin !== undefined &&
      (typeof payload.reportedOrigin !== "string" || !payload.reportedOrigin)
    ) {
      opts.onInvalid?.("invalid-payload", event);
      return;
    }
    // Sol MAJOR-4 (continuation): only ONE active request may correlate at
    // a time. If a request is already in flight, reject any new request
    // rather than silently letting the second overwrite the first — this
    // would break the close/response correlation invariant.
    if (activeRequestId !== null && activeRequestId !== requestId) {
      opts.onInvalid?.("invalid-payload", event);
      return;
    }
    activeRequestId = requestId;
    opts.onRequest({
      type: "openkey:sign:request",
      requestId,
      protocolVersion: version,
      data: payload,
    });
  };

  window.addEventListener("message", handler);

  return {
    emitReady() {
      // The parent may lock this down further by expecting an origin here
      // too; the ready message carries no privileged data but MUST still
      // go to the configured origin (never "*").
      const ready = protocolVersion === 2
        ? { type: "openkey:ready", protocolVersion, requestId: opts.requestId }
        : { type: "openkey:ready", protocolVersion };
      // `presentation: 1` tells the SDK this window shows a sign request's presentation.
      expectedWindow.postMessage(opts.showsPresentation ? { ...ready, presentation: 1 } : ready, opts.origin);
    },
    respond(response) {
      // Sol MAJOR-4 (continuation): clear active-request tracking after
      // responding so a subsequent request can correlate.
      if (activeRequestId === response.requestId) activeRequestId = null;
      // Flatten application fields to the top level so parent listeners
      // that read `event.data.signature` (the current SDK wire format)
      // keep working. The transport-defined `type`, `requestId`,
      // `protocolVersion`, and `success` fields always take precedence.
      if (response.success) {
        expectedWindow.postMessage(
          {
            ...response.data,
            type: response.type,
            requestId: response.requestId,
            protocolVersion: response.protocolVersion,
            success: true,
          },
          opts.origin,
        );
      } else {
        expectedWindow.postMessage(
          {
            type: response.type,
            requestId: response.requestId,
            protocolVersion: response.protocolVersion,
            success: false,
            error: response.error,
          },
          opts.origin,
        );
      }
    },
    emitResize(height, layoutId, step) {
      // Sol final continuation contract requirement 5: resize messages MUST
      // correlate to the active request AND to the widget's protocol
      // version. A resize event that lacks the current `requestId` (or that
      // arrives with no active request) is not tied to any signing
      // dialogue and MUST NOT be emitted — the parent has no way to
      // distinguish it from a stray resize from a stale widget instance.
      // Emitting an uncorrelated resize also risks the parent applying
      // the height to the wrong iframe when multiple widgets share the
      // same origin.
      if (activeRequestId === null) {
        // No in-flight request — drop the resize rather than emitting an
        // uncorrelated one. Callers can retry after the next request
        // arrives.
        return;
      }
      if (
        protocolVersion === 2 &&
        (typeof layoutId !== "number" || !Number.isSafeInteger(layoutId) || layoutId < 1)
      ) return;
      expectedWindow.postMessage(
        {
          type: "openkey:resize",
          height,
          protocolVersion,
          requestId: activeRequestId,
          ...(protocolVersion === 2 ? { layoutId } : {}),
          ...(step ? { step } : {}),
        },
        opts.origin,
      );
    },
    emitLayoutSignal(ready, layoutId) {
      if (protocolVersion !== 2 || activeRequestId === null) return;
      expectedWindow.postMessage(
        {
          type: ready ? "openkey:layout-ready" : "openkey:layout-invalidated",
          protocolVersion,
          requestId: activeRequestId,
          layoutId,
        },
        opts.origin,
      );
    },
    destroy() {
      window.removeEventListener("message", handler);
    },
  };
}

export interface IframeLayoutGate {
  canApprove: () => boolean;
  isCurrent: (layoutId: number) => boolean;
  changed: () => void;
  measure: (height: number, reviewVisible: boolean) => void;
  applied: (height: number, layoutId: number) => void;
  destroy: () => void;
}

/**
 * Embedded v2 consent only becomes actionable after the parent has applied
 * the exact measured revision and the rendered review has stopped changing.
 */
export function createIframeLayoutGate(
  emitResize: (height: number, layoutId: number) => void,
  onReady: (ready: boolean, layoutId: number) => void,
  onTimeout?: () => void,
): IframeLayoutGate {
  let height = 0;
  let layoutId = 0;
  let applied = false;
  let visible = false;
  let ready = false;
  let stable = false;
  let timer: NodeJS.Timeout | undefined;
  let timeoutTimer: NodeJS.Timeout | undefined;
  let timedOut = false;

  function setReady(next: boolean) {
    if (ready !== next) {
      ready = next;
      onReady(next, layoutId);
    }
  }
  function clear() {
    clearTimeout(timer);
    clearTimeout(timeoutTimer);
    timeoutTimer = undefined;
    timer = undefined;
    stable = false;
    applied = false;
    setReady(false);
  }
  function check() {
    if (visible && stable && applied && !timedOut && height > 0) {
      clearTimeout(timeoutTimer);
      timeoutTimer = undefined;
      setReady(true);
    }
  }
  return {
    isCurrent: (candidateId) => visible && !timedOut && height > 0 && candidateId === layoutId,
    canApprove: () => ready,
    changed() {
      clear();
      height = 0;
      visible = false;
    },
    measure(nextHeight: number, reviewVisible: boolean) {
      if (timedOut) return;
      if (!reviewVisible || !Number.isFinite(nextHeight) || nextHeight <= 0) {
        clear();
        visible = false;
        return;
      }
      if (ready && nextHeight === height) return;
      if (nextHeight === height && visible && timer !== undefined) return;
      if (nextHeight === height && visible && stable) return;
      clear();
      height = nextHeight;
      visible = true;
      layoutId += 1;
      emitResize(height, layoutId);
      timeoutTimer = setTimeout(() => {
        timeoutTimer = undefined;
        timedOut = true;
        clearTimeout(timer);
        timer = undefined;
        onTimeout?.();
      }, 5000);
      timer = setTimeout(() => {
        timer = undefined;
        stable = true;
        check();
      }, 100);
    },
    applied(nextHeight: number, nextLayoutId: number) {
      if (!Number.isFinite(nextHeight) || nextHeight <= 0 || nextLayoutId !== layoutId) return;
      applied = true;
      check();
    },
    destroy: clear,
  };
}

/**
 * Versioned transport for widget protocols which share the same iframe
 * security boundary as the Ethereum signer but have a different payload.
 * Nostr uses this rather than growing its own uncorrelated postMessage path.
 */
export interface VersionedWidgetRequest {
  type: string;
  requestId: string;
  protocolVersion: number;
  data: Record<string, unknown>;
}

export interface VersionedWidgetTransportOptions {
  origin: string;
  requestTypes: readonly string[];
  onRequest: (request: VersionedWidgetRequest) => void;
  onClose: () => void;
  onInvalid?: (reason: InvalidReason, event: MessageEvent) => void;
  validateRequest?: (request: VersionedWidgetRequest) => boolean;
  protocolVersion?: number;
}

export interface VersionedWidgetTransport {
  emitReady: () => void;
  emit: (type: string, data?: Record<string, unknown>) => void;
  respond: (
    type: string,
    requestId: string,
    success: boolean,
    data?: Record<string, unknown>,
  ) => void;
  emitResize: (height: number) => void;
  destroy: () => void;
}

export function createVersionedIframeTransport(
  opts: VersionedWidgetTransportOptions,
): VersionedWidgetTransport {
  if (!opts.origin || opts.origin === '*' || opts.origin === 'null') {
    throw new Error('A versioned widget transport requires an exact origin.');
  }
  if (typeof window === 'undefined' || !window.parent || window.parent === window) {
    throw new Error('A versioned iframe transport requires a parent window.');
  }

  const protocolVersion = opts.protocolVersion ?? 1;
  const parent = window.parent;
  let activeRequestId: string | null = null;

  const reject = (reason: InvalidReason, event: MessageEvent) => {
    opts.onInvalid?.(reason, event);
  };
  const handler = (event: MessageEvent) => {
    if (event.origin !== opts.origin) return reject('wrong-origin', event);
    if (event.source !== parent) return reject('wrong-source', event);
    if (!event.data || typeof event.data !== 'object') return reject('invalid-payload', event);
    const data = event.data as Record<string, unknown>;
    if (data.type === 'openkey:close') {
      if (
        data.protocolVersion !== protocolVersion ||
        typeof data.requestId !== 'string' ||
        data.requestId !== activeRequestId
      ) return reject('invalid-close', event);
      opts.onClose();
      return;
    }
    if (typeof data.type !== 'string' || !opts.requestTypes.includes(data.type)) {
      return reject('unknown-message-type', event);
    }
    if (typeof data.requestId !== 'string' || !data.requestId) return reject('missing-request-id', event);
    if (data.protocolVersion !== protocolVersion) return reject('wrong-protocol-version', event);
    if (activeRequestId !== null) return reject('invalid-payload', event);
    const request: VersionedWidgetRequest = {
      type: data.type,
      requestId: data.requestId,
      protocolVersion,
      data,
    };
    if (opts.validateRequest && !opts.validateRequest(request)) return reject('invalid-payload', event);
    activeRequestId = request.requestId;
    opts.onRequest(request);
  };
  window.addEventListener('message', handler);

  const emit = (type: string, data: Record<string, unknown> = {}) => {
    if (activeRequestId === null) return;
    parent.postMessage(
      { ...data, type, requestId: activeRequestId, protocolVersion },
      opts.origin,
    );
  };

  return {
    emitReady: () => parent.postMessage({ type: 'openkey:ready', protocolVersion }, opts.origin),
    emit,
    respond(type, requestId, success, data = {}) {
      if (requestId !== activeRequestId) return;
      parent.postMessage(
        { ...data, type, requestId, protocolVersion, success },
        opts.origin,
      );
      activeRequestId = null;
    },
    emitResize(height) {
      if (!Number.isFinite(height) || height <= 0) return;
      emit('openkey:resize', { height });
    },
    destroy: () => window.removeEventListener('message', handler),
  };
}

/**
 * Resolves the `?origin=` a widget was opened with. Returns null for a
 * missing, wildcard, opaque, or non-canonical origin, so legacy widgets
 * that do not use the full transport still never post to "*" (TC-690).
 */
export function resolveWidgetOrigin(raw: string | null | undefined): string | null {
  if (!raw || raw === '*' || raw === 'null') return null;
  try {
    return new URL(raw).origin === raw ? raw : null;
  } catch {
    return null;
  }
}

/**
 * The same ingress check `createWidgetTransport` applies: a message counts
 * only when it comes from the configured origin AND from the expected
 * counterparty window (opener for popups, parent for iframes).
 */
export function isFromWidgetCounterparty(
  event: Pick<MessageEvent, 'origin' | 'source'>,
  origin: string | null,
  counterparty: Window | null,
): boolean {
  return origin !== null && counterparty !== null && event.origin === origin && event.source === counterparty;
}
