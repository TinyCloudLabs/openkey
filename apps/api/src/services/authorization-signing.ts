// Authorization signing service.
//
// The /prepare handler issues an opaque single-use context describing the
// bounds within which /complete may sign a SIWE. The context is:
//
//   - bound to the authenticated user
//   - bound to the OpenKey key ID and its EIP-55 address
//   - bound to the JWK (structural equality)
//   - bound to the host
//   - bound to the baseline permission digest (sha256 over normalized
//     baseline abilities)
//   - bound to the immutable SIWE field digest (issuedAt/expirationTime/
//     nonce/domain/chainId/spaceId)
//   - bound to the set of allowed action IDs (the baseline set)
//   - bound to the user's initial selection (may be narrowed at /complete)
//   - bound to a nonce
//   - bound to an issue and expiry timestamp
//
// /complete MUST consume the context only after every authority check passes.
// Any deviation — a different key, a different host, an added action, an
// altered immutable field, a broadened selection, or a signature that
// verifies against different bytes — is rejected without spending the
// context. The `edited` flag is IGNORED for authority decisions.
//
// Contexts live in an in-process map rather than the database. Restarting
// the API invalidates them. Legacy approvals can prepare again; a v2 handoff
// binds exactly one context in the database and must be cancelled and restarted
// with a new ticket when routed to a different worker or after a restart.

import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import type { AdmittedAppKey } from "./app-key-refusal";
import type { DelegateLinkDelivery } from "./delegate-link-delivery";
import { siweExpirationTime } from "@openkey/capability-review";

const CONTEXT_TTL_MS = 5 * 60 * 1000;

/**
 * Sol MAJOR-2: shape of the verified-manifest block the server hands to
 * the widget. Includes the origin-bound `declaredAppScope` when the
 * fetched manifest carried a `secrets` or `permissions` block. The
 * widget uses `declaredAppScope` to distinguish grants the app actually
 * asked for from grants a compromised caller injected — but this data
 * is DISPLAY-ONLY. It never expands authority; the ReCap payload is
 * still the sole gate for what the user may approve.
 */
export interface VerifiedManifestFields {
  name?: string;
  appId?: string;
  manifestId?: string;
  manifestDigest?: string;
  reportedOrigin?: string;
  declaredAppScope?: {
    prefix?: string;
    defaultSpace?: string;
    secrets?: Array<{ secretName: string; scope?: string; actions: string[] }>;
    permissions?: Array<{ service: string; space?: string; path: string; actions: string[] }>;
  };
}

/**
 * The renewal choice bound into an approval-request context: finite, or leased for this many seconds. `sensitiveConfirmed`
 * records that the owner confirmed renewing sensitive access (TC-3821); it is sealed here, so approving cannot add it.
 */
export type BoundRenewalChoice = { choice: 'finite' } | { choice: 'leased'; leaseLifetimeSeconds: number; sensitiveConfirmed?: true };

/** The renewal an app asked for at a widget sign-in: its longest lease. Bound only while leases are on. */
export interface SignInRenewalRequest {
  version: 1;
  leaseLifetimeSeconds: number;
}

export interface AuthorizationContextIssueInput {
  userId: string;
  keyId: string;
  keyAddress: string;
  jwk: unknown;
  host: string;
  spaceId: string;
  baselineAbilitiesDigest: string;
  immutableFieldsDigest: string;
  /** Set of action IDs the baseline SIWE contains. */
  allowedActionIds: Set<string>;
  /** Set of action IDs the widget initially selected (subset of allowed). */
  initialSelectionActionIds: Set<string>;
  /** ISO-8601 expirationTime from the baseline SIWE. */
  expirationTime: string;
  /**
   * The original SIWE bytes bound to this context. Stored so /authorize-sign
   * can narrow from the server-bound baseline instead of trusting a
   * caller-echoed SIWE.
   */
  originalSiwe?: string;
  /** Only prepared-handoff contexts carry this DB ticket digest. */
  handoffTicketHash?: string;
  /** Immutable approval request selected by the consent preview. */
  approvalRequestId?: string;
  deviceTransactionId?: string;
  /**
   * Server-decided trust for the presentation envelope. Bound at prepare
   * time so the widget cannot upgrade it in a later step. Display-only:
   * never expands authority.
   *   - `verified` — reserved for a future signed-manifest path.
   *   - `origin-bound` — the reported browser origin matched an https
   *     well-known manifest whose canonical SHA-256 matched the
   *     envelope's declared digest.
   *   - `unsigned` — no manifest, or verification failed. Fail-closed.
   */
  metadataTrust?: {
    status: "verified" | "origin-bound" | "unsigned";
    reason: string;
  };
  /**
   * The subset of envelope manifest metadata the server was willing to
   * echo back after validation. Never carries the caller's raw envelope;
   * always the server's derived, size-bounded, sanitized version.
   */
  verifiedManifest?: VerifiedManifestFields;
  /** Normalised requesting-app origin, for the per-sign-in count record only. */
  appOrigin?: string;
  /**
   * The requesting site's origin as the widget verified it, set only when the SIWE named exactly that origin at
   * prepare time. It decides whether OpenKey may set up the account on the node (`mayProvision`); absent
   * means the request was not attributed.
   */
  requestOrigin?: string;
  /**
   * How a legacy /delegate link returns its delegation, as the server classified it at prepare time (never read
   * from the approval). It decides whether the link counts as `delegate-link-local`; absent means it does not.
   */
  linkDelivery?: DelegateLinkDelivery;
  /**
   * `apps/` encryption key grants admitted for the original SIWE at prepare
   * time: the resources as written and the abilities admitted on each.
   */
  admittedAppKeys?: AdmittedAppKey[];
  /** The app's `expiryChangeable: true` opt-in, bound at prepare time (TC-2272). */
  expiryChangeable?: boolean;
  /**
   * The owner's renewal choice for an approval request that signed a renewal request (TC-2933), bound at
   * prepare time with the preview, so a later step cannot add or lengthen a lease the owner did not see.
   */
  renewal?: BoundRenewalChoice;
  /** The renewal the requesting app asked for at this sign-in; the owner's choice is sealed with the preview. */
  signInRenewal?: SignInRenewalRequest;
}

interface StoredContext {
  token: string;
  createdAt: number;
  expiresAt: number;
  userId: string;
  keyId: string;
  keyAddress: string;
  jwkDigest: string;
  jwk: unknown;
  host: string;
  spaceId: string;
  baselineAbilitiesDigest: string;
  immutableFieldsDigest: string;
  allowedActionIds: string[];
  initialSelectionActionIds: string[];
  expirationTime: string;
  originalSiwe: string;
  handoffTicketHash?: string;
  approvalRequestId?: string;
  deviceTransactionId?: string;
  metadataTrust: {
    status: "verified" | "origin-bound" | "unsigned";
    reason: string;
  };
  verifiedManifest?: VerifiedManifestFields;
  appOrigin?: string;
  requestOrigin?: string;
  linkDelivery?: DelegateLinkDelivery;
  admittedAppKeys?: AdmittedAppKey[];
  expiryChangeable?: boolean;
  renewal?: BoundRenewalChoice;
  signInRenewal?: SignInRenewalRequest;
}

const store = new Map<string, StoredContext>();

function pruneExpired(now: number) {
  for (const [token, ctx] of store) {
    if (ctx.expiresAt <= now) store.delete(token);
  }
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map(stableStringify).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a.localeCompare(b),
  );
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableStringify(v)}`).join(",")}}`;
}

function sha256Hex(input: string): string {
  return createHash("sha256").update(input).digest("hex");
}

export function digestJwk(jwk: unknown): string {
  return sha256Hex(stableStringify(jwk));
}

/** The public members of each JWK key type (RFC 7517/7518/8037), plus `kid`. */
const PUBLIC_JWK_MEMBERS: Record<string, readonly string[]> = {
  OKP: ["kty", "crv", "x", "kid"],
  EC: ["kty", "crv", "x", "y", "kid"],
  RSA: ["kty", "n", "e", "kid"],
};

/**
 * A copy of a session JWK with only the public members of its key type, each
 * a string. Any other member, private or unknown, is dropped. Returns null,
 * to be treated as a missing key, for anything else: a non-object, an array,
 * a non-plain object, an unknown `kty`, or a kept member that is not a string.
 */
export function publicJwk(jwk: unknown): Record<string, string> | null {
  if (!jwk || typeof jwk !== "object" || Array.isArray(jwk)) return null;
  const prototype = Object.getPrototypeOf(jwk);
  if (prototype !== Object.prototype && prototype !== null) return null;
  const source = jwk as Record<string, unknown>;
  if (typeof source.kty !== "string" || !Object.hasOwn(PUBLIC_JWK_MEMBERS, source.kty)) return null;
  const result: Record<string, string> = {};
  for (const member of PUBLIC_JWK_MEMBERS[source.kty]!) {
    if (!Object.hasOwn(source, member)) continue;
    const value = source[member];
    if (typeof value !== "string") return null;
    result[member] = value;
  }
  return result;
}

/** The private members of any JWK key type (RFC 7518 section 6, RFC 8037). */
const PRIVATE_JWK_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "k", "oth"];

/** Whether a JWK carries any private member, whatever its value. */
export function hasPrivateJwkMember(jwk: unknown): boolean {
  return !!jwk && typeof jwk === "object" && PRIVATE_JWK_MEMBERS.some((member) => Object.hasOwn(jwk, member));
}

export function digestAbilities(abilities: unknown): string {
  return sha256Hex(stableStringify(abilities));
}

/**
 * Sol MAJOR-4: digest the FULL normalized ReCap attenuation, INCLUDING per-
 * (resource, ability) caveat multisets. Used as the baseline for
 * `/authorize-sign-prepare` so a narrowed candidate cannot silently drop
 * caveats (which would broaden authority relative to the recorded baseline).
 *
 * The input is the decoded `att` block of the `urn:recap:...` payload — a map
 * from resource URI to (ability → caveats[]).  Caveats are normalized by
 * stable stringification of each caveat object; the caveat list at each
 * (resource, ability) pair is treated as an ORDERED MULTISET (identical to
 * ReCap wire semantics), so a candidate that removes the second of two
 * identical `{}` caveats will still diverge in the digest.
 *
 * The classifier-visible baseline previously used
 * `digestAbilities(entriesToAbilities(entries))` which threw away caveats
 * entirely. That made the equality check tautological because both sides
 * were computed from the same caveat-stripped `entries`. This function
 * closes that gap and MUST be used for both baseline and candidate digests.
 */
export function digestFullRecapAttenuation(
  attenuation: Record<string, Record<string, unknown[]>>,
): string {
  // Normalize: keys sorted, caveat arrays kept in their original order (a
  // change in caveat order is a real change), each caveat stably serialized.
  const normalized: Record<string, Record<string, string[]>> = {};
  const resourceKeys = Object.keys(attenuation).sort();
  for (const resource of resourceKeys) {
    const abilityMap = attenuation[resource] ?? {};
    const abilityKeys = Object.keys(abilityMap).sort();
    const normalizedAbilityMap: Record<string, string[]> = {};
    for (const ability of abilityKeys) {
      const caveats = abilityMap[ability];
      const list = Array.isArray(caveats) ? caveats : [];
      normalizedAbilityMap[ability] = list.map((c) => stableStringify(c));
    }
    normalized[resource] = normalizedAbilityMap;
  }
  return sha256Hex(stableStringify(normalized));
}

/**
 * Parse the `att` block from every `urn:recap:...` resource line in a SIWE.
 * Returns an empty attenuation when the SIWE carries no ReCap resources.
 * Silently skips resources whose payload is not decodable — the outer
 * caller (`parsePreparedRecap` in the delegate route) already asserts that
 * every `urn:recap:` resource is well-formed before this runs.
 */
export function extractRecapAttenuationFromSiwe(
  siwe: string,
): Record<string, Record<string, unknown[]>> {
  const combined: Record<string, Record<string, unknown[]>> = {};
  const lines = siwe.split(/\r?\n/);
  for (const line of lines) {
    const match = line.match(/urn:recap:([A-Za-z0-9_-]+=*)/);
    if (!match || !match[1]) continue;
    try {
      const normalized = match[1].replace(/-/g, '+').replace(/_/g, '/');
      const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
      const json = Buffer.from(padded, 'base64').toString('utf8');
      const parsed = JSON.parse(json) as { att?: Record<string, Record<string, unknown[]>> };
      const att = parsed?.att;
      if (!att || typeof att !== 'object') continue;
      for (const [resource, abilityMap] of Object.entries(att)) {
        if (!abilityMap || typeof abilityMap !== 'object') continue;
        const target = combined[resource] ?? (combined[resource] = {});
        for (const [ability, caveats] of Object.entries(abilityMap)) {
          if (!Array.isArray(caveats)) continue;
          // If the same (resource, ability) appears in multiple ReCap
          // resources (unusual but legal), we concatenate the caveat
          // lists to keep the multiset semantics.
          target[ability] = [...(target[ability] ?? []), ...caveats];
        }
      }
    } catch {
      continue;
    }
  }
  return combined;
}

export function digestImmutableFields(fields: {
  address: string;
  chainId: number;
  domain: string;
  issuedAt: string;
  expirationTime: string;
  spaceId: string;
  nonce: string;
  // Sol MAJOR-5: extended immutable-field coverage. Older callers omit
  // these (the values default to empty string); newer /prepare invocations
  // supply them and /complete re-verifies them.
  uri?: string;
  version?: string;
  notBefore?: string;
  requestId?: string;
  statement?: string;
  nonRecapResources?: string;
}): string {
  // Normalize missing optional fields to empty strings so a caller that
  // supplies { uri: undefined } digests to the same value as one that omits
  // the key entirely. stableStringify already handles this because it uses
  // JSON.stringify, but forcing the shape makes the wire behaviour explicit.
  const normalized = {
    address: fields.address,
    chainId: fields.chainId,
    domain: fields.domain,
    issuedAt: fields.issuedAt,
    expirationTime: fields.expirationTime,
    spaceId: fields.spaceId,
    nonce: fields.nonce,
    uri: fields.uri ?? '',
    version: fields.version ?? '',
    notBefore: fields.notBefore ?? '',
    requestId: fields.requestId ?? '',
    statement: fields.statement ?? '',
    nonRecapResources: fields.nonRecapResources ?? '',
  };
  return sha256Hex(stableStringify(normalized));
}

export interface AuthorizationContextToken {
  token: string;
  expiresAt: string;
  allowedActionIds: string[];
  initialSelectionActionIds: string[];
  /** Baseline digest so the widget can prove it received the right prepare. */
  baselineAbilitiesDigest: string;
  /**
   * Server-decided trust for the presentation envelope (see
   * `AuthorizationContextIssueInput.metadataTrust`). Returned so the widget
   * can render honest provenance labels; the value is bound into the
   * context and cannot be raised by later steps.
   */
  metadataTrust: {
    status: "verified" | "origin-bound" | "unsigned";
    reason: string;
  };
  /** Verified manifest fields (only present when trust status upgrades). */
  verifiedManifest?: VerifiedManifestFields;
}

export function issueAuthorizationContext(
  input: AuthorizationContextIssueInput,
): AuthorizationContextToken {
  const now = Date.now();
  pruneExpired(now);

  const token = `oks_${randomUUID().replace(/-/g, "")}${randomUUID().replace(/-/g, "")}`;
  const jwk = publicJwk(input.jwk);
  if (!jwk) throw new Error("Session JWK must be a public key");
  const jwkDigest = digestJwk(jwk);

  const metadataTrust = input.metadataTrust ?? {
    status: "unsigned" as const,
    reason: "no manifest supplied",
  };

  const stored: StoredContext = {
    token,
    createdAt: now,
    expiresAt: now + CONTEXT_TTL_MS,
    userId: input.userId,
    keyId: input.keyId,
    keyAddress: input.keyAddress.toLowerCase(),
    jwkDigest,
    jwk,
    host: input.host,
    spaceId: input.spaceId,
    baselineAbilitiesDigest: input.baselineAbilitiesDigest,
    immutableFieldsDigest: input.immutableFieldsDigest,
    allowedActionIds: [...input.allowedActionIds].sort(),
    initialSelectionActionIds: [...input.initialSelectionActionIds].sort(),
    expirationTime: input.expirationTime,
    originalSiwe: input.originalSiwe ?? "",
    handoffTicketHash: input.handoffTicketHash,
    approvalRequestId: input.approvalRequestId,
    deviceTransactionId: input.deviceTransactionId,
    metadataTrust,
    verifiedManifest: input.verifiedManifest,
    appOrigin: input.appOrigin,
    requestOrigin: input.requestOrigin,
    linkDelivery: input.linkDelivery,
    admittedAppKeys: input.admittedAppKeys,
    expiryChangeable: input.expiryChangeable,
    renewal: input.renewal,
    signInRenewal: input.signInRenewal,
  };
  store.set(token, stored);

  return {
    token,
    expiresAt: new Date(stored.expiresAt).toISOString(),
    allowedActionIds: stored.allowedActionIds,
    initialSelectionActionIds: stored.initialSelectionActionIds,
    baselineAbilitiesDigest: stored.baselineAbilitiesDigest,
    metadataTrust: stored.metadataTrust,
    verifiedManifest: stored.verifiedManifest,
  };
}

export type ConsumeError =
  | "handoff-mismatch"
  | "context-not-found"
  | "context-expired"
  | "user-mismatch"
  | "key-mismatch"
  | "jwk-mismatch"
  | "host-mismatch"
  | "space-mismatch"
  | "baseline-digest-mismatch"
  | "candidate-broadens-baseline"
  | "immutable-fields-changed"
  | "action-not-in-baseline"
  | "action-not-in-initial-selection"
  | "required-action-missing";

export interface ConsumeInput {
  token: string;
  userId: string;
  /** Required for handoff contexts; generic v1 completions cannot consume them. */
  handoffTicketHash?: string;
  /**
   * Optional. When provided, must match the keyId bound at /prepare. When
   * absent, the check is skipped — key identity is still enforced via
   * `keyAddress` (which the /complete SIWE always carries).
   */
  keyId?: string;
  keyAddress: string;
  jwk: unknown;
  host: string;
  spaceId: string;
  selectedActionIds: Set<string>;
  /**
   * Recomputed digest for the immutable SIWE fields of the /complete request.
   * If it does not match the digest bound at /prepare, /complete fails.
   */
  candidateImmutableFieldsDigest: string;
  /**
   * Equality-only check against the digest bound at /prepare. The
   * `/api/delegate` completions (`/complete` and the managed approval) pass
   * the digest of the request baseline they recomputed from the forwarded
   * `permissions`, so completion cannot validate against a different
   * request than the one prepared.
   *
   * When BOTH `candidateAbilitiesDigest` and `candidateAttenuation` are
   * supplied, the attenuation subset check takes precedence.
   */
  candidateAbilitiesDigest?: string | null;
  /**
   * Sol MAJOR-4: the FULL ReCap attenuation of the candidate SIWE the caller
   * wants to complete, as returned by `extractRecapAttenuationFromSiwe`.
   * When supplied, the check verifies that the candidate attenuation is a
   * STRICT SUBSET of the baseline attenuation bound at /prepare — narrowing
   * is permitted but broadening (any new resource, ability, or caveat) is
   * rejected. Caveats compare as ordered multisets — removing a caveat is
   * broadening because it removes a narrowing constraint.
   *
   * The baseline attenuation is not stored directly on the context (the
   * digest suffices); instead callers pass the ORIGINAL SIWE attenuation
   * on both sides. Checking performs a stateless subset test.
   */
  candidateAttenuation?: Record<string, Record<string, unknown[]>>;
  /**
   * Sol MAJOR-4: the baseline ReCap attenuation, as extracted from the
   * ORIGINAL SIWE bound at /prepare. When supplied alongside
   * `candidateAttenuation`, the check runs a subset check against this
   * baseline. This is the SAME attenuation whose digest is stored on the
   * context, so the check additionally cross-checks
   * `digestFullRecapAttenuation(baselineAttenuation) === stored.baselineAbilitiesDigest`
   * before running the subset test — a mismatch means the caller supplied
   * a different baseline than the one bound at /prepare and the check fails
   * fast rather than accepting a subset check against attacker-controlled
   * baseline data.
   */
  baselineAttenuation?: Record<string, Record<string, unknown[]>>;
  /**
   * Set of action IDs that the classifier says are required. Used to enforce
   * the "required actions remain" invariant.
   */
  requiredActionIds: Set<string>;
}

export interface ConsumeSuccess {
  ok: true;
  allowedActionIds: Set<string>;
  selectedActionIds: Set<string>;
  baselineAbilitiesDigest: string;
  spaceId: string;
  expirationTime: string;
  /**
   * The original SIWE bound at issue time. Empty string when no SIWE was
   * bound (legacy /prepare contexts that only carry a digest).
   */
  originalSiwe: string;
  /**
   * The JWK bound at issue time. Returned so /authorize-sign can regenerate
   * the narrowed SIWE without trusting a caller-echoed JWK.
   */
  jwk: unknown;
  /** The keyId bound at issue time. */
  keyId: string;
  /** The host bound at issue time. */
  host: string;
}

export interface ConsumeFailure {
  ok: false;
  error: ConsumeError;
  message: string;
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return timingSafeEqual(bufA, bufB);
}

/**
 * Sol final continuation contract requirement 3: return null when the
 * candidate ReCap attenuation is a legitimate narrowing of the baseline,
 * otherwise return a short human message describing the first violation.
 *
 * Legitimate narrowing (allowed):
 *   - Removing an entire resource from the candidate.
 *   - Removing an entire ability from the candidate on a surviving resource.
 *
 * Forbidden (any of these is a "broadening"):
 *   - Adding a resource or ability not in baseline.
 *   - Adding a caveat to a surviving ability.
 *   - Removing a caveat from a surviving ability.
 *   - Changing (replacing) a caveat on a surviving ability.
 *   - Changing the duplicate count of any caveat on a surviving ability.
 *
 * Rationale: caveats attenuate authority in a way ReCap does not surface
 * a signed proof for; a widget that quietly drops a restrictive caveat
 * would broaden authority relative to the recorded baseline. We therefore
 * require EXACT multiset equality of caveats for every SURVIVING (resource,
 * ability) pair, and allow only whole-ability or whole-resource removal.
 * This matches the js-sdk consumer's `unauthorizedRecapCapabilities`
 * semantics so both sides reject the same set of transformations.
 */
function attenuationSubsetFailure(
  candidate: Record<string, Record<string, unknown[]>>,
  baseline: Record<string, Record<string, unknown[]>>,
): string | null {
  for (const [resource, candidateAbilityMap] of Object.entries(candidate)) {
    const baselineAbilityMap = baseline[resource];
    if (!baselineAbilityMap) {
      return `resource ${resource} not in baseline`;
    }
    for (const [ability, candidateCaveatsRaw] of Object.entries(
      candidateAbilityMap,
    )) {
      const baselineCaveats = baselineAbilityMap[ability];
      if (baselineCaveats === undefined) {
        return `ability ${ability} on ${resource} not in baseline`;
      }
      const candidateCaveats: unknown[] = Array.isArray(candidateCaveatsRaw)
        ? (candidateCaveatsRaw as unknown[])
        : [];
      // Sol final continuation contract requirement 3: EXACT multiset
      // equality on surviving abilities. Any drift in caveat counts (an
      // added caveat, a removed caveat, a replaced caveat, or a changed
      // duplicate count) is a violation. Whole-ability removal is
      // permitted at the enclosing loop level: it simply does not appear
      // in the candidate.
      const baselineCounts = new Map<string, number>();
      for (const c of baselineCaveats) {
        const key = stableStringify(c);
        baselineCounts.set(key, (baselineCounts.get(key) ?? 0) + 1);
      }
      const candidateCounts = new Map<string, number>();
      for (const c of candidateCaveats) {
        const key = stableStringify(c);
        candidateCounts.set(key, (candidateCounts.get(key) ?? 0) + 1);
      }
      if (baselineCounts.size !== candidateCounts.size) {
        return `caveats on ${ability}@${resource} differ (baseline has ${baselineCounts.size} distinct caveats, candidate has ${candidateCounts.size})`;
      }
      for (const [key, baselineN] of baselineCounts) {
        const candidateN = candidateCounts.get(key) ?? 0;
        if (candidateN !== baselineN) {
          const preview = key.length > 80 ? `${key.slice(0, 80)}...` : key;
          if (candidateN === 0) {
            return `caveat ${preview} was removed from ${ability}@${resource} (surviving abilities must preserve caveats byte-for-byte)`;
          }
          if (candidateN < baselineN) {
            return `caveat ${preview} duplicate count decreased from ${baselineN} to ${candidateN} on ${ability}@${resource}`;
          }
          return `caveat ${preview} duplicate count increased from ${baselineN} to ${candidateN} on ${ability}@${resource}`;
        }
      }
      // Any candidate caveat not in baseline is caught by the size check
      // above OR by the count comparison (candidateN>0, baselineN=0). We
      // still walk candidateCounts to surface the specific ADD case with
      // a clearer message when only a new caveat was introduced.
      for (const [key, candidateN] of candidateCounts) {
        if (!baselineCounts.has(key)) {
          const preview = key.length > 80 ? `${key.slice(0, 80)}...` : key;
          return `caveat ${preview} was added to ${ability}@${resource} (candidate count ${candidateN}, baseline count 0)`;
        }
      }
    }
  }
  return null;
}

/**
 * The exact stored context a successful `checkAuthorizationContext`
 * validated. Pass it to `consumeCheckedAuthorizationContext`.
 */
export interface AuthorizationContextClaim {
  readonly token: string;
  /** The stored record, compared by identity when consuming. */
  readonly record: object;
}

export type CheckSuccess = ConsumeSuccess & { claim: AuthorizationContextClaim };

/**
 * TC-587: run every binding check without consuming the context. A refusal
 * leaves it usable. Call `consumeCheckedAuthorizationContext(result.claim)`
 * only once every other check of the request has passed.
 */
export function checkAuthorizationContext(
  input: ConsumeInput,
): CheckSuccess | ConsumeFailure {
  const now = Date.now();
  const stored = store.get(input.token);
  if (!stored) {
    return { ok: false, error: "context-not-found", message: "Authorization context not found." };
  }
  const result = evaluateContext(stored, input, now);
  return result.ok ? { ...result, claim: { token: input.token, record: stored } } : result;
}

/**
 * Atomically compare both checked records (when preview approval is supplied)
 * and their expirations before deleting either. No asynchronous work may occur
 * between this validation and the two deletions.
 */
export function consumeCheckedAuthorizationContext(
  claim: AuthorizationContextClaim,
  previewClaim?: PreviewApprovalClaim,
): { ok: true } | ConsumeFailure | PreviewApprovalCheckFailure {
  const current = store.get(claim.token);
  if (current === undefined || current !== claim.record) {
    return { ok: false, error: "context-not-found", message: "Authorization context not found." };
  }
  const now = Date.now();
  if (current.expiresAt <= now) {
    return { ok: false, error: "context-expired", message: "Authorization context expired." };
  }
  if (previewClaim) {
    const preview = previewApprovals.get(previewClaim.token);
    if (preview === undefined || preview !== previewClaim.record) {
      return { ok: false, error: "preview-approval-not-found", message: "Preview approval token not found." };
    }
    if (preview.expiresAt <= now) {
      return { ok: false, error: "preview-approval-expired", message: "Preview approval expired." };
    }
    if (preview.authorizationContextToken !== claim.token) {
      return {
        ok: false,
        error: "preview-approval-context-mismatch",
        message: "Preview approval was issued for a different authorization context.",
      };
    }
    if (preview.userId !== current.userId) {
      return {
        ok: false,
        error: "preview-approval-user-mismatch",
        message: "Preview approval bound to a different user.",
      };
    }
    if (preview.keyAddress !== current.keyAddress) {
      return {
        ok: false,
        error: "preview-approval-key-mismatch",
        message: "Preview approval bound to a different key address.",
      };
    }
    previewApprovals.delete(previewClaim.token);
  }
  store.delete(claim.token);
  return { ok: true };
}

function evaluateContext(
  stored: StoredContext,
  input: ConsumeInput,
  now: number,
): ConsumeSuccess | ConsumeFailure {
  if (stored.expiresAt <= now) {
    return { ok: false, error: "context-expired", message: "Authorization context expired." };
  }
  if (stored.userId !== input.userId) {
    return { ok: false, error: "user-mismatch", message: "Authorization context bound to a different user." };
  }
  if (stored.handoffTicketHash !== input.handoffTicketHash) {
    return { ok: false, error: "handoff-mismatch", message: "Prepared handoff ticket does not match context." };
  }
  if (input.keyId !== undefined && stored.keyId !== input.keyId) {
    return { ok: false, error: "key-mismatch", message: "Authorization context bound to a different key." };
  }
  if (stored.keyAddress !== input.keyAddress.toLowerCase()) {
    return { ok: false, error: "key-mismatch", message: "Authorization context bound to a different key address." };
  }
  const candidateJwkDigest = digestJwk(publicJwk(input.jwk));
  if (!constantTimeEqual(stored.jwkDigest, candidateJwkDigest)) {
    return { ok: false, error: "jwk-mismatch", message: "Session JWK does not match the prepared context." };
  }
  if (stored.host !== input.host) {
    return { ok: false, error: "host-mismatch", message: "Host does not match the prepared context." };
  }
  if (stored.spaceId !== input.spaceId) {
    return { ok: false, error: "space-mismatch", message: "spaceId does not match the prepared context." };
  }
  if (!constantTimeEqual(stored.immutableFieldsDigest, input.candidateImmutableFieldsDigest)) {
    return {
      ok: false,
      error: "immutable-fields-changed",
      message: "SIWE immutable fields (domain, issuedAt, expirationTime, nonce, chainId, spaceId, address) do not match the prepared context.",
    };
  }
  // Sol MAJOR-4: attenuation-subset check (preferred). When callers pass a
  // candidate + baseline attenuation, we cross-check the baseline against
  // the stored digest, then verify the candidate is a strict subset of the
  // baseline INCLUDING caveats. This replaces the tautological equality
  // digest check that previously compared two derivations of the SAME
  // caveat-stripped `entries`.
  if (input.candidateAttenuation !== undefined) {
    if (input.baselineAttenuation === undefined) {
      return {
        ok: false,
        error: "baseline-digest-mismatch",
        message:
          "candidateAttenuation supplied without baselineAttenuation — cannot perform subset check.",
      };
    }
    const baselineDigest = digestFullRecapAttenuation(input.baselineAttenuation);
    if (!constantTimeEqual(stored.baselineAbilitiesDigest, baselineDigest)) {
      return {
        ok: false,
        error: "baseline-digest-mismatch",
        message:
          "baselineAttenuation supplied to consume does not match the digest bound at /prepare.",
      };
    }
    const subsetFailure = attenuationSubsetFailure(
      input.candidateAttenuation,
      input.baselineAttenuation,
    );
    if (subsetFailure) {
      return {
        ok: false,
        error: "candidate-broadens-baseline",
        message: `Candidate ReCap broadens the prepared baseline: ${subsetFailure}`,
      };
    }
  } else if (
    input.candidateAbilitiesDigest !== undefined &&
    input.candidateAbilitiesDigest !== null &&
    !constantTimeEqual(stored.baselineAbilitiesDigest, input.candidateAbilitiesDigest)
  ) {
    // Equality-only path: the /api/delegate completions bind the request
    // baseline this way; /authorize-sign sends `candidateAttenuation` +
    // `baselineAttenuation` instead.
    return {
      ok: false,
      error: "baseline-digest-mismatch",
      message: "Candidate abilities digest does not match the prepared baseline.",
    };
  }
  const allowed = new Set(stored.allowedActionIds);
  const initialSelection = new Set(stored.initialSelectionActionIds);
  for (const actionId of input.selectedActionIds) {
    if (!allowed.has(actionId)) {
      return {
        ok: false,
        error: "action-not-in-baseline",
        message: `Selected action ${actionId} is not part of the prepared baseline.`,
      };
    }
    // Sol CRITICAL-2: the caller may only sign a SUBSET of the initial
    // selection bound at /prepare. Broadening the initial selection at
    // /complete would let a CLI request grants the user narrowed away
    // earlier, so any action outside the bound initial selection is a
    // hard fail. For flows where /prepare passes allowedActionIds =
    // initialSelectionActionIds (widget baseline path), this collapses
    // to the pre-existing subset-of-baseline invariant.
    if (!initialSelection.has(actionId)) {
      return {
        ok: false,
        error: "action-not-in-initial-selection",
        message: `Selected action ${actionId} is not part of the initial selection bound at /prepare.`,
      };
    }
  }
  for (const actionId of input.requiredActionIds) {
    if (!input.selectedActionIds.has(actionId)) {
      return {
        ok: false,
        error: "required-action-missing",
        message: `Required action ${actionId} was removed from the selection.`,
      };
    }
  }
  return {
    ok: true,
    allowedActionIds: allowed,
    selectedActionIds: input.selectedActionIds,
    baselineAbilitiesDigest: stored.baselineAbilitiesDigest,
    spaceId: stored.spaceId,
    expirationTime: stored.expirationTime,
    originalSiwe: stored.originalSiwe,
    jwk: stored.jwk,
    keyId: stored.keyId,
    host: stored.host,
  };
}

export interface PeekSuccess {
  ok: true;
  value: {
    userId: string;
    keyId: string;
    keyAddress: string;
    host: string;
    spaceId: string;
    originalSiwe: string;
    handoffTicketHash?: string;
    approvalRequestId?: string;
    deviceTransactionId?: string;
    jwk: unknown;
    expirationTime: string;
    allowedActionIds: string[];
    initialSelectionActionIds: string[];
    appOrigin?: string;
    /** The requesting site's origin, checked against the SIWE at prepare time; absent when the request was not attributed. */
    requestOrigin?: string;
    /** How a legacy /delegate link returns its delegation, as the server classified it at prepare time. */
    linkDelivery?: DelegateLinkDelivery;
    admittedAppKeys?: AdmittedAppKey[];
    /** The app opted in (`expiryChangeable: true`) to a signed expiry that differs from the one it sent. */
    expiryChangeable?: boolean;
    /** The renewal choice bound with the preview (TC-2933). */
    renewal?: BoundRenewalChoice;
    /** The renewal the requesting app asked for at this sign-in. */
    signInRenewal?: SignInRenewalRequest;
  };
}

export interface PeekFailure {
  ok: false;
  error: ConsumeError;
  message: string;
}

/**
 * Non-consuming lookup for a stored authorization context. Returns the bound
 * fields so a caller can reconstruct the immutable-fields digest before
 * invoking `checkAuthorizationContext`. This exists because
 * `/authorize-sign` needs to look up the bound key row (via keyAddress)
 * before it can compute the candidate immutable-fields digest for checking.
 *
 * Peek DOES NOT extend the token TTL and DOES NOT reveal the token itself.
 * It only surfaces the bound facts that the caller supplied at issue time.
 * Callers MUST follow up with `checkAuthorizationContext` and
 * `consumeCheckedAuthorizationContext` — the peek is purely a lookup,
 * never an authority.
 */
export function peekAuthorizationContext(token: string): PeekSuccess | PeekFailure {
  const now = Date.now();
  const stored = store.get(token);
  if (!stored) {
    return { ok: false, error: "context-not-found", message: "Authorization context not found." };
  }
  if (stored.expiresAt <= now) {
    return { ok: false, error: "context-expired", message: "Authorization context expired." };
  }
  return {
    ok: true,
    value: {
      userId: stored.userId,
      keyId: stored.keyId,
      keyAddress: stored.keyAddress,
      host: stored.host,
      spaceId: stored.spaceId,
      originalSiwe: stored.originalSiwe,
      handoffTicketHash: stored.handoffTicketHash,
      approvalRequestId: stored.approvalRequestId,
      deviceTransactionId: stored.deviceTransactionId,
      jwk: stored.jwk,
      expirationTime: stored.expirationTime,
      allowedActionIds: [...stored.allowedActionIds],
      initialSelectionActionIds: [...stored.initialSelectionActionIds],
      appOrigin: stored.appOrigin,
      requestOrigin: stored.requestOrigin,
      linkDelivery: stored.linkDelivery,
      admittedAppKeys: stored.admittedAppKeys,
      expiryChangeable: stored.expiryChangeable,
      renewal: stored.renewal,
      signInRenewal: stored.signInRenewal,
    },
  };
}

/** Test helper — clears all stored contexts. Not exported to production. */
export function _resetAuthorizationContextStoreForTests(): void {
  store.clear();
  previewApprovals.clear();
}

// ============================================================================
// Preview approval tokens (Sol CRITICAL-1).
//
// The /authorize-sign-preview route returns exactly the bytes the server
// would sign for a given (context-token, selectedActionIds) pair. Without a
// preview-approval token that seals BOTH the selection and the candidate
// bytes, /authorize-sign could independently accept a different
// selectedActionIds and sign different bytes than were previewed.
//
// A preview-approval token binds:
//   - the parent authorization context token
//   - the exact selectedActionIds the preview evaluated
//   - the exact signedMessage bytes the preview would sign
//   - the authenticated user
//
// /authorize-sign requires the preview-approval token AND enforces that the
// finalized selection + candidate bytes match the sealed values byte-for-byte.
// The token is single-use, short-lived, and non-transferable across users.
// ============================================================================

const PREVIEW_APPROVAL_TTL_MS = 5 * 60 * 1000;

interface StoredPreviewApproval {
  /** The owner supplied an expiry for a sign-in request in the one-hour tier. */
  broadOnceExpiryPick?: boolean;
  token: string;
  createdAt: number;
  expiresAt: number;
  authorizationContextToken: string;
  userId: string;
  keyAddress: string;
  selectedActionIds: string[]; // sorted for stable comparison
  signedMessageDigest: string;
  signedMessage: string;
  /** The elevated action ids (TC-2927) the owner explicitly allowed on the warning screen; sorted. */
  elevatedAllowed: string[];
  /** The owner's renewal choice at this preview, for a sign-in whose app asked for renewal. */
  renewal?: BoundRenewalChoice;
  /** The owner ticked "Make your TinyCloud findable" at this preview and the key was eligible; sealed with the bytes. */
  findable?: true;
  /** The authenticated session that minted a ticked findable preview; only it may redeem the tick. */
  findableSessionId?: string;
}

const previewApprovals = new Map<string, StoredPreviewApproval>();

function prunePreviewApprovals(now: number) {
  for (const [tok, ap] of previewApprovals) {
    if (ap.expiresAt <= now) previewApprovals.delete(tok);
  }
}

export interface PreviewApprovalIssueInput {
  /** The owner supplied an expiry for a sign-in request in the one-hour tier. */
  broadOnceExpiryPick?: boolean;
  authorizationContextToken: string;
  userId: string;
  keyAddress: string;
  selectedActionIds: Set<string>;
  signedMessage: string;
  /** The elevated action ids the owner explicitly allowed (TC-2927). The preview refused anything else. */
  elevatedAllowed?: Iterable<string>;
  /** The owner's renewal choice at this preview; sealed with the bytes, so signing uses exactly it. */
  renewal?: BoundRenewalChoice;
  /** The findable choice at this preview (true only when ticked and eligible); sealed with the bytes. */
  findable?: boolean;
  /** The session the ticked choice is keyed to. Required for a ticked choice. */
  findableSessionId?: string;
}

export interface PreviewApprovalToken {
  token: string;
  expiresAt: string;
  signedMessageDigest: string;
}

export function issuePreviewApproval(
  input: PreviewApprovalIssueInput,
): PreviewApprovalToken {
  const now = Date.now();
  prunePreviewApprovals(now);
  const token = `okp_${randomUUID().replace(/-/g, "")}${randomUUID().replace(/-/g, "")}`;
  const digest = sha256Hex(input.signedMessage);
  const stored: StoredPreviewApproval = {
    token,
    createdAt: now,
    expiresAt: now + PREVIEW_APPROVAL_TTL_MS,
    authorizationContextToken: input.authorizationContextToken,
    userId: input.userId,
    keyAddress: input.keyAddress.toLowerCase(),
    selectedActionIds: [...input.selectedActionIds].sort(),
    signedMessageDigest: digest,
    signedMessage: input.signedMessage,
    broadOnceExpiryPick: input.broadOnceExpiryPick,
    elevatedAllowed: [...new Set(input.elevatedAllowed ?? [])].sort(),
    renewal: input.renewal,
    ...(input.findable === true && input.findableSessionId ? { findable: true as const, findableSessionId: input.findableSessionId } : {}),
  };
  previewApprovals.set(token, stored);
  return {
    token,
    expiresAt: new Date(stored.expiresAt).toISOString(),
    signedMessageDigest: digest,
  };
}

/**
 * The Expiration Time the sealed preview bytes carry. /authorize-sign takes
 * the user's chosen expiry from here, so an external signer that signed the
 * previewed bytes needs no extra field. `checkPreviewApproval` still holds the
 * signed bytes to the sealed digest.
 */
export function peekPreviewApprovalExpiry(
  token: string,
  owner: { userId: string; authorizationContextToken: string },
): string | undefined {
  const stored = previewApprovals.get(token);
  // Only the preview's own user and context may read it; anyone else gets nothing and
  // `checkPreviewApproval` then refuses with its own error.
  if (!stored || stored.userId !== owner.userId || stored.authorizationContextToken !== owner.authorizationContextToken) {
    return undefined;
  }
  return siweExpirationTime(stored.signedMessage) ?? undefined;
}

export type PreviewApprovalCheckError =
  | "preview-approval-not-found"
  | "preview-approval-expired"
  | "preview-approval-user-mismatch"
  | "preview-approval-context-mismatch"
  | "preview-approval-key-mismatch"
  | "preview-approval-selection-mismatch"
  | "preview-approval-bytes-mismatch";

export interface PreviewApprovalCheckInput {
  token: string;
  authorizationContextToken: string;
  userId: string;
  keyAddress: string;
  selectedActionIds: Set<string>;
  /** The candidate signedMessage /authorize-sign is about to sign. */
  candidateSignedMessage: string;
}

export interface PreviewApprovalCheckSuccess {
  /** The owner supplied an expiry for a sign-in request in the one-hour tier. */
  broadOnceExpiryPick?: boolean;
  ok: true;
  signedMessage: string;
  selectedActionIds: Set<string>;
  keyAddress: string;
  /** The elevated action ids the owner allowed at the preview (TC-2927). */
  elevatedAllowed: Set<string>;
  /** The owner's renewal choice sealed with the preview, if the sign-in asked for renewal. */
  renewal?: BoundRenewalChoice;
  /** The findable choice sealed with the preview: present only when the owner ticked it and the key was eligible. */
  findable?: true;
  /** The session that minted the ticked choice. */
  findableSessionId?: string;
  claim: PreviewApprovalClaim;
}

export interface PreviewApprovalCheckFailure {
  ok: false;
  error: PreviewApprovalCheckError;
  message: string;
}

/** The exact preview record validated by `checkPreviewApproval`. */
export interface PreviewApprovalClaim {
  readonly token: string;
  readonly record: object;
}

export function checkPreviewApproval(
  input: PreviewApprovalCheckInput,
): PreviewApprovalCheckSuccess | PreviewApprovalCheckFailure {
  const now = Date.now();
  const stored = previewApprovals.get(input.token);
  if (!stored) {
    return {
      ok: false,
      error: "preview-approval-not-found",
      message: "Preview approval token not found.",
    };
  }
  if (stored.expiresAt <= now) {
    return {
      ok: false,
      error: "preview-approval-expired",
      message: "Preview approval expired.",
    };
  }
  if (stored.userId !== input.userId) {
    return {
      ok: false,
      error: "preview-approval-user-mismatch",
      message: "Preview approval bound to a different user.",
    };
  }
  if (stored.authorizationContextToken !== input.authorizationContextToken) {
    return {
      ok: false,
      error: "preview-approval-context-mismatch",
      message:
        "Preview approval was issued for a different authorization context.",
    };
  }
  if (stored.keyAddress !== input.keyAddress.toLowerCase()) {
    return {
      ok: false,
      error: "preview-approval-key-mismatch",
      message: "Preview approval bound to a different key address.",
    };
  }
  // Sol CRITICAL-1: enforce EXACT selection equality between preview and
  // finalize. Any drift means the widget could sign bytes different from
  // what the user previewed.
  const candidateSorted = [...input.selectedActionIds].sort();
  if (candidateSorted.length !== stored.selectedActionIds.length) {
    return {
      ok: false,
      error: "preview-approval-selection-mismatch",
      message:
        "selectedActionIds at /authorize-sign does not match the preview approval.",
    };
  }
  for (let i = 0; i < candidateSorted.length; i++) {
    if (candidateSorted[i] !== stored.selectedActionIds[i]) {
      return {
        ok: false,
        error: "preview-approval-selection-mismatch",
        message:
          "selectedActionIds at /authorize-sign does not match the preview approval.",
      };
    }
  }
  // Sol CRITICAL-1: enforce EXACT signedMessage equality between preview
  // and finalize. Even one whitespace change indicates the server would
  // sign different bytes than the preview showed.
  const candidateDigest = sha256Hex(input.candidateSignedMessage);
  if (!constantTimeEqual(stored.signedMessageDigest, candidateDigest)) {
    return {
      ok: false,
      error: "preview-approval-bytes-mismatch",
      message:
        "Candidate signedMessage bytes do not match the preview approval.",
    };
  }
  return {
    ok: true,
    signedMessage: stored.signedMessage,
    selectedActionIds: new Set(stored.selectedActionIds),
    keyAddress: stored.keyAddress,
    elevatedAllowed: new Set(stored.elevatedAllowed),
    renewal: stored.renewal,
    ...(stored.findable ? { findable: true as const, findableSessionId: stored.findableSessionId } : {}),
    ...(stored.broadOnceExpiryPick ? { broadOnceExpiryPick: true } : {}),
    claim: { token: input.token, record: stored },
  };
}
