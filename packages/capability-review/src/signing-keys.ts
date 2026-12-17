// Node-resident credential signing key capabilities (`tinycloud.signing/*`).
//
// Plain-English 1-click capability review for:
//   - `tinycloud.signing/key.create`
//   - `tinycloud.signing/sign.kb-jwt`
//   - `tinycloud.signing/key.block`
//   - `tinycloud.signing/key.unblock`
//   - `tinycloud.signing/key.delete` (never approvable; direct-owner only)
//
// Resource URN format:
//   - Exact key: `urn:tinycloud:signing:<owner>:credentials/<path>`
//   - Key prefix: `urn:tinycloud:signing:<owner>:credentials/<path>/`
//
// Owner DIDs accept only `did:pkh:eip155:<chain>:<40-hex>` and `did:key:z6Mk...`.
// Key-type selection (`did:pkh` vs `did:key`) is automatic and invisible to users.

import { renderLiteral } from "./copy.js";
import { credentialSigningDurationLabel } from "./credential-signing.js";
import { isKeyDeleteAbility } from "./key-resource.js";
import type { CapabilityAction, CapabilityGrant, PermissionSeverity } from "./model.js";
import type { StatementEntry } from "./statements.js";

export const SIGNING_URN_PREFIX = "urn:tinycloud:signing:";

export const SIGNING_SERVICES: ReadonlySet<string> = new Set([
  "tinycloud.signing",
  "signing",
]);

export const SIGNING_VERBS: ReadonlySet<string> = new Set([
  "key.create",
  "sign.kb-jwt",
  "key.block",
  "key.unblock",
  "key.delete",
]);

export const SIGNING_MANAGEMENT_VERBS: ReadonlySet<string> = new Set([
  "key.create",
  "key.block",
  "key.unblock",
]);

export const SIGNING_KEY_DELETE_ABILITIES: ReadonlySet<string> = new Set([
  "tinycloud.signing/key.delete",
  "signing/key.delete",
]);

export const SIGNING_RECOGNIZED_ABILITIES: ReadonlySet<string> = new Set([
  "tinycloud.signing/key.create",
  "signing/key.create",
  "tinycloud.signing/sign.kb-jwt",
  "signing/sign.kb-jwt",
  "tinycloud.signing/key.block",
  "signing/key.block",
  "tinycloud.signing/key.unblock",
  "signing/key.unblock",
  "tinycloud.signing/key.delete",
  "signing/key.delete",
]);

export const SIGNING_PRIVACY_FRAMING =
  "Apps receive only the fact you approve. Signing keys stay in your TinyCloud node.";

export const SIGNING_KEY_CUSTODY_NOTE =
  "Signing keys stay in your TinyCloud node.";

const MAX_KEY_PATH_BYTES = 255;
const SEGMENT = "[a-z0-9][a-z0-9._-]{0,63}";
const PKH_OWNER_RE = /^did:pkh:eip155:(\d+):(0x[a-fA-F0-9]{40})$/;
const KEY_OWNER_RE = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44}$/;
const OWNER_RE = "(?:did:pkh:eip155:\\d+:0x[a-fA-F0-9]{40}|did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44})";
const SCOPE_RE = new RegExp(`^(${OWNER_RE}):credentials$`);
const KEY_RE = new RegExp(
  `^(${OWNER_RE}):credentials/(${SEGMENT}(?:/${SEGMENT}){0,7})$`,
);
const DISCLOSURE_POINTER_RE = /^\/[a-zA-Z0-9_.-]{1,64}$/;
const PROFILE_OR_VCT_RE = /^[a-z0-9][a-z0-9._/-]{0,127}$/;
const AUTHORITY_RE = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::([1-9][0-9]{0,4}))?$/;
const SPACE_SIGNING_RE = /^tinycloud:[^/]*\/(?:tinycloud\.)?signing(?:\/|$)/i;
const WITNESS_ZONE_ROOT = "credentials.org";

function isWitnessHost(rawHost: string): boolean {
  let decoded = rawHost;
  try {
    decoded = decodeURIComponent(rawHost);
  } catch {
    decoded = rawHost;
  }
  const normalized = decoded.trim().replace(/\.+$/, "").toLowerCase();
  return (
    normalized === WITNESS_ZONE_ROOT ||
    normalized.endsWith(`.${WITNESS_ZONE_ROOT}`)
  );
}

const KNOWN_DISCLOSURE_LABELS: Readonly<Record<string, string>> = {
  "/emailDomain": "your email domain",
  "/email": "your email address",
  "/orgId": "your organization ID",
  "/orgName": "your organization",
  "/orgRole": "your organization role",
  "/phone": "your phone number",
  "/xUserId": "your verified X account",
};

export type SigningResource =
  | { kind: "scope"; ownerDid: string; scope: "credentials" }
  | {
      kind: "key" | "prefix";
      ownerDid: string;
      scope: "credentials";
      keyPath: string;
    };

export type SigningUrnView =
  | { kind: "none" }
  | { kind: "invalid"; resource: string }
  | {
      kind: "urn";
      resource: string;
      parsed: SigningResource;
      grant: CapabilityGrant;
    };

export type SigningActionRefusalReason =
  | "key_delete"
  | "signing_wildcard"
  | "signing_witness_audience"
  | "signing_unscoped";

export interface ParsedSigningCaveats {
  allowedDisclosures: string[];
  disclosureLabels: string[];
  allowedAudiences: string[];
  audienceHosts: string[];
  credentialType: string | null;
  credentialProfile: string | null;
  maxTtlSeconds: number | null;
  maxInvocations: number | null;
  hasValidScope: boolean;
  targetsWitnessAudience: boolean;
  warnings: string[];
}

export interface SigningBatchRenewalTarget {
  appLabel: string;
  targetDid?: string;
}

export interface SigningBatchRenewalReview {
  headline: string;
  summary: string;
  validForLabel: string;
  noSilentRefreshNote: string;
  privacyNote: string;
  targets: Array<{ appLabel: string; targetDid: string | null }>;
  empty: boolean;
}

export const SIGNING_BATCH_RENEWAL_COPY = {
  noTargetsHeadline: "No app credentials selected to refresh",
  noTargetsSummary:
    "Select at least one app credential to refresh after your yearly renewal.",
  noSilentRefreshNote:
    "Refreshes only the apps listed here in one approval. No background renewal happens without your click.",
  defaultValidFor: "1 year",
} as const;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function verbOf(ability: string): string {
  const slash = ability.indexOf("/");
  return slash < 0 ? ability : ability.slice(slash + 1);
}

function joinWords(words: readonly string[]): string {
  return words.length < 2
    ? words.join("")
    : `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}`;
}

function pushUnique(target: string[], value: string): boolean {
  if (target.includes(value)) return false;
  target.push(value);
  return true;
}

function pushUniqueWarning(warnings: string[], message: string): void {
  if (!warnings.includes(message)) warnings.push(message);
}

export function isSigningService(service: string | undefined): boolean {
  return service === "tinycloud.signing" || service === "signing";
}

export function isSigningServiceName(service: string | undefined): boolean {
  const lower = service?.trim().toLowerCase();
  return lower === "tinycloud.signing" || lower === "signing";
}

export function isSigningResourceUri(resource: string): boolean {
  return (
    resource.slice(0, SIGNING_URN_PREFIX.length).toLowerCase() ===
      SIGNING_URN_PREFIX || SPACE_SIGNING_RE.test(resource)
  );
}

export function isSigningKeyDeleteAction(action: { ability: string }): boolean {
  return isKeyDeleteAbility(action.ability);
}

/**
 * Parse a `urn:tinycloud:signing:<owner>:credentials[/<path>]` URI strictly.
 * Returns null for unrecognized DID methods, other scopes, malformed paths, or
 * paths longer than 255 bytes.
 */
export function parseSigningResource(uri: string): SigningResource | null {
  if (!uri.startsWith(SIGNING_URN_PREFIX)) return null;
  const body = uri.slice(SIGNING_URN_PREFIX.length);
  if (!body.includes("/")) {
    const bare = SCOPE_RE.exec(body);
    if (bare === null) return null;
    const ownerDid = bare[1];
    if (ownerDid === undefined) return null;
    return { kind: "scope", ownerDid, scope: "credentials" };
  }
  const isPrefix = body.endsWith("/");
  const keyBody = isPrefix ? body.slice(0, -1) : body;
  const keyed = KEY_RE.exec(keyBody);
  if (keyed === null) return null;
  const [, ownerDid, keyPath] = keyed;
  if (ownerDid === undefined || keyPath === undefined) return null;
  if (keyPath.length > MAX_KEY_PATH_BYTES) return null;
  return {
    kind: isPrefix ? "prefix" : "key",
    ownerDid,
    scope: "credentials",
    keyPath: isPrefix ? `${keyPath}/` : keyPath,
  };
}

export function signingOwnerMatchesSigner(
  parsed: SigningResource,
  signerAddress: string | null | undefined,
  signerChainId: number | undefined,
): boolean | null {
  const pkh = PKH_OWNER_RE.exec(parsed.ownerDid);
  if (pkh) {
    if (!signerAddress || signerChainId === undefined) return null;
    return (
      pkh[1] === String(signerChainId) &&
      pkh[2]!.toLowerCase() === signerAddress.toLowerCase()
    );
  }
  if (KEY_OWNER_RE.test(parsed.ownerDid)) {
    return null;
  }
  return false;
}

export function signingResourceOfEntry(entry: {
  service?: string;
  space: string;
  path: string;
}): string | null {
  const candidates =
    entry.path.length > 0
      ? [entry.path, `${entry.space}/${entry.path}`]
      : [entry.space];
  return (
    candidates.find((value) =>
      value.slice(0, SIGNING_URN_PREFIX.length).toLowerCase() ===
      SIGNING_URN_PREFIX,
    ) ?? null
  );
}

export function hasFailingSigningUrn(grant: CapabilityGrant): boolean {
  return [grant.space, grant.path, grant.resourceService ?? ""].some(
    (value) =>
      value.slice(0, SIGNING_URN_PREFIX.length).toLowerCase() ===
        SIGNING_URN_PREFIX && parseSigningResource(value) === null,
  );
}

export function canonicalSigningUrn(grant: CapabilityGrant): SigningUrnView {
  if (!isSigningServiceName(grant.service)) return { kind: "none" };
  const resourceService = grant.resourceService ?? "";
  const inSpace =
    grant.space.slice(0, SIGNING_URN_PREFIX.length).toLowerCase() ===
    SIGNING_URN_PREFIX;
  const inPath =
    grant.path.slice(0, SIGNING_URN_PREFIX.length).toLowerCase() ===
    SIGNING_URN_PREFIX;
  const inService =
    resourceService.slice(0, SIGNING_URN_PREFIX.length).toLowerCase() ===
    SIGNING_URN_PREFIX;
  if (!inSpace && !inPath && !inService) return { kind: "none" };
  const resource = inSpace
    ? grant.space
    : inPath
      ? grant.path
      : resourceService;
  const shapeOk =
    isSigningService(grant.service) &&
    ((inSpace && !inPath && !inService && resourceService === "") ||
      (inPath &&
        !inSpace &&
        !inService &&
        grant.space === "signing" &&
        resourceService === ""));
  const parsed = shapeOk ? parseSigningResource(resource) : null;
  if (parsed === null) return { kind: "invalid", resource };
  return {
    kind: "urn",
    resource,
    parsed,
    grant: {
      ...grant,
      space: resource,
      path: "",
      resourceService: null,
    },
  };
}

export function extractSigningVerbs(
  abilities: readonly string[],
): Set<string> | null {
  if (abilities.length === 0) return null;
  const verbs = new Set<string>();
  for (const ability of abilities) {
    if (!SIGNING_RECOGNIZED_ABILITIES.has(ability)) return null;
    verbs.add(verbOf(ability));
  }
  return verbs;
}

export function disclosureLabel(pointer: string): string {
  if (Object.hasOwn(KNOWN_DISCLOSURE_LABELS, pointer)) {
    return KNOWN_DISCLOSURE_LABELS[pointer]!;
  }
  const clean = pointer.startsWith("/") ? pointer.slice(1) : pointer;
  return `claim ${renderLiteral(clean, 32)}`;
}

function extractUrlHostForWitnessCheck(trimmed: string): string {
  try {
    return new URL(trimmed).hostname;
  } catch {
    const match = /^https?:\/\/(?:[^/?#@]*@)?([^/?#:*]+)/i.exec(trimmed);
    return match?.[1] ?? "";
  }
}

function parseAllowedAudience(raw: string): {
  host: string | null;
  isWitness: boolean;
} {
  const trimmed = raw.trim();
  const lowerTrimmed = trimmed.toLowerCase();

  // Check witness zone hosts and DIDs before wildcard checks so non-canonical
  // witness targets are still surfaced as witness refusals.
  if (lowerTrimmed.startsWith("did:web:")) {
    const rest = trimmed.slice("did:web:".length);
    const sep = rest.search(/[:/?#*]/);
    const rawMethodId = sep >= 0 ? rest.slice(0, sep) : rest;
    let decodedId = rawMethodId;
    try {
      decodedId = decodeURIComponent(rawMethodId);
    } catch {
      decodedId = rawMethodId;
    }
    const didHost = decodedId.replace(/:\d+$/, "");
    return {
      host: null,
      isWitness: isWitnessHost(didHost),
    };
  }

  if (isWitnessHost(extractUrlHostForWitnessCheck(trimmed))) {
    return { host: null, isWitness: true };
  }

  if (raw !== trimmed || trimmed.includes("*")) {
    return { host: null, isWitness: false };
  }
  if (!trimmed.startsWith("https://")) {
    return { host: null, isWitness: false };
  }

  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return { host: null, isWitness: false };
  }
  if (
    url.protocol !== "https:" ||
    url.username !== "" ||
    url.password !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== "" ||
    url.origin !== trimmed ||
    url.hostname.endsWith(".")
  ) {
    return { host: null, isWitness: false };
  }
  const authority = trimmed.slice("https://".length);
  const authMatch = AUTHORITY_RE.exec(authority);
  if (
    !authMatch ||
    (authMatch[1] !== undefined &&
      (Number(authMatch[1]) > 65535 || authMatch[1] === "443"))
  ) {
    return { host: null, isWitness: false };
  }
  return { host: url.host, isWitness: false };
}

/**
 * Validate `SigningCaveats` for `tinycloud.signing/sign.kb-jwt`:
 * ReCap `caveats` is a disjunction of caveat objects, so EVERY element must
 * individually specify exact, non-empty `allowedDisclosures` and canonical
 * `https://` `allowedAudiences`, with zero witness audiences.
 */
export function parseSigningCaveats(
  caveats: readonly unknown[],
): ParsedSigningCaveats {
  const allowedDisclosures: string[] = [];
  const disclosureLabels: string[] = [];
  const allowedAudiences: string[] = [];
  const audienceHosts: string[] = [];
  const warnings: string[] = [];
  let uniformCredentialType: string | null | undefined = undefined;
  let uniformCredentialProfile: string | null | undefined = undefined;
  let allHaveMaxTtl = true;
  let maxTtlValue: number | null = null;
  let uniformMaxInvocations: number | null | undefined = undefined;
  let targetsWitnessAudience = false;
  let hasInvalidEntry = !Array.isArray(caveats) || caveats.length === 0;

  if (hasInvalidEntry) {
    allHaveMaxTtl = false;
    uniformMaxInvocations = null;
    pushUniqueWarning(warnings, "Missing exact approved disclosures and sites.");
  }

  for (const caveat of Array.isArray(caveats) ? caveats : []) {
    if (!isPlainObject(caveat)) {
      hasInvalidEntry = true;
      uniformCredentialType = null;
      uniformCredentialProfile = null;
      allHaveMaxTtl = false;
      uniformMaxInvocations = null;
      pushUniqueWarning(warnings, "Contains an invalid signing caveat.");
      continue;
    }

    if (Object.hasOwn(caveat, "credentialType")) {
      if (
        typeof caveat.credentialType === "string" &&
        PROFILE_OR_VCT_RE.test(caveat.credentialType)
      ) {
        if (uniformCredentialType === undefined) {
          uniformCredentialType = caveat.credentialType;
        } else if (uniformCredentialType !== caveat.credentialType) {
          uniformCredentialType = null;
        }
      } else {
        hasInvalidEntry = true;
        uniformCredentialType = null;
        pushUniqueWarning(warnings, "Contains an invalid credential type.");
      }
    } else {
      uniformCredentialType = null;
    }

    if (Object.hasOwn(caveat, "credentialProfile")) {
      if (
        typeof caveat.credentialProfile === "string" &&
        PROFILE_OR_VCT_RE.test(caveat.credentialProfile)
      ) {
        if (uniformCredentialProfile === undefined) {
          uniformCredentialProfile = caveat.credentialProfile;
        } else if (uniformCredentialProfile !== caveat.credentialProfile) {
          uniformCredentialProfile = null;
        }
      } else {
        hasInvalidEntry = true;
        uniformCredentialProfile = null;
        pushUniqueWarning(warnings, "Contains an invalid credential profile.");
      }
    } else {
      uniformCredentialProfile = null;
    }

    if (Object.hasOwn(caveat, "maxTtlSeconds")) {
      if (
        typeof caveat.maxTtlSeconds === "number" &&
        Number.isSafeInteger(caveat.maxTtlSeconds) &&
        caveat.maxTtlSeconds >= 1
      ) {
        maxTtlValue =
          maxTtlValue === null
            ? caveat.maxTtlSeconds
            : Math.max(maxTtlValue, caveat.maxTtlSeconds);
      } else {
        hasInvalidEntry = true;
        allHaveMaxTtl = false;
        pushUniqueWarning(warnings, "Contains an invalid proof lifetime limit.");
      }
    } else {
      allHaveMaxTtl = false;
    }

    if (Object.hasOwn(caveat, "maxInvocations")) {
      if (
        typeof caveat.maxInvocations === "number" &&
        Number.isSafeInteger(caveat.maxInvocations) &&
        caveat.maxInvocations >= 1
      ) {
        if (uniformMaxInvocations === undefined) {
          uniformMaxInvocations = caveat.maxInvocations;
        } else if (uniformMaxInvocations !== caveat.maxInvocations) {
          uniformMaxInvocations = null;
        }
      } else {
        hasInvalidEntry = true;
        uniformMaxInvocations = null;
        pushUniqueWarning(warnings, "Contains an invalid proof count limit.");
      }
    } else {
      uniformMaxInvocations = null;
    }

    if (
      !Object.hasOwn(caveat, "allowedDisclosures") ||
      !Array.isArray(caveat.allowedDisclosures) ||
      caveat.allowedDisclosures.length === 0
    ) {
      hasInvalidEntry = true;
      pushUniqueWarning(warnings, "Approved disclosures must be an explicit list.");
    } else {
      for (const item of caveat.allowedDisclosures) {
        if (
          typeof item !== "string" ||
          !DISCLOSURE_POINTER_RE.test(item) ||
          item.includes("..")
        ) {
          hasInvalidEntry = true;
          pushUniqueWarning(warnings, "Contains an invalid disclosure claim.");
          continue;
        }
        if (pushUnique(allowedDisclosures, item)) {
          disclosureLabels.push(disclosureLabel(item));
        }
      }
    }

    if (
      !Object.hasOwn(caveat, "allowedAudiences") ||
      !Array.isArray(caveat.allowedAudiences) ||
      caveat.allowedAudiences.length === 0
    ) {
      hasInvalidEntry = true;
      pushUniqueWarning(warnings, "Approved sites must be an explicit list.");
    } else {
      for (const item of caveat.allowedAudiences) {
        if (typeof item !== "string" || item.trim().length === 0) {
          hasInvalidEntry = true;
          pushUniqueWarning(warnings, "Contains an invalid site audience.");
          continue;
        }
        const parsedAudience = parseAllowedAudience(item);
        if (parsedAudience.isWitness) {
          targetsWitnessAudience = true;
          pushUniqueWarning(
            warnings,
            "Proof signing cannot target a credential issuer or witness.",
          );
          continue;
        }
        if (parsedAudience.host === null) {
          hasInvalidEntry = true;
          pushUniqueWarning(warnings, "Contains an unapproved or non-canonical site.");
          continue;
        }
        if (pushUnique(allowedAudiences, item)) {
          audienceHosts.push(parsedAudience.host);
        }
      }
    }
  }

  if (allowedDisclosures.length === 0) {
    pushUniqueWarning(warnings, "Missing exact approved disclosures.");
  }
  if (allowedAudiences.length === 0 && !targetsWitnessAudience) {
    pushUniqueWarning(warnings, "Missing exact approved sites.");
  }

  const hasValidScope =
    Array.isArray(caveats) &&
    caveats.length > 0 &&
    !hasInvalidEntry &&
    !targetsWitnessAudience &&
    allowedDisclosures.length > 0 &&
    allowedAudiences.length > 0;

  return {
    allowedDisclosures,
    disclosureLabels,
    allowedAudiences,
    audienceHosts,
    credentialType: uniformCredentialType ?? null,
    credentialProfile: uniformCredentialProfile ?? null,
    maxTtlSeconds: allHaveMaxTtl ? maxTtlValue : null,
    maxInvocations: uniformMaxInvocations ?? null,
    hasValidScope,
    targetsWitnessAudience,
    warnings,
  };
}

/**
 * Shared refusal classifier for `tinycloud.signing/*` actions across the API,
 * review parser, statement builder, and approval UI.
 * When `caveats` is undefined (e.g. WASM summary entries without caveats),
 * `sign.kb-jwt` caveat inspection is deferred to raw ReCap decoding.
 */
export function signingActionRefusal(
  resource: string,
  ability: string,
  caveats?: readonly unknown[],
): SigningActionRefusalReason | null {
  if (isKeyDeleteAbility(ability)) {
    return "key_delete";
  }
  const slash = ability.indexOf("/");
  const namespace = slash >= 0 ? ability.slice(0, slash) : "";
  if (!isSigningServiceName(namespace) && !isSigningResourceUri(resource)) {
    return null;
  }
  if (ability.includes("*")) {
    return "signing_wildcard";
  }
  if (verbOf(ability).toLowerCase() === "sign.kb-jwt") {
    const parsedResource = parseSigningResource(resource);
    const validResourceShape =
      parsedResource !== null &&
      (parsedResource.kind === "key" || parsedResource.kind === "prefix");
    if (caveats === undefined) {
      return validResourceShape ? null : "signing_unscoped";
    }
    const parsed = parseSigningCaveats(caveats);
    if (parsed.targetsWitnessAudience) return "signing_witness_audience";
    if (!validResourceShape || !parsed.hasValidScope) return "signing_unscoped";
  }
  return null;
}

export function signingDisplayLabel(
  actions: readonly string[],
  parsed: SigningResource | null,
  isOwnSigner: boolean,
): string {
  const verbs = extractSigningVerbs(actions);
  if (
    verbs === null ||
    parsed === null ||
    parsed.kind === "scope" ||
    !isOwnSigner
  ) {
    return "Unrecognized signing key permission";
  }
  if (verbs.size === 1 && verbs.has("key.delete")) {
    return "Refused: delete signing key";
  }
  const isPrefix = parsed.kind === "prefix";
  const hasSign = verbs.has("sign.kb-jwt");
  const hasManage =
    verbs.has("key.create") ||
    verbs.has("key.block") ||
    verbs.has("key.unblock");
  if (hasSign && hasManage) {
    return isPrefix
      ? "Create and use multiple signing keys"
      : "Create and use signing key";
  }
  if (hasSign) {
    return isPrefix
      ? "Sign credential proofs with multiple keys"
      : "Sign credential proofs";
  }
  if (verbs.has("key.create") && verbs.size === 1) {
    return isPrefix
      ? "Create multiple credential signing keys"
      : "Create credential signing key";
  }
  if (verbs.has("key.block") && verbs.size === 1) {
    return isPrefix
      ? "Block multiple credential signing keys"
      : "Block credential signing key";
  }
  if (verbs.has("key.unblock") && verbs.size === 1) {
    return isPrefix
      ? "Unblock multiple credential signing keys"
      : "Unblock credential signing key";
  }
  return "Manage credential signing keys";
}

export function signingSeverityFromActions(
  actions: readonly string[],
  parsed: SigningResource | null,
  isOwnSigner: boolean,
): PermissionSeverity {
  const verbs = extractSigningVerbs(actions);
  if (
    verbs === null ||
    parsed === null ||
    parsed.kind === "scope" ||
    !isOwnSigner
  ) {
    return "sensitive";
  }
  if (verbs.has("sign.kb-jwt") || verbs.has("key.delete")) {
    return "sensitive";
  }
  return [...verbs].every((verb) => SIGNING_MANAGEMENT_VERBS.has(verb))
    ? "attention"
    : "sensitive";
}

function signingResourceString(grant: CapabilityGrant, view: SigningUrnView): string {
  if (view.kind !== "none") return view.resource;
  if (grant.resourceService !== null && grant.resourceService !== "") {
    return grant.path
      ? `${grant.space}/${grant.resourceService}/${grant.path}`
      : `${grant.space}/${grant.resourceService}`;
  }
  return `${grant.space}${grant.path ? `/${grant.path}` : ""}`;
}

export function buildSigningKeyDeleteStatement(
  grant: CapabilityGrant,
  view: SigningUrnView,
): StatementEntry {
  const resource = signingResourceString(grant, view);
  const parsed = view.kind === "urn" ? view.parsed : null;
  const label =
    parsed !== null && parsed.kind !== "scope"
      ? renderLiteral(parsed.keyPath)
      : renderLiteral(resource, 120);
  const failing = hasFailingSigningUrn(grant);
  return {
    primaryText: `Refused: only you can delete key ${label}`,
    service: failing ? renderLiteral(grant.service, 120) : grant.service,
    resource: failing ? renderLiteral(resource, 120) : resource,
    neverApprovable: true,
    severity: "sensitive",
  };
}

export function buildSigningRefusalStatement(
  grant: CapabilityGrant,
  view: SigningUrnView,
  reason: SigningActionRefusalReason,
): StatementEntry {
  if (reason === "key_delete") {
    return buildSigningKeyDeleteStatement(grant, view);
  }
  const resource = signingResourceString(grant, view);
  const failing = hasFailingSigningUrn(grant);
  const service = failing ? renderLiteral(grant.service, 120) : grant.service;
  const safeResource = failing ? renderLiteral(resource, 120) : resource;
  switch (reason) {
    case "signing_witness_audience":
      return {
        primaryText: "Refused: proof signing cannot target issuer",
        detail: `${SIGNING_KEY_CUSTODY_NOTE} Proof signing cannot target a credential issuer or witness.`,
        service,
        resource: safeResource,
        neverApprovable: true,
        severity: "sensitive",
      };
    case "signing_unscoped":
      return {
        primaryText: "Refused: proof signing must name exact facts and sites",
        detail: `${SIGNING_KEY_CUSTODY_NOTE} Proof signing must list exact approved facts and sites.`,
        service,
        resource: safeResource,
        neverApprovable: true,
        severity: "sensitive",
      };
    case "signing_wildcard":
      return {
        primaryText: "Refused: wildcard signing access is not allowed",
        detail: `${SIGNING_KEY_CUSTODY_NOTE} Apps must request specific signing permissions.`,
        service,
        resource: safeResource,
        neverApprovable: true,
        severity: "sensitive",
      };
  }
}

function describeCredentialKind(caveats: ParsedSigningCaveats): string | null {
  if (
    caveats.credentialProfile === "tinycloud.email-key-held/v1" ||
    caveats.credentialProfile === "tinycloud.email-held/v1" ||
    caveats.credentialType === "opencredentials.email/v1" ||
    caveats.credentialType === "tinycloud.email-key-held/v1" ||
    caveats.credentialType === "tinycloud.email-held/v1"
  ) {
    return "Verified email credential.";
  }
  if (caveats.credentialProfile) {
    return `Credential profile: ${renderLiteral(caveats.credentialProfile, 64)}.`;
  }
  if (caveats.credentialType) {
    return `Credential type: ${renderLiteral(caveats.credentialType, 64)}.`;
  }
  return null;
}

function buildSignKbJwtStatement(
  grant: CapabilityGrant,
  parsed: Extract<SigningResource, { kind: "key" | "prefix" }>,
  action: CapabilityAction,
  resource: string,
  view: SigningUrnView,
): StatementEntry {
  const refusal = signingActionRefusal(resource, action.ability, action.caveats);
  if (refusal !== null) {
    return buildSigningRefusalStatement(grant, view, refusal);
  }
  const caveats = parseSigningCaveats(action.caveats);
  const facts = caveats.disclosureLabels;
  const hosts = caveats.audienceHosts;
  const singleFact = facts.length === 1 ? facts[0]! : `${facts.length} approved facts`;
  const singleHost = hosts.length === 1 ? hosts[0]! : null;
  const sitePhrase =
    singleHost !== null && singleHost.length <= 26
      ? singleHost
      : hosts.length === 1
        ? "this site"
        : `${hosts.length} sites`;

  const primaryText =
    parsed.kind === "prefix"
      ? `Prove ${singleFact} to ${sitePhrase} with multiple signing keys`
      : `Prove ${singleFact} to ${sitePhrase}`;
  const detailParts: string[] = [];
  if (parsed.kind === "prefix") {
    detailParts.push(
      `Applies to all signing keys under ${renderLiteral(parsed.keyPath, 64)}.`,
    );
  }
  if (facts.length > 1 || hosts.length > 1 || (singleHost !== null && singleHost.length > 26)) {
    detailParts.push(
      `Shares ${joinWords(facts)} with ${joinWords(hosts.map((host) => renderLiteral(host, 64)))}.`,
    );
  }
  const credNote = describeCredentialKind(caveats);
  if (credNote) {
    detailParts.push(credNote);
  }
  if (caveats.maxInvocations !== null) {
    const unit = caveats.maxInvocations === 1 ? "proof" : "proofs";
    detailParts.push(`Up to ${caveats.maxInvocations} ${unit}.`);
  }
  if (caveats.maxTtlSeconds !== null) {
    const ttlLabel = credentialSigningDurationLabel(caveats.maxTtlSeconds).toLowerCase();
    detailParts.push(`Each proof valid up to ${ttlLabel}.`);
  }
  detailParts.push(SIGNING_PRIVACY_FRAMING);

  return {
    primaryText,
    detail: detailParts.join(" "),
    service: grant.service,
    resource,
    severity: "sensitive",
  };
}

function buildManagementStatement(
  grant: CapabilityGrant,
  parsed: Extract<SigningResource, { kind: "key" | "prefix" }>,
  verb: string,
  resource: string,
): StatementEntry {
  const plural = parsed.kind === "prefix";
  let primaryText: string;
  switch (verb) {
    case "key.create":
      primaryText = plural
        ? "Create multiple credential signing keys"
        : "Create a credential signing key";
      break;
    case "key.block":
      primaryText = plural
        ? "Block multiple credential signing keys"
        : "Block a credential signing key";
      break;
    case "key.unblock":
      primaryText = plural
        ? "Unblock multiple credential signing keys"
        : "Unblock a credential signing key";
      break;
    default:
      primaryText = "Manage credential signing key";
  }
  const detail = plural
    ? `Applies to all signing keys under ${renderLiteral(parsed.keyPath, 64)}. ${SIGNING_KEY_CUSTODY_NOTE}`
    : SIGNING_KEY_CUSTODY_NOTE;
  return {
    primaryText,
    detail,
    service: grant.service,
    resource,
    severity: "attention",
  };
}

/**
 * Plain-English statement rows for `tinycloud.signing/*` grants.
 * Always keeps refused actions (`key.delete`, witness-targeted or unscoped
 * `sign.kb-jwt`, and wildcard signing) as `neverApprovable: true`, separates
 * `sign.kb-jwt` from key-management actions, and returns null on unrecognized
 * or unowned shapes so `statements.ts` fails closed to the literal fallback.
 */
export function buildSigningStatements(
  grant: CapabilityGrant,
): StatementEntry[] | null {
  if (!isSigningServiceName(grant.service)) return null;
  const view = canonicalSigningUrn(grant);
  const resource = signingResourceString(grant, view);
  const refused: Array<{ action: CapabilityAction; reason: SigningActionRefusalReason }> = [];
  const allowed: CapabilityAction[] = [];

  for (const action of grant.actions) {
    const reason = signingActionRefusal(resource, action.ability, action.caveats);
    if (reason !== null) {
      refused.push({ action, reason });
    } else {
      allowed.push(action);
    }
  }

  if (
    !isSigningService(grant.service) ||
    grant.serviceMismatch === true ||
    view.kind !== "urn" ||
    view.parsed.kind === "scope" ||
    grant.ownedBySelf !== true ||
    !extractSigningVerbs(grant.actions.map((a) => a.ability))
  ) {
    if (refused.length > 0 && allowed.length === 0) {
      return refused.map(({ reason }) =>
        buildSigningRefusalStatement(grant, view, reason),
      );
    }
    return null;
  }

  const parsed = view.parsed;
  const rows: StatementEntry[] = [];

  for (const action of allowed) {
    const verb = verbOf(action.ability);
    if (verb === "sign.kb-jwt") {
      rows.push(buildSignKbJwtStatement(grant, parsed, action, view.resource, view));
    } else {
      rows.push(buildManagementStatement(grant, parsed, verb, view.resource));
    }
  }
  for (const { reason } of refused) {
    rows.push(buildSigningRefusalStatement(grant, view, reason));
  }
  return rows;
}

/**
 * All never-approvable signing rows of a grant (`key.delete`, witness-targeted
 * `sign.kb-jwt`, unscoped/invalid `sign.kb-jwt`, and wildcard signing actions),
 * whether or not selected. Shown as refused and never approvable.
 */
export function signingKeyNotGrantableStatements(
  grant: CapabilityGrant,
): StatementEntry[] {
  const view = canonicalSigningUrn(grant);
  const fallbackResource =
    grant.resourceService !== null && grant.resourceService !== ""
      ? grant.path
        ? `${grant.space}/${grant.resourceService}/${grant.path}`
        : `${grant.space}/${grant.resourceService}`
      : `${grant.space}${grant.path ? `/${grant.path}` : ""}`;
  const resource = view.kind === "none" ? fallbackResource : view.resource;
  if (!isSigningServiceName(grant.service) && !isSigningResourceUri(resource)) {
    return [];
  }
  const rows: StatementEntry[] = [];
  for (const action of grant.actions) {
    const reason = signingActionRefusal(resource, action.ability, action.caveats);
    if (reason === null) continue;
    rows.push(
      buildSigningRefusalStatement(
        { ...grant, actions: [action] },
        view,
        reason,
      ),
    );
  }
  return rows;
}

/**
 * Explicit batch renewal approval copy for active per-app signing keys after
 * yearly root credential renewal. Never runs silently in the background and
 * keeps key-type selection invisible.
 */
export function signingBatchRenewalReview(input: {
  credentialLabel?: string;
  targets: readonly SigningBatchRenewalTarget[];
  validForLabel?: string;
}): SigningBatchRenewalReview {
  const validForLabel =
    input.validForLabel && input.validForLabel.trim().length > 0
      ? renderLiteral(input.validForLabel.trim(), 40)
      : SIGNING_BATCH_RENEWAL_COPY.defaultValidFor;

  const credential =
    input.credentialLabel && input.credentialLabel.trim().length > 0
      ? renderLiteral(input.credentialLabel.trim(), 48)
      : "your credential";

  const targets = input.targets
    .map((target) => ({
      appLabel: renderLiteral(target.appLabel.trim(), 64),
      targetDid:
        target.targetDid && KEY_OWNER_RE.test(target.targetDid)
          ? target.targetDid
          : null,
    }))
    .filter((target) => target.appLabel.length > 0);

  if (targets.length === 0) {
    return {
      headline: SIGNING_BATCH_RENEWAL_COPY.noTargetsHeadline,
      summary: SIGNING_BATCH_RENEWAL_COPY.noTargetsSummary,
      validForLabel,
      noSilentRefreshNote: SIGNING_BATCH_RENEWAL_COPY.noSilentRefreshNote,
      privacyNote: SIGNING_PRIVACY_FRAMING,
      targets: [],
      empty: true,
    };
  }

  const names = targets.slice(0, 3).map((target) => target.appLabel);
  const extra = targets.length - names.length;
  const namedList =
    extra > 0
      ? `${names.join(", ")}, and ${extra} more`
      : joinWords(names);
  const countWord =
    targets.length === 1 ? "1 app credential" : `${targets.length} app credentials`;

  return {
    headline: `Refresh ${countWord} for ${validForLabel}`,
    summary: `Updates ${credential} for ${namedList} for ${validForLabel}.`,
    validForLabel,
    noSilentRefreshNote: SIGNING_BATCH_RENEWAL_COPY.noSilentRefreshNote,
    privacyNote: SIGNING_PRIVACY_FRAMING,
    targets,
    empty: false,
  };
}
