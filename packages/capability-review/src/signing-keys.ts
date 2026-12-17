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
const KEY_OWNER_RE = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{32,128}$/;
const OWNER_RE = "(?:did:pkh:eip155:\\d+:0x[a-fA-F0-9]{40}|did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{32,128})";
const SCOPE_RE = new RegExp(`^(${OWNER_RE}):credentials$`);
const KEY_RE = new RegExp(
  `^(${OWNER_RE}):credentials/(${SEGMENT}(?:/${SEGMENT}){0,7})$`,
);
const DISCLOSURE_POINTER_RE = /^\/[a-zA-Z0-9_.-]{1,64}$/;
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  "localhost",
  "127.0.0.1",
  "[::1]",
]);
const WITNESS_HOSTS: ReadonlySet<string> = new Set([
  "issuer.credentials.org",
  "witness.credentials.org",
]);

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

export interface ParsedSigningCaveats {
  allowedDisclosures: string[];
  disclosureLabels: string[];
  allowedAudiences: string[];
  audienceHosts: string[];
  credentialType: string | null;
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
  return value !== null && typeof value === "object" && !Array.isArray(value);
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

export function isSigningService(service: string | undefined): boolean {
  return service === "tinycloud.signing" || service === "signing";
}

export function isSigningKeyDeleteAction(action: { ability: string }): boolean {
  return SIGNING_KEY_DELETE_ABILITIES.has(action.ability);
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
  if (!isSigningService(grant.service)) return { kind: "none" };
  const resourceService = grant.resourceService ?? "";
  const inSpace = grant.space.startsWith(SIGNING_URN_PREFIX);
  const inPath = grant.path.startsWith(SIGNING_URN_PREFIX);
  const inService = resourceService.startsWith(SIGNING_URN_PREFIX);
  if (!inSpace && !inPath && !inService) return { kind: "none" };
  const resource = inSpace
    ? grant.space
    : inPath
      ? grant.path
      : resourceService;
  const shapeOk =
    (inSpace && !inPath && !inService && resourceService === "") ||
    (inPath &&
      !inSpace &&
      !inService &&
      grant.space === "signing" &&
      resourceService === "");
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

function parseAllowedAudience(raw: string): {
  host: string | null;
  isWitness: boolean;
} {
  if (raw.includes("*")) {
    return { host: null, isWitness: false };
  }
  const trimmed = raw.trim();
  if (
    trimmed.toLowerCase() === "did:web:issuer.credentials.org" ||
    trimmed.toLowerCase() === "did:web:witness.credentials.org"
  ) {
    return { host: null, isWitness: true };
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return { host: null, isWitness: false };
  }
  const hostname = url.hostname.toLowerCase();
  if (WITNESS_HOSTS.has(hostname)) {
    return { host: url.host, isWitness: true };
  }
  const isLoopback =
    url.protocol === "http:" && LOOPBACK_HOSTS.has(hostname);
  if (url.protocol !== "https:" && !isLoopback) {
    return { host: null, isWitness: false };
  }
  if (url.username !== "" || url.password !== "") {
    return { host: null, isWitness: false };
  }
  return { host: url.host, isWitness: false };
}

/**
 * Validate `SigningCaveats` for `tinycloud.signing/sign.kb-jwt`:
 * requires exact, non-empty `allowedDisclosures` and `allowedAudiences` and
 * refuses credential-issuer/witness audiences.
 */
export function parseSigningCaveats(
  caveats: readonly unknown[],
): ParsedSigningCaveats {
  const allowedDisclosures: string[] = [];
  const disclosureLabels: string[] = [];
  const allowedAudiences: string[] = [];
  const audienceHosts: string[] = [];
  const warnings: string[] = [];
  let credentialType: string | null = null;
  let targetsWitnessAudience = false;
  let hasInvalidEntry = false;

  for (const caveat of caveats) {
    if (!isPlainObject(caveat)) continue;

    if (
      typeof caveat.credentialType === "string" &&
      caveat.credentialType.trim().length > 0 &&
      credentialType === null
    ) {
      credentialType = renderLiteral(caveat.credentialType.trim(), 64);
    }

    if (Object.hasOwn(caveat, "allowedDisclosures")) {
      if (!Array.isArray(caveat.allowedDisclosures)) {
        hasInvalidEntry = true;
        warnings.push("Approved disclosures must be an explicit list.");
      } else {
        for (const item of caveat.allowedDisclosures) {
          if (typeof item !== "string" || !DISCLOSURE_POINTER_RE.test(item)) {
            hasInvalidEntry = true;
            warnings.push("Contains an invalid disclosure claim.");
            continue;
          }
          if (!allowedDisclosures.includes(item)) {
            allowedDisclosures.push(item);
            disclosureLabels.push(disclosureLabel(item));
          }
        }
      }
    }

    if (Object.hasOwn(caveat, "allowedAudiences")) {
      if (!Array.isArray(caveat.allowedAudiences)) {
        hasInvalidEntry = true;
        warnings.push("Approved sites must be an explicit list.");
      } else {
        for (const item of caveat.allowedAudiences) {
          if (typeof item !== "string" || item.trim().length === 0) {
            hasInvalidEntry = true;
            warnings.push("Contains an invalid site audience.");
            continue;
          }
          const parsedAudience = parseAllowedAudience(item);
          if (parsedAudience.isWitness) {
            targetsWitnessAudience = true;
            warnings.push(
              "Proof signing cannot target a credential issuer or witness.",
            );
            continue;
          }
          if (parsedAudience.host === null) {
            hasInvalidEntry = true;
            warnings.push("Contains an unapproved or wildcard site.");
            continue;
          }
          if (!allowedAudiences.includes(item.trim())) {
            allowedAudiences.push(item.trim());
            audienceHosts.push(parsedAudience.host);
          }
        }
      }
    }
  }

  if (allowedDisclosures.length === 0) {
    warnings.push("Missing exact approved disclosures.");
  }
  if (allowedAudiences.length === 0 && !targetsWitnessAudience) {
    warnings.push("Missing exact approved sites.");
  }

  const hasValidScope =
    !hasInvalidEntry &&
    !targetsWitnessAudience &&
    allowedDisclosures.length > 0 &&
    allowedAudiences.length > 0;

  return {
    allowedDisclosures,
    disclosureLabels,
    allowedAudiences,
    audienceHosts,
    credentialType,
    hasValidScope,
    targetsWitnessAudience,
    warnings,
  };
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
  const hasSign = verbs.has("sign.kb-jwt");
  const hasManage =
    verbs.has("key.create") ||
    verbs.has("key.block") ||
    verbs.has("key.unblock");
  if (hasSign && hasManage) return "Create and use signing key";
  if (hasSign) return "Sign credential proofs";
  if (verbs.has("key.create") && verbs.size === 1) {
    return "Create credential signing key";
  }
  if (verbs.has("key.block") && verbs.size === 1) {
    return "Block credential signing key";
  }
  if (verbs.has("key.unblock") && verbs.size === 1) {
    return "Unblock credential signing key";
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

export function buildSigningKeyDeleteStatement(
  grant: CapabilityGrant,
  view: SigningUrnView,
): StatementEntry {
  const resource =
    view.kind === "none"
      ? `${grant.space}${grant.path ? `/${grant.path}` : ""}`
      : view.resource;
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

function buildSignKbJwtStatement(
  grant: CapabilityGrant,
  action: CapabilityAction,
  resource: string,
): StatementEntry {
  const caveats = parseSigningCaveats(action.caveats);
  if (caveats.targetsWitnessAudience) {
    return {
      primaryText: "Refused: proof signing cannot target issuer",
      detail: `${SIGNING_KEY_CUSTODY_NOTE} Proof signing cannot target a credential issuer or witness.`,
      service: grant.service,
      resource,
      neverApprovable: true,
      severity: "sensitive",
    };
  }
  if (!caveats.hasValidScope) {
    return {
      primaryText: "Sign credential proofs (scope not narrowed)",
      detail: `${SIGNING_KEY_CUSTODY_NOTE} Approved facts or sites are not fully listed.`,
      service: grant.service,
      resource,
      severity: "sensitive",
    };
  }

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

  const primaryText = `Prove ${singleFact} to ${sitePhrase}`;
  const detailParts: string[] = [];
  if (facts.length > 1 || hosts.length > 1 || (singleHost !== null && singleHost.length > 26)) {
    detailParts.push(
      `Shares ${joinWords(facts)} with ${joinWords(hosts.map((host) => renderLiteral(host, 64)))}.`,
    );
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
        ? "Create credential signing keys"
        : "Create a credential signing key";
      break;
    case "key.block":
      primaryText = plural
        ? "Block credential signing keys"
        : "Block a credential signing key";
      break;
    case "key.unblock":
      primaryText = plural
        ? "Unblock credential signing keys"
        : "Unblock a credential signing key";
      break;
    default:
      primaryText = `Manage credential signing key`;
  }
  return {
    primaryText,
    detail: SIGNING_KEY_CUSTODY_NOTE,
    service: grant.service,
    resource,
    severity: "attention",
  };
}

/**
 * Plain-English statement rows for `tinycloud.signing/*` grants.
 * Always keeps `key.delete` rows as `neverApprovable: true`, separates `sign.kb-jwt`
 * from key-management actions, and returns null on unrecognized/unowned shapes so
 * `statements.ts` fails closed to the literal fallback.
 */
export function buildSigningStatements(
  grant: CapabilityGrant,
): StatementEntry[] | null {
  if (!isSigningService(grant.service)) return null;
  const view = canonicalSigningUrn(grant);
  const deletes = grant.actions.filter(isSigningKeyDeleteAction);
  const others = grant.actions.filter((a) => !isSigningKeyDeleteAction(a));

  if (
    grant.serviceMismatch === true ||
    view.kind !== "urn" ||
    view.parsed.kind === "scope" ||
    grant.ownedBySelf !== true ||
    !extractSigningVerbs(grant.actions.map((a) => a.ability))
  ) {
    if (deletes.length > 0 && others.length === 0) {
      return deletes.map(() => buildSigningKeyDeleteStatement(grant, view));
    }
    return null;
  }

  const parsed = view.parsed;
  const resource = view.resource;
  const rows: StatementEntry[] = [];

  for (const action of others) {
    const verb = verbOf(action.ability);
    if (verb === "sign.kb-jwt") {
      rows.push(buildSignKbJwtStatement(grant, action, resource));
    } else {
      rows.push(buildManagementStatement(grant, parsed, verb, resource));
    }
  }
  for (const _del of deletes) {
    rows.push(buildSigningKeyDeleteStatement(grant, view));
  }
  return rows;
}

/**
 * The `key.delete` rows of a signing grant, whether or not the action is
 * selected. Shown as refused and never approvable.
 */
export function signingKeyNotGrantableStatements(
  grant: CapabilityGrant,
): StatementEntry[] {
  if (!isSigningService(grant.service)) return [];
  const actions = grant.actions.filter(isSigningKeyDeleteAction);
  if (actions.length === 0) return [];
  const view = canonicalSigningUrn(grant);
  return actions.map(() => buildSigningKeyDeleteStatement({ ...grant, actions }, view));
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
