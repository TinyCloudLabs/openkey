// Review of OpenCredentials signing payloads (TC-4750):
//   1. Account-bound credential issuance (`tinycloud.credentials/account-binding/v1\0{...}`,
//      `tinycloud.credentials/org-binding/v1\0{...}`, and
//      `tinycloud.credentials/key-binding/v1\0{...}`), as exact UTF-8 text or `0x` hex.
//   2. Owner-root credential re-bind target approval
//      (`tinycloud.credentials/rebind-owner-approval/v1\0{...}`), as exact UTF-8 text or `0x` hex.
//   3. Held credential presentation SIWE (`Present a TinyCloud held credential` with a single
//      `urn:tinycloud:sd-hash:<digest>` resource).
//
// Any missing or invalid field fails closed to `null`, keeping the default exact-byte / plain SIWE
// view. The signed bytes and signing path are never altered.

import { getAddress, isAddress } from "viem";
import { abbreviateDid } from "./host-siwe.js";
import { parseSiweFields } from "./siwe-fields.js";
import type { StatementEntry } from "./statements.js";

export const ACCOUNT_BINDING_DOMAIN = "tinycloud.credentials/account-binding/v1";
export const KEY_BINDING_DOMAIN = "tinycloud.credentials/key-binding/v1";
export const ORG_BINDING_DOMAIN = "tinycloud.credentials/org-binding/v1";
export const REBIND_OWNER_APPROVAL_DOMAIN = "tinycloud.credentials/rebind-owner-approval/v1";
export const CREDENTIAL_ACQUISITION_PROTOCOL = "tinycloud.credentials/acquisition/v1";
export const HELD_PRESENTATION_STATEMENT = "Present a TinyCloud held credential";
export const SD_HASH_RESOURCE_PREFIX = "urn:tinycloud:sd-hash:";

export const EMAIL_HELD_PROFILE = "tinycloud.email-held/v1";
export const EMAIL_KEY_HELD_PROFILE = "tinycloud.email-key-held/v1";
export const ORG_MEMBERSHIP_PROFILES: ReadonlySet<string> = new Set([
  "tinycloud.org-membership/v1",
  "tinycloud.org-membership-free/v1",
]);

const EXPECTED_BINDING_AUDIENCE = "tinycloud://credentials";
export const EXPECTED_REBIND_AUDIENCE = "https://witness.credentials.org";
const OPENCREDENTIALS_ISSUER_DID = "did:web:issuer.credentials.org";

const MAX_CREDENTIAL_MESSAGE_LENGTH = 32_768;
const MAX_JSON_LENGTH = 16_384;
const MAX_REBIND_OWNER_APPROVAL_TTL_SECONDS = 900;
const MAX_REBIND_TARGETS_PER_APPROVAL = 32;

const HEX_MESSAGE = /^0[xX](?:[0-9a-fA-F]{2})+$/;
const CONTROL_CHAR = /[\u0000-\u001f\u007f]/;
const PKH_DID = /^did:pkh:eip155:(\d+):(0x[0-9a-fA-F]{40})$/;
const KEY_DID = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44}$/;
const DID_WEB_HOST = /^did:web:([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)$/i;
const SD_HASH_RESOURCE = /^urn:tinycloud:sd-hash:([A-Za-z0-9_-]{43})$/;
const CREDENTIAL_HASH_RE = /^[A-Za-z0-9_-]{43}$/;
const AUTHORITY_RE = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::([1-9][0-9]{0,4}))?$/;
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const LOOPBACK_HOSTNAMES: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);
const REBIND_OWNER_APPROVAL_KEYS: readonly string[] = [
  "type",
  "audience",
  "ownerRootDid",
  "sourceDid",
  "sourceCredentialHash",
  "allowedTargetDids",
  "issuedAt",
  "expiresAt",
];

export type CredentialProfileKind = "email" | "org-membership" | "other";
export type CredentialHolderKeyKind = "account" | "node-key";

export interface ParsedCredentialAccountBinding {
  kind: "account-binding";
  bindingDomain:
    | typeof ACCOUNT_BINDING_DOMAIN
    | typeof ORG_BINDING_DOMAIN
    | typeof KEY_BINDING_DOMAIN;
  holderKeyKind: CredentialHolderKeyKind;
  profile: string;
  profileVersion: number;
  profileKind: CredentialProfileKind;
  issuer: string;
  issuerHost: string | null;
  issuerKid: string;
  holderDid: string;
  holderAddress: string | null;
  audience: string;
  credentialLifetimeSeconds: number;
  issuedAt: string;
  expiresAt: string;
  requestId: string;
}

export interface ParsedCredentialRebindApproval {
  kind: "rebind-owner-approval";
  bindingDomain: typeof REBIND_OWNER_APPROVAL_DOMAIN;
  ownerRootDid: string;
  ownerAddress: string;
  sourceDid: string;
  sourceCredentialHash: string;
  allowedTargetDids: string[];
  audience: string;
  audienceHost: string;
  issuedAt: number;
  expiresAt: number;
  approvalLifetimeSeconds: number;
}

export interface ParsedCredentialHeldPresentation {
  kind: "held-presentation";
  audience: string;
  holderAddress: string;
  sdHash: string;
  issuedAt: string;
  expirationTime: string | null;
}

export type ParsedCredentialSigning =
  | ParsedCredentialAccountBinding
  | ParsedCredentialRebindApproval
  | ParsedCredentialHeldPresentation;

const cleanString = (value: unknown): value is string =>
  typeof value === "string" && value.trim().length > 0 && !CONTROL_CHAR.test(value);

const isPlainObject = (value: unknown): value is Record<string, unknown> => {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};

const isRfc3339 = (value: unknown): value is string =>
  cleanString(value) && RFC3339.test(value) && Number.isFinite(Date.parse(value));

function parseCanonicalHttpsOrigin(origin: unknown): URL | null {
  if (typeof origin !== "string" || !origin.startsWith("https://")) return null;
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return null;
  }
  if (
    url.protocol !== "https:" ||
    url.username !== "" ||
    url.password !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== "" ||
    url.origin !== origin ||
    url.hostname.endsWith(".")
  ) {
    return null;
  }
  const authority = origin.slice("https://".length);
  const match = AUTHORITY_RE.exec(authority);
  if (!match || (match[1] !== undefined && (Number(match[1]) > 65535 || match[1] === "443"))) {
    return null;
  }
  return url;
}

function hexToStrictUtf8(message: string): string | null {
  if (!HEX_MESSAGE.test(message)) return null;
  const digits = message.slice(2);
  const bytes = new Uint8Array(digits.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(digits.slice(i * 2, i * 2 + 2), 16);
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (error) {
    if (error instanceof TypeError) return null;
    throw error;
  }
}

function classifyProfile(profile: string): CredentialProfileKind {
  if (profile === EMAIL_HELD_PROFILE || profile === EMAIL_KEY_HELD_PROFILE) return "email";
  if (ORG_MEMBERSHIP_PROFILES.has(profile)) return "org-membership";
  return "other";
}

function parseAccountBindingText(text: string): ParsedCredentialAccountBinding | null {
  let bindingDomain:
    | typeof ACCOUNT_BINDING_DOMAIN
    | typeof ORG_BINDING_DOMAIN
    | typeof KEY_BINDING_DOMAIN
    | null = null;
  if (text.startsWith(`${ACCOUNT_BINDING_DOMAIN}\0`)) {
    bindingDomain = ACCOUNT_BINDING_DOMAIN;
  } else if (text.startsWith(`${ORG_BINDING_DOMAIN}\0`)) {
    bindingDomain = ORG_BINDING_DOMAIN;
  } else if (text.startsWith(`${KEY_BINDING_DOMAIN}\0`)) {
    bindingDomain = KEY_BINDING_DOMAIN;
  } else {
    return null;
  }

  const jsonBody = text.slice(bindingDomain.length + 1);
  if (jsonBody.length === 0 || jsonBody.length > MAX_JSON_LENGTH || !jsonBody.startsWith("{")) {
    return null;
  }

  let raw: unknown;
  try {
    raw = JSON.parse(jsonBody);
  } catch {
    return null;
  }
  if (!isPlainObject(raw)) return null;

  if (raw.type !== bindingDomain) return null;
  if (raw.protocol !== CREDENTIAL_ACQUISITION_PROTOCOL) return null;
  if (!cleanString(raw.profile)) return null;
  if (typeof raw.profileVersion !== "number" || !Number.isSafeInteger(raw.profileVersion) || raw.profileVersion < 1) {
    return null;
  }
  if (!cleanString(raw.issuer) || !raw.issuer.startsWith("did:")) return null;
  if (!cleanString(raw.issuerKid)) return null;
  if (!cleanString(raw.holderDid)) return null;
  if (!cleanString(raw.audience)) return null;
  if (
    typeof raw.credentialLifetimeSeconds !== "number" ||
    !Number.isSafeInteger(raw.credentialLifetimeSeconds) ||
    raw.credentialLifetimeSeconds <= 0
  ) {
    return null;
  }
  if (!isRfc3339(raw.issuedAt) || !isRfc3339(raw.expiresAt)) return null;
  if (Date.parse(raw.expiresAt) <= Date.parse(raw.issuedAt)) return null;

  const requiredStrings = [
    "requestId",
    "challengeNonce",
    "jti",
    "descriptorDigest",
    "requirementDigest",
    "normalizedClaimsDigest",
    "openerOrigin",
    "completionOrigin",
    "completionContext",
  ] as const;
  for (const field of requiredStrings) {
    if (!cleanString(raw[field])) return null;
  }

  const isNodeKeyBinding = bindingDomain === KEY_BINDING_DOMAIN;
  if (isNodeKeyBinding && !KEY_DID.test(raw.holderDid)) {
    return null;
  }
  const pkh = PKH_DID.exec(raw.holderDid);
  let ownerPkh: RegExpExecArray | null = null;
  if (Object.hasOwn(raw, "ownerDid") && raw.ownerDid !== undefined) {
    if (!cleanString(raw.ownerDid)) return null;
    ownerPkh = PKH_DID.exec(raw.ownerDid);
    if (ownerPkh === null) return null;
  }
  if (!isNodeKeyBinding && ownerPkh !== null && pkh !== null && ownerPkh[2]!.toLowerCase() !== pkh[2]!.toLowerCase()) {
    return null;
  }
  const issuerHost = DID_WEB_HOST.exec(raw.issuer)?.[1] ?? null;

  return {
    kind: "account-binding",
    bindingDomain,
    holderKeyKind: isNodeKeyBinding ? "node-key" : "account",
    profile: raw.profile,
    profileVersion: raw.profileVersion,
    profileKind: classifyProfile(raw.profile),
    issuer: raw.issuer,
    issuerHost,
    issuerKid: raw.issuerKid,
    holderDid: raw.holderDid,
    holderAddress: isNodeKeyBinding ? (ownerPkh?.[2] ?? null) : (pkh?.[2] ?? null),
    audience: raw.audience,
    credentialLifetimeSeconds: raw.credentialLifetimeSeconds,
    issuedAt: raw.issuedAt,
    expiresAt: raw.expiresAt,
    requestId: raw.requestId as string,
  };
}

function parseRebindOwnerApprovalText(text: string): ParsedCredentialRebindApproval | null {
  if (!text.startsWith(`${REBIND_OWNER_APPROVAL_DOMAIN}\0`)) return null;
  const jsonBody = text.slice(REBIND_OWNER_APPROVAL_DOMAIN.length + 1);
  if (jsonBody.length === 0 || jsonBody.length > MAX_JSON_LENGTH || !jsonBody.startsWith("{")) {
    return null;
  }

  let raw: unknown;
  try {
    raw = JSON.parse(jsonBody);
  } catch {
    return null;
  }
  if (!isPlainObject(raw)) return null;

  const keys = Object.keys(raw);
  if (
    keys.length !== REBIND_OWNER_APPROVAL_KEYS.length ||
    !REBIND_OWNER_APPROVAL_KEYS.every((key) => Object.hasOwn(raw, key))
  ) {
    return null;
  }

  if (raw.type !== REBIND_OWNER_APPROVAL_DOMAIN) return null;
  const audienceUrl = parseCanonicalHttpsOrigin(raw.audience);
  if (audienceUrl === null) return null;
  if (!cleanString(raw.ownerRootDid)) return null;
  const ownerPkh = PKH_DID.exec(raw.ownerRootDid);
  if (ownerPkh === null) return null;

  if (!cleanString(raw.sourceDid) || (!PKH_DID.test(raw.sourceDid) && !KEY_DID.test(raw.sourceDid))) {
    return null;
  }
  if (!cleanString(raw.sourceCredentialHash) || !CREDENTIAL_HASH_RE.test(raw.sourceCredentialHash)) {
    return null;
  }

  if (
    !Array.isArray(raw.allowedTargetDids) ||
    raw.allowedTargetDids.length === 0 ||
    raw.allowedTargetDids.length > MAX_REBIND_TARGETS_PER_APPROVAL
  ) {
    return null;
  }

  const seenTargets = new Set<string>();
  const allowedTargetDids: string[] = [];
  for (const target of raw.allowedTargetDids) {
    if (!cleanString(target) || seenTargets.has(target)) return null;
    const targetPkh = PKH_DID.exec(target);
    if (targetPkh !== null) {
      if (targetPkh[1] !== ownerPkh[1] || targetPkh[2]!.toLowerCase() !== ownerPkh[2]!.toLowerCase()) {
        return null;
      }
    } else if (!KEY_DID.test(target)) {
      return null;
    }
    seenTargets.add(target);
    allowedTargetDids.push(target);
  }

  if (
    typeof raw.issuedAt !== "number" ||
    !Number.isSafeInteger(raw.issuedAt) ||
    raw.issuedAt <= 0 ||
    typeof raw.expiresAt !== "number" ||
    !Number.isSafeInteger(raw.expiresAt) ||
    raw.expiresAt <= raw.issuedAt
  ) {
    return null;
  }
  const approvalLifetimeSeconds = raw.expiresAt - raw.issuedAt;
  if (approvalLifetimeSeconds > MAX_REBIND_OWNER_APPROVAL_TTL_SECONDS) {
    return null;
  }

  return {
    kind: "rebind-owner-approval",
    bindingDomain: REBIND_OWNER_APPROVAL_DOMAIN,
    ownerRootDid: raw.ownerRootDid,
    ownerAddress: ownerPkh[2]!,
    sourceDid: raw.sourceDid,
    sourceCredentialHash: raw.sourceCredentialHash,
    allowedTargetDids,
    audience: raw.audience as string,
    audienceHost: audienceUrl.host,
    issuedAt: raw.issuedAt,
    expiresAt: raw.expiresAt,
    approvalLifetimeSeconds,
  };
}

function parseHeldPresentationText(text: string): ParsedCredentialHeldPresentation | null {
  const parsed = parseSiweFields(text);
  if (!parsed.ok) return null;
  const { fields } = parsed;

  if (fields.scheme !== undefined) return null;
  if (fields.statement !== HELD_PRESENTATION_STATEMENT) return null;
  if (fields.version !== "1" || fields.chainId !== "1") return null;
  if (fields.notBefore !== undefined || fields.requestId !== undefined) return null;
  if (!Array.isArray(fields.resources) || fields.resources.length !== 1) return null;

  const sdMatch = SD_HASH_RESOURCE.exec(fields.resources[0]!);
  if (!sdMatch?.[1]) return null;

  let uri: URL;
  try {
    uri = new URL(fields.uri);
  } catch {
    return null;
  }
  const isLoopbackHttp = uri.protocol === "http:" && LOOPBACK_HOSTNAMES.has(uri.hostname.toLowerCase());
  if (uri.protocol !== "https:" && !isLoopbackHttp) return null;
  if (uri.username !== "" || uri.password !== "" || uri.pathname !== "/" || uri.search !== "" || uri.hash !== "") {
    return null;
  }
  if (uri.origin !== fields.uri) return null;
  if (uri.host.toLowerCase() !== fields.domain.toLowerCase()) return null;

  if (fields.expirationTime !== undefined) {
    if (Date.parse(fields.expirationTime) <= Date.parse(fields.issuedAt)) return null;
  }

  return {
    kind: "held-presentation",
    audience: fields.domain,
    holderAddress: fields.address,
    sdHash: sdMatch[1],
    issuedAt: fields.issuedAt,
    expirationTime: fields.expirationTime ?? null,
  };
}

/**
 * Parse a credential-signing message (OpenCredentials account-binding payload,
 * re-bind owner approval payload, or held-credential presentation SIWE). Returns
 * `null` for any other message or any malformed payload so callers fail closed
 * to the default exact-byte / plain SIWE review.
 */
export function parseCredentialSigningMessage(message: string): ParsedCredentialSigning | null {
  if (typeof message !== "string" || message.length === 0 || message.length > MAX_CREDENTIAL_MESSAGE_LENGTH) {
    return null;
  }

  const directBinding = parseAccountBindingText(message);
  if (directBinding !== null) return directBinding;

  const directRebind = parseRebindOwnerApprovalText(message);
  if (directRebind !== null) return directRebind;

  if (HEX_MESSAGE.test(message)) {
    const decoded = hexToStrictUtf8(message);
    if (decoded !== null) {
      const hexBinding = parseAccountBindingText(decoded);
      if (hexBinding !== null) return hexBinding;
      const hexRebind = parseRebindOwnerApprovalText(decoded);
      if (hexRebind !== null) return hexRebind;
    }
    return null;
  }

  return parseHeldPresentationText(message);
}

// ---------------------------------------------------------------------------
// Copy & helpers for the OpenKey approval screen (TC-4750).

export const CREDENTIAL_SIGNING_COPY = {
  badge: "OpenCredentials",
  sectionLabel: "Credential signature",
  warningHeading: "Check before you sign",
  accountBinding: {
    containerTitle: "Save Credential",
    emailHeadline: "Save verified email credential",
    orgHeadline: "Save organization credential",
    genericHeadline: "Bind credential to your account",
    hint: "Links this verified credential to your account so you can reuse it without proving again.",
    scopeLabel: "No storage or secret access",
    scopeNote: "Only links this credential to your account. Does not grant access to your data.",
  },
  keyBinding: {
    scopeLabel: "No storage or secret access",
    scopeNote: "Apps receive only the fact you approve. Signing keys stay in your TinyCloud node.",
  },
  rebindApproval: {
    containerTitle: "Approve Credential Refresh",
    headline: "Approve credential copy for listed targets",
    hint: "Authorizes copying your verified credential only to the exact target keys listed below.",
    scopeLabel: "No storage or secret access",
    scopeNote: "Only allows copying this credential to the listed targets. Signing keys stay in your TinyCloud node.",
  },
  heldPresentation: {
    containerTitle: "Verify Credential",
    headline: "Confirm your credential",
    hint: "Confirms to this site that you hold a valid saved credential.",
    proofSummary: "One-time credential check",
    noExpiry: "Doesn't expire",
    scopeLabel: "No account access",
    scopeNote: "Only confirms your credential for this check. Does not grant access to your files or secrets.",
  },
  labels: {
    credential: "Credential",
    issuedBy: "Issued by",
    validFor: "Valid for",
    sharedWith: "Shared with",
    sharing: "Sharing",
    expiresIn: "Expires in",
    approvedTargets: "Target keys",
    verifier: "Verifier",
  },
  profiles: {
    email: "Verified email",
    orgMembership: "Organization membership",
  },
  warnings: {
    accountMismatchBinding: "This credential is for a different account than the key you are signing with.",
    missingOwnerKeyBinding:
      "This credential binding does not name your account, so OpenKey couldn't verify it matches the key you are signing with.",
    accountMismatchRebind: "This credential approval is for a different account than the key you are signing with.",
    accountMismatchPresentation: "This proof is for a different account than the key you are signing with.",
    unexpectedAudience: "This credential binding uses an unexpected audience.",
    unexpectedRebindAudience: "This credential approval uses an unexpected verifier.",
    missingExpiry: "This credential proof has no expiration time.",
    unverifiedOrigin: "OpenKey couldn't verify which site sent this request.",
    originMismatch: (audience: string, originHost: string) =>
      `This proof is for ${audience}, not ${originHost}.`,
  },
} as const;

export function credentialSigningHeadline(parsed: ParsedCredentialSigning): {
  containerTitle: string;
  headline: string;
  hint: string;
} {
  if (parsed.kind === "held-presentation") {
    return {
      containerTitle: CREDENTIAL_SIGNING_COPY.heldPresentation.containerTitle,
      headline: CREDENTIAL_SIGNING_COPY.heldPresentation.headline,
      hint: CREDENTIAL_SIGNING_COPY.heldPresentation.hint,
    };
  }
  if (parsed.kind === "rebind-owner-approval") {
    return {
      containerTitle: CREDENTIAL_SIGNING_COPY.rebindApproval.containerTitle,
      headline: CREDENTIAL_SIGNING_COPY.rebindApproval.headline,
      hint: CREDENTIAL_SIGNING_COPY.rebindApproval.hint,
    };
  }
  const headline =
    parsed.profileKind === "email"
      ? CREDENTIAL_SIGNING_COPY.accountBinding.emailHeadline
      : parsed.profileKind === "org-membership"
        ? CREDENTIAL_SIGNING_COPY.accountBinding.orgHeadline
        : CREDENTIAL_SIGNING_COPY.accountBinding.genericHeadline;
  return {
    containerTitle: CREDENTIAL_SIGNING_COPY.accountBinding.containerTitle,
    headline,
    hint: CREDENTIAL_SIGNING_COPY.accountBinding.hint,
  };
}

export function credentialSigningProfileLabel(parsed: ParsedCredentialAccountBinding): string {
  if (parsed.profileKind === "email") return CREDENTIAL_SIGNING_COPY.profiles.email;
  if (parsed.profileKind === "org-membership") return CREDENTIAL_SIGNING_COPY.profiles.orgMembership;
  return parsed.profile;
}

export function credentialSigningIssuerLabel(parsed: ParsedCredentialAccountBinding): string {
  if (parsed.issuer === OPENCREDENTIALS_ISSUER_DID) {
    return "OpenCredentials (issuer.credentials.org)";
  }
  return parsed.issuerHost ?? abbreviateDid(parsed.issuer);
}

export function credentialSigningDurationLabel(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return "Less than a minute";
  const DAY = 86_400;
  const HOUR = 3_600;
  const MINUTE = 60;
  if (seconds % (365 * DAY) === 0) {
    const years = seconds / (365 * DAY);
    return years === 1 ? "1 year" : `${years} years`;
  }
  if (seconds % DAY === 0) {
    const days = seconds / DAY;
    return days === 1 ? "1 day" : `${days} days`;
  }
  if (seconds >= DAY) {
    const days = Math.round(seconds / DAY);
    return days === 1 ? "1 day" : `${days} days`;
  }
  if (seconds % HOUR === 0) {
    const hours = seconds / HOUR;
    return hours === 1 ? "1 hour" : `${hours} hours`;
  }
  if (seconds >= HOUR) {
    const hours = Math.round(seconds / HOUR);
    return hours === 1 ? "1 hour" : `${hours} hours`;
  }
  if (seconds >= MINUTE) {
    const mins = Math.round(seconds / MINUTE);
    return mins === 1 ? "1 minute" : `${mins} minutes`;
  }
  return seconds === 1 ? "1 second" : `${Math.round(seconds)} seconds`;
}

export function credentialPresentationValidForLabel(parsed: ParsedCredentialHeldPresentation): string {
  if (parsed.expirationTime === null) return CREDENTIAL_SIGNING_COPY.heldPresentation.noExpiry;
  const diffSeconds = Math.round((Date.parse(parsed.expirationTime) - Date.parse(parsed.issuedAt)) / 1000);
  return credentialSigningDurationLabel(diffSeconds);
}

export function credentialSigningWarnings(
  parsed: ParsedCredentialSigning,
  signerAddress: string | null | undefined,
  verifiedOrigin?: string | null,
  originWarning = false,
): string[] {
  const warnings: string[] = [];
  const signer = typeof signerAddress === "string" ? signerAddress.toLowerCase() : null;

  if (originWarning) {
    warnings.push(CREDENTIAL_SIGNING_COPY.warnings.unverifiedOrigin);
  }

  if (parsed.kind === "account-binding") {
    if (parsed.holderKeyKind === "node-key") {
      if (signer !== null && parsed.holderAddress === null) {
        warnings.push(CREDENTIAL_SIGNING_COPY.warnings.missingOwnerKeyBinding);
      } else if (signer !== null && parsed.holderAddress !== null && parsed.holderAddress.toLowerCase() !== signer) {
        warnings.push(CREDENTIAL_SIGNING_COPY.warnings.accountMismatchBinding);
      }
    } else if (signer !== null && (parsed.holderAddress === null || parsed.holderAddress.toLowerCase() !== signer)) {
      warnings.push(CREDENTIAL_SIGNING_COPY.warnings.accountMismatchBinding);
    }
    if (parsed.audience !== EXPECTED_BINDING_AUDIENCE) {
      warnings.push(CREDENTIAL_SIGNING_COPY.warnings.unexpectedAudience);
    }
    return warnings;
  }

  if (parsed.kind === "rebind-owner-approval") {
    if (signer !== null && parsed.ownerAddress.toLowerCase() !== signer) {
      warnings.push(CREDENTIAL_SIGNING_COPY.warnings.accountMismatchRebind);
    }
    if (parsed.audience !== EXPECTED_REBIND_AUDIENCE) {
      warnings.push(CREDENTIAL_SIGNING_COPY.warnings.unexpectedRebindAudience);
    }
    return warnings;
  }

  if (signer !== null && parsed.holderAddress.toLowerCase() !== signer) {
    warnings.push(CREDENTIAL_SIGNING_COPY.warnings.accountMismatchPresentation);
  }
  if (typeof verifiedOrigin === "string" && verifiedOrigin.length > 0) {
    try {
      const originHost = new URL(verifiedOrigin).host;
      if (originHost.toLowerCase() !== parsed.audience.toLowerCase()) {
        warnings.push(CREDENTIAL_SIGNING_COPY.warnings.originMismatch(parsed.audience, originHost));
      }
    } catch {
      // Ignore unparseable origin strings; SigningApproval handles origin warnings separately.
    }
  }
  if (parsed.expirationTime === null) {
    warnings.push(CREDENTIAL_SIGNING_COPY.warnings.missingExpiry);
  }
  return warnings;
}

/**
 * Deterministic `StatementEntry` projection for parsed OpenCredentials signing
 * messages (`account-binding/v1`, `org-binding/v1`, `key-binding/v1`,
 * `rebind-owner-approval/v1`, and held-presentation SIWE), matching the `statements.ts`
 * row shape.
 */
export function credentialSigningStatement(parsed: ParsedCredentialSigning): StatementEntry {
  if (parsed.kind === "held-presentation") {
    const validFor = credentialPresentationValidForLabel(parsed);
    return {
      primaryText: `Confirm your credential for ${parsed.audience}`,
      detail: `${CREDENTIAL_SIGNING_COPY.heldPresentation.proofSummary} (${validFor}). ${CREDENTIAL_SIGNING_COPY.heldPresentation.scopeNote}`,
      service: "tinycloud.credentials",
      resource: parsed.audience,
      severity: "attention",
    };
  }
  if (parsed.kind === "rebind-owner-approval") {
    const count = parsed.allowedTargetDids.length;
    const validFor = credentialSigningDurationLabel(parsed.approvalLifetimeSeconds);
    const targets = parsed.allowedTargetDids.join(", ");
    return {
      primaryText: count === 1 ? "Approve credential copy to 1 target" : `Approve credential copy to ${count} targets`,
      detail: `Allowed target DID${count === 1 ? "" : "s"}: ${targets}. Valid for ${validFor}. ${CREDENTIAL_SIGNING_COPY.rebindApproval.scopeNote}`,
      service: "tinycloud.credentials",
      resource: REBIND_OWNER_APPROVAL_DOMAIN,
      severity: "attention",
    };
  }
  const headline = credentialSigningHeadline(parsed).headline;
  const issuer = credentialSigningIssuerLabel(parsed);
  const validFor = credentialSigningDurationLabel(parsed.credentialLifetimeSeconds);
  const scopeNote =
    parsed.holderKeyKind === "node-key"
      ? CREDENTIAL_SIGNING_COPY.keyBinding.scopeNote
      : CREDENTIAL_SIGNING_COPY.accountBinding.scopeNote;
  return {
    primaryText: headline,
    detail: `Issued by ${issuer} for ${validFor}. ${scopeNote}`,
    service: "tinycloud.credentials",
    resource: parsed.bindingDomain,
    severity: "attention",
  };
}

/**
 * Parse an OpenCredentials signing payload directly into a `StatementEntry`,
 * failing closed to `null` on unknown or malformed messages.
 */
export function buildCredentialSigningStatement(message: string): StatementEntry | null {
  const parsed = parseCredentialSigningMessage(message);
  return parsed ? credentialSigningStatement(parsed) : null;
}

// Owner access: the sign-in a site asks of its owner to open it (`Open <host> as its owner.`). It grants nothing: no
// Resources and no Request ID, so the live classifier reads it as a plain SIWE with no permissions. OpenKey composes
// these bytes itself from the site's challenge; the times are copied verbatim so the site can rebuild them exactly.

export const OWNER_ACCESS_NONCE = /^[0-9A-Za-z]{22,}$/;
const OWNER_ACCESS_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;

export function ownerAccessStatement(host: string): string {
  return `Open ${host} as its owner.`;
}

export interface OwnerAccessMessageInput {
  /** The site's verified authority: lowercase host[:port]. */
  host: string;
  /** The signing account; written EIP-55 checksummed. */
  address: string;
  nonce: string;
  /** RFC 3339 UTC (`Z`), written verbatim. */
  issuedAt: string;
  /** RFC 3339 UTC (`Z`), written verbatim. */
  expiresAt: string;
}

export interface ParsedOwnerAccessMessage {
  kind: "owner-access";
  host: string;
  address: string;
  nonce: string;
  issuedAt: string;
  expiresAt: string;
}

/** The exact owner-access sign-in, or null when an input is not one it can carry. */
export function composeOwnerAccessMessage(input: OwnerAccessMessageInput): string | null {
  const { host, address, nonce, issuedAt, expiresAt } = input;
  if (typeof host !== "string" || !AUTHORITY_RE.test(host)) return null;
  const port = AUTHORITY_RE.exec(host)?.[1];
  if (port !== undefined && (Number(port) > 65535 || port === "443")) return null;
  if (typeof address !== "string" || !isAddress(address, { strict: false })) return null;
  if (typeof nonce !== "string" || !OWNER_ACCESS_NONCE.test(nonce)) return null;
  if (typeof issuedAt !== "string" || !OWNER_ACCESS_TIME.test(issuedAt) || !Number.isFinite(Date.parse(issuedAt))) return null;
  if (typeof expiresAt !== "string" || !OWNER_ACCESS_TIME.test(expiresAt) || !Number.isFinite(Date.parse(expiresAt))) return null;
  return [
    `${host} wants you to sign in with your Ethereum account:`,
    getAddress(address),
    "",
    ownerAccessStatement(host),
    "",
    `URI: https://${host}`,
    "Version: 1",
    "Chain ID: 1",
    `Nonce: ${nonce}`,
    `Issued At: ${issuedAt}`,
    `Expiration Time: ${expiresAt}`,
  ].join("\n");
}

/** Reads an owner-access sign-in in exactly the layout `composeOwnerAccessMessage` writes, else null. */
export function parseOwnerAccessMessage(message: string): ParsedOwnerAccessMessage | null {
  if (typeof message !== "string" || message.length > 2048) return null;
  const lines = message.split("\n");
  if (lines.length !== 11) return null;
  const head = /^(\S+) wants you to sign in with your Ethereum account:$/.exec(lines[0]!);
  const nonce = /^Nonce: (\S+)$/.exec(lines[8]!)?.[1];
  const issuedAt = /^Issued At: (\S+)$/.exec(lines[9]!)?.[1];
  const expiresAt = /^Expiration Time: (\S+)$/.exec(lines[10]!)?.[1];
  if (!head?.[1] || nonce === undefined || issuedAt === undefined || expiresAt === undefined) return null;
  const input = { host: head[1], address: lines[1]!, nonce, issuedAt, expiresAt };
  if (composeOwnerAccessMessage(input) !== message) return null;
  return { kind: "owner-access", ...input };
}
