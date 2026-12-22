// TC-3821: which grants carry the 7-day renewed-window cap and opt-in renewal default. The API and approval screen
// share `renewalNeedsSensitiveConfirm` here so both evaluate the same set of grants.

import { isSecretsSpace } from "./app-scope.js";
import { parseComputeResource, type ParsedComputeResource } from "./compute.js";
import { elevatedAbilityVerb, encryptionResourceOfEntry, type ElevatedEntryLike } from "./elevated.js";
import { parseEncryptionResource } from "./encryption-resource.js";
import type { CapabilityGrant } from "./model.js";
import { BOT_HISTORY_KEY_VERBS, isBotHistoryKeyParsed } from "./secret-keys.js";
import { isSigningResourceUri, isSigningServiceName, parseSigningResource, signingResourceOfEntry } from "./signing-keys.js";
import { grantIsBroadOnce, grantIsOwnBotHistoryKey, grantIsOwnShareFolder, grantReachesSecretDataOrDecryption } from "./statements.js";

/** The encryption key path under which secrets live. */
const SECRETS_KEY_PREFIX = "secrets/";
const BIOMETRICS_SPACE_RE = /(?:^|:)biometrics(?:[/:]|$)/i;
const SPACE_COMPUTE_RE = /^tinycloud:[^/]*\/(?:tinycloud\.)?compute(?:\/|$)/i;
const PATH_COMPUTE_RE = /^(?:tinycloud\.)?compute(?:\/(.*))?$/i;

/** A permission entry as the check reads it: the ReCap parser's form, or a review grant's service, space, path and abilities. */
export interface RenewalEntryLike extends ElevatedEntryLike {
  /** Full ability strings, e.g. `tinycloud.encryption/decrypt`. */
  actions: readonly string[];
}

/**
 * `confirm`: the lease needs the owner's confirm. `unreadable`: an encryption or signing permission whose resource is
 * not a valid URN or scope-only URN, so the lease is refused outright. `none`: neither.
 */
export type RenewalEntryVerdict = "none" | "confirm" | "unreadable";

function parseComputeEntryResource(space: string, path: string): ParsedComputeResource | null {
  const direct = parseComputeResource(space, path);
  if (direct !== null) return direct;

  const pathMatch = PATH_COMPUTE_RE.exec(path);
  if (pathMatch) {
    const stripped = parseComputeResource(space, pathMatch[1] ?? "");
    if (stripped !== null) return stripped;
  }

  if (path === "" && SPACE_COMPUTE_RE.test(space)) {
    const slash = space.indexOf("/");
    if (slash > 0) {
      const baseSpace = space.slice(0, slash);
      const rest = space.slice(slash + 1);
      const restMatch = PATH_COMPUTE_RE.exec(rest);
      if (restMatch) {
        return parseComputeResource(baseSpace, restMatch[1] ?? "");
      }
    }
  }
  return null;
}

/**
 * Any encryption permission on a `secrets/` key or prefix (one secret, a scope, or every secret), or decrypt (or `*`)
 * on a whole encryption network, which opens every secret under it, needs the confirm. An encryption or signing
 * permission whose resource does not parse is `unreadable`. Signing grants and compute bind/deploy/wildcard or
 * sensitive-space compute grants always require confirmation.
 */
export function renewalEntryVerdict(entry: RenewalEntryLike): RenewalEntryVerdict {
  const serviceLower = entry.service?.trim().toLowerCase() ?? "";
  const signingResource = signingResourceOfEntry(entry);
  const signing =
    signingResource !== null ||
    isSigningServiceName(serviceLower) ||
    isSigningResourceUri(entry.space) ||
    isSigningResourceUri(entry.path) ||
    entry.actions.some((action) => {
      const lower = action.toLowerCase();
      return lower.startsWith("tinycloud.signing/") || lower.startsWith("signing/");
    });
  if (signing) {
    const parsedSigning = signingResource === null ? null : parseSigningResource(signingResource);
    return parsedSigning === null || parsedSigning.kind === "scope" ? "unreadable" : "confirm";
  }

  const compute =
    serviceLower === "compute" ||
    serviceLower === "tinycloud.compute" ||
    SPACE_COMPUTE_RE.test(entry.space) ||
    entry.actions.some((action) => {
      const lower = action.toLowerCase();
      return lower.startsWith("tinycloud.compute/") || lower.startsWith("compute/");
    });
  if (compute) {
    const parsedCompute = parseComputeEntryResource(entry.space, entry.path);
    if (
      parsedCompute === null ||
      isSecretsSpace(entry.space) ||
      BIOMETRICS_SPACE_RE.test(entry.space)
    ) {
      return "confirm";
    }
    if (entry.actions.length === 0) return "confirm";
    const allExecuteOrList = entry.actions.every((action) => {
      const lower = action.toLowerCase();
      const slash = lower.indexOf("/");
      const ns = slash >= 0 ? lower.slice(0, slash) : "";
      const verb = slash >= 0 ? lower.slice(slash + 1) : lower;
      return (
        (ns === "tinycloud.compute" || ns === "compute") &&
        (verb === "execute" || verb === "list")
      );
    });
    return allExecuteOrList ? "none" : "confirm";
  }

  const resource = encryptionResourceOfEntry(entry);
  const encryption = resource !== null || serviceLower === "encryption" || serviceLower === "tinycloud.encryption" ||
    entry.actions.some((action) => action.toLowerCase().startsWith("tinycloud.encryption/"));
  if (!encryption) return "none";
  const parsed = resource === null ? null : parseEncryptionResource(resource);
  if (parsed === null) return "unreadable";
  if (parsed.kind === "network") {
    return entry.actions.some((action) => ["decrypt", "*"].includes(elevatedAbilityVerb(action))) ? "confirm" : "none";
  }
  if (
    isBotHistoryKeyParsed(parsed) &&
    (serviceLower === "" || serviceLower === "encryption" || serviceLower === "tinycloud.encryption") &&
    entry.actions.length > 0 &&
    entry.actions.every((action) => {
      const slash = action.lastIndexOf("/");
      if (slash >= 0) {
        const ns = action.slice(0, slash).toLowerCase();
        if (ns !== "encryption" && ns !== "tinycloud.encryption") return false;
      }
      return BOT_HISTORY_KEY_VERBS.has(elevatedAbilityVerb(action));
    })
  ) {
    return "none";
  }
  return parsed.keyPath.startsWith(SECRETS_KEY_PREFIX) ? "confirm" : "none";
}

/**
 * Grants subject to the 7-day renewed-window cap and opt-in renewal default (spec D6/D7). Applies wherever any of three
 * holds: the one-hour tier (`grantIsBroadOnce`), the grant reaches secret data or decryption
 * (`grantReachesSecretDataOrDecryption`), or `renewalEntryVerdict` does not call it `none` (encryption permissions such
 * as key.create on `secrets/`, key.describe on one secret, wildcard abilities on the whole network, signing keys,
 * compute bind/deploy/wildcard/sensitive-space grants, or an unreadable encryption/signing permission). The signer's own
 * `default/share/` folder (`grantIsOwnShareFolder`) and exact reserved bot-history key (`grantIsOwnBotHistoryKey`) are
 * not included. Shared between the approval screen and the API's `leaseNeedsSensitiveConfirm` over the review model of
 * the exact message.
 */
export function renewalNeedsSensitiveConfirm(grants: readonly CapabilityGrant[]): boolean {
  return grants.some(grantIsBroadOnce) || grants.some((grant) =>
    !grantIsOwnShareFolder(grant) && !grantIsOwnBotHistoryKey(grant) && (
      grantReachesSecretDataOrDecryption(grant) ||
      renewalEntryVerdict({
        service: grant.service, space: grant.space, path: grant.path, actions: grant.actions.map((action) => action.ability),
      }) !== "none"));
}
