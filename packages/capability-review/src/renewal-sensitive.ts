// TC-3821: which grants carry the 7-day renewed-window cap and opt-in renewal default. The API and approval screen
// share `renewalNeedsSensitiveConfirm` here so both evaluate the same set of grants.

import { elevatedAbilityVerb, encryptionResourceOfEntry, type ElevatedEntryLike } from "./elevated.js";
import { parseEncryptionResource } from "./encryption-resource.js";
import type { CapabilityGrant } from "./model.js";
import { parseSigningResource, signingResourceOfEntry } from "./signing-keys.js";
import { grantIsBroadOnce, grantIsOwnShareFolder, grantReachesSecretDataOrDecryption } from "./statements.js";

/** The encryption key path under which secrets live. */
const SECRETS_KEY_PREFIX = "secrets/";

/** A permission entry as the check reads it: the ReCap parser's form, or a review grant's service, space, path and abilities. */
export interface RenewalEntryLike extends ElevatedEntryLike {
  /** Full ability strings, e.g. `tinycloud.encryption/decrypt`. */
  actions: readonly string[];
}

/**
 * `confirm`: the lease needs the owner's confirm. `unreadable`: an encryption permission whose resource is not a valid
 * encryption URN, so the lease is refused outright. `none`: neither.
 */
export type RenewalEntryVerdict = "none" | "confirm" | "unreadable";

/**
 * Any encryption permission on a `secrets/` key or prefix (one secret, a scope, or every secret), or decrypt (or `*`)
 * on a whole encryption network, which opens every secret under it, needs the confirm. An encryption permission whose
 * resource does not parse is `unreadable`.
 */
export function renewalEntryVerdict(entry: RenewalEntryLike): RenewalEntryVerdict {
  const signingResource = signingResourceOfEntry(entry);
  const signing =
    signingResource !== null ||
    entry.service === "signing" ||
    entry.service === "tinycloud.signing" ||
    entry.actions.some((action) => action.toLowerCase().startsWith("tinycloud.signing/"));
  if (signing) {
    const parsedSigning = signingResource === null ? null : parseSigningResource(signingResource);
    return parsedSigning === null ? "unreadable" : "confirm";
  }
  const resource = encryptionResourceOfEntry(entry);
  const encryption = resource !== null || entry.service === "encryption" || entry.service === "tinycloud.encryption" ||
    entry.actions.some((action) => action.toLowerCase().startsWith("tinycloud.encryption/"));
  if (!encryption) return "none";
  const parsed = resource === null ? null : parseEncryptionResource(resource);
  if (parsed === null) return "unreadable";
  if (parsed.kind === "network") {
    return entry.actions.some((action) => ["decrypt", "*"].includes(elevatedAbilityVerb(action))) ? "confirm" : "none";
  }
  return parsed.keyPath.startsWith(SECRETS_KEY_PREFIX) ? "confirm" : "none";
}

/**
 * Grants subject to the 7-day renewed-window cap and opt-in renewal default (spec D6/D7). Applies wherever any of three
 * holds: the one-hour tier (`grantIsBroadOnce`), the grant reaches secret data or decryption
 * (`grantReachesSecretDataOrDecryption`), or `renewalEntryVerdict` does not call it `none` (encryption permissions such
 * as key.create on `secrets/`, key.describe on one secret, wildcard abilities on the whole network, or an unreadable
 * encryption permission). The signer's own `default/share/` folder (`grantIsOwnShareFolder`) is the app's working key
 * and is not included. Shared between the approval screen and the API's `leaseNeedsSensitiveConfirm` over the review
 * model of the exact message.
 */
export function renewalNeedsSensitiveConfirm(grants: readonly CapabilityGrant[]): boolean {
  return grants.some(grantIsBroadOnce) || grants.some((grant) =>
    !grantIsOwnShareFolder(grant) && (
      grantReachesSecretDataOrDecryption(grant) ||
      renewalEntryVerdict({
        service: grant.service, space: grant.space, path: grant.path, actions: grant.actions.map((action) => action.ability),
      }) !== "none"));
}
