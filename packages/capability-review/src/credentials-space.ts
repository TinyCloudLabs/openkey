// Canonical TinyCloud `credentials` space grants (`tinycloud:pkh:eip155:<chain>:<signer>:credentials`).
//
// Apps that check or save OpenCredentials (such as tinycloud.site credential-gated
// sign-in, tinycloud.site/start, and `@tinycloud/web-sdk/credentials`) request
// `tinycloud.kv` on the signer's own `credentials` space under canonical v1
// prefixes:
//
//   - `v1/held/<signerAddressLower>/`  (held SD-JWT credentials)
//   - `v1/held/`                       (held credentials parent prefix)
//   - `v1/records/`                    (stored credential records)
//   - `v1/index/`                      (stored credential index)
//   - `v1/`                            (all v1 credential storage)
//   - ``                               (whole credentials space)
//
// Recognition is earned only by exact structural facts: the `tinycloud.kv`
// service with no service mismatch, the signer's own canonical `credentials`
// space on the signer's chain, one of the canonical paths above (with any
// `v1/held/<addr>/` address matching the signer's own lowercased hex address),
// and verbs strictly from `get`, `list`, `metadata`, `put`, `del`. Anything
// else (another user's space, another address's held prefix, an unknown path,
// a mismatched service, or an unrecognized verb) fails closed to `unknown`.

import type { CapabilityGrant } from "./model.js";

const CREDENTIALS_KV_SERVICE = "tinycloud.kv";

export const CREDENTIALS_ACCOUNT_BINDING_SERVICE = "tinycloud.credentials";
export const CREDENTIALS_ACCOUNT_BINDING_SHORT_SERVICE = "credentials";
export const CREDENTIALS_ACCOUNT_BINDING_ABILITY =
  "tinycloud.credentials/account-binding/v1";
export const CREDENTIALS_ACCOUNT_BINDING_STATEMENT =
  "Link a verified credential to your account";
export const CREDENTIALS_ACCOUNT_BINDING_DETAIL =
  "Links this verified credential to your account so you can reuse it without proving again.";

const CREDENTIALS_ACCOUNT_BINDING_ABILITIES: ReadonlySet<string> = new Set([
  "tinycloud.credentials/account-binding/v1",
  "credentials/account-binding/v1",
]);

const CREDENTIALS_ACCOUNT_BINDING_PATHS: ReadonlySet<string> = new Set([
  "",
  "account-binding",
  "account-binding/v1",
]);

const CREDENTIALS_KV_VERBS: ReadonlySet<string> = new Set([
  "get",
  "list",
  "metadata",
  "put",
  "del",
]);

const CREDENTIALS_MUTATION_VERBS: ReadonlySet<string> = new Set(["put", "del"]);

const CANONICAL_CREDENTIALS_SPACE =
  /^tinycloud:pkh:eip155:(\d+):(0x[a-fA-F0-9]{40}):credentials$/;

const STATIC_CREDENTIALS_PATHS: ReadonlySet<string> = new Set([
  "",
  "v1/",
  "v1/held/",
  "v1/records/",
  "v1/index/",
]);

/**
 * Loose structural predicate: true when `space` looks like any `credentials`
 * space. Mirrors `isSecretsSpace` for plain-word noun selection on fallback
 * rows; never sufficient on its own to earn friendly family classification.
 */
export function isCredentialsSpace(space: string): boolean {
  return (
    space === "credentials" ||
    /:credentials(?:\/|$)/.test(space) ||
    /:credentials:/.test(space)
  );
}

/**
 * Parse the chain ID and lowercased owner address from a canonical
 * `tinycloud:pkh:eip155:<chain>:<address>:credentials` space URI.
 * Exact lowercase scheme and `:credentials` suffix are required.
 */
export function credentialsSpaceOwner(
  space: string,
): { chainId: string; address: string } | null {
  const match = space.match(CANONICAL_CREDENTIALS_SPACE);
  return match ? { chainId: match[1]!, address: match[2]!.toLowerCase() } : null;
}

/**
 * True when `path` is one of the canonical TinyCloud credential KV paths for
 * `ownerAddressLower` (already lowercased `0x` + 40 hex chars).
 */
export function isCanonicalCredentialsPath(
  path: string,
  ownerAddressLower: string,
): boolean {
  if (STATIC_CREDENTIALS_PATHS.has(path)) return true;
  return path === `v1/held/${ownerAddressLower}/`;
}

function extractCredentialsVerbs(
  abilities: readonly string[],
): Set<string> | null {
  if (abilities.length === 0) return null;
  const verbs = new Set<string>();
  for (const ability of abilities) {
    const slash = ability.indexOf("/");
    if (slash < 0) return null;
    const service = ability.slice(0, slash);
    const verb = ability.slice(slash + 1);
    if (service !== CREDENTIALS_KV_SERVICE || !CREDENTIALS_KV_VERBS.has(verb)) {
      return null;
    }
    verbs.add(verb);
  }
  return verbs;
}

/**
 * True when a ReCap entry is a recognized `tinycloud.kv` grant on the signer's
 * own canonical `credentials` space, path, and verb set.
 */
export function isCredentialsSpaceEntry(entry: {
  service: string;
  space: string;
  path: string;
  actions: readonly string[];
  signerAddress?: string | null;
  signerChainId?: number;
  serviceMismatch?: boolean;
}): boolean {
  if (entry.service !== CREDENTIALS_KV_SERVICE || entry.serviceMismatch === true) {
    return false;
  }
  const owner = credentialsSpaceOwner(entry.space);
  if (
    owner === null ||
    !entry.signerAddress ||
    owner.address !== entry.signerAddress.toLowerCase() ||
    owner.chainId !== String(entry.signerChainId)
  ) {
    return false;
  }
  if (!isCanonicalCredentialsPath(entry.path, owner.address)) {
    return false;
  }
  return extractCredentialsVerbs(entry.actions) !== null;
}

/**
 * True when `grant` carries the exact structural proof of a recognized
 * `credentials` grant on the signer's own `credentials` space, returning its
 * validated verb set; otherwise null.
 */
export function credentialsGrantVerbs(grant: CapabilityGrant): Set<string> | null {
  if (
    grant.family !== "credentials" ||
    grant.ownedBySelf !== true ||
    grant.serviceMismatch === true ||
    grant.appScopeNearMiss === true ||
    grant.service !== CREDENTIALS_KV_SERVICE
  ) {
    return null;
  }
  const owner = credentialsSpaceOwner(grant.space);
  if (owner === null || !isCanonicalCredentialsPath(grant.path, owner.address)) {
    return null;
  }
  return extractCredentialsVerbs(grant.actions.map((action) => action.ability));
}

export function credentialsVerbsHaveMutation(verbs: ReadonlySet<string>): boolean {
  for (const verb of verbs) {
    if (CREDENTIALS_MUTATION_VERBS.has(verb)) return true;
  }
  return false;
}

function joinWords(words: readonly string[]): string {
  return words.length < 2
    ? words.join("")
    : `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}`;
}

/**
 * Plain-English consent sentence for a validated set of KV verbs on the
 * signer's own `credentials` space. Never hides mutation (`put` -> "change",
 * `del` -> "delete") and never overstates metadata/list-only access as reading
 * credential contents.
 */
export function credentialsStatementText(verbs: ReadonlySet<string>): string {
  const hasGet = verbs.has("get");
  const hasList = verbs.has("list");
  const hasMetadata = verbs.has("metadata");
  const hasPut = verbs.has("put");
  const hasDel = verbs.has("del");

  if (!hasPut && !hasDel) {
    if (hasGet) return "Read your credentials";
    if (hasList && hasMetadata) return "See which credentials you have";
    if (hasList) return "List your credentials";
    if (hasMetadata) return "See details of your credentials";
  }

  const parts: string[] = [];
  if (hasGet) {
    parts.push("read");
  } else if (hasList || hasMetadata) {
    parts.push("see");
  }
  if (hasPut) parts.push("change");
  if (hasDel) parts.push("delete");

  const text = `${joinWords(parts)} your credentials`;
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/**
 * Consent sentence for a recognized own-`credentials` grant, else null.
 */
export function credentialsSpaceStatement(grant: CapabilityGrant): string | null {
  const verbs = credentialsGrantVerbs(grant);
  return verbs ? credentialsStatementText(verbs) : null;
}

export function isCredentialsAccountBindingService(
  service: string | undefined,
): boolean {
  return (
    service === CREDENTIALS_ACCOUNT_BINDING_SERVICE ||
    service === CREDENTIALS_ACCOUNT_BINDING_SHORT_SERVICE
  );
}

/**
 * True when a ReCap entry requests `tinycloud.credentials/account-binding/v1`
 * on the signer's own canonical `credentials` space (`TC-4722`). Fails closed
 * on wrong owner, wrong chain, unrecognized path, service mismatch, or any
 * extra/unknown ability.
 */
export function isCredentialsAccountBindingEntry(entry: {
  service: string;
  space: string;
  path: string;
  actions: readonly string[];
  signerAddress?: string | null;
  signerChainId?: number;
  serviceMismatch?: boolean;
}): boolean {
  if (
    !isCredentialsAccountBindingService(entry.service) ||
    entry.serviceMismatch === true
  ) {
    return false;
  }
  const owner = credentialsSpaceOwner(entry.space);
  if (
    owner === null ||
    !entry.signerAddress ||
    owner.address !== entry.signerAddress.toLowerCase() ||
    owner.chainId !== String(entry.signerChainId)
  ) {
    return false;
  }
  if (!CREDENTIALS_ACCOUNT_BINDING_PATHS.has(entry.path)) {
    return false;
  }
  return (
    entry.actions.length === 1 &&
    CREDENTIALS_ACCOUNT_BINDING_ABILITIES.has(entry.actions[0]!)
  );
}

/**
 * True when `grant` carries the exact structural proof of a recognized
 * `tinycloud.credentials/account-binding/v1` grant on the signer's own
 * canonical `credentials` space (`TC-4722`).
 */
export function isCredentialsAccountBindingGrant(
  grant: CapabilityGrant,
): boolean {
  if (
    grant.family !== "credentials" ||
    grant.ownedBySelf !== true ||
    grant.serviceMismatch === true ||
    grant.appScopeNearMiss === true ||
    !isCredentialsAccountBindingService(grant.service)
  ) {
    return false;
  }
  const owner = credentialsSpaceOwner(grant.space);
  if (owner === null || !CREDENTIALS_ACCOUNT_BINDING_PATHS.has(grant.path)) {
    return false;
  }
  return (
    grant.actions.length === 1 &&
    CREDENTIALS_ACCOUNT_BINDING_ABILITIES.has(grant.actions[0]!.ability)
  );
}
