// Deterministic capability classification.
//
// Rules (order matters):
//   1. Canonical TinyCloud spaces (`account`, `applications`, `public`,
//      `default`, `secrets`) and their registered actions map to their known
//      product meaning. Missing requester metadata never erases those facts.
//   2. Resource ownership is signer-relative. Only an owner that differs from
//      the signer is another-user access; app identity comes from a manifest,
//      not from an EVM resource owner.
//   3. KV entries with a secret path (vault/secrets or secrets prefixes) get
//      the secret-read/mutation family.
//   4. Otherwise, KV/SQL/capabilities stay as their bootstrap family — this
//      is the default for whole-space grants without a recognizable path.
//   5. Named secret services split into read vs mutation.
//   6. Encryption services split into key material vs decrypt.
//   7. The remaining TinyCloud core services (space, hooks, duckdb, vfs)
//      classify by exact registered verb (see core-operations.ts).
//   8. Unknown services fall back to the "unknown" family and elevate
//      severity.
//
// The classifier NEVER lowers severity based on metadata. Metadata may enrich
// the display label (see metadata.ts) but cannot flip a "sensitive" grant to
// "standard".

import { courierCapabilityMatch, courierEntry, isCourierServiceName } from "./courier.js";
import {
  CREDENTIALS_ACCOUNT_BINDING_STATEMENT,
  credentialsStatementText,
  credentialsVerbsHaveMutation,
  isCredentialsAccountBindingEntry,
  isCredentialsAccountBindingService,
  isCredentialsSpaceEntry,
} from "./credentials-space.js";
import {
  COMPUTE_SERVICES,
  computeDisplayLabel,
  computeVerbsSeverity,
  extractComputeVerbs,
  parseComputeResource,
} from "./compute.js";
import {
  extractSigningVerbs,
  isSigningService,
  isSigningServiceName,
  parseSigningResource,
  signingDisplayLabel,
  signingOwnerMatchesSigner,
  signingResourceOfEntry,
  signingSeverityFromActions,
} from "./signing-keys.js";
import { isSitePublishingEntry, siteStatementText } from "./tinycloud-site.js";
import type { CapabilityFamily, PermissionSeverity } from "./model.js";
import { isSecretsSpace } from "./app-scope.js";
import { isMetadataOnlyAccess } from "./action-semantics.js";
import {
  DELEGATION_LIST_LABEL,
  DELEGATION_REVOKE_LABEL,
  FAMILY_LABEL,
  FILES_FOR_YOU_STATEMENT,
  SENDER_HISTORY_STATEMENT,
} from "./copy.js";
import { APPS_SEGMENT, parseKeyResource } from "./key-resource.js";
import { plainSentence } from "./plain-words.js";
import { KV_VERBS, MUTATION_VERBS, SECRETS_KNOWN_VERBS, SQL_DATABASE_VERBS } from "./known-verbs.js";
import {
  SPACE_SERVICES,
  SQL_ADMIN_OPERATIONS,
  coreOperations,
  isCoreOperationService,
  type CoreOperation,
} from "./core-operations.js";

interface RecapEntryLike {
  service: string;
  space: string;
  path: string;
  actions: string[];
  signerAddress?: string | null;
  signerChainId?: number;
  /** Ability-derived and resource-derived services disagree on the wire. */
  serviceMismatch?: boolean;
}

const BOOTSTRAP_KV_SERVICES = new Set(["tinycloud.kv", "kv"]);

const BOOTSTRAP_SQL_SERVICES = new Set(["tinycloud.sql", "sql"]);

const BOOTSTRAP_CAPABILITIES_SERVICES = new Set([
  "tinycloud.capabilities",
  "capabilities",
]);

const DELEGATION_SERVICES = new Set(["tinycloud.delegation", "delegation"]);

const SECRETS_SERVICES = new Set(["tinycloud.secrets", "secrets"]);

const ENCRYPTION_SERVICES = new Set(["tinycloud.encryption", "encryption"]);

const DECRYPT_VERBS = new Set(["decrypt"]);

// The single read-shaped verb the capabilities service is expected to
// carry. Sol MAJOR-1 re-fix: `get`, `peek`, and `list` are NOT
// registered structural capability actions — only `capabilities/read`
// is. Any capabilities grant that carries a verb outside this set falls
// into the fail-closed `unknown` family (see BOOTSTRAP_CAPABILITIES_SERVICES
// branch below), which elevates severity via `classifySeverityFromActions`.
const CAPABILITY_READ_VERBS = new Set(["read"]);
const ACCOUNT_REGISTRY_KV_VERBS = new Set(["get", "list", "put"]);
const ACCOUNT_SETUP_KV_VERBS = new Set(["get", "put"]);
// `select` is the registry's deprecated alias of `read`.
const SQL_DATA_VERBS = new Set(["read", "select", "write"]);
const SQL_ADMIN_VERBS = new Set(Object.keys(SQL_ADMIN_OPERATIONS));
const SQL_NAMED_DATABASE_VERBS = new Set([
  ...SQL_DATABASE_VERBS,
  ...SQL_ADMIN_VERBS,
]);
const DELEGATION_VERBS = new Set(["list", "status"]);
// Ending access the signer gave. Recognized alone, on the signer's own space.
const DELEGATION_REVOKE_VERBS = new Set(["revoke"]);
const ENCRYPTION_NETWORK_VERBS = new Set(["network.create", "network.revoke"]);
const ENCRYPTION_KEY_VERBS = new Set(["key.create", "key.block", "key.unblock", "key.delete"]);
// Creating, blocking and unblocking app keys reads nothing; every other
// ability on an app key (decrypt, delete, unknown) is sensitive.
const APP_KEY_MANAGEMENT_VERBS = new Set(["key.create", "key.block", "key.unblock"]);
const ENCRYPTION_VERBS = new Set([
  ...ENCRYPTION_NETWORK_VERBS,
  ...DECRYPT_VERBS,
  ...ENCRYPTION_KEY_VERBS,
]);

const SQL_KNOWN_VERBS = new Set([
  "read",
  "select",
  "write",
  "schema",
  "admin",
]);

function verbOf(action: string): string {
  if (action.includes("/")) return action.slice(action.indexOf("/") + 1);
  return action;
}

/**
 * Structural label for a scoped app-data grant. Sol continuation contract:
 * we NEVER attach an application name (Listen, Chat, Feed, Cycle …) to a
 * capability grant based on a path prefix. That would let a malicious
 * origin request `listen/*` on the user's space and inherit trusted UI
 * labelling from a real product name. The label must remain STRUCTURAL —
 * derived from the literal path — unless verified presentation metadata
 * bound to the request supplies an app identity (see metadata.ts).
 *
 * We still detect that a path exists and is scoped to a sub-namespace so
 * classifyRecapEntry can flag it as own-app-data or cross-app-data (the
 * ownership distinction is a real structural fact about the space URI vs
 * the signer). But the DISPLAY label is always the literal path.
 */
function isScopedDataPath(path: string): boolean {
  // Any non-empty path that is not the whole space counts as a
  // path-scoped app-data grant. We do NOT special-case any product name.
  return path !== "" && path !== "/";
}

function isAccountApplicationsPath(path: string): boolean {
  return path === "applications" || path.startsWith("applications/");
}

function isAccountSpacesPath(path: string): boolean {
  return path === "spaces" || path.startsWith("spaces/");
}

/**
 * Extract the space owner (EIP-55 address) from a tinycloud:pkh URI, if
 * present. Returns a lowercased hex address without any preceding chain
 * information. Returns null for non-pkh URIs.
 */
function ownerFromSpace(space: string): string | null {
  if (!space) return null;
  const match = space.match(
    /^tinycloud:pkh:eip155:\d+:(0x[a-fA-F0-9]{40})(?::|\/|$)/,
  );
  if (!match || !match[1]) return null;
  return match[1].toLowerCase();
}

function spaceNameFromSpace(space: string): string | null {
  if (/^[a-z][a-z0-9-]*$/i.test(space)) return space.toLowerCase();
  const match = space.match(
    /^tinycloud:pkh:eip155:\d+:0x[a-fA-F0-9]{40}:([^/:]+)$/,
  );
  return match?.[1]?.toLowerCase() ?? null;
}

function allVerbsIn(actions: string[], allowed: ReadonlySet<string>): boolean {
  return (
    actions.length > 0 && actions.every((action) => allowed.has(verbOf(action)))
  );
}

/** Every verb in `actions` and no others — the exact wire verb set. */
function verbsExactly(actions: string[], required: ReadonlySet<string>): boolean {
  return (
    actions.length > 0 &&
    actions.every((action) => required.has(verbOf(action))) &&
    new Set(actions.map(verbOf)).size === required.size
  );
}

// The KV path prefix Share's sender history lives under. A Share-style
// request covers exactly `get`, `list`, `put`, `del` below this prefix: a
// different verb set, the broader `vault/` prefix, or a v1 path is not the
// sharing-history grant.
const SENDER_HISTORY_PREFIX = "vault/sender-history/v2/records/";
const SENDER_HISTORY_VERBS = new Set(["get", "list", "put", "del"]);

// The files a Share-style request deposits for the recipient live in its
// `files-for-you` space at exactly `v1/` with `get`, `list`, `put`.
const FILES_FOR_YOU_PATH = "v1/";
const FILES_FOR_YOU_VERBS = new Set(["get", "list", "put"]);

function unknownActionLabel(service: string): {
  family: CapabilityFamily;
  displayLabel: string;
} {
  return {
    family: "unknown",
    displayLabel: `Unrecognized ${service} permission`,
  };
}

function isNamespaceListing(actions: string[]): boolean {
  return actions.some((action) => {
    const verb = verbOf(action);
    return verb === "list" || verb === "metadata";
  });
}

function isSecretValueRead(actions: string[]): boolean {
  return actions.some((action) => {
    const verb = verbOf(action);
    return verb === "get" || verb === "read" || verb === "select";
  });
}

export function classifyRecapEntry(entry: RecapEntryLike): {
  family: CapabilityFamily;
  displayLabel: string;
} {
  const { service, space, path } = entry;
  const signerAddress = entry.signerAddress?.toLowerCase() ?? null;
  const spaceOwner = ownerFromSpace(space);
  const spaceName = spaceNameFromSpace(space);
  const isOtherUser =
    spaceOwner !== null &&
    signerAddress !== null &&
    spaceOwner !== signerAddress;
  // The space belongs to the signer, proven by both addresses. An unknown
  // owner or signer is not proof, so it never counts as the signer's own.
  const isOwnSpace =
    spaceOwner !== null &&
    signerAddress !== null &&
    spaceOwner === signerAddress;

  const courier = courierEntry(entry);
  if (courier && isOwnSpace && space.startsWith(`tinycloud:pkh:eip155:${entry.signerChainId}:`)) {
    return { family: "courier", displayLabel: new Set(entry.actions).size === courier.verbs.length ? ("exactText" in courier ? courier.exactText ?? courier.text : courier.text) : FAMILY_LABEL.courier };
  }

  const courierCap = courierCapabilityMatch(entry);
  if (courierCap && isOwnSpace && space.startsWith(`tinycloud:pkh:eip155:${entry.signerChainId}:`)) {
    return { family: "courier", displayLabel: courierCap.displayLabel };
  }

  // The tinycloud.site publishing delegation on the signer's own publisher
  // prefix (see tinycloud-site.ts). Another account's prefix, another path or
  // another verb stays unknown.
  if (isSitePublishingEntry(entry)) {
    return { family: "site-publishing", displayLabel: siteStatementText(new Set(entry.actions.map(verbOf))) };
  }

  if (spaceName === "agents" && (BOOTSTRAP_KV_SERVICES.has(service) || service === "tinycloud.hooks") && !path.startsWith("vault/secrets/") && !path.startsWith("secrets/")) {
    return unknownActionLabel(service);
  }

  // KV and SQL authority inside a TinyCloud secrets space reaches secret
  // data regardless of requester ownership. Classify it as a secret family
  // before the generic cross-app branches so the default presentation is
  // sensitive. The origin-bound app-scope proof remains the sole place that
  // may later present an exact, manifest-declared KV secret as standard.
  if (
    isSecretsSpace(space) &&
    (BOOTSTRAP_KV_SERVICES.has(service) || BOOTSTRAP_SQL_SERVICES.has(service))
  ) {
    const knownActions = BOOTSTRAP_KV_SERVICES.has(service)
      ? allVerbsIn(entry.actions, KV_VERBS)
      : allVerbsIn(entry.actions, SQL_DATABASE_VERBS);
    const isMutation =
      !knownActions ||
      entry.actions.some((action) => {
        const verb = verbOf(action);
        return MUTATION_VERBS.has(verb) || verb === "schema";
      });
    const metadataOnly = isMetadataOnlyAccess(entry.actions);
    if (path === "" && !isMutation) {
      return {
        family: "secret-namespace-list",
        displayLabel: isSecretValueRead(entry.actions)
          ? "Secret data: all secrets"
          : "Secret names and metadata: all secrets",
      };
    }
    if (BOOTSTRAP_SQL_SERVICES.has(service)) {
      return {
        family: isMutation ? "secret-mutation" : "secret-read",
        displayLabel: `${isMutation ? "Secret catalog (manage)" : "Secret catalog (view)"}: ${describeName(path)}`,
      };
    }
    return {
      family: isMutation ? "secret-mutation" : "secret-read",
      displayLabel: `${
        isMutation
          ? "Secret values (update)"
          : metadataOnly
            ? "Secret names and metadata"
            : "Secret values (read)"
      }: ${describeName(path)}`,
    };
  }

  // KV entries with a secret path are classified as secret-read/mutation,
  // not generic bootstrap-kv. Real CLI secret requests use tinycloud.kv with
  // paths like "vault/secrets/DEPLOY_KEY" or "secrets/MY_SECRET".
  if (BOOTSTRAP_KV_SERVICES.has(service)) {
    if (!allVerbsIn(entry.actions, KV_VERBS)) {
      return unknownActionLabel(service);
    }
    if (
      path &&
      (path.startsWith("vault/secrets/") ||
        path.startsWith("secrets/") ||
        path === "vault/secrets" ||
        path === "secrets")
    ) {
      const isMutation = entry.actions.some((a) =>
        MUTATION_VERBS.has(verbOf(a)),
      );
      const secretName =
        path.replace(/^vault\/secrets\/?/, "").replace(/^secrets\/?/, "") ||
        "all secrets";
      const isWholeNamespace =
        path === "vault/secrets" || path === "secrets";
      return {
        family: isMutation
          ? "secret-mutation"
          : isWholeNamespace
            ? "secret-namespace-list"
            : "secret-read",
        displayLabel: isMutation
          ? `Named secret (mutate): ${secretName}`
          : isWholeNamespace
            ? isSecretValueRead(entry.actions)
              ? "Secret data: all secrets"
              : "Secret names and metadata: all secrets"
            : `Named secret (read): ${secretName}`,
      };
    }
    // Ability-derived and resource-derived services disagree. Outside the
    // structurally recognizable secret paths above, no friendly statement or
    // routine severity is safe for a malformed wire tuple.
    if (entry.serviceMismatch === true) {
      return unknownActionLabel(service);
    }
    let knownTarget: { family: CapabilityFamily; displayLabel: string };
    if (spaceName === "account") {
      if (isAccountApplicationsPath(path)) {
        if (!allVerbsIn(entry.actions, ACCOUNT_REGISTRY_KV_VERBS)) {
          return unknownActionLabel(service);
        }
        knownTarget = {
          family: "bootstrap-kv",
          displayLabel: "Connected app registry",
        };
      } else if (isAccountSpacesPath(path)) {
        if (!allVerbsIn(entry.actions, ACCOUNT_REGISTRY_KV_VERBS)) {
          return unknownActionLabel(service);
        }
        knownTarget = {
          family: "bootstrap-kv",
          displayLabel: "Storage space registry",
        };
      } else if (path === "system/bootstrap/complete") {
        if (!allVerbsIn(entry.actions, ACCOUNT_SETUP_KV_VERBS)) {
          return unknownActionLabel(service);
        }
        knownTarget = {
          family: "bootstrap-kv",
          displayLabel: "Account setup status",
        };
      } else {
        return { family: "unknown", displayLabel: "Unrecognized account data" };
      }
    } else if (spaceName === "applications") {
      // A Share-style request's sender-history grant: the exact v2 records
      // prefix with exactly `get`, `list`, `put`, `del`. Another user's space
      // still falls through to the cross-app label below; a different verb
      // set, the `vault/` prefix, or a v1 path keeps the generic app row.
      knownTarget =
        path.startsWith(SENDER_HISTORY_PREFIX) &&
        verbsExactly(entry.actions, SENDER_HISTORY_VERBS)
          ? { family: "own-app-data", displayLabel: SENDER_HISTORY_STATEMENT }
          : { family: "own-app-data", displayLabel: "Application data" };
    } else if (spaceName === "files-for-you") {
      // The recipient-mailbox KV space of a Share-style request. The exact
      // `v1/` + `get,list,put` shape earns its own label but stays in the
      // fail-closed `unknown` family so `put` keeps Sensitive severity and
      // every other verb set stays unrecognized. Another user's space keeps
      // the unrecognized shape — no friendly label on borrowed trust.
      if (
        isOtherUser ||
        path !== FILES_FOR_YOU_PATH ||
        !verbsExactly(entry.actions, FILES_FOR_YOU_VERBS)
      ) {
        return {
          family: "unknown",
          displayLabel: "Unrecognized key-value data",
        };
      }
      knownTarget = {
        family: "unknown",
        displayLabel: FILES_FOR_YOU_STATEMENT,
      };
    } else if (spaceName === "credentials") {
      // Canonical OpenCredentials KV space (`v1/held/<signerLower>/`, `v1/held/`,
      // `v1/records/`, `v1/index/`, `v1/`, or the whole space) on the signer's
      // own chain and address with recognized KV verbs. Any other owner, chain,
      // path, service, or verb stays fail-closed as `unknown`.
      if (!isCredentialsSpaceEntry(entry)) {
        return {
          family: "unknown",
          displayLabel: "Unrecognized credentials data",
        };
      }
      knownTarget = {
        family: "credentials",
        displayLabel: credentialsStatementText(new Set(entry.actions.map(verbOf))),
      };
    } else if (spaceName === "public") {
      knownTarget = { family: "public-data", displayLabel: "Public data" };
    } else if (spaceName === "default") {
      knownTarget = isScopedDataPath(path)
        ? { family: "own-app-data", displayLabel: "Application data" }
        : { family: "bootstrap-kv", displayLabel: "TinyCloud data" };
    } else {
      return {
        family: "unknown",
        displayLabel: "Unrecognized key-value data",
      };
    }

    return isOtherUser
      ? { family: "cross-app-data", displayLabel: "Another user's data" }
      : knownTarget;
  }
  if (BOOTSTRAP_SQL_SERVICES.has(service)) {
    if (entry.serviceMismatch === true) {
      return unknownActionLabel(service);
    }
    let knownTarget: { family: CapabilityFamily; displayLabel: string };
    if (spaceName === "account" && path === "account") {
      if (!allVerbsIn(entry.actions, SQL_DATABASE_VERBS)) {
        return unknownActionLabel(service);
      }
      knownTarget = { family: "bootstrap-sql", displayLabel: "Account index" };
    } else if (spaceName === "applications" || spaceName === "default") {
      const scoped = isScopedDataPath(path);
      // Admin or wildcard authority over one named application database.
      // Whole-space admin stays unknown: it reaches every database.
      if (
        scoped &&
        entry.actions.some((action) => SQL_ADMIN_VERBS.has(verbOf(action)))
      ) {
        if (!allVerbsIn(entry.actions, SQL_NAMED_DATABASE_VERBS)) {
          return unknownActionLabel(service);
        }
        const labels = [
          ...new Set(
            entry.actions
              .map((action) => SQL_ADMIN_OPERATIONS[verbOf(action)]?.label)
              .filter((value): value is string => value !== undefined),
          ),
        ];
        // Several operations read as one plain line that keeps every consequence and the owner.
        return {
          family: "database-admin",
          displayLabel:
            labels.length > 1
              ? plainSentence(entry.actions, entry.space, isOtherUser ? "another user's " : "your ")
              : isOtherUser
                ? `Another user's ${labels[0]}`
                : labels[0]!,
        };
      }
      const allowed = scoped ? SQL_DATABASE_VERBS : SQL_DATA_VERBS;
      if (!allVerbsIn(entry.actions, allowed)) {
        return unknownActionLabel(service);
      }
      knownTarget = spaceName === "applications" || scoped
        ? { family: "own-app-data", displayLabel: "Application data" }
        : { family: "bootstrap-sql", displayLabel: "TinyCloud data" };
    } else if (spaceName === "credentials") {
      // Canonical OpenCredentials KV space (`v1/held/<signerLower>/`, `v1/held/`,
      // `v1/records/`, `v1/index/`, `v1/`, or the whole space) on the signer's
      // own chain and address with recognized KV verbs. Any other owner, chain,
      // path, service, or verb stays fail-closed as `unknown`.
      if (!isCredentialsSpaceEntry(entry)) {
        return {
          family: "unknown",
          displayLabel: "Unrecognized credentials data",
        };
      }
      knownTarget = {
        family: "credentials",
        displayLabel: credentialsStatementText(new Set(entry.actions.map(verbOf))),
      };
    } else if (spaceName === "public") {
      return {
        family: "unknown",
        displayLabel: "Unrecognized public data permission",
      };
    } else {
      return { family: "unknown", displayLabel: "Unrecognized SQL data" };
    }

    return isOtherUser
      ? { family: "cross-app-data", displayLabel: "Another user's data" }
      : knownTarget;
  }
  if (BOOTSTRAP_CAPABILITIES_SERVICES.has(service)) {
    if (entry.serviceMismatch === true) {
      return unknownActionLabel(service);
    }
    // Fail-closed: a capabilities grant with an unknown verb is not a
    // known "read your permissions" shape. Downgrading it to
    // `bootstrap-capabilities` would silently classify it as standard
    // severity via `classifySeverityFromActions`. Route unknown verbs
    // through the `unknown` family so severity is elevated (attention
    // for reads, sensitive for mutations/decrypts).
    const allRead = allVerbsIn(entry.actions, CAPABILITY_READ_VERBS);
    if (!allRead) {
      return {
        family: "unknown",
        displayLabel: `Unknown capabilities action on ${space || "(no space)"}`,
      };
    }
    if (isOtherUser) {
      return {
        family: "cross-app-data",
        displayLabel: "Another user's permission settings",
      };
    }
    return {
      family: "bootstrap-capabilities",
      displayLabel: `Permission check${spaceName ? `: ${spaceName}` : ""}`,
    };
  }
  if (DELEGATION_SERVICES.has(service)) {
    if (entry.serviceMismatch === true) {
      return unknownActionLabel(service);
    }
    // Revoking names the space, not the app or link, so the row is only the
    // label. It is not a read: it keeps its own verb set and stays sensitive
    // (see classifySeverityFromActions). Anything else on another user's or
    // an unproven space, or mixed with another verb, stays unrecognized.
    if (allVerbsIn(entry.actions, DELEGATION_REVOKE_VERBS)) {
      return isOwnSpace
        ? { family: "bootstrap-delegation", displayLabel: DELEGATION_REVOKE_LABEL }
        : unknownActionLabel(service);
    }
    if (!allVerbsIn(entry.actions, DELEGATION_VERBS)) {
      return unknownActionLabel(service);
    }
    if (spaceName !== "account") {
      // Reading which apps and links can reach the signer's own data: only
      // `list` and `status` get here, and only on the signer's own
      // `applications` space. Every other space stays unrecognized.
      if (spaceName === "applications" && isOwnSpace) {
        return {
          family: "bootstrap-delegation",
          displayLabel: DELEGATION_LIST_LABEL,
        };
      }
      return {
        family: "unknown",
        displayLabel: "Unrecognized delegation target",
      };
    }
    if (isOtherUser) {
      return {
        family: "cross-app-data",
        displayLabel: "Another user's connected access",
      };
    }
    return {
      family: "bootstrap-delegation",
      displayLabel: DELEGATION_LIST_LABEL,
    };
  }
  if (SECRETS_SERVICES.has(service)) {
    if (entry.serviceMismatch === true) {
      return unknownActionLabel(service);
    }
    const isMutation = entry.actions.some((a) => MUTATION_VERBS.has(verbOf(a)));
    const metadataOnly = isMetadataOnlyAccess(entry.actions);
    // Fail-closed: an unknown verb on the secrets service could easily be
    // a mutation we do not yet recognize. Treat it as secret-mutation so
    // it stays Sensitive and inside the secret-reach count.
    const hasUnknownVerb = entry.actions.some(
      (a) => !SECRETS_KNOWN_VERBS.has(verbOf(a)),
    );
    if (isMutation || hasUnknownVerb) {
      return {
        family: "secret-mutation",
        displayLabel: `Named secret (mutate): ${describeName(path)}`,
      };
    }
    if (path === "" && isNamespaceListing(entry.actions)) {
      return {
        family: "secret-namespace-list",
        displayLabel: isSecretValueRead(entry.actions)
          ? "Secret data: all secrets"
          : "Secret names and metadata: all secrets",
      };
    }
    return {
      family: "secret-read",
      displayLabel: `${
        metadataOnly ? "Secret names and metadata" : "Named secret (read)"
      }: ${describeName(path)}`,
    };
  }
  if (ENCRYPTION_SERVICES.has(service)) {
    if (entry.serviceMismatch === true) {
      return unknownActionLabel(service);
    }
    // A key or prefix under `apps/` is its own family. Other key resources
    // keep the encryption classification below.
    const keyResource = parseKeyResource(path === "" ? space : `${space}/${path}`);
    if (keyResource && keyResource.keyPath.split("/")[0] === APPS_SEGMENT) {
      return { family: "app-keys", displayLabel: FAMILY_LABEL["app-keys"] };
    }
    if (!allVerbsIn(entry.actions, ENCRYPTION_VERBS)) {
      return {
        family: "encryption-key",
        displayLabel: "Unrecognized encryption permission",
      };
    }
    const hasDecrypt = entry.actions.some((a) => DECRYPT_VERBS.has(verbOf(a)));
    return {
      family: hasDecrypt ? "encryption-decrypt" : "encryption-key",
      displayLabel: hasDecrypt
        ? "Decrypt encrypted content"
        : "Encryption key material",
    };
  }

  if (COMPUTE_SERVICES.has(service.toLowerCase())) {
    if (entry.serviceMismatch === true) {
      return unknownActionLabel(service);
    }
    const parsed = parseComputeResource(space, path);
    const verbs = extractComputeVerbs(entry.actions);
    if (parsed === null || verbs === null) {
      if (isSecretsSpace(space)) {
        return {
          family: "unknown",
          displayLabel: `Unrecognized ${service} access to secrets`,
        };
      }
      return unknownActionLabel(service);
    }
    return {
      family: "compute",
      displayLabel: computeDisplayLabel(verbs, parsed, isOtherUser),
    };
  }

  if (isSigningService(service)) {
    if (entry.serviceMismatch === true) {
      return unknownActionLabel(service);
    }
    const resource = signingResourceOfEntry(entry);
    const parsed = resource === null ? null : parseSigningResource(resource);
    const isOwnSigner =
      parsed !== null &&
      (entry.signerAddress
        ? signingOwnerMatchesSigner(parsed, entry.signerAddress, entry.signerChainId) === true
        : !isOtherUser);
    return {
      family: "signing-key",
      displayLabel: signingDisplayLabel(entry.actions, parsed, isOwnSigner),
    };
  }

  if (isCredentialsAccountBindingService(service)) {
    if (!isCredentialsAccountBindingEntry(entry)) {
      return unknownActionLabel(service);
    }
    return {
      family: "credentials",
      displayLabel: CREDENTIALS_ACCOUNT_BINDING_STATEMENT,
    };
  }

  if (isCoreOperationService(service)) {
    return classifyCoreOperation(entry, {
      isOtherUser,
      spaceName,
    });
  }

  // Unknown, own vs cross-app data.
  const spaceLabel =
    space && space.startsWith("tinycloud:")
      ? space.slice(space.lastIndexOf(":") + 1)
      : space;
  return {
    family: "unknown",
    displayLabel: `Unknown service ${service} on ${spaceLabel || "(no space)"}`,
  };
}

// Most severe first, so a mixed grant takes its strongest family.
const CORE_FAMILY_PRIORITY: readonly CapabilityFamily[] = [
  "space-create",
  "database-admin",
  "hooks",
  "file-data",
  "duckdb-data",
  "space-read",
];

function dominantCoreFamily(operations: CoreOperation[]): CapabilityFamily {
  const families = new Set(operations.map((operation) => operation.family));
  return CORE_FAMILY_PRIORITY.find((family) => families.has(family)) ?? "unknown";
}

function classifyCoreOperation(
  entry: RecapEntryLike,
  context: { isOtherUser: boolean; spaceName: string | null },
): { family: CapabilityFamily; displayLabel: string } {
  const { service, space } = entry;
  if (entry.serviceMismatch === true) {
    return unknownActionLabel(service);
  }
  const operations = coreOperations(service, entry.actions);
  if (!operations) {
    return unknownActionLabel(service);
  }
  const family = dominantCoreFamily(operations);
  const labels = [...new Set(operations.map((operation) => operation.label))];
  // Several operations read as one plain line that keeps every consequence and the owner.
  const composed =
    labels.length > 1
      ? plainSentence(entry.actions, space, context.isOtherUser ? "another user's " : "your ")
      : null;
  const label = composed ?? labels[0]!;

  // Space operations address the space itself, not data inside it, so they
  // apply to any space name.
  if (SPACE_SERVICES.has(service)) {
    if (family === "space-create") {
      return {
        family,
        displayLabel: context.isOtherUser && composed === null ? `${label} for another user` : label,
      };
    }
    return context.isOtherUser
      ? { family: "cross-app-data", displayLabel: "Another user's space details" }
      : { family, displayLabel: label };
  }

  // Data services. A secrets space or a space without a known product
  // meaning stays fail-closed, like KV and SQL.
  if (isSecretsSpace(space)) {
    return {
      family: "unknown",
      displayLabel: `Unrecognized ${service} access to secrets`,
    };
  }
  if (context.spaceName !== "applications" && context.spaceName !== "default") {
    return { family: "unknown", displayLabel: `Unrecognized ${service} data` };
  }
  if (context.isOtherUser) {
    // Never lower an administrative grant to the attention-level
    // cross-user family.
    return family === "database-admin"
      ? { family, displayLabel: composed ?? `Another user's ${label}` }
      : { family: "cross-app-data", displayLabel: "Another user's data" };
  }
  return { family, displayLabel: label };
}

function describeName(path: string): string {
  if (!path) return "all secrets";
  return path;
}

/**
 * Structural severity — cannot be overridden by presentation metadata.
 * Severity ranking: "standard" < "attention" < "sensitive".
 */
export function classifySeverityFromActions(
  family: CapabilityFamily,
  actions: string[],
  scope?: { service: string; space: string; path: string; ownedBySelf?: boolean | null },
): PermissionSeverity {
  const verbs = actions.map(verbOf);
  const hasMutation = verbs.some((v) => MUTATION_VERBS.has(v));
  const hasDecrypt = verbs.some((v) => DECRYPT_VERBS.has(v));

  switch (family) {
    case "courier":
      return scope
        ? courierEntry({ ...scope, actions })?.severity ??
          courierCapabilityMatch({ ...scope, actions })?.severity ??
          "sensitive"
        : "sensitive";
    case "bootstrap-kv":
    case "bootstrap-sql":
      return "standard";
    case "bootstrap-capabilities":
      return "standard";
    case "bootstrap-delegation":
      // The reads are routine. Revoke cuts off access the signer gave, and
      // its authority is the whole space, not one named grant.
      return allVerbsIn(actions, DELEGATION_VERBS) ? "standard" : "sensitive";
    case "own-app-data":
      // An empty path on the applications space is every app's data, not one
      // app's folder, so a change or delete across it is flagged.
      return hasMutation &&
        scope?.path === "" &&
        spaceNameFromSpace(scope.space) === "applications"
        ? "attention"
        : "standard";
    case "cross-app-data":
      return "attention";
    case "public-data":
      return hasMutation ? "attention" : "standard";
    case "secret-read":
    case "secret-namespace-list":
      return "sensitive";
    case "secret-mutation":
      return "sensitive";
    case "encryption-key":
      return allVerbsIn(actions, ENCRYPTION_NETWORK_VERBS)
        ? "attention"
        : "sensitive";
    case "encryption-decrypt":
      return hasDecrypt ? "sensitive" : "attention";
    case "app-keys":
      return allVerbsIn(actions, APP_KEY_MANAGEMENT_VERBS) ? "attention" : "sensitive";
    case "space-create":
    case "database-admin":
      return "sensitive";
    case "hooks":
    case "file-data":
      return "attention";
    case "space-read":
    case "duckdb-data":
      return "standard";
    case "site-publishing":
      // Claiming names for, publishing and deleting the signer's own sites
      // on tinycloud.site: the tier of publishing public data. Those verbs
      // reach no secrets, keys or private data.
      // Opening the signer's own private sites reads their pages: the same tier.
      return "attention";
    case "credentials":
      // Reading saved credentials or linking via account-binding/v1 stays at
      // attention; writing or deleting (`put`, `del`) stays Sensitive.
      return credentialsVerbsHaveMutation(new Set(verbs)) ? "sensitive" : "attention";
    case "compute": {
      const computeVerbs = extractComputeVerbs(actions);
      if (computeVerbs === null) {
        return "sensitive";
      }
      return computeVerbsSeverity(computeVerbs, scope?.ownedBySelf === false);
    }
    case "signing-key": {
      if (!scope || scope.ownedBySelf !== true) return "sensitive";
      const resource = signingResourceOfEntry(scope);
      const parsed = resource === null ? null : parseSigningResource(resource);
      return signingSeverityFromActions(actions, parsed, true);
    }
    case "unknown":
      if (
        scope &&
        (/(?:^|:)agents(?:[/:]|$)/.test(scope.space) ||
          COMPUTE_SERVICES.has(scope.service.trim().toLowerCase()) ||
          isCourierServiceName(scope.service) ||
          isSigningServiceName(scope.service))
      ) {
        return "sensitive";
      }
    default:
      // Fail-closed: an unknown service could be doing anything. Always
      // elevate at least to "attention"; if it also carries a mutation verb
      // the severity is "sensitive".
      return hasMutation || hasDecrypt ? "sensitive" : "attention";
  }
}

/**
 * Utility for callers that want to raise (never lower) severity.
 */
export function maxSeverity(
  a: PermissionSeverity,
  b: PermissionSeverity,
): PermissionSeverity {
  const rank: Record<PermissionSeverity, number> = {
    standard: 0,
    attention: 1,
    sensitive: 2,
  };
  return rank[a] >= rank[b] ? a : b;
}
