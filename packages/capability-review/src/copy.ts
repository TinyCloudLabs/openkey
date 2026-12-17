// Copy projection.
//
// A shared string catalog so the CLI browser, popup, and iframe render the
// exact same words for the exact same review model. UI components MUST route
// their text through this file — never emit ad-hoc labels.

import type {
  CapabilityFamily,
  CapabilityGrant,
  PermissionSeverity,
  RequestProtocol,
} from "./model.js";
import { abbreviateDid } from "./host-siwe.js";
import type { ParsedLocationRecordV2 } from "./registry-record.js";

export const SEVERITY_HEADING: Record<PermissionSeverity, string> = {
  standard: "Standard permissions",
  attention: "Permissions that need attention",
  sensitive: "Sensitive permissions",
};

export const SEVERITY_HINT: Record<PermissionSeverity, string> = {
  standard: "Routine bootstrap access.",
  attention: "Grants access to app or user data.",
  sensitive: "Grants access to secrets or decrypted content.",
};

export const FAMILY_LABEL: Record<CapabilityFamily, string> = {
  courier: "Courier",
  "bootstrap-kv": "Key-value storage",
  "bootstrap-sql": "SQL database",
  "bootstrap-capabilities": "Capability metadata",
  "bootstrap-delegation": "Connected access and sharing",
  "own-app-data": "Application data",
  "cross-app-data": "Another user's data",
  "public-data": "Public data",
  "secret-read": "Named secret (read)",
  "secret-namespace-list": "Secret namespace access",
  "secret-mutation": "Named secret (mutate)",
  "encryption-key": "Encryption key material",
  "encryption-decrypt": "Decrypt encrypted content",
  "app-keys": "App keys",
  "space-create": "Create a space",
  "space-read": "Space details",
  hooks: "Change notifications",
  "duckdb-data": "DuckDB database",
  "database-admin": "Database administration",
  "file-data": "Files",
  "site-publishing": "Your sites on tinycloud.site",
  credentials: "Your credentials",
  compute: "Compute functions",
  "signing-key": "Credential signing keys",
  unknown: "Unknown capability",
};

/**
 * Title of a read-only `tinycloud.delegation` grant (`list`, `status`) on the
 * signer's own `account` or `applications` space. The node answers with every
 * delegation of the account: who holds it, the names of what it reaches, the
 * actions and the expiry.
 */
export const DELEGATION_LIST_LABEL = "Who can access your data";

/** The consent sentence for the same grant. */
export const DELEGATION_LIST_STATEMENT = "See who has access to your data";

/**
 * Title and consent sentence of a `tinycloud.delegation/revoke` grant on the
 * signer's own space. It lets the requester end access the signer gave; the
 * resource names the space, not the app or link, so the row cannot name one.
 */
export const DELEGATION_REVOKE_LABEL = "Remove access you gave";

/**
 * Consent sentence (and grant title) of the KV grant a Share-style request
 * makes on the sender's own sharing-history records: `tinycloud.kv` on the
 * `applications` space under `vault/sender-history/v2/records/` with exactly
 * `get`, `list`, `put`, `del`. Any other verb set, a broader `vault/` prefix,
 * or a v1 path is not this grant.
 */
export const SENDER_HISTORY_STATEMENT =
  "Read, change and delete your sharing history";

/**
 * Consent sentence (and grant title) of the KV grant a Share-style request
 * makes on the recipient's `files-for-you` space at `v1/` with exactly `get`,
 * `list`, `put`. `put` replaces files, so the line says change, not add. The
 * grant stays Sensitive: it writes data the signer did not share into their
 * mailbox space.
 */
export const FILES_FOR_YOU_STATEMENT =
  "Read and change files shared with you";

/**
 * Consent sentence (and grant title) of the KV grant a share-by-email tool
 * makes on the signer's own `default` space: the `shares/` folder with exactly
 * `get`, `metadata`, `put`, `del`. Change and delete reach every share in the
 * folder, including shares made in other apps, so the line says so.
 */
export const SHARES_FOLDER_STATEMENT =
  "Create, change and delete any of your shares";

/**
 * Consent sentences of the three grants a feed connect step makes on the
 * signer's own `applications` space (see feed-grant.ts), one per grant:
 * SQL read, write and schema on the registry database, SQL read, write and
 * schema on the per-agent card databases, and notifications on those
 * databases. `schema` is the ability to create and edit tables, so the first
 * two say "set up".
 */
export const FEED_REGISTRY_STATEMENT = "Set up and use the agent list in your Feed";
export const FEED_CARDS_STATEMENT = "Set up and use all cards and answers in your Feed";
export const FEED_NOTIFY_STATEMENT = "Get notified of changes in your TinyCloud One Feed";

/**
 * Consent sentence of the `tinycloud.capabilities/read` grant: the requester
 * can inspect which permissions the signer has already granted. Title stays
 * "Permission check: <space>".
 */
export const CAPABILITIES_READ_STATEMENT =
  "See which permissions are already granted";

/**
 * Consent sentence of a KV grant that only deletes inside one app folder
 * (an `<appId>/` path on the `applications` space). The folder is wire text,
 * never a caller-supplied app name; the row is one per folder.
 */
export function appFolderDeleteStatement(folder: string): string {
  return `Delete data associated with \`${folder}\``;
}

/** Named-key verbs that carry consent copy. */
export type NamedKeyVerb = "create" | "decrypt" | "block" | "unblock" | "delete";

export const DELETE_REFUSED_TEMPLATE = "Refused: only you can delete the key {path}";

/**
 * Named-key consent sentences, one per verb and resource shape. `{network}`
 * is the network name and `{path}` the key path (a prefix keeps its trailing
 * `/`), both filled verbatim by renderNamedKeySentence, so `{network}/{path}`
 * reads as the key's full name. `null` means no approved wording: the row
 * renders the literal fallback instead.
 */
export const NAMED_KEY_STATEMENTS: Record<
  NamedKeyVerb,
  { key: string | null; prefix: string | null }
> = {
  create: {
    key: "Create your encryption key {network}/{path}",
    prefix: "Create your encryption keys in {network}/{path}",
  },
  decrypt: {
    key: "Decrypt data with your key {network}/{path}",
    prefix: "Decrypt with any of your keys in {network}/{path}",
  },
  block: {
    key: "Block your key {network}/{path} from decrypting",
    prefix: "Block keys in {network}/{path} from decrypting",
  },
  unblock: {
    key: "Let your key {network}/{path} decrypt again",
    prefix: "Let all keys in {network}/{path} decrypt again",
  },
  delete: {
    key: DELETE_REFUSED_TEMPLATE,
    prefix: DELETE_REFUSED_TEMPLATE,
  },
};

export const OWN_KEY_PREFIX_STATEMENTS = {
  create: "Create your own encryption keys in `{path}`",
  decrypt: "Decrypt data locked with your keys in `{path}`",
  shareDecrypt: "Open all your shared files, including ones you share later.",
} as const;

/**
 * The owner's default-network `share/` prefix holds the keys for files the
 * owner shares, so its create row says that instead of naming the path.
 */
export const SHARE_KEY_PREFIX_CREATE_STATEMENT = "Create keys for files you share";

/**
 * Escape controls, markup and non-ASCII characters as `\uXXXX`, so
 * resource text cannot alter the displayed consent sentence. Cap raw text
 * at `maxChars` output characters, ending with `…`.
 */
export function renderLiteral(text: string, maxChars?: number): string {
  let out = "";
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    const piece =
      code === 0x5c
        ? "\\u005C"
        : code === 0x3c || code === 0x3e || code === 0x26 ||
          code === 0x22 || code === 0x27 || code < 0x20 || code > 0x7e
          ? `\\u${code.toString(16).padStart(4, "0")}`
          : text.charAt(i);
    if (maxChars !== undefined && out.length + piece.length > maxChars) {
      return `${out}…`;
    }
    out += piece;
  }
  return out;
}

/**
 * One line of an exact-message view: the control characters (C0, DEL, C1), every
 * non-ASCII character and the backslash read `\uXXXX`; every other printable
 * ASCII character, including `' " < > &`, reads as itself. A backslash in the
 * output therefore always starts an escape.
 */
function escapeExactLine(line: string): string {
  let out = "";
  for (let i = 0; i < line.length; i += 1) {
    const code = line.charCodeAt(i);
    out += code === 0x5c ? "\\u005C" : code < 0x20 || code > 0x7e ? `\\u${code.toString(16).padStart(4, "0")}` : line.charAt(i);
  }
  return out;
}

/**
 * The exact-message view of a SIWE message. A line feed (U+000A) between two
 * lines is a real line break; control characters, non-ASCII characters and the
 * backslash are escaped as `\uXXXX`, and printable ASCII reads as itself. Runs
 * of two or more spaces and spaces at the end of a line
 * read `\u0020` and a final line feed reads `\u000a`, so an empty line, a line
 * of spaces, a long run of spaces, trailing spaces and a trailing line feed
 * each look different from their absence. Each line break
 * shown is one line feed in the message, a carriage return reads `\u000d`, and
 * un-escaping the output gives the input back. Not truncated.
 */
export function renderSiweLiteral(text: string): string {
  const endsWithLineFeed = text.endsWith("\n");
  const lines = (endsWithLineFeed ? text.slice(0, -1) : text)
    .split("\n")
    .map((line) => escapeExactLine(line).replace(/ {2,}| +$/g, (spaces) => "\\u0020".repeat(spaces.length)));
  return lines.join("\n") + (endsWithLineFeed ? "\\u000a" : "");
}

/** Output-character cap for raw, unparsed resource text before `…`. */
export const LITERAL_TRUNCATE_CHARS = 120;

/**
 * Fill a named-key template in one pass, so a `{network}` inside a path is
 * never substituted again and `$` is never a replacement pattern. Every value
 * goes through renderLiteral. `truncateAt` is passed only for raw text that
 * did not parse; valid keys are never truncated.
 */
export function renderNamedKeySentence(
  template: string,
  keyPath: string,
  network: string,
  truncateAt?: number,
): string {
  const values = {
    path: renderLiteral(keyPath, truncateAt),
    network: renderLiteral(network),
  };
  return template.replace(
    /\{(path|network)\}/g,
    (_match, name: string) => (name === "path" ? values.path : values.network),
  );
}

/** The abilities an app key grant can name, in the order their rows are shown. */
export const APP_KEY_ABILITIES = [
  "key.create",
  "decrypt",
  "key.block",
  "key.unblock",
  "key.delete",
] as const;

export type AppKeyAbility = (typeof APP_KEY_ABILITIES)[number];

/**
 * Consent copy for one ability on an app key (an exact key) or an app key
 * prefix. The rows say "this app", never the app's name, and never show the
 * path: `path` is the key path, or the prefix with its trailing `/`, and an
 * exact key is named by its last segment. The text between backticks is shown
 * in monospace.
 */
export function appKeyStatementText(
  ability: AppKeyAbility,
  target: { path: string; isPrefix: boolean },
): string {
  const keyName = `\`${target.path.slice(target.path.lastIndexOf("/") + 1)}\``;
  switch (ability) {
    case "key.create":
      return target.isPrefix
        ? "Create new encryption keys tied to this app"
        : `Create the encryption key ${keyName} for this app`;
    case "decrypt":
      return target.isPrefix
        ? "Decrypt data locked with this app's keys"
        : `Decrypt data locked with this app's key ${keyName}`;
    case "key.block":
      return target.isPrefix
        ? "Block this app's keys so they can't decrypt"
        : `Block this app's key ${keyName} so it can't decrypt`;
    case "key.unblock":
      return target.isPrefix
        ? "Unblock this app's keys so they can decrypt"
        : `Unblock this app's key ${keyName} so it can decrypt`;
    case "key.delete":
      return target.isPrefix
        ? "Delete this app's keys: apps can't do this"
        : `Delete this app's key ${keyName}: apps can't do this`;
  }
}

/** Shown while a request with app keys is being edited: the app keys are one unit. */
export const APP_KEY_GROUP_NOTE = "App keys are approved together: keep all or none.";

function renewalOnlyBlocked(reason: string, app: string): string {
  return `${reason}, so ${app} doesn't get these.`;
}

export const RENEWAL_ONLY_COPY = {
  heading: "Only with renewal",
  dependsOnRenewal: (app: string) => `${app} gets these only if renewal is on.`,
  unavailable: (app: string) => renewalOnlyBlocked("Renewal isn't available for this sign-in", app),
  turnedOff: (app: string) => renewalOnlyBlocked("Renewal is off", app),
  appFallback: "This app",
  previewRequired: (app: string) => [
    "OpenKey can't show what this sign-in allows,",
    "so it can't be approved.",
    `${app} needs an update before it can ask for this.`,
  ].join(" "),
};

/** The line above the rows of a request with app keys. */
export function appRequestingLine(name: string | null): string {
  return `${name ?? "This app"} is requesting:`;
}

export const APP_KEY_ACCESS_WITHOUT_EXPIRY = "This access lasts until it expires.";

/** The Expires row of a sign-in message with no `Expiration Time` (TC-3826, wording row O2). */
export const SIWE_WITHOUT_EXPIRY = "Doesn't expire. It doesn't end by itself.";

/**
 * Standing-access line for app-key decrypt. `expiry` is the signed SIWE
 * `Expiration Time`. `formatExpiry` turns it into the text shown; without one
 * the signed value is shown as written.
 */
export function appKeyAccessStatement(
  expiry: string | null,
  formatExpiry: (expiry: string) => string = (value) => value,
): string {
  if (expiry === null || Number.isNaN(Date.parse(expiry))) return APP_KEY_ACCESS_WITHOUT_EXPIRY;
  return `This access lasts until ${formatExpiry(expiry)}.`;
}

export const PROTOCOL_HEADLINE: Record<RequestProtocol, string> = {
  "legacy-message": "Sign message",
  "siwe-plain": "Sign in with Ethereum",
  "tinycloud-siwe-recap": "Authorize capabilities",
  "malformed-recap": "Refusing to sign: malformed capability payload",
};

/**
 * The heading of the review. A tinycloud sign-in names the app it is for; with no app name to say, it keeps the
 * protocol's own heading.
 */
export function protocolHeadline(protocol: RequestProtocol, appName: string | null): string {
  return protocol === "tinycloud-siwe-recap" && appName ? `Sign in to ${appName}` : PROTOCOL_HEADLINE[protocol];
}

export const PROTOCOL_HINT: Record<RequestProtocol, string> = {
  "legacy-message": "You will sign these exact bytes.",
  "siwe-plain": "You will sign this exact sign-in message.",
  "tinycloud-siwe-recap": "Review the access this app is asking for.",
  "malformed-recap": "This request can't be read, so it won't be signed.",
};

/**
 * Build the ordered rendering plan a UI needs: severity buckets, each with
 * a heading and the grants in stable order.
 */
export function buildRenderPlan(grants: CapabilityGrant[]): Array<{
  severity: PermissionSeverity;
  heading: string;
  hint: string;
  grants: CapabilityGrant[];
}> {
  const buckets: Record<PermissionSeverity, CapabilityGrant[]> = {
    sensitive: [],
    attention: [],
    standard: [],
  };
  for (const grant of grants) {
    buckets[grant.severity].push(grant);
  }
  // Stable order inside each bucket: family, then id.
  const ordered: PermissionSeverity[] = ["sensitive", "attention", "standard"];
  return ordered
    .filter((sev) => buckets[sev].length > 0)
    .map((sev) => ({
      severity: sev,
      heading: SEVERITY_HEADING[sev],
      hint: SEVERITY_HINT[sev],
      grants: [...buckets[sev]].sort((a, b) => {
        if (a.family !== b.family) return a.family.localeCompare(b.family);
        return a.id.localeCompare(b.id);
      }),
    }));
}

/**
 * Compact human label for a single grant. Prefers verified metadata label,
 * falls back to structural display label.
 */
export function grantHeading(grant: CapabilityGrant): string {
  return grant.metadataLabel ?? grant.displayLabel;
}

// ---------------------------------------------------------------------------
// Location Registry records (TC-4593, TC-3625): the words for a v2 location record the owner is asked to sign.

export const REGISTRY_RECORD_COPY = {
  publish: {
    headline: "Publish storage location",
    hint: "Apps use this public record to find which TinyCloud server holds your spaces.",
  },
  update: {
    headline: "Update storage location",
    hint: "This updates the public record that tells apps which TinyCloud server holds your spaces.",
  },
  clear: {
    headline: "Clear storage location",
    hint: "This clears your public storage location record so apps can no longer look up your servers here.",
  },
  labels: {
    storageServer: "Storage server",
    storageServers: "Storage servers",
    spaces: "Spaces",
    encryptionServer: "Encryption server",
    recordVersion: "Record version",
    publicRecord: "Public record",
  },
  publicRecordNote: "Only names your account address, space names, and server URLs — never your stored data.",
  initialRecord: "Initial record",
  noServers: "None",
  noSpaces: "None (cleared)",
  noEncryptionServer: "None",
  readWrite: "read & write",
  readOnly: "read only",
  copyServerId: "Copy server ID",
  clearedSummary: "Removes all listed servers and spaces.",
  sectionLabel: "Storage location record",
  warningHeading: "Check before you sign",
  warnings: {
    subjectMismatch: "This record is for a different account.",
    nonHttps: "A server uses an unencrypted http:// address.",
    encryptionNodeUnlisted: "Encryption server isn't one of the listed servers.",
    spaceOwnerMismatch: "Some spaces belong to a different account.",
    spaceServerUnlisted: "Some spaces point to a server not listed here.",
  },
} as const;

/** The headline and hint for the record: publish (sequence 0), update, or clear. */
export function registryRecordHeadline(record: ParsedLocationRecordV2): { headline: string; hint: string } {
  if (record.isClearRecord) return REGISTRY_RECORD_COPY.clear;
  return record.sequence === 0 ? REGISTRY_RECORD_COPY.publish : REGISTRY_RECORD_COPY.update;
}

/** `Initial record` for sequence 0, otherwise `Update #<sequence>`. */
export function registryRecordStepLabel(sequence: number): string {
  return sequence === 0 ? REGISTRY_RECORD_COPY.initialRecord : `Update #${sequence}`;
}

/** `Storage server` or `Storage servers`. */
export function registryRecordServerLabel(count: number): string {
  return count === 1 ? REGISTRY_RECORD_COPY.labels.storageServer : REGISTRY_RECORD_COPY.labels.storageServers;
}

/** `read & write` or `read only`. */
export function registryRecordModeLabel(mode: "read-write" | "read-only"): string {
  return mode === "read-write" ? REGISTRY_RECORD_COPY.readWrite : REGISTRY_RECORD_COPY.readOnly;
}

/** A space name for people: `applications` → `Applications`. */
export function humanizeSpaceName(name: string): string {
  return name.length === 0 ? name : name.charAt(0).toUpperCase() + name.slice(1);
}

export type RegistryRecordSpacesSummary =
  | { kind: "cleared"; text: string }
  /** Every space on the same one server with the same mode: one line. */
  | { kind: "uniform"; names: string[]; mode: "read-write" | "read-only"; text: string }
  /** Spaces on different servers or with different modes: one row per space. */
  | { kind: "per-space"; rows: { label: string; servers: string[] }[] };

/**
 * A space's label. A space id that is not `tinycloud:pkh:eip155:<chain>:<address>:<name>` is shown raw and marked as
 * unrecognized, so an id such as `Default` cannot pass for the signer's own default space.
 */
function spaceLabel(space: ParsedLocationRecordV2["spaces"][number]): string {
  return space.name === null ? `Unrecognized space (${space.space})` : humanizeSpaceName(space.name);
}

/** The record's spaces in plain words. */
export function registryRecordSpacesSummary(record: ParsedLocationRecordV2): RegistryRecordSpacesSummary {
  if (record.spaces.length === 0) return { kind: "cleared", text: REGISTRY_RECORD_COPY.noSpaces };
  const first = record.spaces[0]!.nodes[0]!;
  const uniform = record.nodes.length <= 1 && record.spaces.every((space) => space.name !== null) && record.spaces.every(
    (space) => space.nodes.length === 1 && space.nodes[0]!.did === first.did && space.nodes[0]!.mode === first.mode,
  );
  if (uniform) {
    const names = record.spaces.map(spaceLabel).sort((a, b) => a.localeCompare(b));
    return { kind: "uniform", names, mode: first.mode, text: `${names.join(", ")} (${registryRecordModeLabel(first.mode)})` };
  }
  return {
    kind: "per-space",
    rows: record.spaces.map((space) => ({
      label: spaceLabel(space),
      servers: space.nodes.map((node) => `${node.url ?? abbreviateDid(node.did)} (${registryRecordModeLabel(node.mode)})`),
    })),
  };
}

/** The encryption server for display: its URL, `None`, or its shortened DID when the record lists no URL for it. */
export function registryRecordEncryptionServer(record: ParsedLocationRecordV2): string {
  if (record.encryptionNode === null) return REGISTRY_RECORD_COPY.noEncryptionServer;
  return record.encryptionNodeUrl ?? abbreviateDid(record.encryptionNode);
}

/** What the owner should check before signing; empty when nothing looks wrong. */
export function registryRecordWarnings(record: ParsedLocationRecordV2, signerAddress: string | null | undefined): string[] {
  const warnings: string[] = [];
  const signer = typeof signerAddress === "string" ? signerAddress.toLowerCase() : null;
  if (signer !== null && (record.subjectAddress === null || record.subjectAddress.toLowerCase() !== signer)) {
    warnings.push(REGISTRY_RECORD_COPY.warnings.subjectMismatch);
  }
  if (record.nodes.some((node) => node.nonHttps)) warnings.push(REGISTRY_RECORD_COPY.warnings.nonHttps);
  if (!record.encryptionNodeInNodes) warnings.push(REGISTRY_RECORD_COPY.warnings.encryptionNodeUnlisted);
  const owner = record.subjectAddress?.toLowerCase() ?? null;
  // Fails closed: a space id without an owner address, or a record without an account subject, counts as a mismatch.
  if (record.spaces.some((space) => space.ownerAddress === null || owner === null || space.ownerAddress.toLowerCase() !== owner)) {
    warnings.push(REGISTRY_RECORD_COPY.warnings.spaceOwnerMismatch);
  }
  if (record.spaces.some((space) => space.nodes.some((node) => node.url === null))) {
    warnings.push(REGISTRY_RECORD_COPY.warnings.spaceServerUnlisted);
  }
  return warnings;
}
