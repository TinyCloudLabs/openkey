// Biometric capabilities: deterministic classification shared by the approval screen and the API guards.
// Details: TC-4606.
//
// A ReCap entry is biometric when any part of it touches:
//   - the `biometrics` space (`tinycloud:pkh:...:biometrics`, or the bare space name),
//   - an encryption key, prefix or network under `biometrics` (`urn:tinycloud:encryption:<owner>:<network>/biometrics/...`,
//     its space-path form `<space>/encryption/biometrics/...`, or a network named `biometrics`),
//   - an ability in the `biometrics.*` or `tinycloud.biometrics.*` namespace (`biometrics.voiceprint/match`).
//
// Every comparison is case-insensitive and runs on a normalized form of the text: percent-encoding is decoded
// (repeatedly, so double encoding is not a way around it), backslashes read as `/`, Unicode is NFKC-folded, and
// dot segments are resolved. Anything that still looks ambiguous after that is read as biometric: classifying a
// grant as biometric only ever costs the owner an explicit consent step, never the other way round.
//
// Biometric grants are their own `biometric` classification: they are never folded into standard grants, and never
// into the consolidated `sensitive` rows of the summary. The only grant an app may hold over biometric data is a
// match-only ability (`biometrics.<modality>/match`): the app learns whether a sample matches, never the template.

import type { CapabilityGrant } from "./model.js";

/** The classification every biometric grant and statement carries, separate from `PermissionSeverity`. */
export type BiometricClassification = "biometric";
export const BIOMETRIC_CLASSIFICATION: BiometricClassification = "biometric";

/** The space and key-path segment biometric data lives under. */
export const BIOMETRICS_SEGMENT = "biometrics";

/** The only verb an app may hold over biometric data. */
export const BIOMETRIC_MATCH_VERB = "match";

/**
 * Verbs that read, write or decrypt the stored template itself. Listed so refusals can name them; the guard refuses
 * any non-match ability on biometric data, not only these.
 */
export const BIOMETRIC_RAW_TEMPLATE_VERBS: ReadonlySet<string> = new Set([
  "get", "list", "put", "del", "delete", "metadata", "decrypt", "extract", "export", "*",
]);

/** An entry as the check reads it: the parser's form, a review grant, or a request body's permission. */
export interface BiometricEntryLike {
  service?: string;
  space: string;
  path: string;
  actions: readonly string[];
}

const MAX_DECODE_ROUNDS = 4;

/**
 * Lower-case, NFKC-folded text with percent-encoding decoded and `\` read as `/`. Decoding repeats until the text
 * stops changing (bounded); a malformed escape is left in place, which the callers treat as ambiguous.
 */
export function normalizeBiometricText(value: string): string {
  let text = value;
  for (let round = 0; round < MAX_DECODE_ROUNDS; round += 1) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(text);
    } catch {
      // A lone `%` or an invalid sequence: decode what can be decoded, escape by escape.
      decoded = text.replace(/%[0-9a-f]{2}/gi, (escape) => {
        try { return decodeURIComponent(escape); } catch { return escape; }
      });
    }
    if (decoded === text) break;
    text = decoded;
  }
  return text.normalize("NFKC").toLowerCase().replace(/\\/g, "/");
}

/** Path segments with empty and `.` segments dropped and `..` resolved; `null` when `..` climbs out of the root. */
function resolvedSegments(path: string): string[] | null {
  const out: string[] = [];
  for (const segment of path.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") {
      if (out.length === 0) return null;
      out.pop();
      continue;
    }
    out.push(segment);
  }
  return out;
}

/** Does this (normalized) key path sit under `biometrics/`? A path that climbs out of its root is read as biometric. */
function keyPathIsBiometric(path: string): boolean {
  const segments = resolvedSegments(path.trim());
  if (segments === null) return true;
  return segments[0] === BIOMETRICS_SEGMENT;
}

// `biometrics` as a space or network name: after a `:` (or at the start), ending at a separator or the end.
const BIOMETRIC_NAME = /(?:^|:)\s*biometrics\s*(?:$|[/:?#])/;
const ENCRYPTION_URN_PREFIX = "urn:tinycloud:encryption:";
// `<space>/encryption/<path>` or `<space>/tinycloud.encryption/<path>`.
const SPACE_ENCRYPTION_PATH = /^tinycloud:[^/]*\/+(?:tinycloud\.)?encryption(?:\/(.*))?$/s;

/**
 * Does this resource string touch biometric data: the `biometrics` space or bare space name, a network named
 * `biometrics`, or an encryption key path under `biometrics/` (URN or space-path form)?
 */
export function isBiometricResource(resource: string): boolean {
  if (resource.length === 0) return false;
  const text = normalizeBiometricText(resource).trim();
  if (BIOMETRIC_NAME.test(text)) return true;
  if (text.startsWith(ENCRYPTION_URN_PREFIX)) {
    const slash = text.indexOf("/", ENCRYPTION_URN_PREFIX.length);
    return slash >= 0 && keyPathIsBiometric(text.slice(slash + 1));
  }
  const spacePath = SPACE_ENCRYPTION_PATH.exec(text);
  if (spacePath !== null) return spacePath[1] !== undefined && keyPathIsBiometric(spacePath[1]);
  return false;
}

/** The namespace of an ability (`biometrics.voiceprint/match` -> `biometrics.voiceprint`), normalized. */
function abilityNamespace(ability: string): string {
  const text = normalizeBiometricText(ability).trim();
  const slash = text.lastIndexOf("/");
  return slash < 0 ? text : text.slice(0, slash);
}

/** The verb of an ability (`biometrics.voiceprint/match` -> `match`), normalized. */
export function biometricAbilityVerb(ability: string): string {
  const text = normalizeBiometricText(ability).trim();
  return text.slice(text.lastIndexOf("/") + 1);
}

function isBiometricNamespace(namespace: string): boolean {
  const bare = namespace.startsWith("tinycloud.") ? namespace.slice("tinycloud.".length) : namespace;
  return bare === BIOMETRICS_SEGMENT || bare.startsWith(`${BIOMETRICS_SEGMENT}.`) || bare.startsWith(`${BIOMETRICS_SEGMENT}/`);
}

/** Is this an ability in the `biometrics.*` / `tinycloud.biometrics.*` namespace? */
export function isBiometricAbility(ability: string): boolean {
  return isBiometricNamespace(abilityNamespace(ability));
}

/** Is this a match-only ability (`biometrics.<modality>/match`): a yes/no comparison that never returns the template? */
export function isBiometricMatchAbility(ability: string): boolean {
  return isBiometricAbility(ability) && biometricAbilityVerb(ability) === BIOMETRIC_MATCH_VERB;
}

/** Does any part of this entry (space, path, the resource they form, service, or an ability) touch biometric data? */
export function isBiometricCapabilityEntry(entry: BiometricEntryLike): boolean {
  if (entry.service !== undefined && isBiometricNamespace(normalizeBiometricText(entry.service).trim())) return true;
  if (entry.actions.some(isBiometricAbility)) return true;
  if (isBiometricResource(entry.space) || isBiometricResource(entry.path)) return true;
  if (entry.service !== undefined && entry.path.length > 0) {
    const short = entry.service.startsWith("tinycloud.") ? entry.service.slice("tinycloud.".length) : entry.service;
    if (isBiometricResource(`${entry.space}/${short}/${entry.path}`)) return true;
  }
  // The encryption service's parser form keeps the URN split across `space` and `path`.
  if (entry.path.length > 0 && isBiometricResource(`${entry.space}/${entry.path}`)) return true;
  // An encryption ability names its key by the path alone when the entry carries no service (`/biometrics/...`).
  if (entry.path.length > 0 && entry.actions.some(isEncryptionAbility) && keyPathIsBiometric(normalizeBiometricText(entry.path))) {
    return true;
  }
  return false;
}

/** Is this an encryption ability (`tinycloud.encryption/...` or `encryption/...`)? */
function isEncryptionAbility(ability: string): boolean {
  const namespace = abilityNamespace(ability);
  return namespace === "encryption" || namespace === "tinycloud.encryption";
}

/** One ability on a biometric entry that reaches the stored template (anything but match-only). */
export interface BiometricRawAccess<Entry extends BiometricEntryLike = BiometricEntryLike> {
  entry: Entry;
  ability: string;
  verb: string;
}

export interface BiometricClassificationResult<Entry extends BiometricEntryLike = BiometricEntryLike> {
  /** Entries that touch biometric data. */
  biometric: Entry[];
  /** Every other entry. */
  other: Entry[];
  /** True when any entry touches biometric data. */
  hasBiometric: boolean;
  /** True when biometric entries sit beside non-biometric ones in the same request. */
  mixed: boolean;
  /** Abilities on biometric entries that are not match-only. */
  rawTemplateAccess: BiometricRawAccess<Entry>[];
  /** True when there are biometric entries and every ability on them is match-only. */
  matchOnly: boolean;
}

/** Split `entries` into biometric and other entries, and list every non-match ability on the biometric ones. */
export function classifyBiometricCapabilities<Entry extends BiometricEntryLike>(
  entries: readonly Entry[],
): BiometricClassificationResult<Entry> {
  const biometric: Entry[] = [];
  const other: Entry[] = [];
  const rawTemplateAccess: BiometricRawAccess<Entry>[] = [];
  for (const entry of entries) {
    if (!isBiometricCapabilityEntry(entry)) {
      other.push(entry);
      continue;
    }
    biometric.push(entry);
    // An entry with no abilities grants nothing to read, but is still a biometric entry.
    for (const ability of entry.actions) {
      if (!isBiometricMatchAbility(ability)) rawTemplateAccess.push({ entry, ability, verb: biometricAbilityVerb(ability) });
    }
  }
  const hasBiometric = biometric.length > 0;
  return {
    biometric,
    other,
    hasBiometric,
    mixed: hasBiometric && other.length > 0,
    rawTemplateAccess,
    matchOnly: hasBiometric && rawTemplateAccess.length === 0,
  };
}

// Modalities the copy names. Any other modality is described generically, so app-chosen text never reaches a sentence.
const KNOWN_MODALITIES: Readonly<Record<string, string>> = {
  voiceprint: "voiceprint",
  voice: "voiceprint",
  faceprint: "face template",
  face: "face template",
  fingerprint: "fingerprint template",
};

/** The template a biometric ability or path names, in plain words. */
function modalityOf(ability: string | null, path: string): string {
  const fromAbility = ability === null ? [] : abilityNamespace(ability).split(".");
  const fromPath = resolvedSegments(normalizeBiometricText(path)) ?? [];
  for (const part of [...fromAbility, ...fromPath]) {
    const known = KNOWN_MODALITIES[part];
    if (known !== undefined) return known;
  }
  return "biometric template";
}

/** Plain-word sentence for one ability on a biometric entry. */
export function biometricStatementText(entry: BiometricEntryLike, ability: string): string {
  const modality = modalityOf(ability, entry.path);
  if (isBiometricMatchAbility(ability)) {
    return `Check a sample against your enrolled ${modality} (match only: the app learns yes or no, never your ${modality})`;
  }
  const verb = biometricAbilityVerb(ability);
  if (verb === "get" || verb === "list" || verb === "metadata" || verb === "extract" || verb === "export") {
    return `Read your stored ${modality}`;
  }
  if (verb === "put" || verb === "del" || verb === "delete") return `Change or delete your stored ${modality}`;
  if (verb === "decrypt") return `Decrypt your stored ${modality}`;
  return `Use your stored ${modality} in ways OpenKey cannot describe`;
}

/** One line of a biometric summary. */
export interface BiometricSummaryLine {
  classification: BiometricClassification;
  text: string;
  /** True for a match-only line. */
  matchOnly: boolean;
}

export interface BiometricSummary {
  classification: BiometricClassification;
  /** One line per distinct sentence, match-only lines first. */
  lines: BiometricSummaryLine[];
  matchOnly: boolean;
  /** True when some ability reaches the stored template (refused for apps by the server). */
  rawTemplateAccess: boolean;
}

/** The plain-word summary of the biometric entries among `entries`, or null when none touches biometric data. */
export function biometricSummary(entries: readonly BiometricEntryLike[]): BiometricSummary | null {
  const classified = classifyBiometricCapabilities(entries);
  if (!classified.hasBiometric) return null;
  const lines = new Map<string, BiometricSummaryLine>();
  for (const entry of classified.biometric) {
    for (const ability of entry.actions) {
      const text = biometricStatementText(entry, ability);
      if (!lines.has(text)) {
        lines.set(text, { classification: BIOMETRIC_CLASSIFICATION, text, matchOnly: isBiometricMatchAbility(ability) });
      }
    }
  }
  return {
    classification: BIOMETRIC_CLASSIFICATION,
    lines: [...lines.values()].sort((left, right) => Number(right.matchOnly) - Number(left.matchOnly)),
    matchOnly: classified.matchOnly,
    rawTemplateAccess: classified.rawTemplateAccess.length > 0,
  };
}

/** The entry a review grant stands for. */
export function biometricEntryOfGrant(grant: CapabilityGrant): BiometricEntryLike {
  return { service: grant.service, space: grant.space, path: grant.path, actions: grant.actions.map((action) => action.ability) };
}

/** Does this review grant touch biometric data? */
export function grantIsBiometric(grant: CapabilityGrant): boolean {
  return isBiometricCapabilityEntry(biometricEntryOfGrant(grant));
}
