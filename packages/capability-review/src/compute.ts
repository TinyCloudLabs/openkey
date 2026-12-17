// Compute over Data capabilities (`tinycloud.compute/{deploy,bind,execute,list,*}`).
//
// Plain-English 1-click capability review for TinyCloud compute resources:
//   - `<space>/compute/artifacts/<function-cid>`
//   - `<space>/compute/artifacts/`
//   - `<space>/compute/bindings/<binding-id>`
//   - `<space>/compute/bindings/`
//   - `<space>/compute` (whole space)
//
// Recognition requires the signer's or another user's canonical `tinycloud:pkh:eip155:`
// space (never `secrets` or `biometrics`), a strict compute path, no service mismatch,
// and byte-exact recognized abilities. Everything else fails closed to `unknown`.

import { renderLiteral } from "./copy.js";
import type { CapabilityGrant, PermissionSeverity } from "./model.js";
import type { StatementEntry } from "./statements.js";

export const COMPUTE_SERVICES: ReadonlySet<string> = new Set([
  "tinycloud.compute",
  "compute",
]);

export const COMPUTE_VERBS: ReadonlySet<string> = new Set([
  "deploy",
  "bind",
  "execute",
  "list",
  "*",
]);

export const COMPUTE_RECOGNIZED_ABILITIES: ReadonlySet<string> = new Set([
  "tinycloud.compute/deploy",
  "compute/deploy",
  "tinycloud.compute/bind",
  "compute/bind",
  "tinycloud.compute/execute",
  "compute/execute",
  "tinycloud.compute/list",
  "compute/list",
  "tinycloud.compute/*",
  "compute/*",
]);

export const COMPUTE_APPROVED_FACT_NOTE =
  "Apps receive only the fact you approve.";

export const COMPUTE_PRIVACY_FRAMING =
  "Apps receive only the fact you approve. Signing keys stay in your TinyCloud node.";

const CANONICAL_COMPUTE_SPACE =
  /^tinycloud:pkh:eip155:(\d+):(0x[a-fA-F0-9]{40}):([a-z][a-z0-9-]*)$/;
const RESTRICTED_SPACE_NAMES: ReadonlySet<string> = new Set([
  "secrets",
  "biometrics",
]);
const ARTIFACT_CID_RE = /^[a-z2-7]{32,128}$/;
const BINDING_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const TEMPLATE_ID_RE = /^[a-z0-9][a-z0-9._/@-]{0,95}$/i;
const SAFE_FIELD_NAME_RE = /^[a-zA-Z0-9_.-]{1,40}$/;

const QUOTA_WINDOWS: Readonly<Record<string, string>> = {
  PT1H: "per hour",
  P1D: "per day",
  P7D: "per 7 days",
  P30D: "per 30 days",
  lifetime: "total",
};

export type ParsedComputeResource =
  | {
      kind: "space";
      chainId: string;
      ownerAddress: string;
      spaceName: string;
    }
  | {
      kind: "artifacts-prefix";
      chainId: string;
      ownerAddress: string;
      spaceName: string;
    }
  | {
      kind: "artifact";
      chainId: string;
      ownerAddress: string;
      spaceName: string;
      artifactCid: string;
    }
  | {
      kind: "bindings-prefix";
      chainId: string;
      ownerAddress: string;
      spaceName: string;
    }
  | {
      kind: "binding";
      chainId: string;
      ownerAddress: string;
      spaceName: string;
      bindingId: string;
    };

export interface ComputeBindConfirmation {
  bindingId: string | null;
  functionCid: string | null;
  shortFunctionCid: string | null;
  isCustomCode: boolean;
  templateId: string | null;
  outputSummary: string | null;
  outputClamped: boolean;
  headline: string;
  summaryLine: string;
  warnings: string[];
}

export interface ComputeBatchRenewalTarget {
  label: string;
  bindingId?: string;
}

export interface ComputeBatchRenewalSummary {
  headline: string;
  summary: string;
  validForLabel: string;
  noBackgroundRefreshNote: string;
  privacyNote: string;
  targets: Array<{ label: string; bindingId: string | null }>;
  empty: boolean;
}

export const COMPUTE_BATCH_RENEWAL_COPY = {
  noTargetsHeadline: "No compute connections selected to renew",
  noTargetsSummary: "Select at least one compute connection to renew for another year.",
  noBackgroundRefreshNote:
    "OpenKey refreshes only the connections you approve here. Nothing renews silently in the background.",
  defaultValidFor: "1 year",
} as const;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function verbOf(ability: string): string {
  const slash = ability.indexOf("/");
  return slash < 0 ? ability : ability.slice(slash + 1);
}

export function abbreviateCid(cid: string): string {
  return cid.length > 14 ? `${cid.slice(0, 7)}…${cid.slice(-4)}` : cid;
}

/**
 * Parse a compute space and path into a strict resource descriptor, returning
 * null for secrets/biometrics spaces or unrecognized paths.
 */
export function parseComputeResource(
  space: string,
  path: string,
): ParsedComputeResource | null {
  const match = CANONICAL_COMPUTE_SPACE.exec(space);
  if (match === null) return null;
  const chainId = match[1]!;
  const ownerAddress = match[2]!.toLowerCase();
  const spaceName = match[3]!;
  if (RESTRICTED_SPACE_NAMES.has(spaceName)) return null;

  if (path === "") {
    return { kind: "space", chainId, ownerAddress, spaceName };
  }
  if (path === "artifacts/") {
    return { kind: "artifacts-prefix", chainId, ownerAddress, spaceName };
  }
  if (path.startsWith("artifacts/")) {
    const artifactCid = path.slice("artifacts/".length);
    if (!ARTIFACT_CID_RE.test(artifactCid)) return null;
    return {
      kind: "artifact",
      chainId,
      ownerAddress,
      spaceName,
      artifactCid,
    };
  }
  if (path === "bindings/") {
    return { kind: "bindings-prefix", chainId, ownerAddress, spaceName };
  }
  if (path.startsWith("bindings/")) {
    const bindingId = path.slice("bindings/".length);
    if (!BINDING_ID_RE.test(bindingId)) return null;
    return {
      kind: "binding",
      chainId,
      ownerAddress,
      spaceName,
      bindingId,
    };
  }
  return null;
}

/**
 * Return the validated verb set when every ability is a byte-exact recognized
 * `tinycloud.compute` / `compute` ability, or null otherwise.
 */
export function extractComputeVerbs(
  abilities: readonly string[],
): Set<string> | null {
  if (abilities.length === 0) return null;
  const verbs = new Set<string>();
  for (const ability of abilities) {
    if (!COMPUTE_RECOGNIZED_ABILITIES.has(ability)) return null;
    verbs.add(verbOf(ability));
  }
  return verbs;
}

export function isComputeEntry(entry: {
  service: string;
  space: string;
  path: string;
  actions: readonly string[];
  serviceMismatch?: boolean;
}): boolean {
  if (!COMPUTE_SERVICES.has(entry.service) || entry.serviceMismatch === true) {
    return false;
  }
  if (parseComputeResource(entry.space, entry.path) === null) {
    return false;
  }
  return extractComputeVerbs(entry.actions) !== null;
}

export function computeVerbsSeverity(
  verbs: ReadonlySet<string>,
  isOtherUser: boolean,
): PermissionSeverity {
  if (verbs.has("bind") || verbs.has("*")) return "sensitive";
  if (verbs.has("deploy") || verbs.has("execute")) return "attention";
  if (verbs.has("list")) return isOtherUser ? "attention" : "standard";
  return "attention";
}

export function formatComputeQuota(quota: unknown): string | null {
  if (!isPlainObject(quota)) return null;
  const max = quota.maxInvocations;
  const window = quota.window;
  if (
    typeof max !== "number" ||
    !Number.isSafeInteger(max) ||
    max < 1 ||
    max > 1_000_000
  ) {
    return null;
  }
  if (typeof window !== "string" || !Object.hasOwn(QUOTA_WINDOWS, window)) {
    return null;
  }
  const unit = max === 1 ? "run" : "runs";
  return `Up to ${max} ${unit} ${QUOTA_WINDOWS[window]!}`;
}

function describePrimitiveSchema(schema: Record<string, unknown>): string | null {
  if (Array.isArray(schema.enum) && schema.enum.length > 0 && schema.enum.length <= 4) {
    const items = schema.enum.filter(
      (item): item is string | number | boolean =>
        typeof item === "string" ||
        typeof item === "number" ||
        typeof item === "boolean",
    );
    if (items.length === schema.enum.length) {
      return items.map((item) => renderLiteral(String(item), 24)).join(" or ");
    }
  }
  switch (schema.type) {
    case "boolean":
      return "yes or no";
    case "integer":
    case "number":
      return "number";
    case "string":
      return "text";
    case "array":
      return "list";
    default:
      return null;
  }
}

/**
 * Project a compute output JSON schema into plain words without echoing raw JSON
 * or unverified description strings.
 */
export function describeComputeOutputSchema(
  schema: unknown,
): { summary: string; clamped: boolean } | null {
  if (!isPlainObject(schema)) return null;

  const primitive = describePrimitiveSchema(schema);
  if (primitive !== null) {
    return { summary: primitive, clamped: true };
  }

  if (schema.type !== "object") return null;
  const additionalFalse = schema.additionalProperties === false;
  if (!additionalFalse) {
    return {
      summary: "an object that may include extra fields",
      clamped: false,
    };
  }

  if (!isPlainObject(schema.properties)) {
    return { summary: "an empty object", clamped: true };
  }

  const entries = Object.entries(schema.properties);
  if (entries.length === 0) {
    return { summary: "an empty object", clamped: true };
  }

  const fieldDescriptions: string[] = [];
  for (const [name, propSchema] of entries.slice(0, 4)) {
    if (!SAFE_FIELD_NAME_RE.test(name) || !isPlainObject(propSchema)) {
      return {
        summary: "a fixed set of fields",
        clamped: true,
      };
    }
    const kind = describePrimitiveSchema(propSchema) ?? (propSchema.type === "object" ? "object" : "value");
    fieldDescriptions.push(`${name} (${kind})`);
  }
  const extraCount = entries.length - fieldDescriptions.length;
  const suffix = extraCount > 0 ? `, plus ${extraCount} more` : "";
  return {
    summary: `${fieldDescriptions.join(", ")}${suffix}`,
    clamped: true,
  };
}

function firstCaveatValue(
  grant: CapabilityGrant,
  verbs: ReadonlySet<string>,
  key: string,
): unknown {
  for (const action of grant.actions) {
    if (!verbs.has(verbOf(action.ability))) continue;
    for (const caveat of action.caveats) {
      if (isPlainObject(caveat) && Object.hasOwn(caveat, key)) {
        return caveat[key];
      }
    }
  }
  return undefined;
}

/**
 * Extract plain-English custom-code CID and output-schema confirmation details
 * from a `tinycloud.compute/bind` (or `*`) grant.
 */
export function extractComputeBindConfirmation(
  grant: CapabilityGrant,
): ComputeBindConfirmation | null {
  const verbs = extractComputeVerbs(grant.actions.map((a) => a.ability));
  if (verbs === null || (!verbs.has("bind") && !verbs.has("*"))) return null;

  const parsed = parseComputeResource(grant.space, grant.path);
  const bindingId = parsed?.kind === "binding" ? parsed.bindingId : null;

  const bindVerbs = new Set(["bind", "*"]);
  const rawCid = firstCaveatValue(grant, bindVerbs, "functionCid");
  const functionCid =
    typeof rawCid === "string" && ARTIFACT_CID_RE.test(rawCid) ? rawCid : null;
  const shortFunctionCid = functionCid ? abbreviateCid(functionCid) : null;

  const rawProv = firstCaveatValue(grant, bindVerbs, "provenance");
  let templateId: string | null = null;
  if (
    isPlainObject(rawProv) &&
    rawProv.kind === "verified-template" &&
    typeof rawProv.templateId === "string" &&
    TEMPLATE_ID_RE.test(rawProv.templateId)
  ) {
    templateId = rawProv.templateId;
  }
  const isCustomCode = templateId === null;

  const rawSchema = firstCaveatValue(grant, bindVerbs, "outputSchema");
  const output = describeComputeOutputSchema(rawSchema);
  const outputSummary = output?.summary ?? null;
  const outputClamped = output?.clamped ?? false;

  const warnings: string[] = [];
  if (functionCid === null) {
    warnings.push("No function ID is pinned for this binding.");
  }
  if (isCustomCode && !outputClamped) {
    warnings.push("Output shape is not restricted to fixed fields.");
  }

  if (!isCustomCode) {
    const headline = "Approve verified compute template";
    const outputPart = outputSummary
      ? ` Returns ${outputClamped ? "only " : ""}${outputSummary}.`
      : "";
    const idPart = shortFunctionCid ? ` (${shortFunctionCid})` : "";
    return {
      bindingId,
      functionCid,
      shortFunctionCid,
      isCustomCode: false,
      templateId,
      outputSummary,
      outputClamped,
      headline,
      summaryLine: `Verified template ${templateId}${idPart}.${outputPart} ${COMPUTE_APPROVED_FACT_NOTE}`,
      warnings,
    };
  }

  const headline = "Confirm custom compute function";
  const outputPart = outputSummary
    ? ` Returns ${outputClamped ? "only " : ""}${outputSummary}.`
    : " Output shape is not fixed.";
  const lead = shortFunctionCid
    ? `Custom function ${shortFunctionCid}.${outputPart}`
    : `Custom compute function.${outputPart}`;

  return {
    bindingId,
    functionCid,
    shortFunctionCid,
    isCustomCode: true,
    templateId: null,
    outputSummary,
    outputClamped,
    headline,
    summaryLine: `${lead} ${COMPUTE_APPROVED_FACT_NOTE}`,
    warnings,
  };
}

function ownerPrefix(ownedBySelf: boolean | null): string {
  if (ownedBySelf === false) return "another user's ";
  if (ownedBySelf === true) return "your ";
  return "";
}

function joinWords(words: readonly string[]): string {
  return words.length < 2
    ? words.join("")
    : `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}`;
}

export function computeDisplayLabel(
  verbs: ReadonlySet<string>,
  parsed: ParsedComputeResource,
  isOtherUser: boolean,
): string {
  if (isOtherUser) {
    if (verbs.has("*") || verbs.has("bind")) {
      return "Manage another user's compute functions";
    }
    if (verbs.has("deploy") && verbs.has("execute")) {
      return "Upload and run another user's compute";
    }
    if (verbs.has("deploy")) return "Upload to another user's compute";
    if (verbs.has("execute")) return "Run another user's compute function";
    return "List another user's compute functions";
  }

  if (verbs.has("*")) return "Manage and run compute functions";
  if (verbs.size === 1) {
    if (verbs.has("execute")) {
      return parsed.kind === "binding"
        ? "Run a compute function"
        : "Run compute functions";
    }
    if (verbs.has("bind")) return "Connect compute function to data";
    if (verbs.has("deploy")) return "Upload a compute function";
    if (verbs.has("list")) return "List compute functions";
  }

  const actions: string[] = [];
  if (verbs.has("deploy")) actions.push("upload");
  if (verbs.has("bind")) actions.push("connect");
  if (verbs.has("execute")) actions.push("run");
  if (verbs.has("list") && !verbs.has("deploy") && !verbs.has("bind")) {
    actions.push("list");
  }
  const joined = joinWords(actions);
  return `${joined.charAt(0).toUpperCase()}${joined.slice(1)} compute functions`;
}

function buildExecuteDetail(grant: CapabilityGrant): string {
  const execVerbs = new Set(["execute", "*"]);
  const quota = formatComputeQuota(firstCaveatValue(grant, execVerbs, "quota"));
  const rawCid = firstCaveatValue(grant, execVerbs, "functionCid");
  const cidNote =
    typeof rawCid === "string" && ARTIFACT_CID_RE.test(rawCid)
      ? `Pinned function ${abbreviateCid(rawCid)}. `
      : "";
  if (quota) {
    return `${quota}. ${cidNote}${COMPUTE_APPROVED_FACT_NOTE}`;
  }
  return `${cidNote}${COMPUTE_APPROVED_FACT_NOTE}`;
}

function resourceOfGrant(grant: CapabilityGrant): string {
  if (grant.resourceService !== null && grant.resourceService !== "") {
    if (grant.path) {
      return `${grant.space}/${grant.resourceService}/${grant.path}`;
    }
    return `${grant.space}/${grant.resourceService}`;
  }
  if (grant.path) return `${grant.space}/${grant.path}`;
  return grant.space;
}

/**
 * Deterministic plain-English statement entries for a `compute` family grant.
 * Returns null if the grant fails structural validation so `statements.ts`
 * falls back to the escaped literal statement.
 */
export function buildComputeStatements(
  grant: CapabilityGrant,
): StatementEntry[] | null {
  if (grant.family !== "compute" || grant.serviceMismatch === true) {
    return null;
  }
  const parsed = parseComputeResource(grant.space, grant.path);
  if (parsed === null) return null;
  const verbs = extractComputeVerbs(grant.actions.map((a) => a.ability));
  if (verbs === null) return null;

  const owner = ownerPrefix(grant.ownedBySelf);
  const resource = resourceOfGrant(grant);
  const bindConfirmation = extractComputeBindConfirmation(grant);

  if (verbs.has("*")) {
    return [
      {
        primaryText: `Manage and run ${owner}compute functions`,
        detail: bindConfirmation?.summaryLine ?? COMPUTE_APPROVED_FACT_NOTE,
        service: grant.service,
        resource,
      },
    ];
  }

  if (verbs.size === 1) {
    if (verbs.has("list")) {
      return [
        {
          primaryText: `List ${owner}compute functions`,
          service: grant.service,
          resource,
        },
      ];
    }
    if (verbs.has("deploy")) {
      const detail =
        parsed.kind === "artifact"
          ? `Function ID ${abbreviateCid(parsed.artifactCid)}. Cannot read data until connected.`
          : "Uploaded code cannot read data until connected.";
      return [
        {
          primaryText:
            parsed.kind === "artifact"
              ? `Upload ${owner}compute function`
              : `Upload ${owner}compute functions`,
          detail,
          service: grant.service,
          resource,
        },
      ];
    }
    if (verbs.has("bind")) {
      return [
        {
          primaryText:
            parsed.kind === "binding"
              ? `Connect \`${parsed.bindingId}\` to ${owner}data`
              : `Connect ${owner}compute functions to data`,
          detail: bindConfirmation?.summaryLine ?? COMPUTE_APPROVED_FACT_NOTE,
          service: grant.service,
          resource,
          ...(parsed.kind === "binding" ? { codeSpans: true as const } : {}),
        },
      ];
    }
    if (verbs.has("execute")) {
      return [
        {
          primaryText:
            parsed.kind === "binding"
              ? `Run ${owner}function \`${parsed.bindingId}\``
              : `Run ${owner}compute functions`,
          detail: buildExecuteDetail(grant),
          service: grant.service,
          resource,
          ...(parsed.kind === "binding" ? { codeSpans: true as const } : {}),
        },
      ];
    }
  }

  const words: string[] = [];
  if (verbs.has("deploy")) words.push("upload");
  if (verbs.has("bind")) words.push("connect");
  if (verbs.has("execute")) words.push("run");
  if (verbs.has("list")) words.push("list");
  const joined = joinWords(words);
  const lead = `${joined.charAt(0).toUpperCase()}${joined.slice(1)}`;
  const target =
    parsed.kind === "binding"
      ? `${owner}function \`${parsed.bindingId}\``
      : `${owner}compute functions`;
  const detail = bindConfirmation
    ? bindConfirmation.summaryLine
    : verbs.has("execute")
      ? buildExecuteDetail(grant)
      : undefined;

  return [
    {
      primaryText: `${lead} ${target}`,
      ...(detail ? { detail } : {}),
      service: grant.service,
      resource,
      ...(parsed.kind === "binding" ? { codeSpans: true as const } : {}),
    },
  ];
}

/**
 * Plain-English yearly batch renewal summary for active Compute over Data
 * connections after yearly root credential renewal.
 */
export function computeBatchRenewalSummary(input: {
  targets: readonly ComputeBatchRenewalTarget[];
  validForLabel?: string;
}): ComputeBatchRenewalSummary {
  const validForLabel =
    input.validForLabel && input.validForLabel.trim().length > 0
      ? renderLiteral(input.validForLabel.trim(), 40)
      : COMPUTE_BATCH_RENEWAL_COPY.defaultValidFor;

  const targets = input.targets
    .map((target) => ({
      label: renderLiteral(target.label.trim(), 64),
      bindingId:
        target.bindingId && BINDING_ID_RE.test(target.bindingId)
          ? target.bindingId
          : null,
    }))
    .filter((target) => target.label.length > 0);

  if (targets.length === 0) {
    return {
      headline: COMPUTE_BATCH_RENEWAL_COPY.noTargetsHeadline,
      summary: COMPUTE_BATCH_RENEWAL_COPY.noTargetsSummary,
      validForLabel,
      noBackgroundRefreshNote: COMPUTE_BATCH_RENEWAL_COPY.noBackgroundRefreshNote,
      privacyNote: COMPUTE_PRIVACY_FRAMING,
      targets: [],
      empty: true,
    };
  }

  const names = targets.slice(0, 3).map((target) => target.label);
  const extra = targets.length - names.length;
  const namedList =
    extra > 0
      ? `${names.join(", ")}, and ${extra} more`
      : joinWords(names);
  const countWord =
    targets.length === 1
      ? "1 compute connection"
      : `${targets.length} compute connections`;

  return {
    headline: `Renew ${countWord} for ${validForLabel}`,
    summary: `Refreshes ${namedList} in one approval for ${validForLabel}.`,
    validForLabel,
    noBackgroundRefreshNote: COMPUTE_BATCH_RENEWAL_COPY.noBackgroundRefreshNote,
    privacyNote: COMPUTE_PRIVACY_FRAMING,
    targets,
    empty: false,
  };
}
