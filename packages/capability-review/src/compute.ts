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

export const COMPUTE_EXECUTE_NOTE =
  "Runs the connected compute function on your node.";

export const COMPUTE_PRIVACY_FRAMING =
  "Apps receive only the fact you approve. Signing keys stay in your TinyCloud node.";

const CANONICAL_COMPUTE_SPACE =
  /^tinycloud:pkh:eip155:(\d+):(0x[a-fA-F0-9]{40}):([a-z][a-z0-9-]*)$/;
const RESTRICTED_SPACE_NAMES: ReadonlySet<string> = new Set([
  "secrets",
  "biometrics",
]);
const ARTIFACT_CID_RE = /^b[a-z2-7]{31,127}$/;
const BINDING_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const TEMPLATE_ID_RE = /^[a-z0-9][a-z0-9._/@-]{0,95}$/i;
const SAFE_FIELD_NAME_RE = /^[a-zA-Z0-9_.-]{1,40}$/;
const MAX_SCHEMA_DEPTH = 16;
const MAX_CLAMPED_STRING_LENGTH = 64;
const MAX_CLAMPED_ENUM_VALUES = 16;
const MAX_CLAMPED_ARRAY_ITEMS = 16;
const MAX_CLAMPED_OBJECT_PROPERTIES = 16;
const MAX_CLAMPED_TOTAL_BYTES = 1024;
const MAX_CLAMPED_TOTAL_LEAVES = 32;
const UTF8_ENCODER = new TextEncoder();

const SCHEMA_ANNOTATIONS: ReadonlySet<string> = new Set([
  "title",
  "description",
  "$comment",
]);
const OBJECT_SCHEMA_KEYS: ReadonlySet<string> = new Set([
  "type",
  "properties",
  "required",
  "additionalProperties",
  ...SCHEMA_ANNOTATIONS,
]);
const ARRAY_SCHEMA_KEYS: ReadonlySet<string> = new Set([
  "type",
  "items",
  "minItems",
  "maxItems",
  ...SCHEMA_ANNOTATIONS,
]);
const STRING_SCHEMA_KEYS: ReadonlySet<string> = new Set([
  "type",
  "minLength",
  "maxLength",
  "enum",
  "const",
  ...SCHEMA_ANNOTATIONS,
]);
const NUMBER_SCHEMA_KEYS: ReadonlySet<string> = new Set([
  "type",
  "minimum",
  "maximum",
  "enum",
  "const",
  ...SCHEMA_ANNOTATIONS,
]);
const BOOLEAN_OR_NULL_SCHEMA_KEYS: ReadonlySet<string> = new Set([
  "type",
  "enum",
  "const",
  ...SCHEMA_ANNOTATIONS,
]);

const QUOTA_WINDOWS: Readonly<Record<string, string>> = {
  PT1H: "per hour",
  P1D: "per day",
  P7D: "per 7 days",
  P30D: "per 30 days",
  lifetime: "total",
};

export interface VerifiedComputeTemplatePin {
  readonly templateId: string;
  readonly functionCid: string;
  readonly canonicalOutputSchema: string;
}

export const VERIFIED_COMPUTE_TEMPLATES: ReadonlyMap<
  string,
  VerifiedComputeTemplatePin
> = new Map();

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
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function verbOf(ability: string): string {
  const slash = ability.indexOf("/");
  return slash < 0 ? ability : ability.slice(slash + 1);
}

export function abbreviateCid(cid: string): string {
  return cid.length > 14 ? `${cid.slice(0, 7)}…${cid.slice(-4)}` : cid;
}

/**
 * Deterministic canonical JSON serialization matching `tinycloud-compute/src/schema.rs`
 * (`canonical_string`): keys sorted by UTF-8 code units, no insignificant whitespace.
 */
export function canonicalComputeJson(
  value: unknown,
  depth = 0,
): string | null {
  if (depth > MAX_SCHEMA_DEPTH + 4) return null;
  if (value === null || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? JSON.stringify(value) : null;
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (const item of value) {
      const encoded = canonicalComputeJson(item, depth + 1);
      if (encoded === null) return null;
      items.push(encoded);
    }
    return `[${items.join(",")}]`;
  }
  if (!isPlainObject(value)) return null;
  const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const entries: string[] = [];
  for (const key of keys) {
    const encoded = canonicalComputeJson(value[key], depth + 1);
    if (encoded === null) return null;
    entries.push(`${JSON.stringify(key)}:${encoded}`);
  }
  return `{${entries.join(",")}}`;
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

function hasOnlyAllowedSchemaKeys(
  schema: Record<string, unknown>,
  allowedKeys: ReadonlySet<string>,
): boolean {
  for (const key of Object.keys(schema)) {
    if (!allowedKeys.has(key)) return false;
  }
  return true;
}

function utf8JsonByteLength(value: unknown): number {
  const encoded = JSON.stringify(value);
  return encoded === undefined ? Infinity : UTF8_ENCODER.encode(encoded).length;
}

function describeEnumOrConst(
  schema: Record<string, unknown>,
  matcher: (value: unknown) => boolean,
): { summary: string; valid: boolean; maxBytes: number } | null {
  const hasConst = Object.hasOwn(schema, "const");
  const hasEnum = Object.hasOwn(schema, "enum");
  if (hasConst && hasEnum) {
    return { summary: "value", valid: false, maxBytes: Infinity };
  }
  if (hasConst) {
    if (!matcher(schema.const)) {
      return { summary: "fixed value", valid: false, maxBytes: Infinity };
    }
    return {
      summary: renderLiteral(String(schema.const), 24),
      valid: true,
      maxBytes: utf8JsonByteLength(schema.const),
    };
  }
  if (hasEnum) {
    if (
      !Array.isArray(schema.enum) ||
      schema.enum.length === 0 ||
      schema.enum.length > MAX_CLAMPED_ENUM_VALUES
    ) {
      return { summary: "value", valid: false, maxBytes: Infinity };
    }
    if (!schema.enum.every(matcher)) {
      return { summary: "value", valid: false, maxBytes: Infinity };
    }
    let maxBytes = 0;
    for (const item of schema.enum) {
      maxBytes = Math.max(maxBytes, utf8JsonByteLength(item));
    }
    const shown = schema.enum
      .slice(0, 4)
      .map((item) => renderLiteral(String(item), 24))
      .join(" or ");
    const extra = schema.enum.length - Math.min(4, schema.enum.length);
    return {
      summary: extra > 0 ? `${shown}, or ${extra} more` : shown,
      valid: true,
      maxBytes,
    };
  }
  return null;
}

interface SchemaNodeDescription {
  summary: string;
  clamped: boolean;
  maxBytes: number;
  maxLeaves: number;
}

function describeSchemaNode(
  schema: unknown,
  depth: number,
): SchemaNodeDescription | null {
  if (depth > MAX_SCHEMA_DEPTH || !isPlainObject(schema)) return null;
  if (typeof schema.type !== "string") return null;

  switch (schema.type) {
    case "null": {
      if (!hasOnlyAllowedSchemaKeys(schema, BOOLEAN_OR_NULL_SCHEMA_KEYS)) {
        return {
          summary: "empty value",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      const bounded = describeEnumOrConst(
        schema,
        (value): value is null => value === null,
      );
      if (bounded !== null) {
        return {
          summary: bounded.summary,
          clamped: bounded.valid,
          maxBytes: bounded.valid ? bounded.maxBytes : Infinity,
          maxLeaves: bounded.valid ? 1 : Infinity,
        };
      }
      return { summary: "empty", clamped: true, maxBytes: 4, maxLeaves: 1 };
    }
    case "boolean": {
      if (!hasOnlyAllowedSchemaKeys(schema, BOOLEAN_OR_NULL_SCHEMA_KEYS)) {
        return {
          summary: "yes or no",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      const bounded = describeEnumOrConst(
        schema,
        (value): value is boolean => typeof value === "boolean",
      );
      if (bounded !== null) {
        return {
          summary: bounded.summary,
          clamped: bounded.valid,
          maxBytes: bounded.valid ? bounded.maxBytes : Infinity,
          maxLeaves: bounded.valid ? 1 : Infinity,
        };
      }
      return {
        summary: "yes or no",
        clamped: true,
        maxBytes: 5,
        maxLeaves: 1,
      };
    }
    case "integer": {
      if (!hasOnlyAllowedSchemaKeys(schema, NUMBER_SCHEMA_KEYS)) {
        return {
          summary: "number",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      const validInt = (v: unknown): v is number =>
        typeof v === "number" && Number.isSafeInteger(v);
      const hasMin = Object.hasOwn(schema, "minimum");
      const hasMax = Object.hasOwn(schema, "maximum");
      if (hasMin && !validInt(schema.minimum)) {
        return {
          summary: "number",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      if (hasMax && !validInt(schema.maximum)) {
        return {
          summary: "number",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      if (
        typeof schema.minimum === "number" &&
        typeof schema.maximum === "number" &&
        schema.minimum > schema.maximum
      ) {
        return {
          summary: "number",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      const bounded = describeEnumOrConst(
        schema,
        (v) =>
          validInt(v) &&
          (typeof schema.minimum !== "number" || v >= schema.minimum) &&
          (typeof schema.maximum !== "number" || v <= schema.maximum),
      );
      if (bounded !== null) {
        return {
          summary: bounded.summary,
          clamped: bounded.valid,
          maxBytes: bounded.valid ? bounded.maxBytes : Infinity,
          maxLeaves: bounded.valid ? 1 : Infinity,
        };
      }
      if (!hasMin || !hasMax) {
        return {
          summary: "number",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      return {
        summary: "number",
        clamped: true,
        maxBytes: Math.max(
          String(schema.minimum).length,
          String(schema.maximum).length,
        ),
        maxLeaves: 1,
      };
    }
    case "number": {
      if (!hasOnlyAllowedSchemaKeys(schema, NUMBER_SCHEMA_KEYS)) {
        return {
          summary: "number",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      const validNum = (v: unknown): v is number =>
        typeof v === "number" && Number.isFinite(v);
      if (Object.hasOwn(schema, "minimum") && !validNum(schema.minimum)) {
        return {
          summary: "number",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      if (Object.hasOwn(schema, "maximum") && !validNum(schema.maximum)) {
        return {
          summary: "number",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      if (
        typeof schema.minimum === "number" &&
        typeof schema.maximum === "number" &&
        schema.minimum > schema.maximum
      ) {
        return {
          summary: "number",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      const bounded = describeEnumOrConst(
        schema,
        (v) =>
          validNum(v) &&
          (typeof schema.minimum !== "number" || v >= schema.minimum) &&
          (typeof schema.maximum !== "number" || v <= schema.maximum),
      );
      if (bounded !== null) {
        return {
          summary: bounded.summary,
          clamped: bounded.valid,
          maxBytes: bounded.valid ? bounded.maxBytes : Infinity,
          maxLeaves: bounded.valid ? 1 : Infinity,
        };
      }
      // Unenumerated floating-point numbers remain unclamped even with min/max bounds.
      return {
        summary: "number",
        clamped: false,
        maxBytes: Infinity,
        maxLeaves: Infinity,
      };
    }
    case "string": {
      if (!hasOnlyAllowedSchemaKeys(schema, STRING_SCHEMA_KEYS)) {
        return {
          summary: "free text",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      const validLen = (v: unknown): v is number =>
        typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
      const hasMinLen = Object.hasOwn(schema, "minLength");
      const hasMaxLen = Object.hasOwn(schema, "maxLength");
      if (hasMinLen && !validLen(schema.minLength)) {
        return {
          summary: "free text",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      if (hasMaxLen && !validLen(schema.maxLength)) {
        return {
          summary: "free text",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      if (
        typeof schema.minLength === "number" &&
        typeof schema.maxLength === "number" &&
        schema.minLength > schema.maxLength
      ) {
        return {
          summary: "free text",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      const bounded = describeEnumOrConst(
        schema,
        (value): value is string =>
          typeof value === "string" &&
          value.length <= MAX_CLAMPED_STRING_LENGTH &&
          (typeof schema.minLength !== "number" ||
            value.length >= schema.minLength) &&
          (typeof schema.maxLength !== "number" ||
            value.length <= schema.maxLength),
      );
      if (bounded !== null) {
        return {
          summary: bounded.summary,
          clamped: bounded.valid,
          maxBytes: bounded.valid ? bounded.maxBytes : Infinity,
          maxLeaves: bounded.valid ? 1 : Infinity,
        };
      }
      if (
        typeof schema.maxLength === "number" &&
        schema.maxLength <= MAX_CLAMPED_STRING_LENGTH
      ) {
        return {
          summary: schema.maxLength === 0 ? "empty text" : "short text",
          clamped: true,
          maxBytes: schema.maxLength * 4 + 2,
          maxLeaves: 1,
        };
      }
      return {
        summary: "free text",
        clamped: false,
        maxBytes: Infinity,
        maxLeaves: Infinity,
      };
    }
    case "array": {
      if (!hasOnlyAllowedSchemaKeys(schema, ARRAY_SCHEMA_KEYS)) {
        return {
          summary: "list",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      const maxItems = schema.maxItems;
      const minItems = schema.minItems ?? 0;
      if (
        typeof maxItems !== "number" ||
        !Number.isSafeInteger(maxItems) ||
        maxItems < 0 ||
        maxItems > MAX_CLAMPED_ARRAY_ITEMS ||
        typeof minItems !== "number" ||
        !Number.isSafeInteger(minItems) ||
        minItems < 0 ||
        minItems > maxItems
      ) {
        return {
          summary: "list",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      const itemDesc = describeSchemaNode(schema.items, depth + 1);
      if (itemDesc === null || !itemDesc.clamped) {
        return {
          summary: "list",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      const maxLeaves = maxItems === 0 ? 1 : maxItems * itemDesc.maxLeaves;
      const maxBytes =
        maxItems === 0 ? 2 : 2 + maxItems * itemDesc.maxBytes + (maxItems - 1);
      const clamped =
        maxLeaves <= MAX_CLAMPED_TOTAL_LEAVES &&
        maxBytes <= MAX_CLAMPED_TOTAL_BYTES;
      return {
        summary: `list of ${itemDesc.summary}`,
        clamped,
        maxBytes: clamped ? maxBytes : Infinity,
        maxLeaves: clamped ? maxLeaves : Infinity,
      };
    }
    case "object": {
      if (!hasOnlyAllowedSchemaKeys(schema, OBJECT_SCHEMA_KEYS)) {
        return {
          summary: "an object that may include extra fields",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      if (schema.additionalProperties !== false) {
        return {
          summary: "an object that may include extra fields",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      if (Object.hasOwn(schema, "properties") && !isPlainObject(schema.properties)) {
        return {
          summary: "an object that may include extra fields",
          clamped: false,
          maxBytes: Infinity,
          maxLeaves: Infinity,
        };
      }
      const entries = isPlainObject(schema.properties)
        ? Object.entries(schema.properties)
        : [];
      if (Object.hasOwn(schema, "required")) {
        if (
          !Array.isArray(schema.required) ||
          !schema.required.every(
            (key) =>
              typeof key === "string" &&
              isPlainObject(schema.properties) &&
              Object.hasOwn(schema.properties, key),
          )
        ) {
          return {
            summary: "an object that may include extra fields",
            clamped: false,
            maxBytes: Infinity,
            maxLeaves: Infinity,
          };
        }
      }
      if (entries.length === 0) {
        return {
          summary: "an empty object",
          clamped: true,
          maxBytes: 2,
          maxLeaves: 1,
        };
      }

      let allClamped = entries.length <= MAX_CLAMPED_OBJECT_PROPERTIES;
      let totalBytes = 2;
      let totalLeaves = 0;
      const fieldDescriptions: string[] = [];
      for (let i = 0; i < entries.length; i += 1) {
        const [name, propSchema] = entries[i]!;
        if (!SAFE_FIELD_NAME_RE.test(name)) {
          allClamped = false;
          continue;
        }
        const child = describeSchemaNode(propSchema, depth + 1);
        if (child === null || !child.clamped) {
          allClamped = false;
        } else {
          totalBytes +=
            utf8JsonByteLength(name) + 1 + child.maxBytes + (i > 0 ? 1 : 0);
          totalLeaves += child.maxLeaves;
          if (
            totalLeaves > MAX_CLAMPED_TOTAL_LEAVES ||
            totalBytes > MAX_CLAMPED_TOTAL_BYTES
          ) {
            allClamped = false;
          }
        }
        if (fieldDescriptions.length < 4) {
          const kind = child?.summary ?? "value";
          fieldDescriptions.push(`${name} (${kind})`);
        }
      }
      const clamped = allClamped;
      const maxBytes = clamped ? totalBytes : Infinity;
      const maxLeaves = clamped ? totalLeaves : Infinity;
      if (fieldDescriptions.length === 0) {
        return {
          summary: "a fixed set of fields",
          clamped,
          maxBytes,
          maxLeaves,
        };
      }
      const extraCount = entries.length - fieldDescriptions.length;
      const suffix = extraCount > 0 ? `, plus ${extraCount} more` : "";
      return {
        summary: `${fieldDescriptions.join(", ")}${suffix}`,
        clamped,
        maxBytes,
        maxLeaves,
      };
    }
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
  const described = describeSchemaNode(schema, 0);
  if (described === null) return null;
  return {
    summary: described.summary,
    clamped:
      described.clamped &&
      described.maxBytes <= MAX_CLAMPED_TOTAL_BYTES &&
      described.maxLeaves <= MAX_CLAMPED_TOTAL_LEAVES,
  };
}

interface UniformCaveatField {
  present: boolean;
  uniform: boolean;
  conflict: boolean;
  value: unknown;
  canonical: string | null;
}

interface ComputeCaveatAnalysis {
  hasActions: boolean;
  hasInvalidOrEmptyCaveat: boolean;
  hasConflict: boolean;
  functionCid: string | null;
  provenance: unknown;
  outputSchema: unknown;
  quota: unknown;
  bindingId: string | null;
  bindingIdMismatch: boolean;
}

function inspectUniformField(
  caveats: readonly Record<string, unknown>[],
  readValue: (caveat: Record<string, unknown>) => unknown,
): UniformCaveatField {
  if (caveats.length === 0) {
    return {
      present: false,
      uniform: false,
      conflict: false,
      value: undefined,
      canonical: null,
    };
  }
  let anyPresent = false;
  let allPresent = true;
  let firstCanonical: string | null = null;
  let firstValue: unknown;
  let conflict = false;

  for (const caveat of caveats) {
    const val = readValue(caveat);
    if (val === undefined) {
      allPresent = false;
      continue;
    }
    anyPresent = true;
    const encoded = canonicalComputeJson(val);
    if (encoded === null) {
      conflict = true;
      continue;
    }
    if (firstCanonical === null) {
      firstCanonical = encoded;
      firstValue = val;
    } else if (encoded !== firstCanonical) {
      conflict = true;
    }
  }

  return {
    present: anyPresent,
    uniform: allPresent && anyPresent && !conflict && firstCanonical !== null,
    conflict: conflict || (anyPresent && !allPresent),
    value: firstValue,
    canonical: firstCanonical,
  };
}

function analyzeComputeCaveats(
  grant: CapabilityGrant,
  verbs: ReadonlySet<string>,
  resourceBindingId: string | null,
): ComputeCaveatAnalysis {
  const plainCaveats: Record<string, unknown>[] = [];
  let hasActions = false;
  let hasInvalidOrEmptyCaveat = false;
  let hasDirectCidConflict = false;

  for (const action of grant.actions) {
    if (!verbs.has(verbOf(action.ability))) continue;
    hasActions = true;
    if (!Array.isArray(action.caveats) || action.caveats.length === 0) {
      hasInvalidOrEmptyCaveat = true;
      continue;
    }
    for (const caveat of action.caveats) {
      if (!isPlainObject(caveat)) {
        hasInvalidOrEmptyCaveat = true;
        continue;
      }
      if (Object.keys(caveat).length === 0) {
        hasInvalidOrEmptyCaveat = true;
      }
      if (
        Object.hasOwn(caveat, "functionCid") &&
        Object.hasOwn(caveat, "artifactCid") &&
        caveat.functionCid !== caveat.artifactCid
      ) {
        hasDirectCidConflict = true;
      }
      plainCaveats.push(caveat);
    }
  }

  const cidField = inspectUniformField(plainCaveats, (c) =>
    Object.hasOwn(c, "functionCid")
      ? c.functionCid
      : Object.hasOwn(c, "artifactCid")
        ? c.artifactCid
        : undefined,
  );
  const provField = inspectUniformField(plainCaveats, (c) =>
    Object.hasOwn(c, "provenance") ? c.provenance : undefined,
  );
  const schemaField = inspectUniformField(plainCaveats, (c) =>
    Object.hasOwn(c, "outputSchema") ? c.outputSchema : undefined,
  );
  const quotaField = inspectUniformField(plainCaveats, (c) =>
    Object.hasOwn(c, "quota") ? c.quota : undefined,
  );
  const bindingField = inspectUniformField(plainCaveats, (c) =>
    Object.hasOwn(c, "bindingId") ? c.bindingId : undefined,
  );

  let bindingId = resourceBindingId;
  let bindingIdMismatch = false;
  if (bindingField.present) {
    if (
      !bindingField.uniform ||
      typeof bindingField.value !== "string" ||
      !BINDING_ID_RE.test(bindingField.value)
    ) {
      bindingIdMismatch = true;
    } else if (
      resourceBindingId !== null &&
      bindingField.value !== resourceBindingId
    ) {
      bindingIdMismatch = true;
    } else if (bindingId === null) {
      bindingId = bindingField.value;
    }
  }

  const functionCid =
    !hasInvalidOrEmptyCaveat &&
    !hasDirectCidConflict &&
    cidField.uniform &&
    typeof cidField.value === "string" &&
    ARTIFACT_CID_RE.test(cidField.value)
      ? cidField.value
      : null;

  const hasConflict =
    hasDirectCidConflict ||
    cidField.conflict ||
    provField.conflict ||
    schemaField.conflict ||
    quotaField.conflict ||
    bindingIdMismatch;

  return {
    hasActions,
    hasInvalidOrEmptyCaveat,
    hasConflict,
    functionCid,
    provenance: !hasInvalidOrEmptyCaveat && provField.uniform ? provField.value : undefined,
    outputSchema: !hasInvalidOrEmptyCaveat && schemaField.uniform ? schemaField.value : undefined,
    quota: !hasInvalidOrEmptyCaveat && quotaField.uniform ? quotaField.value : undefined,
    bindingId,
    bindingIdMismatch,
  };
}

function matchPinnedTemplate(
  rawProv: unknown,
  functionCid: string | null,
  rawSchema: unknown,
  outputClamped: boolean,
  verifiedTemplates: ReadonlyMap<string, VerifiedComputeTemplatePin>,
): string | null {
  if (
    functionCid === null ||
    !outputClamped ||
    !isPlainObject(rawProv) ||
    rawProv.kind !== "template" ||
    typeof rawProv.templateId !== "string" ||
    !TEMPLATE_ID_RE.test(rawProv.templateId)
  ) {
    return null;
  }
  const pin = verifiedTemplates.get(rawProv.templateId);
  if (pin === undefined || pin.functionCid !== functionCid) return null;
  const canonicalSchema = canonicalComputeJson(rawSchema);
  if (canonicalSchema === null || canonicalSchema !== pin.canonicalOutputSchema) {
    return null;
  }
  return pin.templateId;
}

/**
 * Extract plain-English custom-code CID and output-schema confirmation details
 * from a `tinycloud.compute/bind` (or `*`) grant.
 */
export function extractComputeBindConfirmation(
  grant: CapabilityGrant,
  verifiedTemplates: ReadonlyMap<string, VerifiedComputeTemplatePin> = VERIFIED_COMPUTE_TEMPLATES,
): ComputeBindConfirmation | null {
  const verbs = extractComputeVerbs(grant.actions.map((a) => a.ability));
  if (verbs === null || (!verbs.has("bind") && !verbs.has("*"))) return null;

  const parsed = parseComputeResource(grant.space, grant.path);
  const resourceBindingId = parsed?.kind === "binding" ? parsed.bindingId : null;
  const isWildcard = verbs.has("*");

  const bindAnalysis = analyzeComputeCaveats(
    grant,
    new Set(["bind", "*"]),
    resourceBindingId,
  );
  let functionCid = bindAnalysis.functionCid;
  let hasCaveatIssue =
    bindAnalysis.hasInvalidOrEmptyCaveat || bindAnalysis.hasConflict;

  if (verbs.has("execute")) {
    const execAnalysis = analyzeComputeCaveats(
      grant,
      new Set(["execute"]),
      resourceBindingId,
    );
    if (
      execAnalysis.functionCid !== null &&
      functionCid !== null &&
      execAnalysis.functionCid !== functionCid
    ) {
      functionCid = null;
      hasCaveatIssue = true;
    }
  }

  const shortFunctionCid = functionCid ? abbreviateCid(functionCid) : null;
  const output = describeComputeOutputSchema(bindAnalysis.outputSchema);
  const outputSummary = output?.summary ?? null;
  const outputClamped = Boolean(
    output?.clamped && outputSummary !== null && !hasCaveatIssue,
  );

  const templateId = matchPinnedTemplate(
    bindAnalysis.provenance,
    functionCid,
    bindAnalysis.outputSchema,
    outputClamped,
    verifiedTemplates,
  );
  const isCustomCode = templateId === null;

  const warnings: string[] = [];
  if (functionCid === null) {
    warnings.push("No function ID is pinned for this binding.");
  }
  if (isCustomCode && !outputClamped) {
    warnings.push("Output shape is not restricted to fixed fields.");
  }
  if (bindAnalysis.hasConflict) {
    warnings.push("This request has conflicting function or output limits.");
  }

  const showApprovedFactNote =
    !isWildcard &&
    functionCid !== null &&
    outputClamped &&
    !hasCaveatIssue;

  if (!isCustomCode) {
    const headline = "Approve verified compute template";
    const outputPart = outputSummary
      ? ` Returns ${outputClamped ? "only " : ""}${outputSummary}.`
      : "";
    const idPart = shortFunctionCid ? ` (${shortFunctionCid})` : "";
    const tail = showApprovedFactNote ? ` ${COMPUTE_APPROVED_FACT_NOTE}` : "";
    return {
      bindingId: bindAnalysis.bindingId,
      functionCid,
      shortFunctionCid,
      isCustomCode: false,
      templateId,
      outputSummary,
      outputClamped,
      headline,
      summaryLine: `Verified template ${templateId}${idPart}.${outputPart}${tail}`,
      warnings,
    };
  }

  const headline = "Confirm custom compute function";
  const outputPart = outputSummary
    ? outputClamped
      ? ` Returns only ${outputSummary}.`
      : ` Returns ${outputSummary}. Output is not restricted to fixed fields.`
    : " Output shape is not fixed.";
  const lead = shortFunctionCid
    ? `Custom function ${shortFunctionCid}.${outputPart}`
    : `Custom compute function.${outputPart}`;
  const tail = showApprovedFactNote ? ` ${COMPUTE_APPROVED_FACT_NOTE}` : "";

  return {
    bindingId: bindAnalysis.bindingId,
    functionCid,
    shortFunctionCid,
    isCustomCode: true,
    templateId: null,
    outputSummary,
    outputClamped,
    headline,
    summaryLine: `${lead}${tail}`,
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

function uniformExecuteQuota(
  grant: CapabilityGrant,
  resourceBindingId: string | null,
): string | null {
  const analysis = analyzeComputeCaveats(
    grant,
    new Set(["execute", "*"]),
    resourceBindingId,
  );
  if (analysis.hasInvalidOrEmptyCaveat || analysis.hasConflict) return null;
  return formatComputeQuota(analysis.quota);
}

function buildExecuteDetail(
  grant: CapabilityGrant,
  resourceBindingId: string | null,
): string {
  const analysis = analyzeComputeCaveats(
    grant,
    new Set(["execute", "*"]),
    resourceBindingId,
  );
  const parts: string[] = [];
  if (!analysis.hasInvalidOrEmptyCaveat && !analysis.hasConflict) {
    const quota = formatComputeQuota(analysis.quota);
    if (quota) parts.push(`${quota}.`);
    if (analysis.functionCid) {
      parts.push(`Pinned function ${abbreviateCid(analysis.functionCid)}.`);
    }
    const output = describeComputeOutputSchema(analysis.outputSchema);
    if (analysis.functionCid && output?.clamped) {
      parts.push(`Returns only ${output.summary}.`);
      parts.push(COMPUTE_APPROVED_FACT_NOTE);
      return parts.join(" ");
    }
  }
  parts.push(COMPUTE_EXECUTE_NOTE);
  return parts.join(" ");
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
  verifiedTemplates: ReadonlyMap<string, VerifiedComputeTemplatePin> = VERIFIED_COMPUTE_TEMPLATES,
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
  const resourceBindingId = parsed.kind === "binding" ? parsed.bindingId : null;
  const bindConfirmation = extractComputeBindConfirmation(
    grant,
    verifiedTemplates,
  );
  const executeQuota = verbs.has("execute") || verbs.has("*")
    ? uniformExecuteQuota(grant, resourceBindingId)
    : null;

  if (verbs.has("*")) {
    const parts = [
      "Can upload, connect, run, and list compute functions in this space.",
    ];
    if (bindConfirmation) parts.push(bindConfirmation.summaryLine);
    if (executeQuota) parts.push(`${executeQuota}.`);
    return [
      {
        primaryText: `Manage and run ${owner}compute functions`,
        detail: parts.join(" "),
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
          detail: bindConfirmation!.summaryLine,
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
          detail: buildExecuteDetail(grant, resourceBindingId),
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

  let detail: string | undefined;
  if (bindConfirmation) {
    if (executeQuota) {
      const hasApprovedNote = bindConfirmation.summaryLine.endsWith(
        COMPUTE_APPROVED_FACT_NOTE,
      );
      if (hasApprovedNote) {
        const prefix = bindConfirmation.summaryLine
          .slice(0, -COMPUTE_APPROVED_FACT_NOTE.length)
          .trimEnd();
        detail = `${prefix} ${executeQuota}. ${COMPUTE_APPROVED_FACT_NOTE}`;
      } else {
        detail = `${bindConfirmation.summaryLine} ${executeQuota}.`;
      }
    } else {
      detail = bindConfirmation.summaryLine;
    }
  } else if (verbs.has("execute")) {
    detail = buildExecuteDetail(grant, resourceBindingId);
  }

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
