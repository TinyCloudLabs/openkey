// Compute over Data capability review tests (`tinycloud.compute/*`).
// Covers all 5 verbs (`deploy`, `bind`, `execute`, `list`, `*`) individually and
// in combinations, custom-code CID/output-schema confirmation, execute quotas,
// yearly batch renewal copy, and fail-closed rejection on invalid shapes.

import { describe, expect, it } from "bun:test";

import {
  COMPUTE_APPROVED_FACT_NOTE,
  COMPUTE_BATCH_RENEWAL_COPY,
  COMPUTE_EXECUTE_NOTE,
  COMPUTE_PRIVACY_FRAMING,
  FAMILY_LABEL,
  abbreviateCid,
  buildComputeStatements,
  buildStatement,
  buildStatements,
  buildSummaryStatements,
  canonicalComputeJson,
  computeBatchRenewalSummary,
  defaultSelection,
  describeComputeOutputSchema,
  extractComputeBindConfirmation,
  formatComputeQuota,
  grantReachesSecretDataOrDecryption,
  parseCapabilityReview,
  parseComputeResource,
  renewalEntryVerdict,
  sensitiveSummaryCount,
  type CapabilityGrant,
  type CapabilityReviewModel,
  type VerifiedComputeTemplatePin,
} from "../src/index.js";
import { FIXTURE_META, makeRecapResource, siweWithResources } from "./fixtures/index.js";

const SIGNER = FIXTURE_META.address;
const CHAIN = FIXTURE_META.chainId;
const OTHER = "0x2222222222222222222222222222222222222222";
const PERSONAL_SPACE = `tinycloud:pkh:eip155:${CHAIN}:${SIGNER}:personal`;
const DEFAULT_SPACE = `tinycloud:pkh:eip155:${CHAIN}:${SIGNER}:default`;
const OTHER_SPACE = `tinycloud:pkh:eip155:${CHAIN}:${OTHER}:personal`;
const SECRETS_SPACE = `tinycloud:pkh:eip155:${CHAIN}:${SIGNER}:secrets`;
const BIOMETRICS_SPACE = `tinycloud:pkh:eip155:${CHAIN}:${SIGNER}:biometrics`;

const VALID_CID = "bafkreigw2eyevaox3iiymlamg3uwmm7ipldvfytdmncmaomvk4y5x6nip4";

function modelFor(
  att: Record<string, Record<string, unknown[]>>,
  signerOverride?: { address?: string; chainId?: number },
): CapabilityReviewModel {
  return parseCapabilityReview({
    message: siweWithResources([makeRecapResource(att)]),
    signer: {
      label: "Managed key",
      address: signerOverride?.address ?? SIGNER,
      chainId: signerOverride?.chainId ?? CHAIN,
      provenance: "managed",
    },
    editable: true,
    metadataTrust: { status: "unsigned", reason: "no manifest" },
    reason: { text: "", source: "none" },
    requester: {
      displayName: "cod-location.tinycloud.site",
      verifiedOrigin: "https://cod-location.tinycloud.site",
      appId: null,
      manifestName: null,
      manifestNameProvenance: "none",
      manifestId: null,
      manifestIdProvenance: "none",
      manifestDigest: null,
      domainWarning: false,
      originWarning: false,
    },
    requesterAddress: null,
    requesterVerified: false,
  });
}

function grantFor(
  resource: string,
  abilities: Record<string, unknown[]>,
  signerOverride?: { address?: string; chainId?: number },
): CapabilityGrant {
  const model = modelFor({ [resource]: abilities }, signerOverride);
  expect(model.permissions).toHaveLength(1);
  return model.permissions[0]!;
}

describe("parseComputeResource", () => {
  it("parses space, artifact, and binding resources strictly", () => {
    expect(parseComputeResource(PERSONAL_SPACE, "")).toEqual({
      kind: "space",
      chainId: String(CHAIN),
      ownerAddress: SIGNER.toLowerCase(),
      spaceName: "personal",
    });
    expect(parseComputeResource(PERSONAL_SPACE, "artifacts/")).toMatchObject({
      kind: "artifacts-prefix",
    });
    expect(parseComputeResource(PERSONAL_SPACE, `artifacts/${VALID_CID}`)).toMatchObject({
      kind: "artifact",
      artifactCid: VALID_CID,
    });
    expect(parseComputeResource(PERSONAL_SPACE, "bindings/")).toMatchObject({
      kind: "bindings-prefix",
    });
    expect(parseComputeResource(PERSONAL_SPACE, "bindings/am-i-in-region")).toMatchObject({
      kind: "binding",
      bindingId: "am-i-in-region",
    });
  });

  it("rejects secrets, biometrics, traversal, uppercase CIDs, and invalid paths", () => {
    expect(parseComputeResource(SECRETS_SPACE, "bindings/am-i-in-region")).toBeNull();
    expect(parseComputeResource(BIOMETRICS_SPACE, "bindings/am-i-in-region")).toBeNull();
    expect(parseComputeResource("personal", "bindings/am-i-in-region")).toBeNull();
    expect(parseComputeResource(PERSONAL_SPACE, "artifacts/TOO-SHORT")).toBeNull();
    expect(parseComputeResource(PERSONAL_SPACE, "bindings/../etc")).toBeNull();
    expect(parseComputeResource(PERSONAL_SPACE, "bindings/foo/bar")).toBeNull();
    expect(parseComputeResource(PERSONAL_SPACE, "unknown/path")).toBeNull();
  });
});

describe("tinycloud.compute/* classification, severity, and statements", () => {
  it("exposes the compute family label and covers all 5 verbs", () => {
    expect(FAMILY_LABEL.compute).toBe("Compute functions");

    const listGrant = grantFor(`${PERSONAL_SPACE}/compute/bindings/`, {
      "tinycloud.compute/list": [{}],
    });
    expect(listGrant).toMatchObject({
      family: "compute",
      severity: "standard",
      ownedBySelf: true,
      displayLabel: "List compute functions",
    });
    expect(buildStatement(listGrant).primaryText).toBe("List your compute functions");
    expect(grantReachesSecretDataOrDecryption(listGrant)).toBe(false);

    const deployGrant = grantFor(`${PERSONAL_SPACE}/compute/artifacts/${VALID_CID}`, {
      "tinycloud.compute/deploy": [{}],
    });
    expect(deployGrant).toMatchObject({
      family: "compute",
      severity: "attention",
      displayLabel: "Upload a compute function",
    });
    const deployRow = buildStatement(deployGrant);
    expect(deployRow.primaryText).toBe("Upload your compute function");
    expect(deployRow.detail).toContain(abbreviateCid(VALID_CID));

    const bindGrant = grantFor(`${PERSONAL_SPACE}/compute/bindings/am-i-in-region`, {
      "tinycloud.compute/bind": [
        {
          functionCid: VALID_CID,
          provenance: { kind: "custom" },
          outputSchema: {
            type: "object",
            required: ["present"],
            properties: { present: { type: "boolean" } },
            additionalProperties: false,
          },
        },
      ],
    });
    expect(bindGrant).toMatchObject({
      family: "compute",
      severity: "sensitive",
      displayLabel: "Connect compute function to data",
    });
    const bindRow = buildStatement(bindGrant);
    expect(bindRow.primaryText).toBe("Connect `am-i-in-region` to your data");
    expect(bindRow.codeSpans).toBe(true);
    expect(bindRow.detail).toContain(`Custom function ${abbreviateCid(VALID_CID)}`);
    expect(bindRow.detail).toContain("Returns only present (yes or no)");
    expect(bindRow.detail).toContain(COMPUTE_APPROVED_FACT_NOTE);

    const executeGrant = grantFor(`${PERSONAL_SPACE}/compute/bindings/am-i-in-region`, {
      "tinycloud.compute/execute": [
        {
          functionCid: VALID_CID,
          quota: { maxInvocations: 6, window: "P1D", scope: "per-principal" },
        },
      ],
    });
    expect(executeGrant).toMatchObject({
      family: "compute",
      severity: "attention",
      displayLabel: "Run a compute function",
    });
    const executeRow = buildStatement(executeGrant);
    expect(executeRow.primaryText).toBe("Run your function `am-i-in-region`");
    expect(executeRow.detail).toContain("Up to 6 runs per day");
    expect(executeRow.detail).toContain(COMPUTE_EXECUTE_NOTE);
    expect(executeRow.detail).not.toContain(COMPUTE_APPROVED_FACT_NOTE);

    const wildcardGrant = grantFor(`${PERSONAL_SPACE}/compute`, {
      "tinycloud.compute/*": [{}],
    });
    expect(wildcardGrant).toMatchObject({
      family: "compute",
      severity: "sensitive",
      displayLabel: "Manage and run compute functions",
    });
    expect(buildStatement(wildcardGrant).primaryText).toBe(
      "Manage and run your compute functions",
    );
  });

  it("handles all non-empty combinations of deploy/bind/execute/list cleanly", () => {
    const verbs = ["deploy", "bind", "execute", "list"] as const;
    const subsets = verbs.reduce<string[][]>(
      (acc, verb) => [...acc, ...acc.map((s) => [...s, verb])],
      [[]],
    ).slice(1);

    for (const subset of subsets) {
      const abilities = Object.fromEntries(
        subset.map((v) => [`tinycloud.compute/${v}`, [{}]]),
      );
      const grant = grantFor(`${PERSONAL_SPACE}/compute/bindings/do-i-trust`, abilities);
      expect(grant.family).toBe("compute");
      const rows = buildStatements(grant);
      expect(rows).toHaveLength(1);
      expect(rows[0]!.showsRawText).toBeUndefined();
      if (subset.includes("bind")) expect(grant.severity).toBe("sensitive");
    }
  });

  it("handles another user's compute resources with elevated severity and honest wording", () => {
    const otherList = grantFor(`${OTHER_SPACE}/compute/bindings/`, {
      "tinycloud.compute/list": [{}],
    });
    expect(otherList.family).toBe("compute");
    expect(otherList.ownedBySelf).toBe(false);
    expect(otherList.severity).toBe("attention");
    expect(buildStatement(otherList).primaryText).toBe(
      "List another user's compute functions",
    );

    const otherExecute = grantFor(`${OTHER_SPACE}/compute/bindings/am-i-in-region`, {
      "tinycloud.compute/execute": [{}],
    });
    expect(otherExecute.ownedBySelf).toBe(false);
    expect(otherExecute.severity).toBe("attention");
    expect(buildStatement(otherExecute).primaryText).toBe(
      "Run another user's function `am-i-in-region`",
    );
  });

  it("supports 1-click multi-grant Compute over Data setup alongside SQL/KV reads", () => {
    const model = modelFor({
      [`${PERSONAL_SPACE}/compute/artifacts/${VALID_CID}`]: {
        "tinycloud.compute/deploy": [{}],
      },
      [`${PERSONAL_SPACE}/compute/bindings/am-i-in-region`]: {
        "tinycloud.compute/bind": [
          {
            functionCid: VALID_CID,
            provenance: {
              kind: "verified-template",
              templateId: "tinycloud.std/geofence-boolean@1.0.0",
            },
            outputSchema: {
              type: "object",
              properties: { present: { type: "boolean" } },
              additionalProperties: false,
            },
          },
        ],
        "tinycloud.compute/execute": [{}],
      },
      [`${DEFAULT_SPACE}/sql/telemetry`]: {
        "tinycloud.sql/read": [{}],
      },
    });
    const selected = model.permissions.filter((g) =>
      g.actions.some((a) => defaultSelection(model).has(a.id)),
    );
    const summary = buildSummaryStatements(selected);
    expect(summary.map((row) => row.primaryText)).toEqual([
      "Upload your compute function",
      "Connect and run your function `am-i-in-region`",
      "Read application data",
    ]);
    expect(sensitiveSummaryCount(summary)).toBe(1);
    const bindSummary = summary[1]!;
    expect(bindSummary.detail).toContain(`Custom function ${abbreviateCid(VALID_CID)}`);
    expect(bindSummary.detail).not.toContain("Verified template");
    expect(bindSummary.detail).toContain("Returns only present (yes or no)");
    expect(bindSummary.detail).toContain(COMPUTE_APPROVED_FACT_NOTE);
  });

  it("fails closed on unknown compute verbs, secrets space, service mismatch, or unowned claims", () => {
    const unknownVerb = grantFor(`${PERSONAL_SPACE}/compute/bindings/am-i-in-region`, {
      "tinycloud.compute/drop": [{}],
    });
    expect(unknownVerb.family).toBe("unknown");
    expect(unknownVerb.severity).toBe("sensitive");
    expect(buildStatement(unknownVerb).showsRawText).toBe(true);

    const secretsCompute = grantFor(`${SECRETS_SPACE}/compute/bindings/am-i-in-region`, {
      "tinycloud.compute/execute": [{}],
    });
    expect(secretsCompute.family).toBe("unknown");
    expect(secretsCompute.severity).toBe("sensitive");

    const mismatched = grantFor(`${PERSONAL_SPACE}/kv/bindings/am-i-in-region`, {
      "tinycloud.compute/execute": [{}],
    });
    expect(mismatched.serviceMismatch).toBe(true);
    expect(mismatched.family).toBe("unknown");
    expect(buildStatement(mismatched).showsRawText).toBe(true);

    const wrongChain = grantFor(`${PERSONAL_SPACE}/compute/bindings/am-i-in-region`, {
      "tinycloud.compute/execute": [{}],
    }, { chainId: 8453 });
    expect(wrongChain.ownedBySelf).toBe(false);
    expect(buildStatement(wrongChain).primaryText).not.toContain("your");
  });
});

describe("custom-code CID, output-schema, quota, and batch renewal helpers", () => {
  it("extracts custom-code CID, schema clamping status, and missing-CID warnings", () => {
    const missingCidGrant = grantFor(`${PERSONAL_SPACE}/compute/bindings/custom-fn`, {
      "tinycloud.compute/bind": [
        {
          outputSchema: {
            type: "object",
            properties: { note: { type: "string" } },
          },
        },
      ],
    });
    const confirmation = extractComputeBindConfirmation(missingCidGrant)!;
    expect(confirmation.isCustomCode).toBe(true);
    expect(confirmation.headline).toBe("Confirm custom compute function");
    expect(confirmation.outputClamped).toBe(false);
    expect(confirmation.warnings).toEqual([
      "No function ID is pinned for this binding.",
      "Output shape is not restricted to fixed fields.",
    ]);
  });

  it("formats quotas and output schemas cleanly", () => {
    expect(formatComputeQuota({ maxInvocations: 1, window: "PT1H" })).toBe(
      "Up to 1 run per hour",
    );
    expect(formatComputeQuota({ maxInvocations: 20, window: "lifetime" })).toBe(
      "Up to 20 runs total",
    );
    expect(formatComputeQuota({ maxInvocations: 0, window: "P1D" })).toBeNull();
    expect(formatComputeQuota({ maxInvocations: 5, window: "P99D" })).toBeNull();

    expect(
      describeComputeOutputSchema({
        type: "object",
        properties: {
          trusted: { type: "boolean" },
          tier: { type: "string", enum: ["a", "b"] },
        },
        additionalProperties: false,
      }),
    ).toEqual({
      summary: "trusted (yes or no), tier (a or b)",
      clamped: true,
    });
  });

  it("renders yearly batch renewal copy and handles empty targets", () => {
    const renewal = computeBatchRenewalSummary({
      targets: [
        { label: "Location Check", bindingId: "am-i-in-region" },
        { label: "Trust Check", bindingId: "do-i-trust" },
      ],
    });
    expect(renewal.empty).toBe(false);
    expect(renewal.headline).toBe("Renew 2 compute connections for 1 year");
    expect(renewal.summary).toBe(
      "Refreshes Location Check and Trust Check in one approval for 1 year.",
    );
    expect(renewal.noBackgroundRefreshNote).toBe(
      COMPUTE_BATCH_RENEWAL_COPY.noBackgroundRefreshNote,
    );
    expect(renewal.privacyNote).toBe(COMPUTE_PRIVACY_FRAMING);

    const emptyRenewal = computeBatchRenewalSummary({ targets: [] });
    expect(emptyRenewal.empty).toBe(true);
    expect(emptyRenewal.headline).toBe(COMPUTE_BATCH_RENEWAL_COPY.noTargetsHeadline);
  });

  it("buildComputeStatements fails closed if called on non-compute family", () => {
    const kvGrant = grantFor(`${PERSONAL_SPACE}/kv/notes/`, {
      "tinycloud.kv/get": [{}],
    });
    expect(buildComputeStatements(kvGrant)).toBeNull();
  });

  it("requires pinned template tuple (templateId, functionCid, canonical schema) before treating template provenance as verified", () => {
    const schema = {
      type: "object",
      properties: { present: { type: "boolean" } },
      additionalProperties: false,
    };
    const templateId = "tinycloud.std/geofence-boolean@1.0.0";
    const pins = new Map<string, VerifiedComputeTemplatePin>([
      [
        templateId,
        {
          templateId,
          functionCid: VALID_CID,
          canonicalOutputSchema: canonicalComputeJson(schema)!,
        },
      ],
    ]);

    const matchingBind = grantFor(`${PERSONAL_SPACE}/compute/bindings/am-i-in-region`, {
      "tinycloud.compute/bind": [
        {
          functionCid: VALID_CID,
          provenance: { kind: "template", templateId },
          outputSchema: schema,
        },
      ],
    });
    const verified = extractComputeBindConfirmation(matchingBind, pins)!;
    expect(verified.isCustomCode).toBe(false);
    expect(verified.templateId).toBe(templateId);
    expect(verified.headline).toBe("Approve verified compute template");
    const verifiedRow = buildComputeStatements(matchingBind, pins)![0]!;
    expect(verifiedRow.detail).toContain(`Verified template ${templateId}`);
    expect(verifiedRow.detail).toContain(COMPUTE_APPROVED_FACT_NOTE);

    // Altered CID or schema falls back to unverified custom code even with same templateId
    const secondCid = `bafkrei${"a".repeat(52)}`;
    const wrongCidBind = grantFor(`${PERSONAL_SPACE}/compute/bindings/am-i-in-region`, {
      "tinycloud.compute/bind": [
        {
          functionCid: secondCid,
          provenance: { kind: "template", templateId },
          outputSchema: schema,
        },
      ],
    });
    const unpinnedCid = extractComputeBindConfirmation(wrongCidBind, pins)!;
    expect(unpinnedCid.isCustomCode).toBe(true);
    expect(unpinnedCid.templateId).toBeNull();

    const alteredSchemaBind = grantFor(`${PERSONAL_SPACE}/compute/bindings/am-i-in-region`, {
      "tinycloud.compute/bind": [
        {
          functionCid: VALID_CID,
          provenance: { kind: "template", templateId },
          outputSchema: {
            type: "object",
            properties: { present: { type: "boolean" }, extra: { type: "boolean" } },
            additionalProperties: false,
          },
        },
      ],
    });
    const unpinnedSchema = extractComputeBindConfirmation(alteredSchemaBind, pins)!;
    expect(unpinnedSchema.isCustomCode).toBe(true);
    expect(unpinnedSchema.templateId).toBeNull();
  });

  it("tightens CID validation, schema clamping, reassurance gating, multi-caveat disjunctions, and combined bind+execute quota", () => {
    expect(parseComputeResource(PERSONAL_SPACE, "artifacts/QmInvalidLegacyCid000000000000000000000000")).toBeNull();
    expect(parseComputeResource(PERSONAL_SPACE, "artifacts/BAFKREIGW2EYEVA")).toBeNull();
    expect(parseComputeResource(PERSONAL_SPACE, `artifacts/b${"a".repeat(31)}`)?.kind).toBe("artifact");

    // Unclamped schemas: patternProperties, unevaluatedProperties, missing additionalProperties, free text, unbounded array, >4th property unclamped
    expect(
      describeComputeOutputSchema({
        type: "object",
        properties: { ok: { type: "boolean" } },
        patternProperties: { "^x_": { type: "string" } },
        additionalProperties: false,
      })?.clamped,
    ).toBe(false);
    expect(
      describeComputeOutputSchema({
        type: "object",
        properties: { ok: { type: "boolean" } },
        unevaluatedProperties: false,
        additionalProperties: false,
      })?.clamped,
    ).toBe(false);
    expect(
      describeComputeOutputSchema({
        type: "object",
        properties: { ok: { type: "boolean" } },
      })?.clamped,
    ).toBe(false);
    expect(describeComputeOutputSchema({ type: "string" })?.clamped).toBe(false);
    expect(
      describeComputeOutputSchema({
        type: "array",
        items: { type: "boolean" },
      })?.clamped,
    ).toBe(false);
    const fifthPropertyOpen = describeComputeOutputSchema({
      type: "object",
      properties: {
        f1: { type: "boolean" },
        f2: { type: "boolean" },
        f3: { type: "boolean" },
        f4: { type: "boolean" },
        f5: { type: "string" },
      },
      additionalProperties: false,
    });
    expect(fifthPropertyOpen?.clamped).toBe(false);

    // COMPUTE_APPROVED_FACT_NOTE appears only on closed, pinned, single/combined non-wildcard bindings
    for (const grant of [
      grantFor(`${PERSONAL_SPACE}/compute/bindings/custom`, { "tinycloud.compute/bind": [{}] }),
      grantFor(`${PERSONAL_SPACE}/compute`, {
        "tinycloud.compute/*": [
          {
            functionCid: VALID_CID,
            outputSchema: {
              type: "object",
              properties: { ok: { type: "boolean" } },
              additionalProperties: false,
            },
          },
        ],
      }),
      grantFor(`${PERSONAL_SPACE}/compute/bindings/open`, {
        "tinycloud.compute/bind": [
          {
            functionCid: VALID_CID,
            outputSchema: {
              type: "object",
              properties: { note: { type: "string" } },
              additionalProperties: false,
            },
          },
        ],
      }),
    ]) {
      expect(buildStatement(grant).detail).not.toContain(COMPUTE_APPROVED_FACT_NOTE);
    }

    // Multi-caveat disjunctions fail closed on empty {}, non-object, or conflicting CID/schema/quota
    const mixedEmptyBind = grantFor(`${PERSONAL_SPACE}/compute/bindings/mixed`, {
      "tinycloud.compute/bind": [
        {
          functionCid: VALID_CID,
          outputSchema: {
            type: "object",
            properties: { ok: { type: "boolean" } },
            additionalProperties: false,
          },
        },
        {},
      ],
    });
    const mixedConfirm = extractComputeBindConfirmation(mixedEmptyBind)!;
    expect(mixedConfirm.functionCid).toBeNull();
    expect(mixedConfirm.outputClamped).toBe(false);
    expect(buildStatement(mixedEmptyBind).detail).not.toContain(COMPUTE_APPROVED_FACT_NOTE);

    const conflictingCidBind = grantFor(`${PERSONAL_SPACE}/compute/bindings/conflict`, {
      "tinycloud.compute/bind": [
        {
          functionCid: VALID_CID,
          outputSchema: { type: "boolean" },
        },
        {
          functionCid: `bafkrei${"b".repeat(52)}`,
          outputSchema: { type: "boolean" },
        },
      ],
    });
    const conflictConfirm = extractComputeBindConfirmation(conflictingCidBind)!;
    expect(conflictConfirm.functionCid).toBeNull();
    expect(conflictConfirm.warnings).toContain(
      "This request has conflicting function or output limits.",
    );

    const conflictingQuotaExec = grantFor(`${PERSONAL_SPACE}/compute/bindings/conflict-quota`, {
      "tinycloud.compute/execute": [
        { functionCid: VALID_CID, quota: { maxInvocations: 6, window: "P1D" } },
        "bad-caveat",
      ],
    });
    expect(buildStatement(conflictingQuotaExec).detail).not.toContain("Up to 6 runs per day");

    // Combined bind + execute keeps execute quota visible
    const combinedQuota = grantFor(`${PERSONAL_SPACE}/compute/bindings/am-i-in-region`, {
      "tinycloud.compute/bind": [
        {
          functionCid: VALID_CID,
          outputSchema: {
            type: "object",
            properties: { present: { type: "boolean" } },
            additionalProperties: false,
          },
        },
      ],
      "tinycloud.compute/execute": [
        {
          functionCid: VALID_CID,
          quota: { maxInvocations: 6, window: "P1D" },
        },
      ],
    });
    const combinedRow = buildStatement(combinedQuota);
    expect(combinedRow.detail).toContain("Up to 6 runs per day");
    expect(combinedRow.detail).toContain(COMPUTE_APPROVED_FACT_NOTE);
  });

  it("keeps SECRETS, biometrics, and mismatch sensitive with distinct summary rows", () => {
    const upperSecretsSpace = `tinycloud:pkh:eip155:${CHAIN}:${SIGNER}:SECRETS`;
    const upperSecrets = grantFor(`${upperSecretsSpace}/compute/bindings/am-i-in-region`, {
      "tinycloud.compute/execute": [{}],
    });
    expect(upperSecrets.severity).toBe("sensitive");
    expect(buildStatement(upperSecrets).primaryText).toBe(
      "Run compute functions on your secrets",
    );
    expect(
      renewalEntryVerdict({
        service: "tinycloud.compute",
        space: upperSecretsSpace,
        path: "bindings/am-i-in-region",
        actions: ["tinycloud.compute/execute"],
      }),
    ).toBe("confirm");

    const bio = grantFor(`${BIOMETRICS_SPACE}/compute/bindings/face-check`, {
      "tinycloud.compute/execute": [{}],
    });
    expect(bio.severity).toBe("sensitive");
    expect(
      renewalEntryVerdict({
        service: "tinycloud.compute",
        space: BIOMETRICS_SPACE,
        path: "bindings/face-check",
        actions: ["tinycloud.compute/execute"],
      }),
    ).toBe("confirm");

    const mismatch = grantFor(`${PERSONAL_SPACE}/kv/bindings/am-i-in-region`, {
      "tinycloud.compute/bind": [{}],
    });
    expect(mismatch.severity).toBe("sensitive");

    // Two compute binds on different CIDs keep distinct summary rows
    const secondCid = `bafkrei${"c".repeat(52)}`;
    const model = modelFor({
      [`${PERSONAL_SPACE}/compute/artifacts/${VALID_CID}`]: {
        "tinycloud.compute/deploy": [{}],
      },
      [`${PERSONAL_SPACE}/compute/artifacts/${secondCid}`]: {
        "tinycloud.compute/deploy": [{}],
      },
    });
    const summary = buildSummaryStatements(model.permissions);
    expect(summary).toHaveLength(2);
    const details = summary.map((row) => row.detail);
    expect(details.some((d) => d?.includes(abbreviateCid(VALID_CID)))).toBe(true);
    expect(details.some((d) => d?.includes(abbreviateCid(secondCid)))).toBe(true);
  });

  it("enforces strict output-schema leaf and budget clamping on numbers, strings, arrays, and nested objects", () => {
    // Unbounded integers and any non-enumerated floating-point numbers are unclamped
    expect(describeComputeOutputSchema({ type: "integer" })?.clamped).toBe(false);
    expect(describeComputeOutputSchema({ type: "integer", minimum: 0 })?.clamped).toBe(false);
    expect(describeComputeOutputSchema({ type: "integer", maximum: 100 })?.clamped).toBe(false);
    expect(describeComputeOutputSchema({ type: "integer", minimum: 0, maximum: 100 })?.clamped).toBe(true);

    expect(describeComputeOutputSchema({ type: "number" })?.clamped).toBe(false);
    expect(describeComputeOutputSchema({ type: "number", minimum: 0, maximum: 1 })?.clamped).toBe(false);
    expect(describeComputeOutputSchema({ type: "number", enum: [0.5, 1.5] })?.clamped).toBe(true);
    expect(describeComputeOutputSchema({ type: "number", const: 1.5 })?.clamped).toBe(true);

    // Bounded short strings clamp only up to 64 chars
    expect(describeComputeOutputSchema({ type: "string", maxLength: 32 })?.clamped).toBe(true);
    expect(describeComputeOutputSchema({ type: "string", maxLength: 65 })?.clamped).toBe(false);
    expect(describeComputeOutputSchema({ type: "string", const: "x".repeat(65) })?.clamped).toBe(false);

    // Array maxItems and nested total leaf/byte budgets block large allocations
    expect(
      describeComputeOutputSchema({
        type: "array",
        maxItems: 1_000_000,
        items: { type: "number" },
      })?.clamped,
    ).toBe(false);
    expect(
      describeComputeOutputSchema({
        type: "array",
        maxItems: 1_000_000,
        items: { type: "boolean" },
      })?.clamped,
    ).toBe(false);
    expect(
      describeComputeOutputSchema({
        type: "array",
        maxItems: 17,
        items: { type: "boolean" },
      })?.clamped,
    ).toBe(false);
    expect(
      describeComputeOutputSchema({
        type: "array",
        maxItems: 16,
        items: { type: "boolean" },
      })?.clamped,
    ).toBe(true);

    // Nested arrays / object-in-array exceeding 32 leaves or 1024 bytes are unclamped
    expect(
      describeComputeOutputSchema({
        type: "array",
        maxItems: 16,
        items: {
          type: "array",
          maxItems: 16,
          items: { type: "boolean" },
        },
      })?.clamped,
    ).toBe(false);
    expect(
      describeComputeOutputSchema({
        type: "array",
        maxItems: 16,
        items: {
          type: "object",
          properties: {
            a: { type: "integer", minimum: 0, maximum: 10 },
            b: { type: "integer", minimum: 0, maximum: 10 },
            c: { type: "integer", minimum: 0, maximum: 10 },
          },
          additionalProperties: false,
        },
      })?.clamped,
    ).toBe(false);
    expect(
      describeComputeOutputSchema({
        type: "array",
        maxItems: 16,
        items: { type: "string", maxLength: 64 },
      })?.clamped,
    ).toBe(false);

    const tooManyProps: Record<string, unknown> = {};
    for (let i = 0; i < 17; i += 1) {
      tooManyProps[`k${i}`] = { type: "boolean" };
    }
    expect(
      describeComputeOutputSchema({
        type: "object",
        properties: tooManyProps,
        additionalProperties: false,
      })?.clamped,
    ).toBe(false);

    // Unclamped schemas never render COMPUTE_APPROVED_FACT_NOTE
    for (const outputSchema of [
      { type: "number", minimum: 0, maximum: 1 },
      { type: "integer", minimum: 0 },
      { type: "array", maxItems: 1_000_000, items: { type: "number" } },
      {
        type: "array",
        maxItems: 16,
        items: { type: "array", maxItems: 16, items: { type: "boolean" } },
      },
    ]) {
      const grant = grantFor(`${PERSONAL_SPACE}/compute/bindings/unbounded`, {
        "tinycloud.compute/bind": [
          {
            functionCid: VALID_CID,
            outputSchema,
          },
        ],
      });
      expect(extractComputeBindConfirmation(grant)?.outputClamped).toBe(false);
      expect(buildStatement(grant).detail).not.toContain(COMPUTE_APPROVED_FACT_NOTE);
    }

    const boundedIntGrant = grantFor(`${PERSONAL_SPACE}/compute/bindings/bounded-int`, {
      "tinycloud.compute/bind": [
        {
          functionCid: VALID_CID,
          outputSchema: { type: "integer", minimum: 1, maximum: 5 },
        },
      ],
    });
    expect(extractComputeBindConfirmation(boundedIntGrant)?.outputClamped).toBe(true);
    expect(buildStatement(boundedIntGrant).detail).toContain(COMPUTE_APPROVED_FACT_NOTE);
  });
});
