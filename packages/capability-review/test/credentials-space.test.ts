// Canonical TinyCloud `credentials` space capability review tests (TC-4759).
// Verifies plain-English wording, severity tiers, same-space summary merging,
// dynamic narrowing when actions are unchecked, and fail-closed handling for
// non-canonical paths, wrong owners/chains, secrets paths, and unknown verbs.

import { describe, expect, it } from "bun:test";

import {
  CAPABILITIES_READ_STATEMENT,
  buildStatement,
  buildStatements,
  buildSummaryStatements,
  credentialsSpaceStatement,
  defaultSelection,
  grantReachesSecretDataOrDecryption,
  parseCapabilityReview,
  sensitiveSummaryCount,
  type CapabilityGrant,
  type CapabilityReviewModel,
} from "../src/index.js";
import { FIXTURE_META, makeRecapResource, siweWithResources } from "./fixtures/index.js";

const SIGNER = FIXTURE_META.address;
const SIGNER_LOWER = SIGNER.toLowerCase();
const CHAIN = FIXTURE_META.chainId;
const OTHER = "0x2222222222222222222222222222222222222222";
const OWN_CREDENTIALS = `tinycloud:pkh:eip155:${CHAIN}:${SIGNER}:credentials`;
const OTHER_CREDENTIALS = `tinycloud:pkh:eip155:${CHAIN}:${OTHER}:credentials`;
const kv = (verb: string) => `tinycloud.kv/${verb}`;

function modelFor(
  att: Record<string, string[]>,
  signerOverride?: { address?: string; chainId?: number },
): CapabilityReviewModel {
  return parseCapabilityReview({
    message: siweWithResources([
      makeRecapResource(
        Object.fromEntries(
          Object.entries(att).map(([resource, abilities]) => [
            resource,
            Object.fromEntries(abilities.map((ability) => [ability, [{}]])),
          ]),
        ),
      ),
    ]),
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
      displayName: "artful-reed-0f25be.tinycloud.site",
      verifiedOrigin: "https://artful-reed-0f25be.tinycloud.site",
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
  att: Record<string, string[]>,
  signerOverride?: { address?: string; chainId?: number },
): CapabilityGrant {
  const grants = modelFor(att, signerOverride).permissions;
  if (grants.length !== 1) throw new Error(`expected 1 grant, got ${grants.length}`);
  return grants[0]!;
}

function summaryFor(model: CapabilityReviewModel, excludeIds: ReadonlySet<string> = new Set()) {
  const selection = defaultSelection(model);
  const selected = model.permissions.flatMap((grant) => {
    const actions = grant.actions.filter(
      (action) => selection.has(action.id) && !excludeIds.has(action.id),
    );
    return actions.length > 0 ? [{ ...grant, actions }] : [];
  });
  return buildSummaryStatements(selected);
}

describe("tinycloud.site credential-gated approval request", () => {
  const GATE_ATT = {
    [`${OWN_CREDENTIALS}/kv/v1/held/${SIGNER_LOWER}/`]: [kv("get"), kv("list"), kv("put")],
    [`${OWN_CREDENTIALS}/kv/v1/records/`]: [kv("get"), kv("list")],
    [`${OWN_CREDENTIALS}/capabilities`]: ["tinycloud.capabilities/read"],
  };

  it("classifies both credential KV grants clearly and merges them into one summary row", () => {
    const model = modelFor(GATE_ATT);
    const held = model.permissions.find((g) => g.path === `v1/held/${SIGNER_LOWER}/`)!;
    const records = model.permissions.find((g) => g.path === "v1/records/")!;
    const caps = model.permissions.find((g) => g.service === "tinycloud.capabilities")!;

    expect(held).toMatchObject({
      family: "credentials",
      severity: "sensitive",
      ownedBySelf: true,
      displayLabel: "Read and change your credentials",
    });
    expect(records).toMatchObject({
      family: "credentials",
      severity: "attention",
      ownedBySelf: true,
      displayLabel: "Read your credentials",
    });
    expect(caps).toMatchObject({
      family: "bootstrap-capabilities",
      severity: "standard",
    });

    // Individual grant statements remain faithful for Advanced details.
    expect(buildStatement(held).primaryText).toBe("Read and change your credentials");
    expect(buildStatement(records).primaryText).toBe("Read your credentials");
    expect(buildStatement(held).literalEscaped).toBeUndefined();
    expect(buildStatement(records).literalEscaped).toBeUndefined();

    // Credentials are not secrets or decryption keys.
    expect(grantReachesSecretDataOrDecryption(held)).toBe(false);
    expect(grantReachesSecretDataOrDecryption(records)).toBe(false);

    // Top-level summary collapses redundant read-only credentials into the read+change row.
    const rows = summaryFor(model);
    expect(rows.map((r) => [r.primaryText, r.severity, r.unmapped])).toEqual([
      [CAPABILITIES_READ_STATEMENT, "standard", false],
      ["Read and change your credentials", "sensitive", false],
    ]);
    expect(sensitiveSummaryCount(rows)).toBe(1);
  });

  it("updates summary wording and drops Sensitive severity when put is unchecked", () => {
    const model = modelFor(GATE_ATT);
    const putAction = model.permissions
      .flatMap((g) => g.actions)
      .find((a) => a.ability === "tinycloud.kv/put")!;
    const rows = summaryFor(model, new Set([putAction.id]));
    expect(rows.map((r) => [r.primaryText, r.severity, r.unmapped])).toEqual([
      [CAPABILITIES_READ_STATEMENT, "standard", false],
      ["Read your credentials", "attention", false],
    ]);
    expect(sensitiveSummaryCount(rows)).toBe(0);
  });

  it("preserves delete when combining multiple credentials grants on the same space", () => {
    const model = modelFor({
      [`${OWN_CREDENTIALS}/kv/v1/held/${SIGNER_LOWER}/`]: [kv("get"), kv("list"), kv("put")],
      [`${OWN_CREDENTIALS}/kv/v1/records/`]: [kv("del")],
    });
    const rows = summaryFor(model);
    expect(rows.map((r) => [r.primaryText, r.severity])).toEqual([
      ["Read, change and delete your credentials", "sensitive"],
    ]);
    expect(sensitiveSummaryCount(rows)).toBe(1);
  });
});

describe("canonical credentials paths and address casing", () => {
  const MIXED_SIGNER = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01";
  const MIXED_LOWER = MIXED_SIGNER.toLowerCase();

  it.each([
    ["held prefix for signer", `v1/held/${MIXED_LOWER}/`],
    ["held parent prefix", "v1/held/"],
    ["records prefix", "v1/records/"],
    ["index prefix", "v1/index/"],
    ["v1 root prefix", "v1/"],
    ["whole credentials space", ""],
  ])("recognizes %s regardless of EIP-55 casing on space or signer", (_label, path) => {
    for (const spaceAddr of [MIXED_SIGNER, MIXED_LOWER]) {
      for (const signerAddr of [MIXED_SIGNER, MIXED_LOWER]) {
        const space = `tinycloud:pkh:eip155:${CHAIN}:${spaceAddr}:credentials`;
        const resource = path ? `${space}/kv/${path}` : `${space}/kv`;
        const grant = grantFor({ [resource]: [kv("get"), kv("list")] }, { address: signerAddr });
        expect(grant.family).toBe("credentials");
        expect(grant.severity).toBe("attention");
        expect(grant.ownedBySelf).toBe(true);
        expect(buildStatement(grant).primaryText).toBe("Read your credentials");
      }
    }
  });
});

describe("credentials verb combinations", () => {
  const HELD = `${OWN_CREDENTIALS}/kv/v1/held/${SIGNER_LOWER}/`;

  it.each<[string[], string, "attention" | "sensitive"]>([
    [[kv("get")], "Read your credentials", "attention"],
    [[kv("get"), kv("list")], "Read your credentials", "attention"],
    [[kv("get"), kv("list"), kv("metadata")], "Read your credentials", "attention"],
    [[kv("list")], "List your credentials", "attention"],
    [[kv("metadata")], "See details of your credentials", "attention"],
    [[kv("list"), kv("metadata")], "See which credentials you have", "attention"],
    [[kv("put")], "Change your credentials", "sensitive"],
    [[kv("del")], "Delete your credentials", "sensitive"],
    [[kv("put"), kv("del")], "Change and delete your credentials", "sensitive"],
    [[kv("get"), kv("put")], "Read and change your credentials", "sensitive"],
    [[kv("get"), kv("list"), kv("put")], "Read and change your credentials", "sensitive"],
    [[kv("get"), kv("del")], "Read and delete your credentials", "sensitive"],
    [[kv("get"), kv("list"), kv("put"), kv("del")], "Read, change and delete your credentials", "sensitive"],
    [[kv("list"), kv("put")], "See and change your credentials", "sensitive"],
    [[kv("metadata"), kv("del")], "See and delete your credentials", "sensitive"],
    [[kv("list"), kv("put"), kv("del")], "See, change and delete your credentials", "sensitive"],
  ])("renders %j accurately", (abilities, expectedText, expectedSeverity) => {
    const grant = grantFor({ [HELD]: abilities });
    expect(grant.family).toBe("credentials");
    expect(grant.severity).toBe(expectedSeverity);
    expect(grant.displayLabel).toBe(expectedText);
    const rows = buildStatements(grant);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.primaryText).toBe(expectedText);
    expect(rows[0]!.literalEscaped).toBeUndefined();
  });
});

describe("fail-closed handling for non-canonical shapes", () => {
  it("keeps another user's credentials space unknown and names another user's credentials", () => {
    const readGrant = grantFor({ [`${OTHER_CREDENTIALS}/kv/v1/records/`]: [kv("get"), kv("list")] });
    expect(readGrant.family).toBe("unknown");
    expect(readGrant.ownedBySelf).toBe(false);
    expect(readGrant.severity).toBe("attention");
    expect(buildStatement(readGrant)).toMatchObject({
      primaryText: "Read another user's credentials",
      literalEscaped: true,
    });

    const writeGrant = grantFor({
      [`${OTHER_CREDENTIALS}/kv/v1/held/${OTHER.toLowerCase()}/`]: [kv("get"), kv("list"), kv("put")],
    });
    expect(writeGrant.family).toBe("unknown");
    expect(writeGrant.ownedBySelf).toBe(false);
    expect(writeGrant.severity).toBe("sensitive");
    expect(buildStatement(writeGrant)).toMatchObject({
      primaryText: "Read and change another user's credentials",
      literalEscaped: true,
    });
  });

  it("never merges another user's credentials grant into the signer's own summary row", () => {
    const model = modelFor({
      [`${OWN_CREDENTIALS}/kv/v1/records/`]: [kv("get"), kv("list")],
      [`${OTHER_CREDENTIALS}/kv/v1/records/`]: [kv("get"), kv("list")],
    });
    const rows = summaryFor(model);
    expect(rows.map((r) => [r.primaryText, r.unmapped])).toEqual([
      ["Read your credentials", false],
      ["Read another user's credentials", true],
    ]);
  });

  it.each([
    ["wrong chain id", `tinycloud:pkh:eip155:8453:${SIGNER}:credentials/kv/v1/records/`, [kv("get"), kv("list")]],
    ["another address under v1/held/", `${OWN_CREDENTIALS}/kv/v1/held/${OTHER.toLowerCase()}/`, [kv("get"), kv("list")]],
    [
      "uppercase hex under v1/held/",
      `${OWN_CREDENTIALS}/kv/v1/held/0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/`,
      [kv("get"), kv("list")],
    ],
    ["non-canonical path v2/", `${OWN_CREDENTIALS}/kv/v2/`, [kv("get"), kv("list")]],
    ["missing trailing slash on v1/records", `${OWN_CREDENTIALS}/kv/v1/records`, [kv("get"), kv("list")]],
    ["deprecated delete alias", `${OWN_CREDENTIALS}/kv/v1/records/`, [kv("get"), kv("delete")]],
    ["unknown verb exfiltrate", `${OWN_CREDENTIALS}/kv/v1/records/`, [kv("get"), kv("exfiltrate")]],
    ["bare kv service", `${OWN_CREDENTIALS}/kv/v1/records/`, ["kv/get"]],
  ])("fails closed to unknown + literal fallback for %s", (_label, resource, abilities) => {
    const grant = grantFor({ [resource]: abilities });
    expect(grant.family).toBe("unknown");
    const stmt = buildStatement(grant);
    expect(stmt.literalEscaped).toBe(true);
    expect(stmt.primaryText.toLowerCase()).toContain("credentials");
  });

  it("fails closed on uppercased :CREDENTIALS space suffix", () => {
    const grant = grantFor({
      [`tinycloud:pkh:eip155:${CHAIN}:${SIGNER}:CREDENTIALS/kv/v1/records/`]: [kv("get")],
    });
    expect(grant.family).toBe("unknown");
    expect(buildStatement(grant).literalEscaped).toBe(true);
  });

  it("keeps vault/secrets/ inside credentials space classified as secrets", () => {
    const grant = grantFor({ [`${OWN_CREDENTIALS}/kv/vault/secrets/API_KEY`]: [kv("get")] });
    expect(grant.family).toBe("secret-read");
    expect(grant.severity).toBe("sensitive");
    expect(grantReachesSecretDataOrDecryption(grant)).toBe(true);
  });

  it("fails closed on forged credentials CapabilityGrant objects in buildStatement", () => {
    const valid = grantFor({ [`${OWN_CREDENTIALS}/kv/v1/records/`]: [kv("get"), kv("list")] });
    expect(credentialsSpaceStatement(valid)).toBe("Read your credentials");

    for (const mutated of [
      { ...valid, ownedBySelf: false as const },
      { ...valid, ownedBySelf: null },
      { ...valid, serviceMismatch: true as const },
      { ...valid, path: "v2/other/" },
      { ...valid, path: `v1/held/${OTHER.toLowerCase()}/` },
    ]) {
      expect(credentialsSpaceStatement(mutated)).toBeNull();
      expect(buildStatement(mutated).literalEscaped).toBe(true);
      expect(buildStatements(mutated)[0]!.literalEscaped).toBe(true);
    }
  });
});
