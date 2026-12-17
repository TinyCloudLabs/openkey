// Biometric classification and plain-word rendering. Details: TC-4606.
import { describe, expect, test } from "bun:test";
import {
  BIOMETRIC_CLASSIFICATION,
  biometricSummary,
  buildStatements,
  buildSummaryStatements,
  classifyBiometricCapabilities,
  grantIsBiometric,
  isBiometricAbility,
  isBiometricCapabilityEntry,
  isBiometricMatchAbility,
  isBiometricResource,
  normalizeBiometricText,
  parseCapabilityReview,
  sensitiveSummaryCount,
  type ParseContext,
} from "../src/index";
import { makeRecapResource } from "./fixtures/index";

const ADDR = "0x1111111111111111111111111111111111111111";
const OWNER = `did:pkh:eip155:1:${ADDR}`;
const space = (name: string) => `tinycloud:pkh:eip155:1:${ADDR}:${name}`;
const urn = (rest: string) => `urn:tinycloud:encryption:${OWNER}:default${rest}`;

describe("isBiometricResource", () => {
  test.each([
    ["the biometrics space", space("biometrics")],
    ["a path in the biometrics space", `${space("biometrics")}/kv/voiceprint/v1`],
    ["upper case space", space("BIOMETRICS")],
    ["mixed case space", `${space("BioMetrics")}/kv/x`],
    ["percent-encoded colon", `tinycloud:pkh:eip155:1:${ADDR}%3Abiometrics`],
    ["percent-encoded letters", `${space("bio%6Detrics")}/kv/x`],
    ["double-encoded", `${space("bio%256Detrics")}/kv/x`],
    ["fullwidth letters (NFKC)", space("ｂｉｏｍｅｔｒｉｃｓ")],
    ["the bare space name", "biometrics"],
    ["bare name with a colon", ":biometrics"],
    ["key under biometrics/", urn("/biometrics/voiceprint/v1")],
    ["prefix biometrics/", urn("/biometrics/")],
    ["upper-case key path", urn("/BIOMETRICS/voiceprint/v1")],
    ["encoded slash in key path", urn("/biometrics%2Fvoiceprint%2Fv1")],
    ["dot segments in key path", urn("/./biometrics/voiceprint")],
    ["dot-dot back into biometrics", urn("/apps/../biometrics/voiceprint")],
    ["double slash", urn("//biometrics/voiceprint")],
    ["backslash", urn("/biometrics\\voiceprint")],
    ["climbing out of the root", urn("/../x")],
    ["network named biometrics", `urn:tinycloud:encryption:${OWNER}:biometrics`],
    ["space-path encryption form", `${space("default")}/encryption/biometrics/voiceprint/v1`],
    ["space-path tinycloud.encryption form", `${space("default")}/tinycloud.encryption/Biometrics/v1`],
  ])("%s is biometric", (_label, resource) => {
    expect(isBiometricResource(resource)).toBe(true);
  });

  test.each([
    ["the default space", space("default")],
    ["applications space", `${space("applications")}/kv/app`],
    ["secrets space", `${space("secrets")}/kv/vault/secrets/X`],
    ["a kv folder called biometrics in default", `${space("default")}/kv/biometrics/notes`],
    ["a space with biometrics in a longer name", space("biometrics-archive")],
    ["a space that ends with biometrics", space("mybiometrics")],
    ["a key path that merely contains biometrics", urn("/secrets/biometrics")],
    ["a key whose first segment starts with biometrics", urn("/biometricsx/v1")],
    ["a plain network", urn("")],
    ["empty", ""],
  ])("%s is not biometric", (_label, resource) => {
    expect(isBiometricResource(resource)).toBe(false);
  });
});

describe("biometric abilities", () => {
  test.each([
    ["biometrics.voiceprint/match", true, true],
    ["tinycloud.biometrics.voiceprint/match", true, true],
    ["Biometrics.Voiceprint/MATCH", true, true],
    ["biometrics.voiceprint/extract", true, false],
    ["tinycloud.biometrics/enroll", true, false],
    ["biometrics/match", true, true],
    ["biometrics.voiceprint%2Fmatch", true, true],
    ["tinycloud.kv/get", false, false],
    ["tinycloud.encryption/decrypt", false, false],
    ["biometricsx.voice/match", false, false],
    ["tinycloud.sql/read", false, false],
  ])("%s", (ability, biometric, match) => {
    expect(isBiometricAbility(ability)).toBe(biometric);
    expect(isBiometricMatchAbility(ability)).toBe(match);
  });
});

describe("isBiometricCapabilityEntry", () => {
  test("parser form of an encryption key under biometrics/", () => {
    expect(isBiometricCapabilityEntry({
      service: "encryption", space: "encryption", path: urn("/biometrics/voiceprint/v1"), actions: ["tinycloud.encryption/decrypt"],
    })).toBe(true);
  });
  test("space-path form split over space and path", () => {
    expect(isBiometricCapabilityEntry({
      service: "tinycloud.encryption", space: space("default"), path: "biometrics/voiceprint/v1", actions: ["tinycloud.encryption/decrypt"],
    })).toBe(true);
  });
  test("biometric service name", () => {
    expect(isBiometricCapabilityEntry({ service: "tinycloud.biometrics", space: space("default"), path: "", actions: [] })).toBe(true);
  });
  test("ability alone marks the entry", () => {
    expect(isBiometricCapabilityEntry({ space: space("default"), path: "", actions: ["biometrics.voiceprint/match"] })).toBe(true);
  });
  test("encryption key path under biometrics/ with no service", () => {
    expect(isBiometricCapabilityEntry({
      space: "default", path: "/biometrics/voiceprint", actions: ["tinycloud.encryption/decrypt"],
    })).toBe(true);
    expect(isBiometricCapabilityEntry({
      space: "default", path: "biometrics/voiceprint", actions: ["encryption/decrypt"],
    })).toBe(true);
  });
  test("kv path ending in biometrics with no service is not biometric", () => {
    expect(isBiometricCapabilityEntry({ space: "default", path: "notes/biometrics", actions: ["tinycloud.kv/get"] })).toBe(false);
    expect(isBiometricCapabilityEntry({ space: "default", path: "/biometrics/voiceprint", actions: ["tinycloud.kv/get"] })).toBe(false);
  });
  test("ordinary kv entry is not biometric", () => {
    expect(isBiometricCapabilityEntry({
      service: "tinycloud.kv", space: space("default"), path: "notes/biometrics", actions: ["tinycloud.kv/get"],
    })).toBe(false);
  });
});

describe("classifyBiometricCapabilities", () => {
  const match = { service: "tinycloud.biometrics", space: space("biometrics"), path: "voiceprint", actions: ["biometrics.voiceprint/match"] };
  const raw = { service: "tinycloud.kv", space: space("biometrics"), path: "voiceprint/v1", actions: ["tinycloud.kv/get", "tinycloud.kv/list"] };
  const other = { service: "tinycloud.kv", space: space("default"), path: "notes", actions: ["tinycloud.kv/get"] };

  test("match-only request", () => {
    const result = classifyBiometricCapabilities([match]);
    expect(result).toMatchObject({ hasBiometric: true, mixed: false, matchOnly: true });
    expect(result.rawTemplateAccess).toEqual([]);
  });
  test("raw template access is listed per ability", () => {
    const result = classifyBiometricCapabilities([match, raw]);
    expect(result.matchOnly).toBe(false);
    expect(result.rawTemplateAccess.map((access) => access.verb)).toEqual(["get", "list"]);
  });
  test("mixed with a non-biometric grant", () => {
    const result = classifyBiometricCapabilities([match, other]);
    expect(result.mixed).toBe(true);
    expect(result.biometric).toEqual([match]);
    expect(result.other).toEqual([other]);
  });
  test("no biometric entries", () => {
    expect(classifyBiometricCapabilities([other])).toMatchObject({ hasBiometric: false, mixed: false, matchOnly: false });
  });
  test("deterministic across calls", () => {
    expect(classifyBiometricCapabilities([raw, other, match])).toEqual(classifyBiometricCapabilities([raw, other, match]));
  });
});

describe("biometricSummary", () => {
  test("match-only sentence names what the app learns", () => {
    const summary = biometricSummary([{ space: space("biometrics"), path: "", actions: ["biometrics.voiceprint/match"] }]);
    expect(summary).not.toBeNull();
    expect(summary!.classification).toBe("biometric");
    expect(summary!.matchOnly).toBe(true);
    expect(summary!.rawTemplateAccess).toBe(false);
    expect(summary!.lines).toEqual([{
      classification: "biometric",
      matchOnly: true,
      text: "Check a sample against your enrolled voiceprint (match only: the app learns yes or no, never your voiceprint)",
    }]);
  });
  test("raw access lines follow match lines", () => {
    const summary = biometricSummary([
      { space: space("biometrics"), path: "voiceprint/v1", actions: ["tinycloud.kv/get", "biometrics.voiceprint/match"] },
    ]);
    expect(summary!.lines.map((line) => line.matchOnly)).toEqual([true, false]);
    expect(summary!.lines[1]!.text).toBe("Read your stored voiceprint");
    expect(summary!.rawTemplateAccess).toBe(true);
  });
  test("an unknown modality is never echoed", () => {
    const summary = biometricSummary([{ space: space("biometrics"), path: "", actions: ["biometrics.<script>/match"] }]);
    expect(summary!.lines[0]!.text).toContain("biometric template");
    expect(summary!.lines[0]!.text).not.toContain("<script>");
  });
  test("null without biometric entries", () => {
    expect(biometricSummary([{ space: space("default"), path: "", actions: ["tinycloud.kv/get"] }])).toBeNull();
  });
});

function ctx(message: string): ParseContext {
  return {
    message,
    signer: { label: "OpenKey", address: ADDR, chainId: 1, provenance: "managed" },
    editable: true,
    metadataTrust: { status: "unsigned", reason: "no manifest" },
    reason: { text: "", source: "none" },
    requester: {
      displayName: "app.example", verifiedOrigin: "https://app.example", appId: null, manifestName: null,
      manifestNameProvenance: "none", manifestId: null, manifestIdProvenance: "none", manifestDigest: null,
      domainWarning: false, originWarning: false,
    },
    requesterAddress: null,
    requesterVerified: false,
  };
}

function siwe(att: Record<string, Record<string, unknown[]>>): string {
  return [
    "app.example wants you to sign in with your Ethereum account:",
    ADDR,
    "",
    "TinyCloud delegation",
    "",
    "URI: https://app.example",
    "Version: 1",
    "Chain ID: 1",
    "Nonce: abcdef123456",
    "Issued At: 2026-07-31T00:00:00.000Z",
    "Expiration Time: 2026-08-07T00:00:00.000Z",
    "Resources:",
    `- ${makeRecapResource(att)}`,
  ].join("\n");
}

describe("statements for biometric grants", () => {
  const model = parseCapabilityReview(ctx(siwe({
    [`${space("biometrics")}/biometrics/voiceprint`]: { "biometrics.voiceprint/match": [{}] },
    [`${space("default")}/kv/notes`]: { "tinycloud.kv/get": [{}] },
  })));

  test("the biometric grant is recognized from the parsed model", () => {
    expect(model.permissions.filter(grantIsBiometric)).toHaveLength(1);
  });

  test("buildStatements marks biometric rows with their own classification", () => {
    const biometric = model.permissions.find(grantIsBiometric)!;
    const rows = buildStatements(biometric);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.classification).toBe(BIOMETRIC_CLASSIFICATION);
    expect(rows[0]!.primaryText).toContain("match only");
  });

  test("non-biometric rows carry no classification", () => {
    const other = model.permissions.find((grant) => !grantIsBiometric(grant))!;
    expect(buildStatements(other).every((row) => row.classification === undefined)).toBe(true);
  });

  test("summary keeps biometric rows apart and out of the Sensitive count", () => {
    const rows = buildSummaryStatements(model.permissions);
    const biometricRows = rows.filter((row) => row.classification === "biometric");
    expect(biometricRows).toHaveLength(1);
    expect(biometricRows[0]!.key.startsWith("biometric\0")).toBe(true);
    expect(sensitiveSummaryCount(biometricRows)).toBe(0);
  });
});

describe("normalizeBiometricText", () => {
  test("decodes, folds and lower-cases", () => {
    expect(normalizeBiometricText("BIO%4Detrics\\X")).toBe("biometrics/x");
  });
  test("a malformed escape is kept, the rest decoded", () => {
    expect(normalizeBiometricText("%zz%62iometrics")).toBe("%zzbiometrics");
  });
});
