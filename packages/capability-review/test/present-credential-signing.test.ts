import { describe, expect, test } from "bun:test";
import {
  ACCOUNT_BINDING_DOMAIN,
  composeOwnerAccessMessage,
  parseCapabilityReview,
  parseCredentialSigningMessage,
  parseOwnerAccessMessage,
  type CapabilityReviewModel,
} from "../src/index.js";
import { makeRecapResource, siweWithResources } from "./fixtures/index.js";

const ADDRESS = "0x52908400098527886E0F7030069857D2E4169EE7";
const NONCE = "abcdefghijklmnopqrstuvwxyz012345";
const HOST = "acme-docs.tinycloud.site";

function review(message: string, address = ADDRESS): CapabilityReviewModel {
  return parseCapabilityReview({
    message,
    signer: { label: "OpenKey", address, chainId: 1, provenance: "managed" },
    editable: false,
    metadataTrust: { status: "unsigned", reason: "server classification" },
    reason: { text: "", source: "none" },
    requester: {
      displayName: "", verifiedOrigin: null, appId: null, manifestName: null, manifestNameProvenance: "none",
      manifestId: null, manifestIdProvenance: "none", manifestDigest: null, domainWarning: false, originWarning: false,
    },
  });
}

function heldPresentation(expiration = "2026-12-18T10:03:00Z"): string {
  return [
    `${HOST} wants you to sign in with your Ethereum account:`,
    ADDRESS,
    "",
    "Present a TinyCloud held credential",
    "",
    `URI: https://${HOST}`,
    "Version: 1",
    "Chain ID: 1",
    `Nonce: ${NONCE}`,
    "Issued At: 2026-12-18T10:00:00Z",
    `Expiration Time: ${expiration}`,
    "Resources:",
    `- urn:tinycloud:sd-hash:${"a".repeat(43)}`,
  ].join("\n");
}

const OWNER_INPUT = {
  host: HOST,
  address: ADDRESS.toLowerCase(),
  nonce: NONCE,
  issuedAt: "2026-12-18T10:00:00.123Z",
  expiresAt: "2026-12-18T10:05:00.456Z",
};

describe("presentCredential signing bytes through the review classifier", () => {
  test("a held presentation is a plain sign-in that grants nothing", () => {
    const model = review(heldPresentation());
    expect(model.protocol).toBe("siwe-plain");
    expect(model.permissions).toEqual([]);
    expect(parseCredentialSigningMessage(heldPresentation())).toMatchObject({ kind: "held-presentation", audience: HOST });
  });

  test("an owner-access sign-in is a plain sign-in that grants nothing", () => {
    const message = composeOwnerAccessMessage(OWNER_INPUT)!;
    const model = review(message);
    expect(model.protocol).toBe("siwe-plain");
    expect(model.permissions).toEqual([]);
    expect(parseCredentialSigningMessage(message)).toBeNull();
  });

  test("an account binding stays outside the sign-in classifier", () => {
    const binding = `${ACCOUNT_BINDING_DOMAIN}\0${JSON.stringify({ type: ACCOUNT_BINDING_DOMAIN, audience: "tinycloud://credentials" })}`;
    expect(review(binding).protocol).toBe("legacy-message");
  });

  test("writing a held credential to the credentials space is sensitive", () => {
    const space = `tinycloud:pkh:eip155:1:${ADDRESS}:credentials`;
    const message = siweWithResources([
      makeRecapResource({ [`${space}/kv/v1/held/${ADDRESS.toLowerCase()}/record_1`]: { "tinycloud.kv/put": [{}] } }),
    ]);
    const model = review(message);
    expect(model.protocol).toBe("tinycloud-siwe-recap");
    expect(model.permissions.some((grant) => grant.severity === "sensitive")).toBe(true);
  });
});

describe("composeOwnerAccessMessage", () => {
  test("writes the exact owner-access layout with times verbatim", () => {
    expect(composeOwnerAccessMessage(OWNER_INPUT)).toBe([
      `${HOST} wants you to sign in with your Ethereum account:`,
      ADDRESS,
      "",
      `Open ${HOST} as its owner.`,
      "",
      `URI: https://${HOST}`,
      "Version: 1",
      "Chain ID: 1",
      `Nonce: ${NONCE}`,
      "Issued At: 2026-12-18T10:00:00.123Z",
      "Expiration Time: 2026-12-18T10:05:00.456Z",
    ].join("\n"));
  });

  test("refuses inputs it cannot carry", () => {
    for (const bad of [
      { host: "Acme.example" },
      { host: "acme.example:443" },
      { host: "acme.example/path" },
      { address: "0x1234" },
      { nonce: "deadbeef" },
      { nonce: `${NONCE}-x` },
      { issuedAt: "2026-12-18T10:00:00+01:00" },
      { expiresAt: "2026-12-18 10:05:00Z" },
      { expiresAt: "2026-13-18T10:05:00Z" },
    ]) {
      expect(composeOwnerAccessMessage({ ...OWNER_INPUT, ...bad })).toBeNull();
    }
  });
});

describe("parseOwnerAccessMessage", () => {
  test("reads back exactly what compose writes", () => {
    const message = composeOwnerAccessMessage(OWNER_INPUT)!;
    expect(parseOwnerAccessMessage(message)).toEqual({ kind: "owner-access", ...OWNER_INPUT, address: ADDRESS });
  });

  test("refuses any other layout", () => {
    const message = composeOwnerAccessMessage(OWNER_INPUT)!;
    for (const bad of [
      message.replace(ADDRESS, ADDRESS.toLowerCase()),
      `${message}\nResources:\n- urn:tinycloud:sd-hash:${"a".repeat(43)}`,
      `${message}\nRequest ID: 1`,
      message.replace("Open acme-docs.tinycloud.site as its owner.", "Open other.example as its owner."),
      message.replace("URI: https://", "URI: http://"),
      heldPresentation(),
    ]) {
      expect(parseOwnerAccessMessage(bad)).toBeNull();
    }
  });
});
