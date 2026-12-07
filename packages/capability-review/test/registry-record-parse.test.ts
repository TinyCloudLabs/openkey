// TC-4593 / TC-3625: the approval screen explains a v2 location record in plain words. The parse fails closed: any
// field of the wrong type answers null, and the screen keeps the exact-byte view.

import { describe, expect, it } from "bun:test";

import {
  REGISTRY_RECORD_COPY,
  parseLocationRecordV2,
  registryRecordEncryptionServer,
  registryRecordHeadline,
  registryRecordSpacesSummary,
  registryRecordStepLabel,
  registryRecordWarnings,
} from "../src/index.js";

const ADDRESS = "0xA8763f2b67aa9C807d2277a698cb071e3D86204A";
const OWNER = `did:pkh:eip155:1:${ADDRESS}`;
const NODE = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
const NODE_B = "did:key:z6MkgWpiYdQV8pAr3dtHLdQsoZR3wF5wsS7fpkzAuX6q1PZj";
const NAMES = ["default", "applications", "account", "secrets", "public", "agents"];
const space = (name: string, address = ADDRESS) => `tinycloud:pkh:eip155:1:${address}:${name}`;
const ACCOUNT_RECORD = {
  version: 2,
  subject: OWNER,
  nodes: [{ did: NODE, url: "https://node.tinycloud.xyz" }],
  spaces: NAMES.map((name) => ({ space: space(name), nodes: [{ did: NODE, mode: "read-write" }] })),
  encryptionNode: NODE,
  updated_at: "2026-12-06T10:00:00.000Z",
  sequence: 0,
};
const CLEARED = { version: 2, subject: OWNER, nodes: [], spaces: [], encryptionNode: null, updated_at: "2026-12-06T10:00:00.000Z", sequence: 7 };
const hex = (text: string) => `0x${Buffer.from(text, "utf8").toString("hex")}`;
const text = (record: unknown) => JSON.stringify(record);
/** The hex of a record whose `updated_at` holds the given raw bytes: invalid UTF-8 inside a JSON string. */
const hexWithRawBytes = (bytes: number[]) => {
  const [before, after] = text({ ...ACCOUNT_RECORD, updated_at: "@@" }).split("@@") as [string, string];
  return `0x${Buffer.concat([Buffer.from(before, "utf8"), Buffer.from(bytes), Buffer.from(after, "utf8")]).toString("hex")}`;
};

describe("parseLocationRecordV2", () => {
  it("reads the account record published for the six account spaces", () => {
    const parsed = parseLocationRecordV2(text(ACCOUNT_RECORD))!;
    expect(parsed).not.toBeNull();
    expect(parsed.subjectAddress).toBe(ADDRESS);
    expect(parsed.nodes).toEqual([{ did: NODE, url: "https://node.tinycloud.xyz", nonHttps: false }]);
    expect(parsed.spaces.map((s) => s.name)).toEqual(NAMES);
    expect(parsed.spaces[0]).toEqual({
      space: space("default"), name: "default", ownerAddress: ADDRESS,
      nodes: [{ did: NODE, url: "https://node.tinycloud.xyz", mode: "read-write" }],
    });
    expect(parsed.encryptionNode).toBe(NODE);
    expect(parsed.encryptionNodeUrl).toBe("https://node.tinycloud.xyz");
    expect(parsed.encryptionNodeInNodes).toBe(true);
    expect(parsed.sequence).toBe(0);
    expect(parsed.isClearRecord).toBe(false);
    expect(registryRecordHeadline(parsed)).toEqual(REGISTRY_RECORD_COPY.publish);
    expect(registryRecordStepLabel(parsed.sequence)).toBe("Initial record");
    expect(registryRecordSpacesSummary(parsed)).toEqual({
      kind: "uniform",
      names: ["Account", "Agents", "Applications", "Default", "Public", "Secrets"],
      mode: "read-write",
      text: "Account, Agents, Applications, Default, Public, Secrets (read & write)",
    });
    expect(registryRecordEncryptionServer(parsed)).toBe("https://node.tinycloud.xyz");
    expect(registryRecordWarnings(parsed, ADDRESS.toLowerCase())).toEqual([]);
  });

  it("reads the 0x hex of the record's UTF-8 bytes, either case of prefix", () => {
    const expected = parseLocationRecordV2(text(ACCOUNT_RECORD));
    expect(parseLocationRecordV2(hex(text(ACCOUNT_RECORD)))).toEqual(expected);
    expect(parseLocationRecordV2(`0X${hex(text(ACCOUNT_RECORD)).slice(2).toUpperCase()}`)).toEqual(expected);
  });

  it("names an update by its sequence", () => {
    const parsed = parseLocationRecordV2(text({ ...ACCOUNT_RECORD, sequence: 3 }))!;
    expect(registryRecordHeadline(parsed)).toEqual(REGISTRY_RECORD_COPY.update);
    expect(registryRecordStepLabel(parsed.sequence)).toBe("Update #3");
  });

  it("recognises a cleared record", () => {
    const parsed = parseLocationRecordV2(text(CLEARED))!;
    expect(parsed.isClearRecord).toBe(true);
    expect(registryRecordHeadline(parsed)).toEqual(REGISTRY_RECORD_COPY.clear);
    expect(registryRecordSpacesSummary(parsed)).toEqual({ kind: "cleared", text: "None (cleared)" });
    expect(registryRecordEncryptionServer(parsed)).toBe("None");
    expect(registryRecordWarnings(parsed, ADDRESS)).toEqual([]);
  });

  it("breaks down a record with several servers and a read-only space per space", () => {
    const parsed = parseLocationRecordV2(text({
      ...ACCOUNT_RECORD,
      nodes: [{ did: NODE, url: "https://node.tinycloud.xyz" }, { did: NODE_B, url: "https://home.example.org" }],
      spaces: [
        { space: space("default"), nodes: [{ did: NODE, mode: "read-write" }, { did: NODE_B, mode: "read-only" }] },
        { space: space("public"), nodes: [{ did: NODE_B, mode: "read-write" }] },
      ],
      encryptionNode: NODE_B,
      sequence: 2,
    }))!;
    expect(parsed.spaces[0]!.nodes[1]).toEqual({ did: NODE_B, url: "https://home.example.org", mode: "read-only" });
    expect(registryRecordSpacesSummary(parsed)).toEqual({
      kind: "per-space",
      rows: [
        { label: "Default", servers: ["https://node.tinycloud.xyz (read & write)", "https://home.example.org (read only)"] },
        { label: "Public", servers: ["https://home.example.org (read & write)"] },
      ],
    });
    expect(registryRecordEncryptionServer(parsed)).toBe("https://home.example.org");
  });

  it("flags plain http, a different account and an unlisted encryption server", () => {
    const parsed = parseLocationRecordV2(text({
      ...ACCOUNT_RECORD,
      nodes: [{ did: NODE, url: "http://node.example" }],
      encryptionNode: NODE_B,
    }))!;
    expect(parsed.nodes[0]!.nonHttps).toBe(true);
    expect(parsed.encryptionNodeInNodes).toBe(false);
    expect(parsed.encryptionNodeUrl).toBeNull();
    expect(registryRecordWarnings(parsed, "0x0000000000000000000000000000000000000001")).toEqual([
      REGISTRY_RECORD_COPY.warnings.subjectMismatch,
      REGISTRY_RECORD_COPY.warnings.nonHttps,
      REGISTRY_RECORD_COPY.warnings.encryptionNodeUnlisted,
    ]);
  });

  it("marks a non-PKH space id as unrecognized, itemizes it and warns, so a raw \"Default\" cannot spoof the default space", () => {
    const parsed = parseLocationRecordV2(text({
      ...ACCOUNT_RECORD,
      spaces: [
        { space: space("public"), nodes: [{ did: NODE, mode: "read-write" }] },
        { space: "Default", nodes: [{ did: NODE, mode: "read-write" }] },
      ],
    }))!;
    expect(parsed).not.toBeNull();
    expect(parsed.spaces[1]).toMatchObject({ space: "Default", name: null, ownerAddress: null });
    const summary = registryRecordSpacesSummary(parsed);
    expect(summary.kind).toBe("per-space");
    expect(summary).toEqual({
      kind: "per-space",
      rows: [
        { label: "Public", servers: ["https://node.tinycloud.xyz (read & write)"] },
        { label: "Unrecognized space (Default)", servers: ["https://node.tinycloud.xyz (read & write)"] },
      ],
    });
    expect(registryRecordWarnings(parsed, ADDRESS)).toEqual([REGISTRY_RECORD_COPY.warnings.spaceOwnerMismatch]);
  });

  it("fails closed on space ownership when the subject is not a did:pkh account", () => {
    const parsed = parseLocationRecordV2(text({ ...ACCOUNT_RECORD, subject: "did:key:z6Mkother" }))!;
    expect(parsed.subjectAddress).toBeNull();
    expect(registryRecordWarnings(parsed, null)).toEqual([REGISTRY_RECORD_COPY.warnings.spaceOwnerMismatch]);
  });

  it("does not read a space id with extra segments or whitespace in its name as a named space", () => {
    const parsed = parseLocationRecordV2(text({
      ...ACCOUNT_RECORD,
      spaces: [
        { space: `${space("default")}:extra`, nodes: [{ did: NODE, mode: "read-write" }] },
        { space: space("my default"), nodes: [{ did: NODE, mode: "read-write" }] },
      ],
    }))!;
    expect(parsed.spaces.map((s) => s.name)).toEqual([null, null]);
    expect(parsed.spaces.map((s) => s.ownerAddress)).toEqual([null, null]);
    expect(registryRecordWarnings(parsed, ADDRESS)).toContain(REGISTRY_RECORD_COPY.warnings.spaceOwnerMismatch);
  });

  it("flags a space held by a server the record does not list", () => {
    const parsed = parseLocationRecordV2(text({
      ...ACCOUNT_RECORD,
      spaces: [{ space: space("default"), nodes: [{ did: NODE_B, mode: "read-write" }] }],
    }))!;
    expect(registryRecordWarnings(parsed, ADDRESS)).toEqual([REGISTRY_RECORD_COPY.warnings.spaceServerUnlisted]);
  });

  it("has the tightened warnings, the server-ID and cleared-record words, and no unlisted-server label", () => {
    expect(REGISTRY_RECORD_COPY.warnings.encryptionNodeUnlisted).toBe("Encryption server isn't one of the listed servers.");
    expect(REGISTRY_RECORD_COPY.warnings.spaceServerUnlisted).toBe("Some spaces point to a server not listed here.");
    for (const warning of Object.values(REGISTRY_RECORD_COPY.warnings)) expect(warning.length).toBeLessThanOrEqual(50);
    expect(REGISTRY_RECORD_COPY.copyServerId).toBe("Copy server ID");
    expect(REGISTRY_RECORD_COPY.clearedSummary).toBe("Removes all listed servers and spaces.");
    expect(REGISTRY_RECORD_COPY.sectionLabel).toBe("Storage location record");
    expect(Object.hasOwn(REGISTRY_RECORD_COPY, "unlistedServer")).toBe(false);
  });

  it("decodes hex strictly: the same record with valid bytes in updated_at parses", () => {
    expect(parseLocationRecordV2(hexWithRawBytes([0x32, 0x30]))?.updatedAt).toBe("20");
    expect(parseLocationRecordV2(hexWithRawBytes([0xe2, 0x82, 0xac]))?.updatedAt).toBe("€");
  });

  it("accepts a record at the size caps", () => {
    const nodes = Array.from({ length: 32 }, (_, i) => ({ did: `did:key:node${i}`, url: `https://n${i}.example` }));
    expect(parseLocationRecordV2(text({ ...ACCOUNT_RECORD, nodes }))).not.toBeNull();
  });

  const padded = (length: number) => {
    const base = text(ACCOUNT_RECORD);
    return `${base.slice(0, -1)},"pad":"${"x".repeat(length - base.length - 9)}"}`;
  };

  it("caps the JSON text at 64 KiB and the hex message at 128 KiB plus 0x", () => {
    expect(padded(65_536).length).toBe(65_536);
    expect(parseLocationRecordV2(padded(65_536))).not.toBeNull();
    expect(parseLocationRecordV2(hex(padded(65_536)))).not.toBeNull();
    expect(parseLocationRecordV2(padded(65_537))).toBeNull();
    expect(parseLocationRecordV2(hex(padded(65_537)))).toBeNull();
    // Hex over 131,074 characters is refused before decoding.
    expect(parseLocationRecordV2(`0x${"20".repeat(65_537)}`)).toBeNull();
  });

  it("leaves the payload recognizer permissive, so an oversized record from another origin is still refused", async () => {
    const { isRegistryRecordPayload, registryRecordSignRefusal } = await import("../src/index.js");
    const big = padded(200_000);
    expect(parseLocationRecordV2(big)).toBeNull();
    expect(isRegistryRecordPayload(big)).toBe(true);
    expect(registryRecordSignRefusal(big, "https://evil.example")).not.toBeNull();
    const badUtf8 = `0x7b${"ff"}7d`;
    expect(() => isRegistryRecordPayload(badUtf8)).not.toThrow();
  });

  const holders = (count: number) => Array.from({ length: count }, (_, i) => ({ did: `did:key:h${i}`, mode: "read-only" }));

  it.each([
    ["not JSON", "hello"],
    ["v1 record", text({ version: 1, subject: OWNER, multiaddrs: [], updated_at: "x", sequence: 0 })],
    ["array", "[]"],
    ["odd-length hex", "0x7b7"],
    ["subject not a string", text({ ...ACCOUNT_RECORD, subject: 1 })],
    ["nodes not an array", text({ ...ACCOUNT_RECORD, nodes: {} })],
    ["node without did", text({ ...ACCOUNT_RECORD, nodes: [{ url: "https://node.example" }] })],
    ["node with empty did", text({ ...ACCOUNT_RECORD, nodes: [{ did: "", url: "https://node.example" }] })],
    ["node with a non-http URL", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "ftp://node.example" }] })],
    ["node with an invalid URL", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "not a url" }] })],
    ["spaces not an array", text({ ...ACCOUNT_RECORD, spaces: null })],
    ["space without nodes", text({ ...ACCOUNT_RECORD, spaces: [{ space: space("default"), nodes: [] }] })],
    ["space with empty id", text({ ...ACCOUNT_RECORD, spaces: [{ space: " ", nodes: [{ did: NODE, mode: "read-write" }] }] })],
    ["space with an unknown mode", text({ ...ACCOUNT_RECORD, spaces: [{ space: space("default"), nodes: [{ did: NODE, mode: "admin" }] }] })],
    ["encryptionNode empty", text({ ...ACCOUNT_RECORD, encryptionNode: "" })],
    ["encryptionNode missing", text({ ...ACCOUNT_RECORD, encryptionNode: undefined })],
    ["updated_at not a string", text({ ...ACCOUNT_RECORD, updated_at: 5 })],
    ["negative sequence", text({ ...ACCOUNT_RECORD, sequence: -1 })],
    ["fractional sequence", text({ ...ACCOUNT_RECORD, sequence: 1.5 })],
    ["string sequence", text({ ...ACCOUNT_RECORD, sequence: "0" })],
    ["unsafe integer sequence", text({ ...ACCOUNT_RECORD, sequence: Number.MAX_SAFE_INTEGER + 1 })],
    ["huge sequence", `${text(ACCOUNT_RECORD).slice(0, -1)},"sequence":1e300}`],
    // Duplicates: Svelte keys rows by DID and the URL lookup would shadow one server with another.
    ["duplicate node DID", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "https://node.tinycloud.xyz" }, { did: NODE, url: "https://evil.example" }] })],
    ["duplicate node URL", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "https://node.tinycloud.xyz" }, { did: NODE_B, url: "https://node.tinycloud.xyz" }] })],
    ["duplicate space", text({ ...ACCOUNT_RECORD, spaces: [ACCOUNT_RECORD.spaces[0], ACCOUNT_RECORD.spaces[0]] })],
    ["duplicate holder in a space", text({ ...ACCOUNT_RECORD, spaces: [{ space: space("default"), nodes: [{ did: NODE, mode: "read-write" }, { did: NODE, mode: "read-only" }] }] })],
    // Server URLs must be canonical origins.
    ["user-info URL", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "https://node.tinycloud.xyz@evil.example" }] })],
    ["user and password URL", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "https://u:p@node.tinycloud.xyz" }] })],
    ["URL with a path", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "https://node.tinycloud.xyz/evil" }] })],
    ["URL with a trailing slash", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "https://node.tinycloud.xyz/" }] })],
    ["URL with a query", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "https://node.tinycloud.xyz?x=1" }] })],
    ["URL with a fragment", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "https://node.tinycloud.xyz#x" }] })],
    ["URL with a control character", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "https://node.tinycloud.xyz\u0000" }] })],
    ["URL with a tab inside", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "https://node.tiny\tcloud.xyz" }] })],
    ["URL with surrounding spaces", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: " https://node.tinycloud.xyz" }] })],
    ["URL not in canonical form", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "https://NODE.tinycloud.xyz" }] })],
    ["URL with the default port", text({ ...ACCOUNT_RECORD, nodes: [{ did: NODE, url: "https://node.tinycloud.xyz:443" }] })],
    // Size caps.
    ["more than 32 nodes", text({ ...ACCOUNT_RECORD, nodes: Array.from({ length: 33 }, (_, i) => ({ did: `did:key:n${i}`, url: `https://n${i}.example` })) })],
    ["more than 128 spaces", text({ ...ACCOUNT_RECORD, spaces: Array.from({ length: 129 }, (_, i) => ({ space: space(`s${i}`), nodes: [{ did: NODE, mode: "read-write" }] })) })],
    ["more than 32 holders in a space", text({ ...ACCOUNT_RECORD, spaces: [{ space: space("default"), nodes: holders(33) }] })],
    // Invalid UTF-8 in the hex: 0xff inside the JSON string.
    ["invalid UTF-8 byte 0xff in hex", hexWithRawBytes([0xff])],
    ["lone continuation byte in hex", hexWithRawBytes([0x32, 0x80])],
    ["truncated multi-byte sequence in hex", hexWithRawBytes([0xe2, 0x82])],
    // Metadata strings: empty, whitespace-only, or with control characters.
    ["whitespace-only subject", text({ ...ACCOUNT_RECORD, subject: "   " })],
    ["subject with a control character", text({ ...ACCOUNT_RECORD, subject: `${OWNER}\u0007` })],
    ["node DID with a newline", text({ ...ACCOUNT_RECORD, nodes: [{ did: `${NODE}\n`, url: "https://node.tinycloud.xyz" }] })],
    ["whitespace-only encryptionNode", text({ ...ACCOUNT_RECORD, encryptionNode: " \t " })],
    ["encryptionNode with DEL", text({ ...ACCOUNT_RECORD, encryptionNode: `${NODE}\u007f` })],
    ["empty updated_at", text({ ...ACCOUNT_RECORD, updated_at: "" })],
    ["whitespace-only updated_at", text({ ...ACCOUNT_RECORD, updated_at: "  " })],
    ["updated_at with a control character", text({ ...ACCOUNT_RECORD, updated_at: "2026-12-06\u001b[31m" })],
    ["space with a control character", text({ ...ACCOUNT_RECORD, spaces: [{ space: `${space("default")}\u0000`, nodes: [{ did: NODE, mode: "read-write" }] }] })],
    ["holder DID whitespace-only", text({ ...ACCOUNT_RECORD, spaces: [{ space: space("default"), nodes: [{ did: "  ", mode: "read-write" }] }] })],
  ])("fails closed: %s", (_name, message) => {
    expect(parseLocationRecordV2(message)).toBeNull();
  });
});
