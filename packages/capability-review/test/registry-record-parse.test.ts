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
  ])("fails closed: %s", (_name, message) => {
    expect(parseLocationRecordV2(message)).toBeNull();
  });
});
