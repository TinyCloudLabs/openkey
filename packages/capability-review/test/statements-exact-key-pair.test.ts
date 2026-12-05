// The approval summary says "Create and use one encryption key: <key path>", with "This permission covers only that
// key.", for a plain exact key of the signer's own default network that the request both creates and decrypts (TC-4073).
// Every other shape keeps its own words, and the second half of this file pins those.

import { describe, expect, it } from "bun:test";

import { buildSummaryStatements, type CapabilityGrant } from "../src/index.js";

const OWNER = "did:pkh:eip155:1:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const urn = (rest: string) => `urn:tinycloud:encryption:${OWNER}:${rest}`;
const E = "tinycloud.encryption/";
const DECRYPT = `${E}decrypt`;
const CREATE = `${E}key.create`;
const BLOCK = `${E}key.block`;

const DETAIL = "This permission covers only that key.";

function grant(space: string, abilities: string[], ownedBySelf = true): CapabilityGrant {
  return {
    id: `tinycloud.encryption\x00${space}\x00`,
    family: "encryption-decrypt",
    severity: "sensitive",
    service: "tinycloud.encryption",
    space,
    path: "",
    owner: null,
    ownedBySelf,
    displayLabel: "",
    metadataLabel: null,
    resourceService: null,
    actions: abilities.map((ability) => ({
      id: `tinycloud.encryption\x00${space}\x00\x00${ability}`,
      ability,
      verb: ability.slice(ability.indexOf("/") + 1),
      required: false,
      selected: true,
      editable: true,
      caveats: [{}],
    })),
  };
}

const rowsOf = (grants: CapabilityGrant[]) => buildSummaryStatements(grants).map((row) => [row.primaryText, row.detail ?? null]);

describe("one plain exact key that the request creates and decrypts", () => {
  it("is one row with the approved words, the full key path and the detail sentence", () => {
    const rows = buildSummaryStatements([grant(urn("default/qa/x"), [DECRYPT, CREATE])]);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.primaryText).toBe("Create and use one encryption key: qa/x");
    expect(rows[0]!.detail).toBe(DETAIL);
    expect(rows[0]!.severity).toBe("sensitive");
    expect(rows[0]!.unmapped).toBe(false);
  });

  it("is the same row when create and decrypt come in two grants on the key, in either order", () => {
    const decrypt = grant(urn("default/qa/x"), [DECRYPT]);
    const create = grant(urn("default/qa/x"), [CREATE]);
    const expected = [["Create and use one encryption key: qa/x", DETAIL]];
    expect(rowsOf([decrypt, create])).toEqual(expected);
    expect(rowsOf([create, decrypt])).toEqual(expected);
  });

  it("keeps a block of the same key as its own row", () => {
    expect(rowsOf([grant(urn("default/qa/x"), [DECRYPT, CREATE, BLOCK])])).toEqual([
      ["Create and use one encryption key: qa/x", DETAIL],
      ["Block your key default/qa/x from decrypting", null],
    ]);
  });

  it("names each key once when two keys are requested, and leaves a key that is only decrypted in its own words", () => {
    expect(rowsOf([
      grant(urn("default/qa/x"), [DECRYPT, CREATE]),
      grant(urn("default/qa/y"), [DECRYPT, CREATE]),
      grant(urn("default/qa/z"), [DECRYPT]),
    ])).toEqual([
      ["Create and use one encryption key: qa/x", DETAIL],
      ["Create and use one encryption key: qa/y", DETAIL],
      ["Decrypt data with your key default/qa/z", null],
    ]);
  });

  it("is never said of a key that is only decrypted or only created", () => {
    expect(rowsOf([grant(urn("default/qa/x"), [DECRYPT])])).toEqual([["Decrypt data with your key default/qa/x", null]]);
    expect(rowsOf([grant(urn("default/qa/x"), [CREATE])])).toEqual([["Create your encryption key default/qa/x", null]]);
  });
});

describe("shapes that keep their own words", () => {
  const both = [DECRYPT, CREATE];

  it("the bare default/secrets key is not one key", () => {
    expect(rowsOf([grant(urn("default/secrets"), both)])).toEqual([
      ["Decrypt data with your key default/secrets", null],
      ["Create your encryption key default/secrets", null],
    ]);
  });

  it("a prefix, such as a folder, is not one key", () => {
    expect(rowsOf([grant(urn("default/qa/"), both)])).toEqual([
      ["Decrypt data locked with your keys in `qa/`", null],
      ["Create your own encryption keys in `qa/`", null],
    ]);
  });

  it("the secrets/ prefix is not one key", () => {
    const rows = rowsOf([grant(urn("default/secrets/"), both)]).map(([text]) => text);
    expect(rows.some((text) => text!.startsWith("Create and use one encryption key"))).toBe(false);
  });

  it("a whole network is not one key", () => {
    expect(rowsOf([grant(urn("default"), both)])).toEqual([
      ["Decrypt protected data", null],
      ["Create your keys", null],
    ]);
  });

  it("one secret's key keeps its secret rows", () => {
    expect(rowsOf([grant(urn("default/secrets/openai"), both)])).toEqual([["Read the secret openai", null]]);
  });

  it("a share key keeps its share rows", () => {
    expect(rowsOf([grant(urn("default/share/abc"), both)])).toEqual([
      ["Open this shared file", null],
      ["Create your encryption key default/share/abc", null],
    ]);
  });

  it("a key on another network keeps its words", () => {
    expect(rowsOf([grant(urn("other/qa/x"), both)])).toEqual([
      ["Decrypt data with your key other/qa/x", null],
      ["Create your encryption key other/qa/x", null],
    ]);
  });

  it("another person's key is not named as the signer's key", () => {
    expect(rowsOf([grant(urn("default/qa/x"), both, false)])).toEqual([
      ["Decrypt another user's data", null],
      ["Create another user's keys", null],
    ]);
  });

  it("a key under apps/ keeps its app rows", () => {
    const rows = rowsOf([grant(urn("default/apps/xyz.example/k"), both)]).map(([text]) => text);
    expect(rows.some((text) => text!.startsWith("Create and use one encryption key"))).toBe(false);
  });

  it("a key beside a prefix that covers it is still said of that key alone, and the prefix keeps its rows", () => {
    expect(rowsOf([
      grant(urn("default/qa/x"), both),
      grant(urn("default/qa/"), both),
    ])).toEqual([
      ["Create and use one encryption key: qa/x", DETAIL],
      ["Decrypt data locked with your keys in `qa/`", null],
      ["Create your own encryption keys in `qa/`", null],
    ]);
  });
});
