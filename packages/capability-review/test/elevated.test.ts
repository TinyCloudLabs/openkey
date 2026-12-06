import { describe, expect, test } from "bun:test";
import {
  allSecretsCard,
  elevatedActionsOf,
  elevatedKindOf,
  elevatedWhere,
  isExactShareKeyGrant,
} from "../src/index";

const OWNER = "did:pkh:eip155:1:0x1111111111111111111111111111111111111111";
const urn = (rest: string) => `urn:tinycloud:encryption:${OWNER}:default${rest}`;
const E = "tinycloud.encryption/";

// The parser's form (space "encryption", path the URN) and the reported one (space the URN, no path) must agree.
const parserForm = (resource: string) => ({ service: "encryption", space: "encryption", path: resource });
const reportedForm = (resource: string) => ({ service: "tinycloud.encryption", space: resource, path: "" });

describe("elevatedKindOf", () => {
  test.each([
    ["decrypt on the whole network", urn(""), `${E}decrypt`, "encryption-network"],
    ["key.create on the whole network", urn(""), `${E}key.create`, "encryption-network"],
    ["decrypt on the share/ prefix", urn("/share/"), `${E}decrypt`, "encryption-keys"],
    ["decrypt on the secrets/ prefix", urn("/secrets/"), `${E}decrypt`, "encryption-keys"],
    ["decrypt on bare default/secrets", urn("/secrets"), `${E}decrypt`, "encryption-keys"],
    ["key.create on a folder", urn("/qa/"), `${E}key.create`, "encryption-keys"],
    ["decrypt on an unparseable wildcard path", urn("/qa/*"), `${E}decrypt`, "encryption-keys"],
    ["decrypt on an uppercase secrets path", urn("/Secrets/"), `${E}decrypt`, "encryption-keys"],
    ["the short service and ability names", urn("/qa/"), "encryption/decrypt", "encryption-keys"],
    ["an upper-case verb", urn("/qa/"), `${E}Decrypt`, "encryption-keys"],
    ["key.block on the whole network", urn(""), `${E}key.block`, "encryption-network"],
    ["key.unblock on a folder", urn("/qa/"), `${E}key.unblock`, "encryption-keys"],
    ["key.block on a folder outside apps/", urn("/share/"), `${E}key.block`, "encryption-keys"],
  ])("%s", (_name, resource, ability, kind) => {
    expect(elevatedKindOf(parserForm(resource), ability)).toBe(kind as never);
    expect(elevatedKindOf(reportedForm(resource), ability)).toBe(kind as never);
  });

  test.each([
    ["network.create alone", urn(""), `${E}network.create`],
    ["network.revoke", urn(""), `${E}network.revoke`],
    ["key.delete (refused elsewhere)", urn("/qa/"), `${E}key.delete`],
    ["an app's own keys", urn("/apps/xyz.tinycloud.listen/"), `${E}decrypt`],
    ["an app's own key", urn("/apps/xyz.tinycloud.listen/k"), `${E}key.create`],
    ["an app's own key being blocked", urn("/apps/xyz.tinycloud.listen/k"), `${E}key.block`],
    ["an app's own keys in any case", urn("/Apps/xyz.tinycloud.listen/"), `${E}decrypt`],
    ["an exact single named secret key", urn("/secrets/fireflies_api_key"), `${E}decrypt`],
    ["an exact single named key at network root", urn("/bot_history"), `${E}decrypt`],
    ["an exact single named key under a folder", urn("/qa/k"), `${E}decrypt`],
    ["key.create on an exact single named key", urn("/secrets/fireflies_api_key"), `${E}key.create`],
    ["key.block on an exact single named key", urn("/share/abc"), `${E}key.block`],
    ["key.unblock on an exact single named key", urn("/qa/k"), `${E}key.unblock`],
  ])("%s needs no extra warning", (_name, resource, ability) => {
    expect(elevatedKindOf(parserForm(resource), ability)).toBeNull();
    expect(elevatedKindOf(reportedForm(resource), ability)).toBeNull();
  });

  test("a non-encryption service or resource is never elevated", () => {
    expect(elevatedKindOf({ service: "kv", space: "tinycloud:pkh:eip155:1:0x1:default", path: "x" }, "tinycloud.kv/get")).toBeNull();
    expect(elevatedKindOf({ service: "kv", space: "encryption", path: urn("") }, `${E}decrypt`)).toBeNull();
    expect(elevatedKindOf({ service: "encryption", space: "tinycloud:pkh:eip155:1:0x1:secrets", path: "x" }, `${E}decrypt`)).toBeNull();
  });
});

describe("elevatedActionsOf", () => {
  test("lists only the extra actions, in order, with the caller's ids", () => {
    const entries = [
      { ...parserForm(urn("")), actions: [`${E}decrypt`, `${E}network.create`] },
      { ...parserForm(urn("/qa/")), actions: [`${E}key.create`, `${E}decrypt`] },
      { ...parserForm(urn("/secrets/fireflies_api_key")), actions: [`${E}decrypt`] },
      { ...parserForm(urn("/apps/a.b/")), actions: [`${E}decrypt`] },
      { service: "kv", space: "s", path: "p", actions: ["tinycloud.kv/get"] },
    ];
    const found = elevatedActionsOf(entries, (entry, action) => `${entry.path}|${action}`);
    expect(found.map((item) => item.actionId)).toEqual([
      `${urn("")}|${E}decrypt`,
      `${urn("/qa/")}|${E}key.create`,
      `${urn("/qa/")}|${E}decrypt`,
    ]);
    expect(found.map((item) => item.kind)).toEqual(["encryption-network", "encryption-keys", "encryption-keys"]);
  });
});

describe("elevatedWhere", () => {
  test("is the last folder or key name, never a whole network", () => {
    expect(elevatedWhere(parserForm(urn("/share/")))).toBe("share");
    expect(elevatedWhere(parserForm(urn("/a/b/c")))).toBe("c");
    expect(elevatedWhere(parserForm(urn("")))).toBeNull();
    expect(elevatedWhere({ service: "kv", space: "s", path: "p" })).toBeNull();
  });
});

describe("isExactShareKeyGrant", () => {
  test("an exact share key with decrypt or key.create", () => {
    expect(isExactShareKeyGrant(parserForm(urn("/share/abc")), `${E}decrypt`)).toBe(true);
    expect(isExactShareKeyGrant(parserForm(urn("/share/abc")), `${E}key.create`)).toBe(true);
  });
  test("not the prefix, a longer path, another folder, the network, or another ability", () => {
    expect(isExactShareKeyGrant(parserForm(urn("/share/")), `${E}decrypt`)).toBe(false);
    expect(isExactShareKeyGrant(parserForm(urn("/share/a/b")), `${E}decrypt`)).toBe(false);
    expect(isExactShareKeyGrant(parserForm(urn("/shares/abc")), `${E}decrypt`)).toBe(false);
    expect(isExactShareKeyGrant(parserForm(urn("")), `${E}decrypt`)).toBe(false);
    expect(isExactShareKeyGrant(parserForm(urn("/share/abc")), `${E}key.block`)).toBe(false);
  });
});

// The wording is Monica's; these pin who is named and the line Sam asked for, not every sentence.
describe("the master-key card", () => {
  test("whole-network decrypt: the master-key question, the site in the body, and the cue only for an unverified site", () => {
    const body = "is asking to use your master key, which can open all your encrypted data. Some apps do this because they don't have app-specific keys.";
    const card = allSecretsCard({ kind: "whole-account", alsoWholeAccount: false }, "gk.gbafa.com");
    expect(card).toEqual({ heading: "Use your master key to decrypt?", body: `gk.gbafa.com ${body}`, cue: null });
    const unverified = allSecretsCard({ kind: "whole-account", alsoWholeAccount: false }, null);
    expect(unverified).toEqual({ heading: "Use your master key to decrypt?", body: `This app ${body}`, cue: "OpenKey can't confirm the site." });
  });
});
