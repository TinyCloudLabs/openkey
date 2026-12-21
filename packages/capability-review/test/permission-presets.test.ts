// Preset approval links (`/delegate?preset=<id>`): the shipped table, its pinned
// digest, and plain words for every ability a preset grants.

import { createHash } from "node:crypto";
import { describe, expect, test } from "bun:test";
import {
  PERMISSION_PRESETS,
  PRESET_LINK_PARAMS,
  buildStatements,
  buildSummaryStatements,
  canonicalJson,
  linkExpiryMs,
  parseCapabilityReview,
  permissionPreset,
  permissionPresetCanonicalJson,
  presetPermissionEntries,
  type PermissionPreset,
} from "../src/index.js";
import { courierContext, courierMessage } from "./fixtures/courier.js";
import { FIXTURE_META } from "./fixtures/index.js";

// js-sdk 0f3a64029d1c14ef7bc6f12c3de76508b25905af, packages/courier/src/mls/agent-grant.ts:
// `managerPermissions()` and `MANAGER_GRANT_REASON`, with defaultExpiry and maxExpiry 30d.
const COURIER_MANAGER_1_SHA256 = "4e8eb516e75b5f9e66702bbfd414db74fea675825e82650e2063cbcc707f9003";
const COURIER_MANAGER_1_JSON =
  '{"defaultExpiry":"30d","maxExpiry":"30d","permissions":[' +
  '{"actions":["tinycloud.courier/room.create","tinycloud.courier/room.admit","tinycloud.courier/room.remove","tinycloud.courier/invite.issue","tinycloud.courier/agent.add","tinycloud.courier/room.join"],"path":"rooms/","service":"tinycloud.courier","space":"agents"},' +
  '{"actions":["tinycloud.kv/get","tinycloud.kv/put","tinycloud.kv/list","tinycloud.kv/del","tinycloud.kv/metadata"],"path":"xyz.tinycloud.courier/","service":"tinycloud.kv","space":"agents"},' +
  '{"actions":["tinycloud.hooks/subscribe"],"path":"kv/xyz.tinycloud.courier/","service":"tinycloud.hooks","space":"agents"},' +
  '{"actions":["tinycloud.delegation/revoke"],"path":"","service":"tinycloud.delegation","space":"agents"}],' +
  '"reason":"Let this Courier agent create rooms for you, invite people to them, and add or remove members, in your agents space."}';

const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");

/** The review a full `permissions=` link for this preset gets once the API names the signer's spaces. */
function presetReview(preset: PermissionPreset) {
  const tuples = preset.permissions.map((entry) => {
    const verbs = entry.actions.map((ability) => {
      expect(ability.startsWith(`${entry.service}/`)).toBe(true);
      return ability.slice(entry.service.length + 1);
    });
    return [entry.service, entry.path, verbs] as const;
  });
  const space = (name: string) => `tinycloud:pkh:eip155:${FIXTURE_META.chainId}:${FIXTURE_META.address}:${name}`;
  const spaces = new Set(preset.permissions.map((entry) => entry.space));
  expect(spaces.size).toBe(1);
  const [spaceName] = [...spaces];
  return parseCapabilityReview(courierContext(courierMessage(tuples, space(spaceName!))));
}

describe("permission preset table", () => {
  test("courier-manager.1 hashes to the pinned digest over its canonical JSON", () => {
    const preset = permissionPreset("courier-manager.1");
    expect(preset).not.toBeNull();
    const json = permissionPresetCanonicalJson(preset!);
    expect(json).toBe(COURIER_MANAGER_1_JSON);
    expect(sha256(json)).toBe(COURIER_MANAGER_1_SHA256);
  });

  test("courier-manager.1 is the Courier room manager grant with a 30-day default and limit", () => {
    const preset = permissionPreset("courier-manager.1")!;
    expect(Object.keys(preset).sort()).toEqual(["defaultExpiry", "maxExpiry", "permissions", "reason"]);
    expect(preset.defaultExpiry).toBe("30d");
    expect(preset.maxExpiry).toBe("30d");
    expect(linkExpiryMs(preset.defaultExpiry)).toBe(30 * 86_400_000);
    expect(preset.permissions.map((entry) => [entry.service, entry.space, entry.path])).toEqual([
      ["tinycloud.courier", "agents", "rooms/"],
      ["tinycloud.kv", "agents", "xyz.tinycloud.courier/"],
      ["tinycloud.hooks", "agents", "kv/xyz.tinycloud.courier/"],
      ["tinycloud.delegation", "agents", ""],
    ]);
  });

  test("the table and every entry are frozen all the way down", () => {
    expect(Object.isFrozen(PERMISSION_PRESETS)).toBe(true);
    expect(Object.isFrozen(PRESET_LINK_PARAMS)).toBe(true);
    for (const preset of Object.values(PERMISSION_PRESETS)) {
      expect(Object.isFrozen(preset)).toBe(true);
      expect(Object.isFrozen(preset.permissions)).toBe(true);
      for (const entry of preset.permissions) {
        expect(Object.isFrozen(entry)).toBe(true);
        expect(Object.isFrozen(entry.actions)).toBe(true);
      }
    }
    const preset = permissionPreset("courier-manager.1")!;
    expect(() => {
      (preset.permissions[0]!.actions as string[]).push("tinycloud.courier/room.post");
    }).toThrow();
    expect(() => {
      (preset as { reason: string }).reason = "changed";
    }).toThrow();
    expect(sha256(permissionPresetCanonicalJson(preset))).toBe(COURIER_MANAGER_1_SHA256);
  });

  test("an entry copy is mutable and leaves the table unchanged", () => {
    const preset = permissionPreset("courier-manager.1")!;
    const copy = presetPermissionEntries(preset);
    expect(copy).toEqual(preset.permissions.map((entry) => ({ ...entry, actions: [...entry.actions] })));
    copy[0]!.actions.push("tinycloud.courier/room.post");
    copy.pop();
    expect(sha256(permissionPresetCanonicalJson(preset))).toBe(COURIER_MANAGER_1_SHA256);
  });

  test("only the ID of a current preset finds an entry", () => {
    for (const id of ["", " ", "courier-manager", "courier-manager.0", "courier-manager.2", "Courier-Manager.1", "courier-manager.1 ",
      "constructor", "__proto__", "toString", "hasOwnProperty", null, undefined, 1, {}, ["courier-manager.1"]]) {
      expect(permissionPreset(id)).toBeNull();
    }
  });

  test("the link allowlist is exactly preset, did, host and expiry", () => {
    expect([...PRESET_LINK_PARAMS]).toEqual(["preset", "did", "host", "expiry"]);
  });
});

describe("plain words for every preset ability", () => {
  for (const [id, preset] of Object.entries(PERMISSION_PRESETS)) {
    test(`${id}: every ability reads as a plain sentence, with no raw text`, () => {
      const model = presetReview(preset);
      expect(model.permissions).toHaveLength(preset.permissions.length);
      for (const entry of preset.permissions) {
        const grant = model.permissions.find((candidate) => candidate.service === entry.service && candidate.path === entry.path);
        expect(grant, `${entry.service} ${entry.path}`).toBeDefined();
        expect(grant!.family).not.toBe("unknown");
        expect(grant!.actions.map((action) => action.ability).sort()).toEqual([...entry.actions].sort());
        const rows = buildStatements(grant!);
        expect(rows.length).toBeGreaterThan(0);
        for (const row of rows) {
          expect(row.primaryText.trim().length).toBeGreaterThan(0);
          expect(row.showsRawText).toBeUndefined();
          expect(row.literalEscaped).toBeUndefined();
          expect(row.primaryText).not.toMatch(/Unknown|Unrecognized/);
          for (const ability of entry.actions) expect(row.primaryText).not.toContain(ability);
        }
      }
      const summary = buildSummaryStatements(model.permissions);
      expect(summary.length).toBeGreaterThan(0);
      expect(summary.every((row) => row.unmapped === false)).toBe(true);
    });
  }

  test("courier-manager.1 reads as the room manager sentences", () => {
    const rows = buildSummaryStatements(presetReview(permissionPreset("courier-manager.1")!).permissions);
    expect(rows.map((row) => row.primaryText)).toEqual(expect.arrayContaining([
      "Create Courier rooms",
      "Add members to your Courier rooms",
      "Remove members from your Courier rooms",
      "Create invites for your Courier rooms",
      "Add agents to your Courier rooms",
      "Join your Courier rooms",
      "Get notified when your Courier data changes",
      "Read, write, list and delete your Courier data",
      "Remove access you gave",
    ]));
    expect(rows).toHaveLength(9);
  });
});

describe("canonical JSON and link expiry", () => {
  test("canonical JSON sorts keys at every level and has no whitespace", () => {
    expect(canonicalJson({ b: [{ z: 1, a: "x y" }], a: null, c: undefined })).toBe('{"a":null,"b":[{"a":"x y","z":1}]}');
  });

  test("link expiry reads the formats the API reads and nothing else", () => {
    expect(linkExpiryMs("30d")).toBe(30 * 86_400_000);
    expect(linkExpiryMs("14d")).toBe(14 * 86_400_000);
    expect(linkExpiryMs("2w")).toBe(14 * 86_400_000);
    expect(linkExpiryMs("720h")).toBe(30 * 86_400_000);
    expect(linkExpiryMs("2592000s")).toBe(30 * 86_400_000);
    expect(linkExpiryMs("2592000000")).toBe(30 * 86_400_000);
    expect(linkExpiryMs(60_000)).toBe(60_000);
    expect(linkExpiryMs("1.5h")).toBe(90 * 60_000);
    for (const bad of ["", " ", "-1d", "0", "0d", "d", "30 days", "30y", "1e3", "Infinity", "NaN", null, undefined, {}, -5, Number.NaN]) {
      expect(linkExpiryMs(bad)).toBeNull();
    }
  });
});
