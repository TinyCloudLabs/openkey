import { describe, expect, test } from "bun:test";
import { buildStatement, parseCapabilityReview, buildSummaryStatements, sensitiveSummaryCount } from "../src/index.js";
import { courierCapabilityEntry } from "../src/courier.js";
import { makeRecapResource, siweWithResources } from "./fixtures/index.js";
import {
  courierContext,
  courierMessage,
  courierRoomId,
  courierRoomManagerVerbs,
  courierSpace,
  courierTuples,
  courierV2KvTuples,
} from "./fixtures/courier.js";

describe("Courier capability review", () => {
  test("groups the full producer request and preserves its authority and unsigned provenance", () => {
    const context = courierContext();
    const model = parseCapabilityReview(context);
    expect(model.permissions).toHaveLength(8);
    expect(model.permissions.every(grant => grant.family === "courier")).toBe(true);
    expect(model.rawMessage).toBe(context.message);
    expect(model.metadataTrust.status).toBe("unsigned");
    expect(buildSummaryStatements(model.permissions)).toHaveLength(9);
    expect(model.permissions.find(grant => grant.path.endsWith("me/"))?.severity).toBe("sensitive");
    for (const [service, path, verbs] of courierTuples) {
      const grant = model.permissions.find(grant => grant.path === path)!;
      expect(grant.actions.map(action => action.ability).sort()).toEqual(verbs.map(verb => `${service}/${verb}`).sort());
    }
  });
  test("recognizes subsets without claiming omitted abilities", () => {
    for (const [service, path, verbs] of courierTuples) for (const verb of verbs) {
      const model = parseCapabilityReview(courierContext(courierMessage([[service, path, [verb]]])));
      expect(model.permissions[0]?.family).toBe("courier");
      const rows = buildSummaryStatements(model.permissions);
      if (verb !== "del") expect(rows.some(row => /Delete|delete|remove/.test(row.primaryText))).toBe(false);
    }
  });
  test("keeps other tuples visible at Sensitive", () => {
    const path = "xyz.tinycloud.courier/me/consumed/";
    const badPaths = [path + "extra", path.slice(0, -1), path.toUpperCase(), path.replace("courier", "cоurier"), path.replace("me", "%6de"), path + "../", "xyz.tinycloud.courier/", path + "*"];
    for (const candidate of badPaths) {
      const model = parseCapabilityReview(courierContext(courierMessage([["tinycloud.kv", candidate, ["get", "list", "put"]]])));
      expect(model.permissions[0]?.family).toBe("unknown");
      expect(model.permissions[0]?.severity).toBe("sensitive");
    }
    for (const actions of [["get", "list", "put", "del"], ["*"], ["decrypt"]]) {
      const model = parseCapabilityReview(courierContext(courierMessage([["tinycloud.kv", path, actions]])));
      expect(model.permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive" });
    }
    const foreign = courierSpace.replace("0x1111111111111111111111111111111111111111", "0x2222222222222222222222222222222222222222");
    expect(parseCapabilityReview(courierContext(courierMessage(undefined, foreign))).permissions.every(grant => grant.family === "unknown" && grant.severity === "sensitive")).toBe(true);
  });
  test("requires the exact signed space and matching service, independent of metadata", () => {
    for (const space of [courierSpace.replace(":agents", ":default"), courierSpace.replace(":1:", ":2:"), courierSpace + "/", "agents"]) {
      const model = parseCapabilityReview(courierContext(courierMessage(undefined, space)));
      expect(model.permissions.every(grant => grant.family !== "courier")).toBe(true);
    }
    const path = "xyz.tinycloud.courier/me/consumed/";
    const message = siweWithResources([makeRecapResource({ [`${courierSpace}/sql/${path}`]: { "tinycloud.kv/get": [], "tinycloud.kv/put": [], "tinycloud.kv/list": [] } })]);
    const model = parseCapabilityReview({ ...courierContext(message), metadataTrust: { status: "verified" as const, reason: "fixture" } });
    expect(model.permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive", serviceMismatch: true });
    expect(buildSummaryStatements(model.permissions).some(row => row.primaryText.includes("See and record"))).toBe(false);
  });
  test("rejects every producer tuple with added authority", () => {
    for (const [service, path, verbs] of courierTuples) {
      const model = parseCapabilityReview(courierContext(courierMessage([[service, path, [...verbs, "*"]]])));
      expect(model.permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive" });
    }
  });
  test("applies authority-specific severity floors", () => {
    const grants = parseCapabilityReview(courierContext()).permissions;
    for (const suffix of ["to/", "me/peers/", "me/mirror/", "me/"]) expect(grants.find(grant => grant.path === `xyz.tinycloud.courier/${suffix}`)?.severity).toBe("sensitive");
    for (const suffix of ["me/state/", "me/consumed/"]) expect(grants.find(grant => grant.path === `xyz.tinycloud.courier/${suffix}`)?.severity).toBe("attention");
    expect(grants.find(grant => grant.service === "tinycloud.hooks")?.severity).toBe("attention");
    expect(grants.find(grant => grant.path.endsWith("me/requests/"))?.severity).toBe("standard");
  });
  test("mixed requests retain the additional Sensitive row", () => {
    const model = parseCapabilityReview(courierContext(courierMessage([...courierTuples, ["tinycloud.kv", "xyz.tinycloud.courier/me/approvals/", ["put"]]])));
    expect(model.permissions.filter(grant => grant.family === "courier")).toHaveLength(8);
    expect(model.permissions.find(grant => grant.family === "unknown")?.severity).toBe("sensitive");
    expect(buildSummaryStatements(model.permissions).some(row => row.severity === "sensitive")).toBe(true);
  });
  test("every Sensitive Courier grant keeps its Sensitive summary row, and the header count matches", () => {
    const model = parseCapabilityReview(courierContext());
    for (const suffix of ["to/", "me/peers/", "me/mirror/", "me/"]) {
      const grant = model.permissions.find(candidate => candidate.path === `xyz.tinycloud.courier/${suffix}`);
      expect(grant).toBeDefined();
      const rows = buildSummaryStatements(grant ? [grant] : []);
      expect(rows.length).toBeGreaterThan(0);
      expect(rows.every(row => row.severity === "sensitive")).toBe(true);
    }
    const rows = buildSummaryStatements(model.permissions);
    expect(sensitiveSummaryCount(rows)).toBe(rows.filter(row => row.severity === "sensitive").length);
    expect(sensitiveSummaryCount(rows)).toBeGreaterThanOrEqual(4);
  });
  test("Courier rows follow the request's own order, as every other app's do", () => {
    const reversed = [...courierTuples].reverse();
    const model = parseCapabilityReview(courierContext(courierMessage(reversed)));
    const expected: string[] = [];
    for (const grant of model.permissions) {
      for (const row of buildSummaryStatements([grant])) if (!expected.includes(row.key)) expected.push(row.key);
    }
    expect(buildSummaryStatements(model.permissions).map(row => row.key)).toEqual(expected);
  });
});

describe("Courier v2 capability review", () => {
  test("labels the new rooms/ and revocations/ KV paths at attention severity", () => {
    const model = parseCapabilityReview(courierContext(courierMessage(courierV2KvTuples)));
    expect(model.permissions).toHaveLength(2);
    expect(model.permissions.every(grant => grant.family === "courier" && grant.severity === "attention")).toBe(true);
    const rooms = model.permissions.find(grant => grant.path === "xyz.tinycloud.courier/rooms/")!;
    const revocations = model.permissions.find(grant => grant.path === "xyz.tinycloud.courier/revocations/")!;
    expect(buildSummaryStatements([rooms]).map(row => row.primaryText)).toEqual(["Read and create encrypted Courier room metadata"]);
    expect(buildSummaryStatements([revocations]).map(row => row.primaryText)).toEqual(["Read and record revoked Courier access"]);
    for (const [service, path, verbs] of courierV2KvTuples) {
      for (const verb of verbs) {
        const subset = parseCapabilityReview(courierContext(courierMessage([[service, path, [verb]]])));
        expect(subset.permissions[0]).toMatchObject({ family: "courier", severity: "attention" });
      }
      const extra = parseCapabilityReview(courierContext(courierMessage([[service, path, [...verbs, "del"]]])));
      expect(extra.permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive" });
    }
  });

  test("labels all 7 tinycloud.courier abilities on their valid paths", () => {
    const allRoomsCases: Array<[string, "attention" | "sensitive", string]> = [
      ["room.create", "attention", "Create new encrypted Courier rooms"],
      ["room.admit", "sensitive", "Add members to your Courier rooms"],
      ["room.remove", "sensitive", "Remove members from your Courier rooms"],
      ["invite.issue", "attention", "Create invite links for your Courier rooms"],
      ["agent.add", "sensitive", "Add agents to your Courier rooms"],
      ["room.post", "attention", "Post messages in your Courier rooms as you"],
    ];
    for (const [verb, severity, text] of allRoomsCases) {
      const model = parseCapabilityReview(courierContext(courierMessage([["tinycloud.courier", "rooms/", [verb]]])));
      const grant = model.permissions[0]!;
      expect(grant).toMatchObject({ family: "courier", severity, displayLabel: text });
      expect(buildStatement(grant).primaryText).toBe(text);
      expect(buildSummaryStatements([grant])).toMatchObject([{ primaryText: text, severity, unmapped: false }]);
    }

    const roomCases: Array<[string, "standard" | "attention" | "sensitive", string]> = [
      ["room.admit", "sensitive", `Add members to Courier room ${courierRoomId}`],
      ["room.remove", "sensitive", `Remove members from Courier room ${courierRoomId}`],
      ["invite.issue", "attention", `Create invite links for Courier room ${courierRoomId}`],
      ["agent.add", "sensitive", `Add agents to Courier room ${courierRoomId}`],
      ["room.post", "attention", `Post messages in Courier room ${courierRoomId} as you`],
      ["room.join", "standard", `Join Courier room ${courierRoomId}`],
    ];
    for (const [verb, severity, text] of roomCases) {
      const model = parseCapabilityReview(courierContext(courierMessage([["tinycloud.courier", `rooms/${courierRoomId}`, [verb]]])));
      const grant = model.permissions[0]!;
      expect(grant).toMatchObject({ family: "courier", severity, displayLabel: text });
      expect(buildStatement(grant).primaryText).toBe(text);
      expect(buildSummaryStatements([grant])).toMatchObject([{ primaryText: text, severity, unmapped: false }]);
    }

    // Accepts a 128-character roomId and normalized short "courier" service form.
    const maxRoomId = "A1_b-2".repeat(21) + "xy";
    expect(maxRoomId).toHaveLength(128);
    const shortMsg = siweWithResources([
      makeRecapResource({ [`${courierSpace}/courier/rooms/${maxRoomId}`]: { "courier/room.join": [] } }),
    ]);
    const shortModel = parseCapabilityReview(courierContext(shortMsg));
    expect(shortModel.permissions[0]).toMatchObject({
      family: "courier",
      severity: "standard",
      displayLabel: `Join Courier room ${maxRoomId}`,
    });
  });

  test("handles combined Room Manager grant with max severity and per-ability rows", () => {
    const model = parseCapabilityReview(
      courierContext(courierMessage([["tinycloud.courier", "rooms/", courierRoomManagerVerbs]])),
    );
    expect(model.permissions).toHaveLength(1);
    const grant = model.permissions[0]!;
    expect(grant).toMatchObject({ family: "courier", severity: "sensitive", displayLabel: "Courier" });
    const rows = buildSummaryStatements([grant]);
    expect(rows.map(row => [row.primaryText, row.severity, row.unmapped])).toEqual([
      ["Create new encrypted Courier rooms", "attention", false],
      ["Add members to your Courier rooms", "sensitive", false],
      ["Remove members from your Courier rooms", "sensitive", false],
      ["Create invite links for your Courier rooms", "attention", false],
      ["Add agents to your Courier rooms", "sensitive", false],
      ["Post messages in your Courier rooms as you", "attention", false],
    ]);
    expect(sensitiveSummaryCount(rows)).toBe(3);
  });

  test("handles combined Web App grant including room.post", () => {
    const model = parseCapabilityReview(
      courierContext(
        courierMessage([
          ["tinycloud.courier", "rooms/", ["room.create", "invite.issue", "room.post"]],
          ["tinycloud.courier", `rooms/${courierRoomId}`, ["room.admit", "room.post"]],
          ...courierV2KvTuples,
        ]),
      ),
    );
    expect(model.permissions.every(grant => grant.family === "courier")).toBe(true);
    const allRoomsGrant = model.permissions.find(grant => grant.path === "rooms/")!;
    const roomGrant = model.permissions.find(grant => grant.path === `rooms/${courierRoomId}`)!;
    expect(allRoomsGrant.severity).toBe("attention");
    expect(roomGrant.severity).toBe("sensitive");
    const rows = buildSummaryStatements(model.permissions);
    expect(rows.map(row => row.primaryText)).toContain("Post messages in your Courier rooms as you");
    expect(rows.map(row => row.primaryText)).toContain(`Post messages in Courier room ${courierRoomId} as you`);
    expect(rows.map(row => row.primaryText)).toContain(`Add members to Courier room ${courierRoomId}`);
    expect(sensitiveSummaryCount(rows)).toBe(1);
  });

  test("fails closed on unknown verbs, mixed prefixes, and disallowed scope combinations", () => {
    const cases: Array<[string, string[]]> = [
      ["rooms/", ["room.delete"]],
      ["rooms/", ["*"]],
      ["rooms/", ["room.create", "room.unknown"]],
      ["rooms/", ["room.join"]],
      ["rooms/", ["room.create", "room.join"]],
      [`rooms/${courierRoomId}`, ["room.create"]],
      [`rooms/${courierRoomId}`, ["room.create", "room.post"]],
      [`rooms/${courierRoomId}`, ["room.join", "room.delete"]],
    ];
    for (const [path, verbs] of cases) {
      const model = parseCapabilityReview(courierContext(courierMessage([["tinycloud.courier", path, verbs]])));
      const grant = model.permissions[0]!;
      expect(grant).toMatchObject({ family: "unknown", severity: "sensitive" });
      const rows = buildSummaryStatements([grant]);
      expect(rows.every(row => row.unmapped && row.severity === "sensitive")).toBe(true);
      expect(rows.some(row => row.primaryText.includes("Create new encrypted Courier rooms"))).toBe(false);
    }

    expect(
      courierCapabilityEntry({
        service: "tinycloud.courier",
        space: courierSpace,
        path: "rooms/",
        actions: ["tinycloud.courier/room.create", "courier/room.post"],
      }),
    ).toBeNull();
    expect(
      courierCapabilityEntry({
        service: "tinycloud.courier",
        space: courierSpace,
        path: "rooms/",
        actions: ["tinycloud.courier/room.create"],
        serviceMismatch: true,
      }),
    ).toBeNull();
  });

  test("fails closed on foreign spaces, non-agents spaces, serviceMismatch, and path traversal", () => {
    const foreign = courierSpace.replace(
      "0x1111111111111111111111111111111111111111",
      "0x2222222222222222222222222222222222222222",
    );
    for (const space of [
      foreign,
      courierSpace.replace(":1:", ":2:"),
      courierSpace.replace(":agents", ":default"),
      courierSpace + "/",
      "agents",
    ]) {
      const model = parseCapabilityReview(
        courierContext(courierMessage([["tinycloud.courier", "rooms/", ["room.create"]]], space)),
      );
      expect(model.permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive" });
    }

    const mismatch = siweWithResources([
      makeRecapResource({ [`${courierSpace}/kv/rooms/`]: { "tinycloud.courier/room.create": [] } }),
    ]);
    const mismatchModel = parseCapabilityReview({
      ...courierContext(mismatch),
      metadataTrust: { status: "verified" as const, reason: "fixture" },
    });
    expect(mismatchModel.permissions[0]).toMatchObject({
      family: "unknown",
      severity: "sensitive",
      serviceMismatch: true,
    });
    expect(buildSummaryStatements(mismatchModel.permissions).some(row => row.primaryText.includes("Create new encrypted"))).toBe(false);

    const badPaths = [
      "",
      "rooms",
      "rooms/.",
      "rooms/..",
      "rooms/a..b",
      "rooms/a%2eb",
      "rooms/a%2fb",
      "rooms/a%2Eb",
      "rooms/a%2Fb",
      "rooms/a\\b",
      "rooms/a/b",
      "rooms/a/",
      "rooms//a",
      "rooms/room space",
      "rooms/" + "a".repeat(129),
      "xyz.tinycloud.courier/rooms/",
    ];
    for (const path of badPaths) {
      const model = parseCapabilityReview(
        courierContext(courierMessage([["tinycloud.courier", path, ["room.post"]]])),
      );
      expect(model.permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive" });
    }
  });
});
