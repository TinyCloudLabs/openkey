import { describe, expect, test } from "bun:test";
import {
  parseCapabilityReview,
  classifyRecapEntry,
  courierEntry,
  courierTexts,
  buildStatement,
  buildStatements,
  buildSummaryStatements,
  sensitiveSummaryCount,
  grantIsBroadOnce,
  renewalNeedsSensitiveConfirm,
} from "../src/index.js";
import { makeRecapResource, siweWithResources } from "./fixtures/index.js";
import {
  courier015DelegationRevokeTuple,
  courier015HooksTuple,
  courier015KvTuple,
  courier015RoomManagerTuples,
  courier015WebAppTuples,
  courierCapabilityVerbs,
  courierContext,
  courierMessage,
  courierRoomId,
  courierRoomManagerVerbs,
  courierSpace,
  courierTuples,
  courierWebAppVerbs,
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
  test("recognizes a read of the whole Courier mailbox, and nothing wider (TC-4469)", () => {
    const root = "xyz.tinycloud.courier/";
    const model = parseCapabilityReview(courierContext(courierMessage([["tinycloud.kv", root, ["get", "list"]]])));
    expect(model.permissions).toHaveLength(1);
    expect(model.permissions[0]).toMatchObject({ family: "courier", severity: "sensitive", displayLabel: "See all your Courier messages, requests and approvals" });
    expect(buildSummaryStatements(model.permissions).map(row => row.primaryText)).toEqual(["See all your Courier messages, requests and approvals"]);
    for (const actions of [["get", "list", "put"], ["get", "list", "del"], ["*"]]) {
      const wider = parseCapabilityReview(courierContext(courierMessage([["tinycloud.kv", root, actions]])));
      expect(wider.permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive" });
    }
    const foreign = courierSpace.replace("0x1111111111111111111111111111111111111111", "0x2222222222222222222222222222222222222222");
    expect(parseCapabilityReview(courierContext(courierMessage([["tinycloud.kv", root, ["get", "list"]]], foreign))).permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive" });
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
    const badPaths = [path + "extra", path.slice(0, -1), path.toUpperCase(), path.replace("courier", "cоurier"), path.replace("me", "%6de"), path + "../", "xyz.tinycloud.courier", "xyz.tinycloud.courier/other/", path + "*"];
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

const ALL_ROOMS_EXPECTED: Record<(typeof courierCapabilityVerbs)[number], { text: string; severity: "attention" | "sensitive" }> = {
  "room.create": { text: "Create Courier rooms", severity: "attention" },
  "room.admit": { text: "Add members to your Courier rooms", severity: "sensitive" },
  "room.remove": { text: "Remove members from your Courier rooms", severity: "sensitive" },
  "invite.issue": { text: "Create invites for your Courier rooms", severity: "sensitive" },
  "agent.add": { text: "Add agents to your Courier rooms", severity: "sensitive" },
  "room.post": { text: "Post messages as you in your Courier rooms", severity: "sensitive" },
  "room.join": { text: "Join your Courier rooms", severity: "sensitive" },
};

const ONE_ROOM_EXPECTED: Record<(typeof courierCapabilityVerbs)[number], { prefix: string; severity: "attention" | "sensitive" }> = {
  "room.create": { prefix: "Create Courier room", severity: "attention" },
  "room.admit": { prefix: "Add members to Courier room", severity: "sensitive" },
  "room.remove": { prefix: "Remove members from Courier room", severity: "sensitive" },
  "invite.issue": { prefix: "Create invites for Courier room", severity: "sensitive" },
  "agent.add": { prefix: "Add agents to Courier room", severity: "sensitive" },
  "room.post": { prefix: "Post messages as you in Courier room", severity: "sensitive" },
  "room.join": { prefix: "Join Courier room", severity: "attention" },
};

describe("tinycloud.courier room capability labels", () => {
  test("renders all 7 abilities on rooms/ with exact plain-English copy and severity", () => {
    for (const verb of courierCapabilityVerbs) {
      const expected = ALL_ROOMS_EXPECTED[verb];
      const model = parseCapabilityReview(courierContext(courierMessage([["tinycloud.courier", "rooms/", [verb]]])));
      expect(model.permissions).toHaveLength(1);
      const grant = model.permissions[0]!;
      expect(grant.family).toBe("courier");
      expect(grant.severity).toBe(expected.severity);
      expect(grant.displayLabel).toBe(expected.text);

      const single = buildStatement(grant);
      expect(single.primaryText).toBe(expected.text);
      expect(single.severity).toBe(expected.severity);
      expect(single.codeSpans).toBeUndefined();

      const rows = buildStatements(grant);
      expect(rows).toHaveLength(1);
      expect(rows[0]!.primaryText).toBe(expected.text);
      expect(rows[0]!.codeSpans).toBeUndefined();

      const summary = buildSummaryStatements(model.permissions);
      expect(summary).toHaveLength(1);
      expect(summary[0]!.primaryText).toBe(expected.text);
      expect(summary[0]!.severity).toBe(expected.severity);
      expect(summary[0]!.codeSpans).toBe(false);
      expect(summary[0]!.primaryText).not.toMatch(/Unrecognized|Unknown|—|’/);
      expect(grant.displayLabel).not.toMatch(/Unrecognized|Unknown|—|’/);
      expect(grantIsBroadOnce(grant)).toBe(false);
      expect(renewalNeedsSensitiveConfirm([grant])).toBe(false);
    }
  });

  test("renders all 7 abilities on rooms/<roomId> with backticked room ID in statements and plain displayLabel", () => {
    for (const verb of courierCapabilityVerbs) {
      const expected = ONE_ROOM_EXPECTED[verb];
      const model = parseCapabilityReview(
        courierContext(courierMessage([["tinycloud.courier", `rooms/${courierRoomId}`, [verb]]])),
      );
      expect(model.permissions).toHaveLength(1);
      const grant = model.permissions[0]!;
      expect(grant.family).toBe("courier");
      expect(grant.severity).toBe(expected.severity);
      expect(grant.displayLabel).toBe(`${expected.prefix} ${courierRoomId}`);
      expect(grant.displayLabel).not.toContain("`");

      const expectedRow = `${expected.prefix} \`${courierRoomId}\``;
      const single = buildStatement(grant);
      expect(single.primaryText).toBe(expectedRow);
      expect(single.severity).toBe(expected.severity);
      expect(single.codeSpans).toBe(true);

      const summary = buildSummaryStatements(model.permissions);
      expect(summary).toHaveLength(1);
      expect(summary[0]!.primaryText).toBe(expectedRow);
      expect(summary[0]!.severity).toBe(expected.severity);
      expect(summary[0]!.codeSpans).toBe(true);
      expect(summary[0]!.primaryText).not.toMatch(/Unrecognized|Unknown|—|’/);
      expect(grantIsBroadOnce(grant)).toBe(false);
      expect(renewalNeedsSensitiveConfirm([grant])).toBe(false);
    }
  });

  test("renders combined Room Manager manifest with and without room.remove", () => {
    const baseModel = parseCapabilityReview(
      courierContext(courierMessage([...courierTuples, ["tinycloud.courier", "rooms/", courierRoomManagerVerbs]])),
    );
    const baseRows = buildSummaryStatements(baseModel.permissions);
    expect(baseRows.some(row => row.primaryText === "Create Courier rooms")).toBe(true);
    expect(baseRows.some(row => row.primaryText === "Add members to your Courier rooms" && row.severity === "sensitive")).toBe(true);
    expect(baseRows.some(row => row.primaryText === "Create invites for your Courier rooms" && row.severity === "sensitive")).toBe(true);
    expect(baseRows.some(row => row.primaryText === "Add agents to your Courier rooms" && row.severity === "sensitive")).toBe(true);
    expect(baseRows.some(row => row.primaryText === "Remove members from your Courier rooms")).toBe(false);
    expect(baseRows.some(row => /Unrecognized|Unknown/.test(row.primaryText))).toBe(false);
    expect(sensitiveSummaryCount(baseRows)).toBe(baseRows.filter(row => row.severity === "sensitive").length);

    const withRemoveModel = parseCapabilityReview(
      courierContext(
        courierMessage([...courierTuples, ["tinycloud.courier", "rooms/", [...courierRoomManagerVerbs, "room.remove"]]]),
      ),
    );
    const withRemoveRows = buildSummaryStatements(withRemoveModel.permissions);
    expect(withRemoveRows.some(row => row.primaryText === "Remove members from your Courier rooms" && row.severity === "sensitive")).toBe(true);
    expect(sensitiveSummaryCount(withRemoveRows)).toBe(sensitiveSummaryCount(baseRows) + 1);
    expect(withRemoveModel.permissions.find(grant => grant.service === "tinycloud.courier")?.displayLabel).toBe("Manage your Courier rooms");
  });

  test("renders combined Web App manifest including room.post and supports narrowing", () => {
    const model = parseCapabilityReview(
      courierContext(courierMessage([...courierTuples, ["tinycloud.courier", "rooms/", courierWebAppVerbs]])),
    );
    const rows = buildSummaryStatements(model.permissions);
    expect(rows.some(row => row.primaryText === "Post messages as you in your Courier rooms" && row.severity === "sensitive")).toBe(true);
    expect(rows.some(row => /Unrecognized|Unknown/.test(row.primaryText))).toBe(false);
    expect(sensitiveSummaryCount(rows)).toBe(rows.filter(row => row.severity === "sensitive").length);

    const courierGrant = model.permissions.find(grant => grant.service === "tinycloud.courier")!;
    expect(courierGrant.displayLabel).toBe("Manage your Courier rooms");
    const combined = buildStatement(courierGrant);
    expect(combined.severity).toBe("sensitive");
    expect(combined.primaryText).toContain("Post messages as you in your Courier rooms");

    // Narrowing out room.post and room.remove updates summary rows and sensitive count.
    const narrowedGrant = {
      ...courierGrant,
      actions: courierGrant.actions.filter(action => action.verb !== "room.post" && action.verb !== "room.remove"),
    };
    const narrowedRows = buildSummaryStatements([narrowedGrant]);
    expect(narrowedRows.some(row => row.primaryText.includes("Post messages"))).toBe(false);
    expect(narrowedRows.some(row => row.primaryText.includes("Remove members"))).toBe(false);
    expect(sensitiveSummaryCount(narrowedRows)).toBe(3);
  });

  test("keeps Invite room.join and two distinct specific rooms separate and plain", () => {
    const inviteModel = parseCapabilityReview(
      courierContext(courierMessage([["tinycloud.courier", `rooms/${courierRoomId}`, ["room.join"]]])),
    );
    const inviteRows = buildSummaryStatements(inviteModel.permissions);
    expect(inviteRows).toHaveLength(1);
    expect(inviteRows[0]).toMatchObject({
      primaryText: `Join Courier room \`${courierRoomId}\``,
      severity: "attention",
      codeSpans: true,
    });
    expect(sensitiveSummaryCount(inviteRows)).toBe(0);

    const multiRoomModel = parseCapabilityReview(
      courierContext(
        courierMessage([
          ["tinycloud.courier", "rooms/ch_roomA", ["room.admit"]],
          ["tinycloud.courier", "rooms/ch_roomB", ["room.admit"]],
        ]),
      ),
    );
    const multiRoomRows = buildSummaryStatements(multiRoomModel.permissions);
    expect(multiRoomRows).toHaveLength(2);
    expect(multiRoomRows.map(row => row.primaryText)).toEqual([
      "Add members to Courier room `ch_roomA`",
      "Add members to Courier room `ch_roomB`",
    ]);
  });

  test("fails closed at Sensitive for invalid paths, unknown abilities, wrong spaces, and mismatches", () => {
    const badPaths = [
      "",
      "rooms",
      "ROOMS/",
      "rooms/ch_1/",
      "rooms/ch_1/extra",
      "rooms/..",
      "rooms/.",
      "rooms/*",
      "rooms/%61",
      "rooms/ch_\u0430",
      "rooms/a b",
    ];
    for (const candidate of badPaths) {
      const model = parseCapabilityReview(
        courierContext(courierMessage([["tinycloud.courier", candidate, ["room.create"]]])),
      );
      expect(model.permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive" });
    }

    for (const actions of [
      ["*"],
      ["room.delete"],
      ["room.create", "room.unknown"],
    ]) {
      const model = parseCapabilityReview(
        courierContext(courierMessage([["tinycloud.courier", "rooms/", actions]])),
      );
      expect(model.permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive" });
    }

    const shortAbilityMessage = siweWithResources([
      makeRecapResource({ [`${courierSpace}/courier/rooms/`]: { "courier/room.create": [] } }),
    ]);
    expect(parseCapabilityReview(courierContext(shortAbilityMessage)).permissions[0]).toMatchObject({
      family: "unknown",
      severity: "sensitive",
    });

    const foreign = courierSpace.replace(
      "0x1111111111111111111111111111111111111111",
      "0x2222222222222222222222222222222222222222",
    );
    for (const space of [
      courierSpace.replace(":agents", ":default"),
      courierSpace.replace(":agents", ":secrets"),
      courierSpace.replace(":1:", ":2:"),
      foreign,
    ]) {
      const model = parseCapabilityReview(
        courierContext(courierMessage([["tinycloud.courier", "rooms/", ["room.create"]]], space)),
      );
      expect(model.permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive" });
    }

    const mismatchMessage = siweWithResources([
      makeRecapResource({ [`${courierSpace}/kv/rooms/`]: { "tinycloud.courier/room.create": [] } }),
    ]);
    const mismatchModel = parseCapabilityReview({
      ...courierContext(mismatchMessage),
      metadataTrust: { status: "verified" as const, reason: "fixture" },
    });
    expect(mismatchModel.permissions[0]).toMatchObject({
      family: "unknown",
      severity: "sensitive",
      serviceMismatch: true,
    });
    expect(buildSummaryStatements(mismatchModel.permissions).some(row => row.primaryText.includes("Create Courier rooms"))).toBe(false);
  });

  test("formats unrecognized mixed courier abilities cleanly via plain-words fallback", () => {
    const model = parseCapabilityReview(
      courierContext(courierMessage([["tinycloud.courier", "rooms/", ["room.create", "room.unknown"]]])),
    );
    const row = buildStatement(model.permissions[0]!);
    expect(row.showsRawText).toBe(true);
    expect(row.primaryText).toContain("Create your Courier rooms");
    expect(row.primaryText).toContain("tinycloud.courier/room.unknown");
  });

  test("maps xyz.tinycloud.courier/ KV catalog row cleanly in courierEntry, courierTexts, and classify", () => {
    const actions = ["get", "put", "list", "del", "metadata"].map((verb) => `tinycloud.kv/${verb}`);
    const row = courierEntry({
      service: "tinycloud.kv",
      space: courierSpace,
      path: "xyz.tinycloud.courier/",
      actions,
    });
    expect(row).toMatchObject({
      path: "xyz.tinycloud.courier/",
      service: "tinycloud.kv",
      severity: "sensitive",
      text: "Read, write, list and delete your Courier data",
    });

    const classified = classifyRecapEntry({
      service: "tinycloud.kv",
      space: courierSpace,
      path: "xyz.tinycloud.courier/",
      actions,
      signerAddress: "0x1111111111111111111111111111111111111111",
      signerChainId: 1,
    });
    expect(classified).toEqual({
      family: "courier",
      displayLabel: "Read, write, list and delete your Courier data",
    });

    const model = parseCapabilityReview(courierContext(courierMessage([courier015KvTuple])));
    expect(model.permissions).toHaveLength(1);
    const grant = model.permissions[0]!;
    expect(grant).toMatchObject({
      family: "courier",
      severity: "sensitive",
      displayLabel: "Read, write, list and delete your Courier data",
    });
    expect(courierTexts(grant)).toEqual(["Read, write, list and delete your Courier data"]);

    const summary = buildSummaryStatements(model.permissions);
    expect(summary).toHaveLength(1);
    expect(summary[0]).toMatchObject({
      primaryText: "Read, write, list and delete your Courier data",
      severity: "sensitive",
      unmapped: false,
    });
    expect(summary[0]!.primaryText).not.toMatch(/Unrecognized|Unknown/);

    // Extra or unknown verbs on xyz.tinycloud.courier/ still fail closed at Sensitive.
    const extraVerbModel = parseCapabilityReview(
      courierContext(courierMessage([["tinycloud.kv", "xyz.tinycloud.courier/", ["get", "put", "list", "del", "metadata", "*"]]])),
    );
    expect(extraVerbModel.permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive" });
  });

  test("renders Courier 0.15 3-entry Room Manager tuple with zero unmapped or unrecognized rows", () => {
    const model = parseCapabilityReview(courierContext(courierMessage(courier015RoomManagerTuples)));
    expect(model.permissions).toHaveLength(3);
    expect(model.permissions.every((grant) => grant.family === "courier")).toBe(true);
    expect(model.permissions.find((grant) => grant.service === "tinycloud.kv")?.severity).toBe("sensitive");
    expect(model.permissions.find((grant) => grant.service === "tinycloud.hooks")?.severity).toBe("attention");

    const rows = buildSummaryStatements(model.permissions);
    expect(rows.every((row) => row.unmapped === false)).toBe(true);
    expect(rows.some((row) => /Unrecognized|Unknown/.test(row.primaryText))).toBe(false);
    expect(rows.map((row) => [row.primaryText, row.severity, row.unmapped])).toEqual([
      ["Create Courier rooms", "attention", false],
      ["Add members to your Courier rooms", "sensitive", false],
      ["Remove members from your Courier rooms", "sensitive", false],
      ["Create invites for your Courier rooms", "sensitive", false],
      ["Add agents to your Courier rooms", "sensitive", false],
      ["Join your Courier rooms", "sensitive", false],
      ["Get notified when your Courier data changes", "attention", false],
      ["Read, write, list and delete your Courier data", "sensitive", false],
    ]);
    expect(rows.some((row) => row.primaryText === "Post messages as you in your Courier rooms")).toBe(false);
    expect(sensitiveSummaryCount(rows)).toBe(6);
  });

  test("renders Courier 0.15 3-entry Web App tuple with zero unmapped or unrecognized rows", () => {
    const model = parseCapabilityReview(courierContext(courierMessage(courier015WebAppTuples)));
    expect(model.permissions).toHaveLength(3);
    expect(model.permissions.every((grant) => grant.family === "courier")).toBe(true);
    expect(model.permissions.find((grant) => grant.service === "tinycloud.kv")?.severity).toBe("sensitive");
    expect(model.permissions.find((grant) => grant.service === "tinycloud.hooks")?.severity).toBe("attention");

    const rows = buildSummaryStatements(model.permissions);
    expect(rows.every((row) => row.unmapped === false)).toBe(true);
    expect(rows.some((row) => /Unrecognized|Unknown/.test(row.primaryText))).toBe(false);
    expect(rows.map((row) => [row.primaryText, row.severity, row.unmapped])).toEqual([
      ["Create Courier rooms", "attention", false],
      ["Add members to your Courier rooms", "sensitive", false],
      ["Remove members from your Courier rooms", "sensitive", false],
      ["Create invites for your Courier rooms", "sensitive", false],
      ["Add agents to your Courier rooms", "sensitive", false],
      ["Post messages as you in your Courier rooms", "sensitive", false],
      ["Join your Courier rooms", "sensitive", false],
      ["Get notified when your Courier data changes", "attention", false],
      ["Read, write, list and delete your Courier data", "sensitive", false],
    ]);
    expect(sensitiveSummaryCount(rows)).toBe(7);
  });

  test("renders Courier 0.15 4-entry bundles with tinycloud.delegation/revoke cleanly", () => {
    for (const [bundle, expectedSensitive] of [
      [[...courier015RoomManagerTuples, courier015DelegationRevokeTuple], 7],
      [[...courier015WebAppTuples, courier015DelegationRevokeTuple], 8],
    ] as const) {
      const model = parseCapabilityReview(courierContext(courierMessage(bundle)));
      expect(model.permissions).toHaveLength(4);
      expect(model.permissions.find((grant) => grant.service === "tinycloud.kv")).toMatchObject({
        family: "courier",
        severity: "sensitive",
      });
      expect(model.permissions.find((grant) => grant.service === "tinycloud.hooks")).toMatchObject({
        family: "courier",
        severity: "attention",
      });
      expect(model.permissions.find((grant) => grant.service === "tinycloud.delegation")).toMatchObject({
        family: "bootstrap-delegation",
        severity: "sensitive",
        displayLabel: "Remove access you gave",
      });

      const rows = buildSummaryStatements(model.permissions);
      expect(rows.every((row) => row.unmapped === false)).toBe(true);
      expect(rows.some((row) => /Unrecognized|Unknown/.test(row.primaryText))).toBe(false);
      expect(rows).toContainEqual(
        expect.objectContaining({
          primaryText: "Read, write, list and delete your Courier data",
          severity: "sensitive",
          unmapped: false,
        }),
      );
      expect(rows).toContainEqual(
        expect.objectContaining({
          primaryText: "Get notified when your Courier data changes",
          severity: "attention",
          unmapped: false,
        }),
      );
      expect(rows).toContainEqual(
        expect.objectContaining({
          primaryText: "Remove access you gave",
          severity: "sensitive",
          unmapped: false,
        }),
      );
      expect(sensitiveSummaryCount(rows)).toBe(expectedSensitive);
    }
  });
});
