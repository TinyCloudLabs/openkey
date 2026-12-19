import { describe, expect, test } from "bun:test";
import { parseCapabilityReview, buildStatement, buildStatements, buildSummaryStatements, sensitiveSummaryCount } from "../src/index.js";
import type { CapabilityGrant } from "../src/index.js";
import { SITE_ABILITIES, SITE_ADDRESS, SITE_RESOURCE, SITE_ROOT_DID, SITE_SIGNER, siteContext, siteDelegationMessage } from "./fixtures/tinycloud-site.js";

const FULL_ROW = "Claim names for your sites, and publish, update and delete them on tinycloud.site";

function review(attenuation?: Record<string, Record<string, unknown[]>>, signer?: { address?: string; chainId?: number }) {
  const model = parseCapabilityReview(siteContext(siteDelegationMessage({ attenuation }), signer));
  return { model, rows: buildSummaryStatements(model.permissions) };
}

const abilities = (verbs: readonly string[], service = "tinycloud.site") =>
  Object.fromEntries(verbs.map((verb) => [`${service}/${verb}`, [{}]]));

describe("tinycloud.site publishing review", () => {
  test("the /start request reads as one plain row at the public-data tier", () => {
    const { model, rows } = review();
    expect(model.permissions).toHaveLength(1);
    expect(model.permissions[0]).toMatchObject({
      family: "site-publishing",
      severity: "attention",
      service: "tinycloud.site",
      space: `tinycloud:site:${SITE_ROOT_DID}`,
      path: "*",
      ownedBySelf: true,
    });
    expect(model.permissions[0]!.serviceMismatch ?? false).toBe(false);
    expect(model.permissions[0]!.actions.map((action) => action.ability)).toEqual([...SITE_ABILITIES]);
    expect(rows.map((row) => [row.primaryText, row.severity, row.unmapped])).toEqual([[FULL_ROW, "attention", false]]);
    expect(sensitiveSummaryCount(rows)).toBe(0);
    expect(model.parseWarnings.some((warning) => /does not match/.test(warning.message))).toBe(false);
    for (const ability of SITE_ABILITIES) expect(JSON.stringify(rows)).not.toContain(ability);
  });

  test("matches the account however the signer cases its address, with or without the sd-hash resource", () => {
    for (const address of [SITE_SIGNER, SITE_ADDRESS]) {
      for (const sdHash of [null, undefined]) {
        const model = parseCapabilityReview(siteContext(siteDelegationMessage({ sdHash }), { address }));
        expect(buildSummaryStatements(model.permissions).map((row) => row.primaryText)).toEqual([FULL_ROW]);
      }
    }
  });

  test("names only the verbs the request carries", () => {
    const cases: [string[], string][] = [
      [["claim"], "Claim names for your sites on tinycloud.site"],
      [["publish"], "Publish and update your sites on tinycloud.site"],
      [["delete"], "Delete your sites on tinycloud.site"],
      [["claim", "publish"], "Claim names for your sites, and publish and update them on tinycloud.site"],
      [["claim", "delete"], "Claim names for your sites, and delete them on tinycloud.site"],
      [["delete", "publish"], "Publish, update and delete your sites on tinycloud.site"],
      [["claim", "delete", "publish"], FULL_ROW],
      // What TinyCloud One asks for, to open the person's own private sites.
      [["open"], "Open your private sites on tinycloud.site"],
    ];
    for (const [verbs, text] of cases) {
      const { model, rows } = review({ [SITE_RESOURCE]: abilities(verbs) });
      expect(model.permissions[0]).toMatchObject({ family: "site-publishing", severity: "attention" });
      expect(model.permissions[0]!.displayLabel).toBe(text);
      expect(rows.map((row) => row.primaryText)).toEqual([text]);
      expect(buildStatement(model.permissions[0]!).primaryText).toBe(text);
    }
  });

  test("other shapes keep the generic review", () => {
    const otherAccount = SITE_RESOURCE.replace(SITE_ADDRESS, "0x2222222222222222222222222222222222222222");
    const shapes: Record<string, Record<string, unknown[]>>[] = [
      { [otherAccount]: abilities(["claim", "delete", "publish"]) },
      { [SITE_RESOURCE.replace("eip155:1:", "eip155:5:")]: abilities(["claim", "delete", "publish"]) },
      { [SITE_RESOURCE.replace("/*", "/sites/foo")]: abilities(["delete", "publish"]) },
      { [SITE_RESOURCE.replace("/*", "/handles/x")]: abilities(["claim"]) },
      { [SITE_RESOURCE.replace("/*", "/")]: abilities(["claim", "delete", "publish"]) },
      { [SITE_RESOURCE.replace("/*", "")]: abilities(["claim", "delete", "publish"]) },
      { [SITE_RESOURCE]: abilities(["claim", "delete", "publish", "admin"]) },
      { [SITE_RESOURCE]: abilities(["*"]) },
      { [SITE_RESOURCE]: abilities(["open", "publish"]) },
      { [SITE_RESOURCE.replace("/*", "/sites/foo")]: abilities(["open"]) },
      { [otherAccount]: abilities(["open"]) },
      { [`tinycloud:site:did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK/*`]: abilities(["claim", "delete", "publish"]) },
    ];
    for (const attenuation of shapes) {
      const { model, rows } = review(attenuation);
      expect(model.permissions.every((grant) => grant.family !== "site-publishing")).toBe(true);
      expect(rows.some((row) => row.primaryText.includes("your sites"))).toBe(false);
    }
    // Delete on someone else's prefix stays Sensitive.
    const { model } = review({ [otherAccount]: abilities(["claim", "delete", "publish"]) });
    expect(model.permissions[0]).toMatchObject({ family: "unknown", severity: "sensitive", ownedBySelf: false });
  });

  test("another service's ability on the site prefix stays its own generic row", () => {
    const { model, rows } = review({ [SITE_RESOURCE]: { ...abilities(["publish"]), ...abilities(["del"], "tinycloud.kv") } });
    expect(model.permissions.find((grant) => grant.service === "tinycloud.kv")).toMatchObject({ family: "unknown", severity: "sensitive" });
    expect(model.permissions.find((grant) => grant.service === "tinycloud.site")).toMatchObject({ family: "site-publishing" });
    expect(rows.map((row) => row.primaryText)).toContain("Publish and update your sites on tinycloud.site");
    expect(sensitiveSummaryCount(rows)).toBe(1);
  });

  test("a request that also asks for secrets keeps its Sensitive row", () => {
    const secrets = `tinycloud:pkh:eip155:1:${SITE_ADDRESS}:default/kv/secrets/`;
    const { rows } = review({
      [SITE_RESOURCE]: abilities(["claim", "delete", "publish"]),
      [secrets]: { "tinycloud.kv/get": [{}] },
    });
    expect(rows.map((row) => row.primaryText)).toContain(FULL_ROW);
    expect(sensitiveSummaryCount(rows)).toBeGreaterThan(0);
  });

  test("a grant not proven to be the signer's own gets no site sentence", () => {
    const grant = review().model.permissions[0]!;
    for (const ownedBySelf of [null, false]) {
      const changed: CapabilityGrant = { ...grant, ownedBySelf };
      expect(buildStatements(changed).some((entry) => entry.primaryText === FULL_ROW)).toBe(false);
      expect(buildStatement(changed).primaryText).not.toBe(FULL_ROW);
    }
  });
});
