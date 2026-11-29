// TC-4485: a look-only request on the account space must not say "Manage".
import { describe, expect, it } from "bun:test";
import {
  buildStatement,
  buildStatements,
  type CapabilityAction,
  type CapabilityGrant,
} from "../src/index.js";

const ACCOUNT = "0x1111111111111111111111111111111111111111";
const ACCOUNT_SPACE = `tinycloud:pkh:eip155:1:${ACCOUNT}:account`;

function accountGrant(
  abilities: string[],
  ownedBySelf: boolean | null = true,
  kind: "kv" | "sql" = "kv",
): CapabilityGrant {
  const actions: CapabilityAction[] = abilities.map((ability) => ({
    id: `kv-${ability}`,
    ability,
    verb: ability.slice(ability.indexOf("/") + 1),
    required: false,
    selected: true,
    editable: true,
    caveats: [],
  }));
  return {
    id: "kv-account",
    family: kind === "sql" ? "bootstrap-sql" : "bootstrap-kv",
    severity: "standard",
    service: `tinycloud.${kind}`,
    space: ACCOUNT_SPACE,
    path: "applications/",
    owner: ACCOUNT,
    ownedBySelf,
    displayLabel: "applications/",
    metadataLabel: null,
    resourceService: null,
    actions,
  };
}

describe("account space read-only line", () => {
  it("kv get + list says the account can be seen, not changed", () => {
    expect(
      buildStatement(accountGrant(["tinycloud.kv/get", "tinycloud.kv/list"])).primaryText,
    ).toBe("See your TinyCloud account, but not change it");
  });

  it("says 'a' when the owner is not known", () => {
    expect(
      buildStatement(accountGrant(["tinycloud.kv/get", "tinycloud.kv/list"], null)).primaryText,
    ).toBe("See a TinyCloud account, but not change it");
  });

  it("kv get + put keeps Manage", () => {
    expect(
      buildStatement(accountGrant(["tinycloud.kv/get", "tinycloud.kv/put"])).primaryText,
    ).toBe("Manage your TinyCloud account");
  });

  it("sql read + schema keeps Manage on the read row, beside the schema row", () => {
    const rows = buildStatements(
      accountGrant(["tinycloud.sql/read", "tinycloud.sql/schema"], true, "sql"),
    ).map((row) => row.primaryText);
    expect(rows).toEqual([
      "Manage your TinyCloud account",
      "Edit and delete tables in your TinyCloud account",
    ]);
  });

  it("an unknown ability never reads as See", () => {
    const text = buildStatement(
      accountGrant(["tinycloud.kv/get", "tinycloud.kv/exfiltrate"]),
    ).primaryText;
    expect(text).not.toContain("See ");
  });

  it("a lone unknown ability never reads as See", () => {
    const text = buildStatement(accountGrant(["tinycloud.kv/exfiltrate"])).primaryText;
    expect(text).not.toContain("See ");
  });
});
