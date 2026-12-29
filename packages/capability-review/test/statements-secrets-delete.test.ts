// A secrets-space KV grant names a delete: a delete never reads as an update, and an update never hides a delete.

import { describe, expect, it } from "bun:test";
import {
  buildStatements,
  buildSummaryStatements,
  type CapabilityAction,
  type CapabilityGrant,
} from "../src/index.js";

const ACCOUNT = "0x1111111111111111111111111111111111111111";
const SECRETS_SPACE = `tinycloud:pkh:eip155:1:${ACCOUNT}:secrets`;

function secretsKvGrant(abilities: string[], ownedBySelf: boolean | null = true): CapabilityGrant {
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
    id: `kv-${SECRETS_SPACE}-vault/secrets`,
    family: "secret-mutation",
    severity: "attention",
    service: "tinycloud.kv",
    space: SECRETS_SPACE,
    path: "vault/secrets",
    owner: ACCOUNT,
    ownedBySelf,
    displayLabel: "vault/secrets",
    metadataLabel: null,
    resourceService: null,
    actions,
  };
}

function texts(abilities: string[], ownedBySelf: boolean | null = true): string[] {
  return buildStatements(secretsKvGrant(abilities, ownedBySelf)).map((s) => s.primaryText);
}

describe("secrets KV statements with a delete", () => {
  it.each([
    ["delete only", ["tinycloud.kv/del"], "Delete secret values"],
    ["read and delete", ["tinycloud.kv/get", "tinycloud.kv/del"], "Read and delete secret values"],
    ["update and delete", ["tinycloud.kv/put", "tinycloud.kv/del"], "Update and delete secret values"],
    [
      "read, update and delete",
      ["tinycloud.kv/get", "tinycloud.kv/put", "tinycloud.kv/del", "tinycloud.kv/list"],
      "Read, update and delete secret values",
    ],
  ])("%s", (_label, abilities, expected) => {
    expect(texts(abilities)).toEqual([expected]);
  });

  it("keeps another user's secret values in each delete sentence", () => {
    expect(texts(["tinycloud.kv/del"], false)).toEqual(["Delete another user's secret values"]);
    expect(texts(["tinycloud.kv/get", "tinycloud.kv/del"], false)).toEqual([
      "Read and delete another user's secret values",
    ]);
    expect(texts(["tinycloud.kv/put", "tinycloud.kv/del"], false)).toEqual([
      "Update and delete another user's secret values",
    ]);
    expect(texts(["tinycloud.kv/get", "tinycloud.kv/put", "tinycloud.kv/del"], false)).toEqual([
      "Read, update and delete another user's secret values",
    ]);
  });

  it("does not claim the space is the person's own when the owner is unknown", () => {
    expect(texts(["tinycloud.kv/del"], null)).toEqual(["Delete secret values"]);
  });

  it("leaves a grant with no delete on its update sentences", () => {
    expect(texts(["tinycloud.kv/put"])).toEqual(["Update secret values"]);
    expect(texts(["tinycloud.kv/get", "tinycloud.kv/put"])).toEqual(["Read and update secret values"]);
  });

  it("names a wildcard or an unrecognised ability beside a delete instead of a delete sentence", () => {
    expect(texts(["tinycloud.kv/*"]).join(" ")).toContain("nknown action: tinycloud.kv/*");
    for (const other of ["tinycloud.kv/admin", "tinycloud.kv/grant", "tinycloud.kv/revoke"]) {
      expect(texts(["tinycloud.kv/del", other]).join(" ")).toContain(`nknown action: ${other}`);
    }
  });
});

describe("secrets save summary", () => {
  const values = (path: string, verbs = ["get", "put"]): CapabilityGrant => ({
    ...secretsKvGrant(verbs.map((verb) => `tinycloud.kv/${verb}`)),
    path,
  });
  const key = (path: string): CapabilityGrant => {
    const resource = `urn:tinycloud:encryption:did:pkh:eip155:1:${ACCOUNT}:default/${path}`;
    return {
      ...secretsKvGrant(["tinycloud.encryption/key.create", "tinycloud.encryption/decrypt"]),
      family: "encryption-decrypt",
      service: "tinycloud.encryption",
      space: resource,
      path: "",
    };
  };
  const secret = values("vault/secrets/DEMO_TOKEN");
  const secretKey = key("secrets/demo_token");
  const permissionCheck: CapabilityGrant = {
    ...secretsKvGrant(["tinycloud.capabilities/read"]),
    family: "bootstrap-capabilities",
    service: "tinycloud.capabilities",
    path: "",
  };
  const summary = (...grants: CapabilityGrant[]) => buildSummaryStatements(grants).map((row) => row.primaryText);

  it("names the one secret whose value and key are requested alongside a permission check", () => {
    expect(summary(permissionCheck, secret, secretKey)).toEqual([
      "See which permissions are already granted",
      "Read and update the secret DEMO_TOKEN",
      "Read the secret DEMO_TOKEN",
    ]);
  });

  it.each(["SECRETS", "secrets:extra"])("keeps the save row plural in the noncanonical space %s", (suffix) => {
    const space = `tinycloud:pkh:eip155:1:${ACCOUNT}:${suffix}`;
    expect(summary({ ...secret, space }, secretKey)).toEqual([
      "Read and update secret values",
      "Read the secret DEMO_TOKEN",
    ]);
  });

  it("names the scope as well as the secret", () => {
    expect(summary(values("vault/secrets/scoped/recipes/DEMO_TOKEN"), key("secrets/scoped/recipes/demo_token"))).toEqual([
      "Read and update the secret DEMO_TOKEN from recipes",
      "Read the secret DEMO_TOKEN from recipes",
    ]);
  });

  it("keeps the value row plural when more than one exact secret is requested", () => {
    expect(summary(secret, secretKey, values("vault/secrets/OTHER_TOKEN"), key("secrets/other_token"))).toContain(
      "Read and update secret values",
    );
  });

  it("keeps the value row plural for a scope prefix or all secrets, even beside an exact grant", () => {
    for (const prefix of ["vault/secrets/scoped/recipes/", "vault/secrets/"]) {
      expect(summary(secret, values(prefix))).toEqual(["Read and update secret values"]);
    }
    expect(summary(secret, key("secrets/"))).not.toContain("Read and update the secret DEMO_TOKEN");
  });

  it("does not turn a delete into a save or change a named read", () => {
    expect(summary(values(secret.path, ["del"]))).toEqual(["Delete secret values"]);
    const decrypt = { ...secretKey, actions: secretKey.actions.filter((action) => action.ability.endsWith("/decrypt")) };
    expect(summary({ ...values(secret.path, ["get"]), family: "secret-read" }, decrypt)).toEqual([
      "Read the secret DEMO_TOKEN",
    ]);
  });

  it("does not change an ordinary app data request", () => {
    expect(summary({
      ...values("recipes/"),
      family: "own-app-data",
      space: `tinycloud:pkh:eip155:1:${ACCOUNT}:applications`,
    })).toEqual(["Read and update application data"]);
  });
});
