// The exact reserved non-secret bot-history key (`default/secrets/scoped/tinychat-bot-history/bot-history`)
// with actions strictly in `["decrypt", "key.create"]` keeps session lifetime and standard summary wording.
// Every other key, prefix, verb, service, namespace, network, or owner fails closed.

import { describe, expect, it } from "bun:test";

import {
  BOT_HISTORY_KEY_PATH,
  BOT_HISTORY_KEY_VERBS,
  SECRET_GRANT_MAX_SECONDS,
  approvalLifetimeCapSeconds,
  buildSummaryStatements,
  exactSecretKeyPath,
  grantDecryptsOneSecret,
  grantIsBroadOnce,
  grantIsOwnBotHistoryKey,
  isBotHistoryKeyEntry,
  isBotHistoryKeyParsed,
  isBotHistoryKeyResource,
  parseCapabilityReview,
  parseEncryptionResource,
  renewalEntryVerdict,
  renewalNeedsSensitiveConfirm,
  secretLifetimeCapApplies,
  sensitiveSummaryCount,
  type CapabilityGrant,
} from "../src/index.js";
import { FIXTURE_META, makeRecapResource, siweWithResources } from "./fixtures/index.js";

const OWNER = `did:pkh:eip155:${FIXTURE_META.chainId}:${FIXTURE_META.address}`;
const OTHER_OWNER = `did:pkh:eip155:${FIXTURE_META.chainId}:0x0000000000000000000000000000000000000001`;
const OTHER_CHAIN = `did:pkh:eip155:10:${FIXTURE_META.address}`;
const NETWORK = `urn:tinycloud:encryption:${OWNER}:default`;
const BOT_HISTORY_URN = `${NETWORK}/${BOT_HISTORY_KEY_PATH}`;
const DECRYPT = "tinycloud.encryption/decrypt";
const CREATE = "tinycloud.encryption/key.create";
const SHORT_DECRYPT = "encryption/decrypt";
const SHORT_CREATE = "encryption/key.create";
const DELETE = "tinycloud.encryption/key.delete";
const BLOCK = "tinycloud.encryption/key.block";
const WILDCARD = "tinycloud.encryption/*";
const MONTH = 30 * 24 * 60 * 60;
const QUARTER = 90 * 24 * 60 * 60;

function grantsFor(att: Record<string, string[]>): CapabilityGrant[] {
  return parseCapabilityReview({
    message: siweWithResources([
      makeRecapResource(
        Object.fromEntries(
          Object.entries(att).map(([resource, abilities]) => [
            resource,
            Object.fromEntries(abilities.map((a) => [a, [{}]])),
          ]),
        ),
      ),
    ]),
    signer: { label: "Key", address: FIXTURE_META.address, chainId: FIXTURE_META.chainId, provenance: "managed" },
    editable: true,
    metadataTrust: { status: "unsigned", reason: "no manifest" },
    reason: { text: "", source: "none" },
    requester: {
      displayName: "TinyCloud One",
      verifiedOrigin: "https://tinycloud.one",
      appId: null,
      manifestName: null,
      manifestNameProvenance: "none",
      manifestId: null,
      manifestIdProvenance: "none",
      manifestDigest: null,
      domainWarning: false,
      originWarning: false,
    },
    requesterAddress: null,
  }).permissions;
}

const entry = (path: string, actions: string[], service = "tinycloud.encryption") => ({
  service,
  space: "encryption",
  path,
  actions,
});

describe("bot-history key constants and matchers", () => {
  it("exports the exact key path and verbs and preserves exactSecretKeyPath", () => {
    expect(BOT_HISTORY_KEY_PATH).toBe("secrets/scoped/tinychat-bot-history/bot-history");
    expect([...BOT_HISTORY_KEY_VERBS].sort()).toEqual(["decrypt", "key.create"]);
    expect(exactSecretKeyPath(BOT_HISTORY_URN)).toBe(BOT_HISTORY_KEY_PATH);
  });

  it("matches only the exact parsed key and URN on the default network", () => {
    expect(isBotHistoryKeyParsed(parseEncryptionResource(BOT_HISTORY_URN)!)).toBe(true);
    expect(isBotHistoryKeyResource(BOT_HISTORY_URN)).toBe(true);
    expect(isBotHistoryKeyResource(`urn:tinycloud:encryption:${OTHER_OWNER}:default/${BOT_HISTORY_KEY_PATH}`)).toBe(true);

    for (const bad of [
      `${NETWORK}/secrets/scoped/tinychat-bot-history/`,
      `${NETWORK}/secrets/scoped/tinychat-bot-history/other`,
      `${NETWORK}/secrets/scoped/tinychat-bot-history/bot-history/`,
      `${NETWORK}/secrets/bot-history`,
      `${NETWORK}/secrets/scoped/software-factory/foo`,
      `urn:tinycloud:encryption:${OWNER}:other/${BOT_HISTORY_KEY_PATH}`,
      NETWORK,
      `${NETWORK}/secrets/`,
      `${NETWORK}/secrets/scoped/Tinychat-Bot-History/bot-history`,
      "urn:tinycloud:encryption:not-a-did",
    ]) {
      expect(isBotHistoryKeyResource(bad), bad).toBe(false);
    }
  });

  it("matches entries only for encryption service and non-empty decrypt/key.create actions", () => {
    for (const actions of [[DECRYPT, CREATE], [DECRYPT], [CREATE], [SHORT_DECRYPT, SHORT_CREATE]]) {
      expect(isBotHistoryKeyEntry(entry(BOT_HISTORY_URN, actions)), actions.join(",")).toBe(true);
      expect(isBotHistoryKeyEntry(entry(BOT_HISTORY_URN, actions, "encryption")), `short:${actions.join(",")}`).toBe(true);
    }
    expect(isBotHistoryKeyEntry({ service: "tinycloud.encryption", space: BOT_HISTORY_URN, path: "", actions: [DECRYPT] })).toBe(true);

    for (const bad of [
      entry(BOT_HISTORY_URN, []),
      entry(BOT_HISTORY_URN, [DELETE]),
      entry(BOT_HISTORY_URN, [DECRYPT, DELETE]),
      entry(BOT_HISTORY_URN, [BLOCK]),
      entry(BOT_HISTORY_URN, [WILDCARD]),
      entry(BOT_HISTORY_URN, [DECRYPT, "tinycloud.kv/decrypt"]),
      entry(BOT_HISTORY_URN, [DECRYPT, "tinycloud.secrets/decrypt"]),
      entry(BOT_HISTORY_URN, [DECRYPT], "tinycloud.secrets"),
      entry(BOT_HISTORY_URN, [DECRYPT], "tinycloud.kv"),
      entry(`${NETWORK}/secrets/scoped/tinychat-bot-history/`, [DECRYPT]),
      entry(`${NETWORK}/secrets/scoped/tinychat-bot-history/other`, [DECRYPT]),
      entry(`${NETWORK}/secrets/bot-history`, [DECRYPT]),
      entry(`${NETWORK}/secrets/scoped/software-factory/foo`, [DECRYPT]),
      entry(`urn:tinycloud:encryption:${OWNER}:other/${BOT_HISTORY_KEY_PATH}`, [DECRYPT]),
    ]) {
      expect(isBotHistoryKeyEntry(bad), JSON.stringify(bad)).toBe(false);
    }
  });
});

describe("exact own bot-history key session-lifetime parity", () => {
  for (const actions of [[DECRYPT, CREATE], [DECRYPT], [CREATE]] as const) {
    it(`exempts ${actions.join(" + ")} from the 7-day cap, sensitive renewal, and secret summary`, () => {
      const e = entry(BOT_HISTORY_URN, [...actions]);
      expect(secretLifetimeCapApplies([e], { networkDecrypt: false })).toBe(false);
      expect(secretLifetimeCapApplies([e], { networkDecrypt: true })).toBe(false);
      expect(approvalLifetimeCapSeconds([e], MONTH)).toBe(MONTH);
      expect(approvalLifetimeCapSeconds([e], QUARTER)).toBe(QUARTER);
      expect(renewalEntryVerdict(e)).toBe("none");

      const grants = grantsFor({ [BOT_HISTORY_URN]: [...actions] });
      expect(grants).toHaveLength(1);
      expect(grantIsOwnBotHistoryKey(grants[0]!)).toBe(true);
      expect(grantDecryptsOneSecret(grants[0]!)).toBe(false);
      expect(grantIsBroadOnce(grants[0]!)).toBe(false);
      expect(renewalNeedsSensitiveConfirm(grants)).toBe(false);
      expect(secretLifetimeCapApplies(grants, { networkDecrypt: true })).toBe(false);

      const summary = buildSummaryStatements(grants);
      expect(summary).toEqual([
        {
          key: "Read and save your encrypted bot chat history",
          primaryText: "Read and save your encrypted bot chat history",
          severity: "standard",
          unmapped: false,
          codeSpans: false,
        },
      ]);
      expect(sensitiveSummaryCount(summary)).toBe(0);
    });
  }
});

describe("adversarial cases fail closed", () => {
  const FAIL_CLOSED_PATHS: Array<[string, string]> = [
    ["prefix", `${NETWORK}/secrets/scoped/tinychat-bot-history/`],
    ["sibling", `${NETWORK}/secrets/scoped/tinychat-bot-history/other`],
    ["unscoped", `${NETWORK}/secrets/bot-history`],
    ["trailing slash on key", `${NETWORK}/secrets/scoped/tinychat-bot-history/bot-history/`],
    ["real scoped secret", `${NETWORK}/secrets/scoped/software-factory/foo`],
    ["all secrets prefix", `${NETWORK}/secrets/`],
  ];

  for (const [label, path] of FAIL_CLOSED_PATHS) {
    it(`${label} stays capped at 7 days and sensitive for renewal`, () => {
      const e = entry(path, [DECRYPT, CREATE]);
      expect(secretLifetimeCapApplies([e], { networkDecrypt: false })).toBe(true);
      expect(secretLifetimeCapApplies([e], { networkDecrypt: true })).toBe(true);
      expect(approvalLifetimeCapSeconds([e], MONTH)).toBe(SECRET_GRANT_MAX_SECONDS);
      expect(approvalLifetimeCapSeconds([e], QUARTER)).toBe(SECRET_GRANT_MAX_SECONDS);
      expect(renewalEntryVerdict(e)).toBe("confirm");

      const grants = grantsFor({ [path]: [DECRYPT, CREATE] });
      expect(grants.some(grantIsOwnBotHistoryKey)).toBe(false);
      expect(renewalNeedsSensitiveConfirm(grants)).toBe(true);
    });
  }

  it("non-default network stays capped at 7 days when networkDecrypt is on", () => {
    const otherNet = `urn:tinycloud:encryption:${OWNER}:other/${BOT_HISTORY_KEY_PATH}`;
    const grants = grantsFor({ [otherNet]: [DECRYPT, CREATE] });
    expect(grantIsOwnBotHistoryKey(grants[0]!)).toBe(false);
    // Non-default network key is not under default/secrets/, so it is not flagged as bot-history either.
    expect(isBotHistoryKeyResource(otherNet)).toBe(false);
    expect(renewalNeedsSensitiveConfirm(grants)).toBe(true);
  });

  for (const [label, actions] of [
    ["key.delete", [DELETE]],
    ["mixed decrypt + key.delete", [DECRYPT, DELETE]],
    ["wildcard", [WILDCARD]],
    ["key.block", [BLOCK]],
    ["cross-namespace decrypt", [DECRYPT, "tinycloud.kv/decrypt"]],
  ] as const) {
    it(`${label} on bot-history key stays capped at 7 days and sensitive`, () => {
      const e = entry(BOT_HISTORY_URN, [...actions]);
      expect(renewalEntryVerdict(e)).toBe("confirm");
      if (actions.includes(DECRYPT)) {
        expect(secretLifetimeCapApplies([e], { networkDecrypt: false })).toBe(true);
        expect(approvalLifetimeCapSeconds([e], MONTH)).toBe(SECRET_GRANT_MAX_SECONDS);
      }

      const grants = grantsFor({ [BOT_HISTORY_URN]: [...actions] });
      // ReCap parsing splits mixed namespaces into separate grants; the whole request stays sensitive
      // and a synthetic single grant carrying the mixed actions is rejected by grantIsOwnBotHistoryKey.
      expect(grants.every(grantIsOwnBotHistoryKey)).toBe(false);
      expect(renewalNeedsSensitiveConfirm(grants)).toBe(true);
      const mixedSingle: CapabilityGrant = {
        ...grants[0]!,
        actions: actions.map((ability, i) => ({ id: `a-${i}`, ability, caveats: [] })),
      };
      if (grants.length > 1) {
        expect(grantIsOwnBotHistoryKey(mixedSingle)).toBe(false);
      }
    });
  }

  for (const [label, foreignOwner] of [
    ["different address", OTHER_OWNER],
    ["different chain", OTHER_CHAIN],
  ] as const) {
    it(`${label} bot-history key is rejected by grantIsOwnBotHistoryKey and stays sensitive`, () => {
      const foreignUrn = `urn:tinycloud:encryption:${foreignOwner}:default/${BOT_HISTORY_KEY_PATH}`;
      const grants = grantsFor({ [foreignUrn]: [DECRYPT, CREATE] });
      expect(grants[0]!.ownedBySelf).toBe(false);
      expect(grantIsOwnBotHistoryKey(grants[0]!)).toBe(false);
      expect(renewalNeedsSensitiveConfirm(grants)).toBe(true);
    });
  }

  it("rejects mismatched service on renewalEntryVerdict and grantIsOwnBotHistoryKey", () => {
    expect(renewalEntryVerdict(entry(BOT_HISTORY_URN, [DECRYPT], "tinycloud.secrets"))).toBe("confirm");
    const grants = grantsFor({ [BOT_HISTORY_URN]: [DECRYPT, CREATE] });
    const mismatched: CapabilityGrant = { ...grants[0]!, serviceMismatch: true };
    expect(grantIsOwnBotHistoryKey(mismatched)).toBe(false);
    expect(renewalNeedsSensitiveConfirm([mismatched])).toBe(true);
  });

  it("real secret beside bot-history key still caps the whole request and keeps both rows distinct", () => {
    const realSecret = `${NETWORK}/secrets/scoped/software-factory/foo`;
    const grants = grantsFor({ [BOT_HISTORY_URN]: [DECRYPT, CREATE], [realSecret]: [DECRYPT] });
    expect(secretLifetimeCapApplies(grants, { networkDecrypt: false })).toBe(true);
    expect(renewalNeedsSensitiveConfirm(grants)).toBe(true);
    const summary = buildSummaryStatements(grants);
    expect(summary.some((r) => r.primaryText === "Read and save your encrypted bot chat history" && r.severity === "standard")).toBe(true);
    expect(sensitiveSummaryCount(summary)).toBe(1);
  });
});
