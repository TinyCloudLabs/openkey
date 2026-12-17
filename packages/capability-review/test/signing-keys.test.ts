// Node-resident credential signing key capability review tests (`tinycloud.signing/*`).
// Verifies strict URN parsing, SigningCaveats validation (exact allowedDisclosures and
// allowedAudiences, witness-audience refusal), key.delete neverApprovable guards,
// invisible automatic key selection, explicit yearly batch renewal, and sensitive renewal flags.

import { describe, expect, it } from "bun:test";

import {
  FAMILY_LABEL,
  SIGNING_BATCH_RENEWAL_COPY,
  SIGNING_KEY_CUSTODY_NOTE,
  SIGNING_PRIVACY_FRAMING,
  buildStatement,
  buildStatements,
  buildSummaryStatements,
  defaultSelection,
  grantReachesSecretDataOrDecryption,
  parseCapabilityReview,
  parseSigningCaveats,
  parseSigningResource,
  renewalEntryVerdict,
  renewalNeedsSensitiveConfirm,
  signingActionRefusal,
  signingKeyNotGrantableStatements,
  signingBatchRenewalReview,
  type CapabilityGrant,
  type CapabilityReviewModel,
} from "../src/index.js";
import { FIXTURE_META, makeRecapResource, siweWithResources } from "./fixtures/index.js";

const SIGNER = FIXTURE_META.address;
const CHAIN = FIXTURE_META.chainId;
const OTHER = "0x2222222222222222222222222222222222222222";
const OWN_OWNER_DID = `did:pkh:eip155:${CHAIN}:${SIGNER}`;
const OTHER_OWNER_DID = `did:pkh:eip155:${CHAIN}:${OTHER}`;
const AGENT_KEY_DID = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";

const KEY_URN = `urn:tinycloud:signing:${OWN_OWNER_DID}:credentials/email-forum`;
const PREFIX_URN = `urn:tinycloud:signing:${OWN_OWNER_DID}:credentials/email-`;
const PREFIX_SLASH_URN = `urn:tinycloud:signing:${OWN_OWNER_DID}:credentials/apps/`;
const SCOPE_URN = `urn:tinycloud:signing:${OWN_OWNER_DID}:credentials`;
const OTHER_KEY_URN = `urn:tinycloud:signing:${OTHER_OWNER_DID}:credentials/email-forum`;

function modelFor(
  att: Record<string, Record<string, unknown[]>>,
  signerOverride?: { address?: string; chainId?: number },
): CapabilityReviewModel {
  return parseCapabilityReview({
    message: siweWithResources([makeRecapResource(att)]),
    signer: {
      label: "Managed key",
      address: signerOverride?.address ?? SIGNER,
      chainId: signerOverride?.chainId ?? CHAIN,
      provenance: "managed",
    },
    editable: true,
    metadataTrust: { status: "unsigned", reason: "no manifest" },
    reason: { text: "", source: "none" },
    requester: {
      displayName: "forum.example.com",
      verifiedOrigin: "https://forum.example.com",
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
    requesterVerified: false,
  });
}

function grantFor(
  resource: string,
  abilities: Record<string, unknown[]>,
  signerOverride?: { address?: string; chainId?: number },
): CapabilityGrant {
  const model = modelFor({ [resource]: abilities }, signerOverride);
  expect(model.permissions).toHaveLength(1);
  return model.permissions[0]!;
}

describe("parseSigningResource", () => {
  it("parses valid did:pkh and did:key signing URNs strictly", () => {
    expect(parseSigningResource(KEY_URN)).toEqual({
      kind: "key",
      ownerDid: OWN_OWNER_DID,
      scope: "credentials",
      keyPath: "email-forum",
    });
    expect(parseSigningResource(PREFIX_SLASH_URN)).toEqual({
      kind: "prefix",
      ownerDid: OWN_OWNER_DID,
      scope: "credentials",
      keyPath: "apps/",
    });
    expect(parseSigningResource(SCOPE_URN)).toEqual({
      kind: "scope",
      ownerDid: OWN_OWNER_DID,
      scope: "credentials",
    });
    expect(
      parseSigningResource(`urn:tinycloud:signing:${AGENT_KEY_DID}:credentials/email-forum`),
    ).toEqual({
      kind: "key",
      ownerDid: AGENT_KEY_DID,
      scope: "credentials",
      keyPath: "email-forum",
    });
  });

  it("rejects non-allow-listed DIDs, non-credentials scopes, traversal, and overlong paths", () => {
    expect(parseSigningResource("urn:tinycloud:signing:did:ethr:0x1234:credentials/k")).toBeNull();
    expect(parseSigningResource(`urn:tinycloud:signing:${OWN_OWNER_DID}:secrets/k`)).toBeNull();
    expect(parseSigningResource(`urn:tinycloud:signing:${OWN_OWNER_DID}:credentials/`)).toBeNull();
    expect(parseSigningResource(`urn:tinycloud:signing:${OWN_OWNER_DID}:credentials/../x`)).toBeNull();
    expect(parseSigningResource(`urn:tinycloud:signing:${OWN_OWNER_DID}:credentials/A`)).toBeNull();
    const nineSegments = Array.from({ length: 9 }, (_, i) => `s${i}`).join("/");
    expect(parseSigningResource(`urn:tinycloud:signing:${OWN_OWNER_DID}:credentials/${nineSegments}`)).toBeNull();
    expect(parseSigningResource(`urn:tinycloud:signing:${OWN_OWNER_DID}:credentials/${"a".repeat(256)}`)).toBeNull();
  });
});

describe("parseSigningCaveats", () => {
  it("accepts exact non-empty disclosures and audiences", () => {
    const parsed = parseSigningCaveats([
      {
        credentialType: "tinycloud.email-key-held/v1",
        allowedDisclosures: ["/emailDomain"],
        allowedAudiences: ["https://forum.example.com"],
      },
    ]);
    expect(parsed.hasValidScope).toBe(true);
    expect(parsed.targetsWitnessAudience).toBe(false);
    expect(parsed.disclosureLabels).toEqual(["your email domain"]);
    expect(parsed.audienceHosts).toEqual(["forum.example.com"]);
    expect(parsed.warnings).toEqual([]);
  });

  it("rejects missing, empty, or wildcard disclosures and audiences", () => {
    expect(parseSigningCaveats([{}]).hasValidScope).toBe(false);
    expect(
      parseSigningCaveats([
        { allowedDisclosures: [], allowedAudiences: ["https://forum.example.com"] },
      ]).hasValidScope,
    ).toBe(false);
    expect(
      parseSigningCaveats([
        { allowedDisclosures: ["/*"], allowedAudiences: ["https://forum.example.com"] },
      ]).hasValidScope,
    ).toBe(false);
    expect(
      parseSigningCaveats([
        { allowedDisclosures: ["/emailDomain"], allowedAudiences: ["https://*.example.com"] },
      ]).hasValidScope,
    ).toBe(false);
    expect(
      parseSigningCaveats([
        { allowedDisclosures: ["/emailDomain"], allowedAudiences: ["http://insecure.example.com"] },
      ]).hasValidScope,
    ).toBe(false);
  });

  it("refuses credential issuer and witness zone audiences without false-matching unrelated domains", () => {
    for (const aud of [
      "https://issuer.credentials.org",
      "https://issuer.credentials.org/*",
      "https://witness.credentials.org/v1/rebind",
      "https://witness.credentials.org/*",
      "https://witness.credentials.org.",
      "https://credentials.org",
      "https://api.credentials.org",
      "https://sub.api.credentials.org",
      "did:web:issuer.credentials.org",
      "did:web:issuer.credentials.org#controller",
      "did:web:witness.credentials.org",
      "did:web:api.credentials.org",
      "did:web:api.credentials.org%3A8443",
    ]) {
      const parsed = parseSigningCaveats([
        { allowedDisclosures: ["/emailDomain"], allowedAudiences: [aud] },
      ]);
      expect(parsed.targetsWitnessAudience).toBe(true);
      expect(parsed.hasValidScope).toBe(false);
      expect(
        signingActionRefusal(KEY_URN, "tinycloud.signing/sign.kb-jwt", [
          { allowedDisclosures: ["/emailDomain"], allowedAudiences: [aud] },
        ]),
      ).toBe("signing_witness_audience");
    }

    const unrelated = parseSigningCaveats([
      { allowedDisclosures: ["/emailDomain"], allowedAudiences: ["https://mycredentials.org"] },
    ]);
    expect(unrelated.targetsWitnessAudience).toBe(false);
    expect(unrelated.hasValidScope).toBe(true);
    expect(unrelated.audienceHosts).toEqual(["mycredentials.org"]);
  });
});

describe("tinycloud.signing/* classification, statements, and refusals", () => {
  it("renders plain-English statements with approved wording and invisible key selection", () => {
    expect(FAMILY_LABEL["signing-key"]).toBe("Credential signing keys");

    const createGrant = grantFor(KEY_URN, {
      "tinycloud.signing/key.create": [{}],
    });
    expect(createGrant).toMatchObject({
      family: "signing-key",
      severity: "attention",
      ownedBySelf: true,
      displayLabel: "Create credential signing key",
    });
    const createRow = buildStatement(createGrant);
    expect(createRow.primaryText).toBe("Create a credential signing key");
    expect(createRow.detail).toBe(SIGNING_KEY_CUSTODY_NOTE);
    expect(createRow.primaryText).not.toMatch(/did:pkh|did:key/i);

    const signGrant = grantFor(KEY_URN, {
      "tinycloud.signing/sign.kb-jwt": [
        {
          credentialType: "tinycloud.email-key-held/v1",
          allowedDisclosures: ["/emailDomain"],
          allowedAudiences: ["https://forum.example.com"],
        },
      ],
    });
    expect(signGrant).toMatchObject({
      family: "signing-key",
      severity: "sensitive",
      ownedBySelf: true,
      displayLabel: "Sign credential proofs",
    });
    const signRow = buildStatement(signGrant);
    expect(signRow.primaryText).toBe("Prove your email domain to forum.example.com");
    expect(signRow.detail).toBe(`Verified email credential. ${SIGNING_PRIVACY_FRAMING}`);
    expect(signRow.severity).toBe("sensitive");
    expect(grantReachesSecretDataOrDecryption(signGrant)).toBe(false);

    const blockGrant = grantFor(PREFIX_SLASH_URN, {
      "tinycloud.signing/key.block": [{}],
    });
    expect(blockGrant.severity).toBe("attention");
    const blockRow = buildStatement(blockGrant);
    expect(blockRow.primaryText).toBe("Block multiple credential signing keys");
    expect(blockRow.detail).toContain("apps/");

    const unblockGrant = grantFor(KEY_URN, {
      "tinycloud.signing/key.unblock": [{}],
    });
    expect(unblockGrant.severity).toBe("attention");
    expect(buildStatement(unblockGrant).primaryText).toBe("Unblock a credential signing key");
  });

  it("handles 1-click setup combining key.create + sign.kb-jwt into clear summary rows", () => {
    const model = modelFor({
      [KEY_URN]: {
        "tinycloud.signing/key.create": [{}],
        "tinycloud.signing/sign.kb-jwt": [
          {
            allowedDisclosures: ["/emailDomain", "/orgName"],
            allowedAudiences: ["https://forum.example.com", "https://chat.example.com"],
          },
        ],
      },
    });
    const grant = model.permissions[0]!;
    expect(grant.family).toBe("signing-key");
    expect(grant.severity).toBe("sensitive");
    const rows = buildStatements(grant);
    expect(rows).toHaveLength(2);
    expect(rows[0]!.primaryText).toBe("Create a credential signing key");
    expect(rows[1]!.primaryText).toBe("Prove 2 approved facts to 2 sites");
    expect(rows[1]!.detail).toContain("your email domain and your organization");
    expect(rows[1]!.detail).toContain("forum.example.com and chat.example.com");
    expect(rows[1]!.detail).toContain(SIGNING_PRIVACY_FRAMING);

    const selected = model.permissions.filter((g) =>
      g.actions.some((a) => defaultSelection(model).has(a.id)),
    );
    const summary = buildSummaryStatements(selected);
    expect(summary.map((s) => s.primaryText)).toEqual([
      "Create a credential signing key",
      "Prove 2 approved facts to 2 sites",
    ]);
  });

  it("refuses witness audiences on sign.kb-jwt and keeps key.delete neverApprovable", () => {
    const witnessSign = grantFor(KEY_URN, {
      "tinycloud.signing/sign.kb-jwt": [
        {
          allowedDisclosures: ["/emailDomain"],
          allowedAudiences: ["https://issuer.credentials.org"],
        },
      ],
    });
    const witnessRow = buildStatement(witnessSign);
    expect(witnessRow.neverApprovable).toBe(true);
    expect(witnessRow.primaryText).toBe("Refused: proof signing cannot target issuer");

    const delMixed = grantFor(KEY_URN, {
      "tinycloud.signing/key.create": [{}],
      "tinycloud.signing/key.delete": [{}],
    });
    const delAction = delMixed.actions.find((a) => a.verb === "key.delete")!;
    expect(delAction.selected).toBe(false);
    expect(delAction.editable).toBe(false);
    const notGrantable = signingKeyNotGrantableStatements(delMixed);
    expect(notGrantable).toHaveLength(1);
    expect(notGrantable[0]!.neverApprovable).toBe(true);
    expect(notGrantable[0]!.primaryText).toBe("Refused: only you can delete key email-forum");

    const splitRows = buildStatements(delMixed);
    expect(splitRows.map((r) => r.primaryText)).toEqual([
      "Create a credential signing key",
      "Refused: only you can delete key email-forum",
    ]);
    expect(splitRows[1]!.neverApprovable).toBe(true);
  });

  it("refuses sign.kb-jwt when caveats lack valid disclosure/audience pairs", () => {
    const model = modelFor({
      [KEY_URN]: {
        "tinycloud.signing/sign.kb-jwt": [{}],
      },
    });
    const uncaveated = model.permissions[0]!;
    const action = uncaveated.actions[0]!;
    expect(action.selected).toBe(false);
    expect(action.editable).toBe(false);
    expect(defaultSelection(model).has(action.id)).toBe(false);
    const row = buildStatement(uncaveated);
    expect(row.severity).toBe("sensitive");
    expect(row.neverApprovable).toBe(true);
    expect(row.primaryText).toBe("Refused: proof signing must name exact facts and sites");
    expect(row.detail).toContain(SIGNING_KEY_CUSTODY_NOTE);
    expect(signingKeyNotGrantableStatements(uncaveated)).toHaveLength(1);
  });

  it("fails closed on malformed URNs, another owner's URN, bare scope, and unknown verbs", () => {
    const otherOwner = grantFor(OTHER_KEY_URN, {
      "tinycloud.signing/key.create": [{}],
    });
    expect(otherOwner.ownedBySelf).toBe(false);
    expect(otherOwner.severity).toBe("sensitive");
    expect(buildStatement(otherOwner).literalEscaped).toBe(true);

    const bareScope = grantFor(SCOPE_URN, {
      "tinycloud.signing/key.create": [{}],
    });
    expect(bareScope.severity).toBe("sensitive");
    expect(buildStatement(bareScope).literalEscaped).toBe(true);

    const badUrn = grantFor(`urn:tinycloud:signing:${OWN_OWNER_DID}:credentials/BAD<TAG>`, {
      "tinycloud.signing/key.create": [{}],
    });
    expect(badUrn.severity).toBe("sensitive");
    const badRow = buildStatement(badUrn);
    expect(badRow.literalEscaped).toBe(true);
    expect(badRow.resource).toContain("\\u003c");

    const unknownVerb = grantFor(KEY_URN, {
      "tinycloud.signing/key.export": [{}],
    });
    expect(unknownVerb.severity).toBe("sensitive");
    expect(buildStatement(unknownVerb).showsRawText).toBe(true);

    // Prefix without trailing slash is an exact key `email-`, not a prefix; verify non-matching shape fails closed
    expect(parseSigningResource(PREFIX_URN)?.kind).toBe("key");
  });

  it("always flags signing grants for explicit renewal confirmation and renders batch renewal copy", () => {
    const validEntry = {
      service: "tinycloud.signing",
      space: KEY_URN,
      path: "",
      actions: ["tinycloud.signing/key.create"],
    };
    expect(renewalEntryVerdict(validEntry)).toBe("confirm");
    expect(
      renewalEntryVerdict({
        ...validEntry,
        space: "urn:tinycloud:signing:invalid",
      }),
    ).toBe("unreadable");

    const grant = grantFor(KEY_URN, { "tinycloud.signing/key.create": [{}] });
    expect(renewalNeedsSensitiveConfirm([grant])).toBe(true);

    const review = signingBatchRenewalReview({
      credentialLabel: "Verified email",
      targets: [
        { appLabel: "forum.example.com", targetDid: AGENT_KEY_DID },
        { appLabel: "mail-proof.tinycloud.site" },
      ],
    });
    expect(review.empty).toBe(false);
    expect(review.headline).toBe("Refresh 2 app credentials for 1 year");
    expect(review.summary).toBe(
      "Updates Verified email for forum.example.com and mail-proof.tinycloud.site for 1 year.",
    );
    expect(review.noSilentRefreshNote).toBe(
      SIGNING_BATCH_RENEWAL_COPY.noSilentRefreshNote,
    );
    expect(review.privacyNote).toBe(SIGNING_PRIVACY_FRAMING);

    const emptyReview = signingBatchRenewalReview({ targets: [] });
    expect(emptyReview.empty).toBe(true);
    expect(emptyReview.headline).toBe(SIGNING_BATCH_RENEWAL_COPY.noTargetsHeadline);
  });

  it("enforces canonical https audiences and validates every element in multi-caveat disjunctions", () => {
    for (const invalidAudience of [
      "http://localhost",
      "http://localhost:3000",
      "https://forum.example.com:443",
      "https://forum.example.com/path",
      "https://forum.example.com?q=1",
      "https://forum.example.com#frag",
      "https://forum.example.com.",
      " https://forum.example.com ",
    ]) {
      const parsed = parseSigningCaveats([
        { allowedDisclosures: ["/emailDomain"], allowedAudiences: [invalidAudience] },
      ]);
      expect(parsed.hasValidScope).toBe(false);
      expect(parsed.targetsWitnessAudience).toBe(false);
      expect(
        signingActionRefusal(KEY_URN, "tinycloud.signing/sign.kb-jwt", [
          { allowedDisclosures: ["/emailDomain"], allowedAudiences: [invalidAudience] },
        ]),
      ).toBe("signing_unscoped");
    }

    const customPort = parseSigningCaveats([
      { allowedDisclosures: ["/emailDomain"], allowedAudiences: ["https://forum.example.com:8443"] },
    ]);
    expect(customPort.hasValidScope).toBe(true);
    expect(customPort.audienceHosts).toEqual(["forum.example.com:8443"]);

    // Second element {} or non-object or witness invalidates the disjunction
    expect(
      parseSigningCaveats([
        { allowedDisclosures: ["/emailDomain"], allowedAudiences: ["https://forum.example.com"] },
        {},
      ]).hasValidScope,
    ).toBe(false);
    expect(
      parseSigningCaveats([
        { allowedDisclosures: ["/emailDomain"], allowedAudiences: ["https://forum.example.com"] },
        "invalid-entry",
      ]).hasValidScope,
    ).toBe(false);
    expect(
      parseSigningCaveats([
        { allowedDisclosures: ["/emailDomain"] },
        { allowedAudiences: ["https://forum.example.com"] },
      ]).hasValidScope,
    ).toBe(false);

    const witnessInSecond = parseSigningCaveats([
      { allowedDisclosures: ["/emailDomain"], allowedAudiences: ["https://forum.example.com"] },
      { allowedDisclosures: ["/emailDomain"], allowedAudiences: ["https://witness.credentials.org"] },
    ]);
    expect(witnessInSecond.hasValidScope).toBe(false);
    expect(witnessInSecond.targetsWitnessAudience).toBe(true);

    // Optional SDK limits only surface when uniform across every branch
    const partialLimits = parseSigningCaveats([
      {
        credentialType: "opencredentials.email/v1",
        credentialProfile: "tinycloud.email-key-held/v1",
        maxTtlSeconds: 300,
        maxInvocations: 2,
        allowedDisclosures: ["/emailDomain"],
        allowedAudiences: ["https://forum.example.com"],
      },
      {
        allowedDisclosures: ["/orgName"],
        allowedAudiences: ["https://chat.example.com"],
      },
    ]);
    expect(partialLimits.hasValidScope).toBe(true);
    expect(partialLimits.credentialType).toBeNull();
    expect(partialLimits.credentialProfile).toBeNull();
    expect(partialLimits.maxTtlSeconds).toBeNull();
    expect(partialLimits.maxInvocations).toBeNull();

    const divergingInvocations = parseSigningCaveats([
      {
        credentialType: "opencredentials.email/v1",
        credentialProfile: "tinycloud.email-key-held/v1",
        maxTtlSeconds: 300,
        maxInvocations: 2,
        allowedDisclosures: ["/emailDomain"],
        allowedAudiences: ["https://forum.example.com"],
      },
      {
        credentialType: "opencredentials.email/v1",
        credentialProfile: "tinycloud.email-key-held/v1",
        maxTtlSeconds: 600,
        maxInvocations: 5,
        allowedDisclosures: ["/orgName"],
        allowedAudiences: ["https://chat.example.com"],
      },
    ]);
    expect(divergingInvocations.hasValidScope).toBe(true);
    expect(divergingInvocations.credentialType).toBe("opencredentials.email/v1");
    expect(divergingInvocations.credentialProfile).toBe("tinycloud.email-key-held/v1");
    expect(divergingInvocations.maxTtlSeconds).toBe(600);
    expect(divergingInvocations.maxInvocations).toBeNull();

    const uniformLimits = parseSigningCaveats([
      {
        credentialType: "opencredentials.email/v1",
        credentialProfile: "tinycloud.email-key-held/v1",
        maxTtlSeconds: 300,
        maxInvocations: 3,
        allowedDisclosures: ["/emailDomain"],
        allowedAudiences: ["https://forum.example.com"],
      },
      {
        credentialType: "opencredentials.email/v1",
        credentialProfile: "tinycloud.email-key-held/v1",
        maxTtlSeconds: 600,
        maxInvocations: 3,
        allowedDisclosures: ["/orgName"],
        allowedAudiences: ["https://chat.example.com"],
      },
    ]);
    expect(uniformLimits.hasValidScope).toBe(true);
    expect(uniformLimits.credentialType).toBe("opencredentials.email/v1");
    expect(uniformLimits.credentialProfile).toBe("tinycloud.email-key-held/v1");
    expect(uniformLimits.maxTtlSeconds).toBe(600);
    expect(uniformLimits.maxInvocations).toBe(3);
  });

  it("refuses case-insensitive KEY.DELETE and wildcard signing grants in model and selection", () => {
    for (const ability of [
      "tinycloud.signing/KEY.DELETE",
      "tinycloud.signing/*",
      "tinycloud.signing/key.*",
    ]) {
      const model = modelFor({
        [KEY_URN]: {
          "tinycloud.signing/key.create": [{}],
          [ability]: [{}],
        },
      });
      const grant = model.permissions[0]!;
      const refusedAction = grant.actions.find((a) => a.ability === ability)!;
      expect(refusedAction.required).toBe(false);
      expect(refusedAction.selected).toBe(false);
      expect(refusedAction.editable).toBe(false);
      expect(defaultSelection(model).has(refusedAction.id)).toBe(false);

      const notGrantable = signingKeyNotGrantableStatements(grant);
      expect(notGrantable).toHaveLength(1);
      expect(notGrantable[0]!.neverApprovable).toBe(true);
      const rows = buildStatements(grant);
      expect(rows.some((r) => r.neverApprovable === true)).toBe(true);
    }
  });

  it("enforces exact 44-char did:key URN length and keeps did:key signing grants sensitive", () => {
    const shortKey = `did:key:${"z6Mk"}${"A".repeat(43)}`;
    const longKey = `did:key:${"z6Mk"}${"A".repeat(45)}`;
    expect(parseSigningResource(`urn:tinycloud:signing:${shortKey}:credentials/email-forum`)).toBeNull();
    expect(parseSigningResource(`urn:tinycloud:signing:${longKey}:credentials/email-forum`)).toBeNull();

    const keyGrant = grantFor(`urn:tinycloud:signing:${AGENT_KEY_DID}:credentials/email-forum`, {
      "tinycloud.signing/key.create": [{}],
    });
    expect(keyGrant.family).toBe("signing-key");
    expect(keyGrant.ownedBySelf).toBeNull();
    expect(keyGrant.severity).toBe("sensitive");
    const statement = buildStatement(keyGrant);
    expect(statement.showsRawText).toBeUndefined();
    expect(statement.literalEscaped).toBe(true);
    expect(statement.primaryText).toBe("Create signing keys");
  });

  it("surfaces SDK caveats and distinguishes prefix vs single-key copy without summary collisions", () => {
    const limitedGrant = grantFor(KEY_URN, {
      "tinycloud.signing/sign.kb-jwt": [
        {
          credentialProfile: "corp.badge/v1",
          credentialType: "corp.badge.schema/v1",
          maxTtlSeconds: 300,
          maxInvocations: 3,
          allowedDisclosures: ["/emailDomain"],
          allowedAudiences: ["https://forum.example.com"],
        },
      ],
    });
    const limitedRow = buildStatement(limitedGrant);
    expect(limitedRow.detail).toContain("Credential profile: corp.badge/v1.");
    expect(limitedRow.detail).toContain("Up to 3 proofs.");
    expect(limitedRow.detail).toContain("Each proof valid up to 5 minutes.");

    const prefixSign = grantFor(PREFIX_SLASH_URN, {
      "tinycloud.signing/key.create": [{}],
      "tinycloud.signing/key.unblock": [{}],
      "tinycloud.signing/sign.kb-jwt": [
        {
          allowedDisclosures: ["/emailDomain"],
          allowedAudiences: ["https://forum.example.com"],
        },
      ],
    });
    const prefixRows = buildStatements(prefixSign);
    expect(prefixRows[0]!.primaryText).toBe("Create multiple credential signing keys");
    expect(prefixRows[0]!.detail).toContain("apps/");
    expect(prefixRows[1]!.primaryText).toBe("Unblock multiple credential signing keys");
    expect(prefixRows[2]!.primaryText).toBe("Prove your email domain to forum.example.com with multiple signing keys");

    // Two >26-char hosts share primaryText ("Prove your email domain to this site") but keep distinct summary rows
    const longHostModel = modelFor({
      [`urn:tinycloud:signing:${OWN_OWNER_DID}:credentials/site-one`]: {
        "tinycloud.signing/sign.kb-jwt": [
          {
            allowedDisclosures: ["/emailDomain"],
            allowedAudiences: ["https://alpha-community-portal.example.com"],
          },
        ],
      },
      [`urn:tinycloud:signing:${OWN_OWNER_DID}:credentials/site-two`]: {
        "tinycloud.signing/sign.kb-jwt": [
          {
            allowedDisclosures: ["/emailDomain"],
            allowedAudiences: ["https://second-discussion-forum.example.com"],
          },
        ],
      },
    });
    const summary = buildSummaryStatements(longHostModel.permissions);
    expect(summary).toHaveLength(2);
    expect(summary[0]!.primaryText).toBe("Prove your email domain to this site");
    expect(summary[1]!.primaryText).toBe("Prove your email domain to this site");
    expect(summary[0]!.detail).toContain("alpha-community-portal.example.com");
    expect(summary[1]!.detail).toContain("second-discussion-forum.example.com");

    expect(
      renewalEntryVerdict({
        service: "signing",
        space: KEY_URN,
        path: "",
        actions: ["signing/key.create"],
      }),
    ).toBe("confirm");
    expect(
      renewalEntryVerdict({
        service: "SIGNING",
        space: KEY_URN,
        path: "",
        actions: ["tinycloud.signing/key.create"],
      }),
    ).toBe("confirm");
    expect(
      renewalEntryVerdict({
        service: "tinycloud.signing",
        space: SCOPE_URN,
        path: "",
        actions: ["tinycloud.signing/key.create"],
      }),
    ).toBe("unreadable");
  });

  it("refuses sign.kb-jwt on scope-only and wildcard signing URNs even with valid caveats", () => {
    const validCaveats = [
      {
        allowedDisclosures: ["/emailDomain"],
        allowedAudiences: ["https://forum.example.com"],
      },
    ];
    for (const badUrn of [
      SCOPE_URN,
      `urn:tinycloud:signing:${OWN_OWNER_DID}:credentials/*`,
      "urn:tinycloud:signing:invalid",
    ]) {
      expect(
        signingActionRefusal(badUrn, "tinycloud.signing/sign.kb-jwt", validCaveats),
      ).toBe("signing_unscoped");
      expect(
        signingActionRefusal(badUrn, "tinycloud.signing/sign.kb-jwt"),
      ).toBe("signing_unscoped");

      const model = modelFor({
        [badUrn]: {
          "tinycloud.signing/sign.kb-jwt": validCaveats,
        },
      });
      const grant = model.permissions[0]!;
      const action = grant.actions[0]!;
      expect(action.selected).toBe(false);
      expect(action.editable).toBe(false);
      expect(defaultSelection(model).has(action.id)).toBe(false);
      expect(signingKeyNotGrantableStatements(grant)).toHaveLength(1);
      const rows = buildStatements(grant);
      expect(rows).toHaveLength(1);
      expect(rows[0]!.neverApprovable).toBe(true);
      expect(rows[0]!.primaryText).toBe(
        "Refused: proof signing must name exact facts and sites",
      );
    }
  });
});
