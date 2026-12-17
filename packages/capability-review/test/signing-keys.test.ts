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

  it("flags witness audiences for C3 refusal", () => {
    for (const aud of [
      "https://issuer.credentials.org",
      "https://witness.credentials.org/v1/rebind",
      "did:web:issuer.credentials.org",
    ]) {
      const parsed = parseSigningCaveats([
        { allowedDisclosures: ["/emailDomain"], allowedAudiences: [aud] },
      ]);
      expect(parsed.targetsWitnessAudience).toBe(true);
      expect(parsed.hasValidScope).toBe(false);
    }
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
    expect(signRow.detail).toBe(SIGNING_PRIVACY_FRAMING);
    expect(signRow.severity).toBe("sensitive");
    expect(grantReachesSecretDataOrDecryption(signGrant)).toBe(false);

    const blockGrant = grantFor(PREFIX_SLASH_URN, {
      "tinycloud.signing/key.block": [{}],
    });
    expect(blockGrant.severity).toBe("attention");
    expect(buildStatement(blockGrant).primaryText).toBe("Block credential signing keys");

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

  it("warns when sign.kb-jwt lacks valid disclosure/audience caveats", () => {
    const uncaveated = grantFor(KEY_URN, {
      "tinycloud.signing/sign.kb-jwt": [{}],
    });
    const row = buildStatement(uncaveated);
    expect(row.severity).toBe("sensitive");
    expect(row.primaryText).toBe("Sign credential proofs (scope not narrowed)");
    expect(row.detail).toContain(SIGNING_KEY_CUSTODY_NOTE);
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
});
