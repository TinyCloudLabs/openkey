import { describe, expect, test } from "bun:test";
import {
  ACCOUNT_BINDING_DOMAIN,
  CREDENTIALS_ACCOUNT_BINDING_DETAIL,
  CREDENTIALS_ACCOUNT_BINDING_STATEMENT,
  CREDENTIAL_ACQUISITION_PROTOCOL,
  CREDENTIAL_SIGNING_COPY,
  EMAIL_HELD_PROFILE,
  EMAIL_KEY_HELD_PROFILE,
  EXPECTED_REBIND_AUDIENCE,
  HELD_PRESENTATION_STATEMENT,
  KEY_BINDING_DOMAIN,
  ORG_BINDING_DOMAIN,
  REBIND_OWNER_APPROVAL_DOMAIN,
  SD_HASH_RESOURCE_PREFIX,
  buildCredentialSigningStatement,
  buildStatement,
  buildSummaryStatements,
  credentialPresentationValidForLabel,
  credentialSigningDurationLabel,
  credentialSigningHeadline,
  credentialSigningIssuerLabel,
  credentialSigningProfileLabel,
  credentialSigningStatement,
  credentialSigningWarnings,
  parseCapabilityReview,
  parseCredentialSigningMessage,
} from "../src/index.js";
import { makeRecapResource, siweWithResources } from "./fixtures/index.js";

const ADDRESS = "0xD55900000000000000000000000000000000F412";
const OTHER_ADDRESS = "0x1111111111111111111111111111111111111111";
const VALID_SD_HASH = "a".repeat(43);

function accountBindingMessage(overrides: Record<string, unknown> = {}, domain = ACCOUNT_BINDING_DOMAIN): string {
  const payload = {
    audience: "tinycloud://credentials",
    challengeNonce: "n".repeat(32),
    completionContext: "sdk-acquisition",
    completionOrigin: "https://localhost",
    credentialLifetimeSeconds: 31_536_000,
    descriptorDigest: "dc3_DuvzipXwYkTfjKqTaK1c3VS0YSPnaBsYSQriC0w",
    expiresAt: "2026-12-17T17:15:00Z",
    holderDid: `did:pkh:eip155:1:${ADDRESS}`,
    issuedAt: "2026-12-17T17:05:00Z",
    issuer: "did:web:issuer.credentials.org",
    issuerKid: "did:web:issuer.credentials.org#controller",
    jti: "urn:uuid:00000000-0000-4000-8000-000000000001",
    normalizedClaimsDigest: "b".repeat(43),
    openerOrigin: "https://localhost",
    profile: EMAIL_HELD_PROFILE,
    profileVersion: 1,
    protocol: CREDENTIAL_ACQUISITION_PROTOCOL,
    requestId: "r".repeat(32),
    requirementDigest: "d".repeat(43),
    type: domain,
    ...overrides,
  };
  return `${domain}\0${JSON.stringify(payload)}`;
}

function heldPresentationSiwe(overrides: {
  domain?: string;
  address?: string;
  statement?: string;
  uri?: string;
  version?: string;
  chainId?: string;
  nonce?: string;
  issuedAt?: string;
  expirationTime?: string | null;
  resources?: string[];
} = {}): string {
  const domain = overrides.domain ?? "artful-reed-0f25be.tinycloud.site";
  const address = overrides.address ?? ADDRESS;
  const statement = overrides.statement ?? HELD_PRESENTATION_STATEMENT;
  const uri = overrides.uri ?? `https://${domain}`;
  const version = overrides.version ?? "1";
  const chainId = overrides.chainId ?? "1";
  const nonce = overrides.nonce ?? "AbCdEfGhIjKlMnOpQrStUvWx";
  const issuedAt = overrides.issuedAt ?? "2026-12-17T17:05:00Z";
  const expirationTime = overrides.expirationTime === undefined ? "2026-12-17T17:08:00Z" : overrides.expirationTime;
  const resources = overrides.resources ?? [`${SD_HASH_RESOURCE_PREFIX}${VALID_SD_HASH}`];
  return [
    `${domain} wants you to sign in with your Ethereum account:`,
    address,
    "",
    statement,
    "",
    `URI: ${uri}`,
    `Version: ${version}`,
    `Chain ID: ${chainId}`,
    `Nonce: ${nonce}`,
    `Issued At: ${issuedAt}`,
    ...(expirationTime === null ? [] : [`Expiration Time: ${expirationTime}`]),
    ...(resources.length > 0 ? ["Resources:", ...resources.map((r) => `- ${r}`)] : []),
  ].join("\n");
}

const toHex = (text: string) => `0x${Buffer.from(text, "utf8").toString("hex")}`;

describe("parseCredentialSigningMessage: account binding", () => {
  test("parses verified email account-binding message from raw UTF-8 text and 0x hex", () => {
    const raw = accountBindingMessage();
    for (const input of [raw, toHex(raw)]) {
      const parsed = parseCredentialSigningMessage(input);
      expect(parsed).not.toBeNull();
      expect(parsed?.kind).toBe("account-binding");
      if (parsed?.kind !== "account-binding") throw new Error("expected account-binding");
      expect(parsed.profile).toBe(EMAIL_HELD_PROFILE);
      expect(parsed.profileKind).toBe("email");
      expect(parsed.issuer).toBe("did:web:issuer.credentials.org");
      expect(parsed.issuerHost).toBe("issuer.credentials.org");
      expect(parsed.holderAddress).toBe(ADDRESS);
      expect(parsed.credentialLifetimeSeconds).toBe(31_536_000);
      expect(credentialSigningHeadline(parsed)).toEqual({
        containerTitle: "Save Credential",
        headline: "Save verified email credential",
        hint: CREDENTIAL_SIGNING_COPY.accountBinding.hint,
      });
      expect(credentialSigningProfileLabel(parsed)).toBe("Verified email");
      expect(credentialSigningIssuerLabel(parsed)).toBe("OpenCredentials (issuer.credentials.org)");
      expect(credentialSigningDurationLabel(parsed.credentialLifetimeSeconds)).toBe("1 year");
      expect(credentialSigningWarnings(parsed, ADDRESS)).toEqual([]);
    }
  });

  test("parses org-membership binding with org issuer host and 30-day lifetime", () => {
    const raw = accountBindingMessage(
      {
        profile: "tinycloud.org-membership/v1",
        issuer: "did:web:oaaaaaaaaaaaaaaaaaaaaaaaaaa.orgs.credentials.org",
        issuerKid: "did:web:oaaaaaaaaaaaaaaaaaaaaaaaaaa.orgs.credentials.org#controller",
        credentialLifetimeSeconds: 30 * 86_400,
      },
      ORG_BINDING_DOMAIN,
    );
    const parsed = parseCredentialSigningMessage(raw);
    expect(parsed?.kind).toBe("account-binding");
    if (parsed?.kind !== "account-binding") throw new Error("expected account-binding");
    expect(parsed.profileKind).toBe("org-membership");
    expect(credentialSigningHeadline(parsed).headline).toBe("Save organization credential");
    expect(credentialSigningProfileLabel(parsed)).toBe("Organization membership");
    expect(credentialSigningIssuerLabel(parsed)).toBe("oaaaaaaaaaaaaaaaaaaaaaaaaaa.orgs.credentials.org");
    expect(credentialSigningDurationLabel(parsed.credentialLifetimeSeconds)).toBe("30 days");
  });

  test("warns on holder account mismatch or unexpected audience", () => {
    const raw = accountBindingMessage({
      holderDid: `did:pkh:eip155:1:${OTHER_ADDRESS}`,
      audience: "https://evil.example",
    });
    const parsed = parseCredentialSigningMessage(raw)!;
    const warnings = credentialSigningWarnings(parsed, ADDRESS);
    expect(warnings).toContain(CREDENTIAL_SIGNING_COPY.warnings.accountMismatchBinding);
    expect(warnings).toContain(CREDENTIAL_SIGNING_COPY.warnings.unexpectedAudience);
  });

  test("fails closed on missing fields, mismatched type, control chars, or expired/bad timestamps", () => {
    expect(parseCredentialSigningMessage("plain hello world")).toBeNull();
    expect(parseCredentialSigningMessage(`${ACCOUNT_BINDING_DOMAIN}\0not-json`)).toBeNull();
    expect(parseCredentialSigningMessage(accountBindingMessage({ type: "other" }))).toBeNull();
    expect(parseCredentialSigningMessage(accountBindingMessage({ protocol: "other" }))).toBeNull();
    expect(parseCredentialSigningMessage(accountBindingMessage({ credentialLifetimeSeconds: 0 }))).toBeNull();
    expect(parseCredentialSigningMessage(accountBindingMessage({ expiresAt: "2026-12-17T17:00:00Z" }))).toBeNull();
    expect(parseCredentialSigningMessage(accountBindingMessage({ profile: "bad\nprofile" }))).toBeNull();
    expect(parseCredentialSigningMessage(accountBindingMessage({ requestId: "" }))).toBeNull();
  });
});

describe("parseCredentialSigningMessage: held presentation SIWE", () => {
  test("parses valid held presentation SIWE with single sd-hash resource", () => {
    const raw = heldPresentationSiwe();
    const parsed = parseCredentialSigningMessage(raw);
    expect(parsed).not.toBeNull();
    expect(parsed?.kind).toBe("held-presentation");
    if (parsed?.kind !== "held-presentation") throw new Error("expected held-presentation");
    expect(parsed.audience).toBe("artful-reed-0f25be.tinycloud.site");
    expect(parsed.holderAddress).toBe(ADDRESS);
    expect(parsed.sdHash).toBe(VALID_SD_HASH);
    expect(credentialSigningHeadline(parsed)).toEqual({
      containerTitle: "Verify Credential",
      headline: "Confirm your credential",
      hint: CREDENTIAL_SIGNING_COPY.heldPresentation.hint,
    });
    expect(credentialPresentationValidForLabel(parsed)).toBe("3 minutes");
    expect(credentialSigningWarnings(parsed, ADDRESS, "https://artful-reed-0f25be.tinycloud.site")).toEqual([]);
  });

  test("warns on audience/origin mismatch, unverified origin, signer mismatch, and missing expiration time", () => {
    const raw = heldPresentationSiwe({
      address: OTHER_ADDRESS,
      expirationTime: null,
    });
    const parsed = parseCredentialSigningMessage(raw)!;
    const warnings = credentialSigningWarnings(parsed, ADDRESS, "https://other.tinycloud.site");
    expect(warnings).toContain(CREDENTIAL_SIGNING_COPY.warnings.accountMismatchPresentation);
    expect(warnings).toContain(
      CREDENTIAL_SIGNING_COPY.warnings.originMismatch("artful-reed-0f25be.tinycloud.site", "other.tinycloud.site"),
    );
    expect(warnings).toContain(CREDENTIAL_SIGNING_COPY.warnings.missingExpiry);

    const unverifiedWarnings = credentialSigningWarnings(parsed, ADDRESS, null, true);
    expect(unverifiedWarnings).toContain(CREDENTIAL_SIGNING_COPY.warnings.unverifiedOrigin);
  });

  test("fails closed if SIWE includes extra resources, ReCap URIs, wrong statement, or mismatched URI", () => {
    expect(
      parseCredentialSigningMessage(
        heldPresentationSiwe({
          resources: [`${SD_HASH_RESOURCE_PREFIX}${VALID_SD_HASH}`, "urn:recap:eyJhdHQiOnt9fQ"],
        }),
      ),
    ).toBeNull();
    expect(
      parseCredentialSigningMessage(heldPresentationSiwe({ statement: "Sign in to example.com" })),
    ).toBeNull();
    expect(
      parseCredentialSigningMessage(heldPresentationSiwe({ uri: "https://other.example" })),
    ).toBeNull();
    expect(
      parseCredentialSigningMessage(heldPresentationSiwe({ uri: "http://artful-reed-0f25be.tinycloud.site" })),
    ).toBeNull();
    expect(
      parseCredentialSigningMessage(
        heldPresentationSiwe({ domain: "127.0.0.1:4173", uri: "http://127.0.0.1:4173" }),
      )?.audience,
    ).toBe("127.0.0.1:4173");
    expect(
      parseCredentialSigningMessage(heldPresentationSiwe({ resources: ["urn:tinycloud:sd-hash:short"] })),
    ).toBeNull();
  });
});

describe("TC-4722: tinycloud.credentials/account-binding/v1 ReCap capability and statement patterns", () => {
  const OWN_CRED_SPACE = `tinycloud:pkh:eip155:1:${ADDRESS}:credentials`;
  const OTHER_CRED_SPACE = `tinycloud:pkh:eip155:1:${OTHER_ADDRESS}:credentials`;
  const NODE_KEY_DID = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";

  function reviewCredentials(resource: string, abilities: string[], chainId = 1) {
    return parseCapabilityReview({
      message: siweWithResources([
        makeRecapResource({
          [resource]: Object.fromEntries(abilities.map((a) => [a, [{}]])),
        }),
      ]),
      signer: { label: "Managed key", address: ADDRESS, chainId, provenance: "managed" },
      editable: true,
      metadataTrust: { status: "unsigned", reason: "no manifest" },
      reason: { text: "", source: "none" },
      requester: {
        displayName: "cod-gmail-proof.tinycloud.site",
        verifiedOrigin: "https://cod-gmail-proof.tinycloud.site",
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

  test("renders plain-English statement for ReCap tinycloud.credentials/account-binding/v1", () => {
    for (const resource of [
      OWN_CRED_SPACE,
      `${OWN_CRED_SPACE}/credentials`,
      `${OWN_CRED_SPACE}/credentials/account-binding/v1`,
    ]) {
      const model = reviewCredentials(resource, ["tinycloud.credentials/account-binding/v1"]);
      expect(model.permissions).toHaveLength(1);
      const grant = model.permissions[0]!;
      expect(grant).toMatchObject({
        family: "credentials",
        severity: "attention",
        ownedBySelf: true,
        displayLabel: CREDENTIALS_ACCOUNT_BINDING_STATEMENT,
      });
      const entry = buildStatement(grant);
      expect(entry.primaryText).toBe(CREDENTIALS_ACCOUNT_BINDING_STATEMENT);
      expect(entry.detail).toBe(CREDENTIALS_ACCOUNT_BINDING_DETAIL);
      expect(entry.severity).toBe("attention");
      expect(buildSummaryStatements([grant]).map((row) => row.primaryText)).toEqual([
        CREDENTIALS_ACCOUNT_BINDING_STATEMENT,
      ]);
    }
  });

  test("fails closed for another user's space, wrong chain, unknown path, or extra abilities", () => {
    const otherOwner = reviewCredentials(OTHER_CRED_SPACE, ["tinycloud.credentials/account-binding/v1"]);
    expect(otherOwner.permissions[0]!.family).toBe("unknown");
    const otherStatement = buildStatement(otherOwner.permissions[0]!);
    expect(otherStatement.literalEscaped).toBe(true);
    expect(otherStatement.primaryText).toBe("Link credential to another user's account");

    const wrongChain = reviewCredentials(OWN_CRED_SPACE, ["tinycloud.credentials/account-binding/v1"], 8453);
    expect(wrongChain.permissions[0]!.family).toBe("unknown");

    const badPath = reviewCredentials(`${OWN_CRED_SPACE}/credentials/other`, [
      "tinycloud.credentials/account-binding/v1",
    ]);
    expect(badPath.permissions[0]!.family).toBe("unknown");

    const mixed = reviewCredentials(OWN_CRED_SPACE, [
      "tinycloud.credentials/account-binding/v1",
      "tinycloud.credentials/unknown",
    ]);
    expect(mixed.permissions[0]!.family).toBe("unknown");
  });

  test("projects signing messages into deterministic StatementEntry rows and supports node-key bindings", () => {
    const accountEntry = buildCredentialSigningStatement(accountBindingMessage());
    expect(accountEntry).toEqual({
      primaryText: "Save verified email credential",
      detail: `Issued by OpenCredentials (issuer.credentials.org) for 1 year. ${CREDENTIAL_SIGNING_COPY.accountBinding.scopeNote}`,
      service: "tinycloud.credentials",
      resource: ACCOUNT_BINDING_DOMAIN,
      severity: "attention",
    });

    const nodeKeyRaw = accountBindingMessage(
      {
        profile: EMAIL_KEY_HELD_PROFILE,
        holderDid: NODE_KEY_DID,
        ownerDid: `did:pkh:eip155:1:${ADDRESS}`,
      },
      KEY_BINDING_DOMAIN,
    );
    const parsedNodeKey = parseCredentialSigningMessage(nodeKeyRaw);
    expect(parsedNodeKey?.kind).toBe("account-binding");
    if (parsedNodeKey?.kind !== "account-binding") throw new Error("expected account-binding");
    expect(parsedNodeKey.holderKeyKind).toBe("node-key");
    expect(parsedNodeKey.profileKind).toBe("email");
    expect(credentialSigningWarnings(parsedNodeKey, ADDRESS)).toEqual([]);
    expect(credentialSigningStatement(parsedNodeKey)).toEqual({
      primaryText: "Save verified email credential",
      detail: `Issued by OpenCredentials (issuer.credentials.org) for 1 year. ${CREDENTIAL_SIGNING_COPY.keyBinding.scopeNote}`,
      service: "tinycloud.credentials",
      resource: KEY_BINDING_DOMAIN,
      severity: "attention",
    });

    expect(
      parseCredentialSigningMessage(
        accountBindingMessage({ profile: EMAIL_KEY_HELD_PROFILE, holderDid: `did:pkh:eip155:1:${ADDRESS}` }, KEY_BINDING_DOMAIN),
      ),
    ).toBeNull();
    expect(buildCredentialSigningStatement("not a credential payload")).toBeNull();
  });

  test("enforces exact 44-char did:key, rejects malformed ownerDid, and warns when ownerDid is omitted on key-binding/v1", () => {
    const shortKeyDid = NODE_KEY_DID.slice(0, -1);
    const longKeyDid = `${NODE_KEY_DID}H`;
    expect(
      parseCredentialSigningMessage(
        accountBindingMessage({ profile: EMAIL_KEY_HELD_PROFILE, holderDid: shortKeyDid }, KEY_BINDING_DOMAIN),
      ),
    ).toBeNull();
    expect(
      parseCredentialSigningMessage(
        accountBindingMessage({ profile: EMAIL_KEY_HELD_PROFILE, holderDid: longKeyDid }, KEY_BINDING_DOMAIN),
      ),
    ).toBeNull();

    // Malformed ownerDid fails closed on both account-binding/v1 and key-binding/v1
    expect(
      parseCredentialSigningMessage(
        accountBindingMessage({ ownerDid: "not-a-did" }, ACCOUNT_BINDING_DOMAIN),
      ),
    ).toBeNull();
    expect(
      parseCredentialSigningMessage(
        accountBindingMessage(
          { profile: EMAIL_KEY_HELD_PROFILE, holderDid: NODE_KEY_DID, ownerDid: "did:web:evil.example" },
          KEY_BINDING_DOMAIN,
        ),
      ),
    ).toBeNull();

    // Missing ownerDid on key-binding/v1 warns when signing with an Ethereum account
    const missingOwnerParsed = parseCredentialSigningMessage(
      accountBindingMessage({ profile: EMAIL_KEY_HELD_PROFILE, holderDid: NODE_KEY_DID }, KEY_BINDING_DOMAIN),
    );
    expect(missingOwnerParsed?.kind).toBe("account-binding");
    if (missingOwnerParsed?.kind !== "account-binding") throw new Error("expected account-binding");
    expect(missingOwnerParsed.holderAddress).toBeNull();
    expect(credentialSigningWarnings(missingOwnerParsed, ADDRESS)).toEqual([
      CREDENTIAL_SIGNING_COPY.warnings.missingOwnerKeyBinding,
    ]);
  });

  test("parses and validates tinycloud.credentials/rebind-owner-approval/v1 with exact target DIDs", () => {
    const targetOne = NODE_KEY_DID;
    const targetTwo = "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
    const accountTarget = `did:pkh:eip155:1:${ADDRESS}`;
    const baseRebindPayload = {
      type: REBIND_OWNER_APPROVAL_DOMAIN,
      audience: EXPECTED_REBIND_AUDIENCE,
      ownerRootDid: accountTarget,
      sourceDid: accountTarget,
      sourceCredentialHash: VALID_SD_HASH,
      allowedTargetDids: [targetOne, targetTwo],
      issuedAt: 1_700_000_000,
      expiresAt: 1_700_000_300,
    };
    const rebindText = `${REBIND_OWNER_APPROVAL_DOMAIN}\0${JSON.stringify(baseRebindPayload)}`;
    const rebindHex = `0x${Buffer.from(rebindText, "utf8").toString("hex")}`;

    for (const candidate of [rebindText, rebindHex]) {
      const parsed = parseCredentialSigningMessage(candidate);
      expect(parsed?.kind).toBe("rebind-owner-approval");
      if (parsed?.kind !== "rebind-owner-approval") throw new Error("expected rebind-owner-approval");
      expect(parsed.allowedTargetDids).toEqual([targetOne, targetTwo]);
      expect(parsed.audienceHost).toBe("witness.credentials.org");
      expect(parsed.approvalLifetimeSeconds).toBe(300);
      expect(credentialSigningWarnings(parsed, ADDRESS)).toEqual([]);
      expect(CREDENTIAL_SIGNING_COPY.labels.approvedTargets).toBe("Target keys");
      expect(credentialSigningHeadline(parsed)).toEqual({
        containerTitle: CREDENTIAL_SIGNING_COPY.rebindApproval.containerTitle,
        headline: CREDENTIAL_SIGNING_COPY.rebindApproval.headline,
        hint: CREDENTIAL_SIGNING_COPY.rebindApproval.hint,
      });

      const statement = credentialSigningStatement(parsed);
      expect(statement.primaryText).toBe("Approve credential copy to 2 targets");
      expect(statement.detail).toContain(targetOne);
      expect(statement.detail).toContain(targetTwo);
      expect(statement.detail).toContain("5 minutes");
      expect(statement.resource).toBe(REBIND_OWNER_APPROVAL_DOMAIN);
    }

    // Account mismatch and unexpected audience emit clear warnings
    const wrongVerifierText = `${REBIND_OWNER_APPROVAL_DOMAIN}\0${JSON.stringify({
      ...baseRebindPayload,
      audience: "https://other.credentials.org",
    })}`;
    const parsedWrongVerifier = parseCredentialSigningMessage(wrongVerifierText)!;
    expect(credentialSigningWarnings(parsedWrongVerifier, OTHER_ADDRESS)).toEqual([
      CREDENTIAL_SIGNING_COPY.warnings.accountMismatchRebind,
      CREDENTIAL_SIGNING_COPY.warnings.unexpectedRebindAudience,
    ]);

    // Invalid shapes fail closed
    const badPayloads: Array<Record<string, unknown>> = [
      { ...baseRebindPayload, extra: true },
      Object.fromEntries(Object.entries(baseRebindPayload).filter(([k]) => k !== "allowedTargetDids")),
      { ...baseRebindPayload, ownerRootDid: NODE_KEY_DID },
      { ...baseRebindPayload, sourceDid: "did:web:issuer.credentials.org" },
      { ...baseRebindPayload, sourceCredentialHash: "short" },
      { ...baseRebindPayload, allowedTargetDids: [`did:pkh:eip155:1:${OTHER_ADDRESS}`] },
      { ...baseRebindPayload, allowedTargetDids: [targetOne, targetOne] },
      {
        ...baseRebindPayload,
        allowedTargetDids: Array.from(
          { length: 33 },
          (_, i) => `${NODE_KEY_DID.slice(0, -1)}${"123456789ABCDEFGHJKLMNPQRSTUVWXYZ"[i]!}`,
        ),
      },
      { ...baseRebindPayload, expiresAt: baseRebindPayload.issuedAt + 901 },
      { ...baseRebindPayload, audience: "http://witness.credentials.org" },
    ];
    for (const bad of badPayloads) {
      expect(
        parseCredentialSigningMessage(`${REBIND_OWNER_APPROVAL_DOMAIN}\0${JSON.stringify(bad)}`),
      ).toBeNull();
    }
  });
});
