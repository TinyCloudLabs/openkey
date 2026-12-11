// The delegation tinycloud.site/start asks the person to sign in OpenKey, built
// the way tinycloud-site src/root-delegation.js `composeRootDelegation` builds
// it: the account (did:pkh, EIP-55 address) gives its publishing agent
// (did:key) claim, delete and publish on its own publisher prefix
// `tinycloud:site:<rootDid>/*`. Resources, in order: the accepted terms, the
// email credential's sd_hash (first onboarding only), and the ReCap.

import { getAddress } from "viem";

/** The account, lower case as a signer may report it. */
export const SITE_SIGNER = "0xab5801a7d398351b8be11c439e05c5b3259aec9b";
/** The same account as the message names it (EIP-55). */
export const SITE_ADDRESS = getAddress(SITE_SIGNER);
export const SITE_ROOT_DID = `did:pkh:eip155:1:${SITE_ADDRESS}`;
export const SITE_AGENT_DID = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
export const SITE_ABILITIES = ["tinycloud.site/claim", "tinycloud.site/delete", "tinycloud.site/publish"] as const;
export const SITE_RESOURCE = `tinycloud:site:${SITE_ROOT_DID}/*`;

const base64Url = (text: string) => Buffer.from(text, "utf8").toString("base64url");

function agentCode(did: string): string {
  const tail = did.slice(-12);
  return `${tail.slice(0, 4)}-${tail.slice(4, 8)}-${tail.slice(8)}`;
}

/** The ReCap statement text, as share-sdk and sdk-core render it. */
function reCapStatement(attenuation: Record<string, Record<string, unknown[]>>): string {
  let index = 0;
  let lines = "";
  for (const resource of Object.keys(attenuation).sort()) {
    const namespaces: Record<string, string[]> = {};
    for (const ability of Object.keys(attenuation[resource]!).sort()) {
      const slash = ability.indexOf("/");
      (namespaces[ability.slice(0, slash)] ??= []).push(ability.slice(slash + 1));
    }
    for (const namespace of Object.keys(namespaces).sort()) {
      lines += ` (${++index}) '${namespace}': ${namespaces[namespace]!.map((name) => `'${name}'`).join(", ")} for '${resource}'.`;
    }
  }
  return `I further authorize the stated URI to perform the following actions on my behalf:${lines}`;
}

/**
 * The SIWE text the /start page signs. `attenuation` replaces the ReCap (for
 * near-miss shapes); the statement always describes what the ReCap carries.
 */
export function siteDelegationMessage(options: {
  attenuation?: Record<string, Record<string, unknown[]>>;
  address?: string;
  chainId?: number;
  sdHash?: string | null;
} = {}): string {
  const attenuation = options.attenuation ?? {
    [SITE_RESOURCE]: Object.fromEntries(SITE_ABILITIES.map((ability) => [ability, [{}]])),
  };
  const tosVersion = "2026-12-11";
  const tosUri = `urn:tinycloud:site:terms:${tosVersion}:sha256:${"5".repeat(64)}`;
  const sdHash = options.sdHash === undefined ? "k5mDqRzsyRzXyU0QoNWeZPWo6dxGcKZ2ZIG6Bx2V5ZA" : options.sdHash;
  const recap = `urn:recap:${base64Url(JSON.stringify({ att: attenuation, prf: [] }))}`;
  const resources = [tosUri, ...(sdHash ? [`urn:tinycloud:sd-hash:${sdHash}`] : []), recap];
  const statement =
    `Accept the tinycloud.site Terms of Service (version ${tosVersion}) and let my agent (agent code ${agentCode(SITE_AGENT_DID)}) publish sites on tinycloud.site for me. ` +
    reCapStatement(attenuation);
  return [
    "tinycloud.site wants you to sign in with your Ethereum account:",
    options.address ?? SITE_ADDRESS,
    "",
    statement,
    "",
    `URI: ${SITE_AGENT_DID}`,
    "Version: 1",
    `Chain ID: ${options.chainId ?? 1}`,
    "Nonce: q7Xc2LmN9vTb",
    "Issued At: 2026-12-11T09:00:00Z",
    "Expiration Time: 2027-01-10T09:00:00Z",
    "Resources:",
    ...resources.map((resource) => `- ${resource}`),
  ].join("\n");
}

/** The review context the sign page builds: the signer's chain comes from the message. */
export function siteContext(message = siteDelegationMessage(), signer: { address?: string; chainId?: number } = {}) {
  return {
    message,
    signer: { label: "Selected key", address: signer.address ?? SITE_SIGNER, chainId: signer.chainId ?? 1, provenance: "managed" as const },
    editable: false,
    metadataTrust: { status: "unsigned" as const, reason: "no manifest" },
    reason: { text: "Accept the terms and let your agent publish on tinycloud.site", source: "caller" as const },
    requester: {
      displayName: "tinycloud.site", verifiedOrigin: "https://tinycloud.site", appId: null, manifestName: null,
      manifestNameProvenance: "none" as const, manifestId: null, manifestIdProvenance: "none" as const,
      manifestDigest: null, domainWarning: false, originWarning: false,
    },
  };
}
