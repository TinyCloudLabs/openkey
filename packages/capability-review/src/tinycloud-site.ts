// The delegation tinycloud.site asks for when a person approves their
// publishing agent (tinycloud.site/start, src/root-delegation.js there):
//
//   tinycloud:site:did:pkh:eip155:<chain>:<address>/*
//     tinycloud.site/claim, tinycloud.site/publish, tinycloud.site/delete
//
// The resource is the person's own publisher prefix on tinycloud.site, not a
// TinyCloud space: after the DID comes a path (`*` here; the server checks
// invocations on `handles/<handle>`, `sites` and `sites/<name>`), never a
// service segment. The rows are earned only by that exact shape: the
// `tinycloud.site` service, the signer's own DID on the signer's chain, the
// whole prefix (`*`), and verbs from claim, publish and delete. Anything else
// keeps the generic rows.
//
// TinyCloud One asks for `tinycloud.site/open` alone on the same resource
// (tinycloud-site src/site-launch.js), to open the person's own private sites.
// It has its own sentence; mixed with other verbs it keeps the generic rows.

import type { CapabilityGrant } from "./model.js";

export const SITE_SERVICE = "tinycloud.site";

/** Every tinycloud.site resource starts with this. */
export const SITE_RESOURCE_PREFIX = "tinycloud:site:";

/** The path of the whole publisher prefix: `tinycloud:site:<did>/*`. */
const SITE_WHOLE_PREFIX = "*";

const SITE_VERBS: ReadonlySet<string> = new Set(["claim", "publish", "delete"]);

const OPEN_VERB = "open";

/** Publishing verbs, or `open` on its own. */
function areSiteVerbs(verbs: readonly string[]): boolean {
  if (verbs.length === 0) return false;
  return verbs.every((verb) => SITE_VERBS.has(verb)) || verbs.every((verb) => verb === OPEN_VERB);
}

/** The verb of a `tinycloud.site/<verb>` ability, else null. */
function siteVerbOf(ability: string): string | null {
  const slash = ability.indexOf("/");
  return ability.slice(0, slash) === SITE_SERVICE ? ability.slice(slash + 1) : null;
}

const SITE_OWNER = /^tinycloud:site:did:pkh:eip155:(\d+):(0x[a-fA-F0-9]{40})$/;

/** The account a publisher prefix belongs to, from `tinycloud:site:did:pkh:eip155:<chain>:<address>`. */
export function siteSpaceOwner(space: string): { chainId: string; address: string } | null {
  const match = space.match(SITE_OWNER);
  return match ? { chainId: match[1]!, address: match[2]!.toLowerCase() } : null;
}

/**
 * True when the entry is the tinycloud.site publishing delegation, or a
 * subset of its verbs, or the grant to open the signer's sites, on the
 * signer's own publisher prefix.
 */
export function isSitePublishingEntry(entry: {
  service: string;
  space: string;
  path: string;
  actions: readonly string[];
  signerAddress?: string | null;
  signerChainId?: number;
  serviceMismatch?: boolean;
}): boolean {
  if (entry.service !== SITE_SERVICE || entry.path !== SITE_WHOLE_PREFIX || entry.serviceMismatch === true) return false;
  const owner = siteSpaceOwner(entry.space);
  if (
    owner === null ||
    !entry.signerAddress ||
    owner.address !== entry.signerAddress.toLowerCase() ||
    owner.chainId !== String(entry.signerChainId)
  ) {
    return false;
  }
  return areSiteVerbs(entry.actions.map((action) => siteVerbOf(action) ?? ""));
}

function joinWords(words: readonly string[]): string {
  return words.length < 2 ? words.join("") : `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}`;
}

/**
 * The one sentence for a set of tinycloud.site verbs, naming only what was
 * asked for. All three read "Claim names for your sites, and publish, update
 * and delete them on tinycloud.site".
 */
export function siteStatementText(verbs: ReadonlySet<string>): string {
  if (verbs.has(OPEN_VERB)) return "Open your private sites on tinycloud.site";
  const siteWords = [
    ...(verbs.has("publish") ? ["publish", "update"] : []),
    ...(verbs.has("delete") ? ["delete"] : []),
  ];
  if (!verbs.has("claim")) {
    const text = `${joinWords(siteWords)} your sites on tinycloud.site`;
    return text.charAt(0).toUpperCase() + text.slice(1);
  }
  return siteWords.length === 0
    ? "Claim names for your sites on tinycloud.site"
    : `Claim names for your sites, and ${joinWords(siteWords)} them on tinycloud.site`;
}

/** The consent sentence when `grant` is the tinycloud.site publishing delegation on the signer's own prefix, else null. */
export function sitePublishingStatement(grant: CapabilityGrant): string | null {
  if (
    grant.family !== "site-publishing" ||
    grant.ownedBySelf !== true ||
    grant.serviceMismatch === true ||
    grant.service !== SITE_SERVICE ||
    grant.path !== SITE_WHOLE_PREFIX ||
    siteSpaceOwner(grant.space) === null ||
    grant.actions.length === 0
  ) {
    return null;
  }
  const verbs = grant.actions.map((action) => siteVerbOf(action.ability) ?? "");
  return areSiteVerbs(verbs) ? siteStatementText(new Set(verbs)) : null;
}
