// `tinycloud.site/erase` is an ability OpenKey signs for nobody who asks, whatever the requesting site. The API refuses
// it on every route and once more where a key signs; the signing pages refuse it before an approval is offered.

import { decodeHexUtf8 } from "./siwe-origin.js";

/** Words for the refusal on the signing pages: popup and embed. */
export const SITE_ERASE_SIGN_REFUSED = {
  code: "app_key_grant_refused",
  title: "This app's request can't be signed",
  popupBody: "It asks for a permission that apps can't be given. Nothing was signed. You can close this window.",
  embedBody: "It asks for a permission that apps can't be given. Nothing was signed. You can go back to the app.",
  popupButton: "Close",
  embedButton: "Back to the app",
} as const;

const ABILITY = "tinycloud.site/erase";
const RESOURCES = "tinycloud:site:";
const PATH = "/api/v1/account/erase";
const URI_LINE = /^[ \t]*uri[ \t]*:[ \t]*(\S+)/gim;
const RECAP = /urn:recap:([A-Za-z0-9_-]+)/gi;

/** What stands before the first `*`. */
const beforeWildcard = (pattern: string) => pattern.split("*", 1)[0]!;

/** Can this resource be one of a site's? */
function canCoverSites(resource: string): boolean {
  const start = beforeWildcard(resource.toLowerCase());
  return start.startsWith(RESOURCES) || (resource.includes("*") && RESOURCES.startsWith(start));
}

/**
 * Is this the refused ability, by name or through a wildcard ability on a resource that can be a site's? A wildcard
 * in the resource alone is normal: publishing asks for one.
 */
export function asksSiteErase(resource: string, ability: string): boolean {
  const name = ability.toLowerCase();
  return name === ABILITY
    || (name.includes("*") && ABILITY.startsWith(beforeWildcard(name)) && canCoverSites(resource));
}

/** Is this the address the ability is used at? */
function isEraseUrl(value: string): boolean {
  try {
    const { hostname, pathname } = new URL(value);
    if (hostname.replace(/\.$/, "") !== "tinycloud.site") return false;
    const path = decodeURIComponent(pathname).replace(/\/{2,}/g, "/").replace(/\/$/, "");
    return new URL(path, "https://tinycloud.site").pathname === PATH;
  } catch {
    return false;
  }
}

function recapAsksSiteErase(token: string): boolean {
  try {
    const bytes = Uint8Array.from(atob(token.replace(/-/g, "+").replace(/_/g, "/")), (char) => char.charCodeAt(0));
    const json = new TextDecoder().decode(bytes);
    // Named anywhere in the payload, so a repeated JSON key cannot hide it.
    if (json.toLowerCase().includes(ABILITY)) return true;
    const att = (JSON.parse(json) as { att?: unknown } | null)?.att;
    return att !== null && typeof att === "object" && Object.entries(att).some(([resource, abilities]) =>
      abilities !== null && typeof abilities === "object"
      && Object.keys(abilities).some((ability) => asksSiteErase(resource, ability)));
  } catch {
    // Not a readable ReCap: the other refusal checks report it.
    return false;
  }
}

/** Does this message, as written or as the text its `0x` hex covers, ask for the ability or name its address? */
export function messageAsksSiteErase(message: string): boolean {
  const asks = (text: string) => [...text.matchAll(URI_LINE)].some((match) => isEraseUrl(match[1]!))
    || [...text.matchAll(RECAP)].some((match) => recapAsksSiteErase(match[1]!));
  if (asks(message)) return true;
  const decoded = decodeHexUtf8(message);
  return decoded !== null && asks(decoded);
}
