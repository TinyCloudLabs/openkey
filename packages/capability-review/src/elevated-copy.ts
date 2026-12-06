// Wording of the cards for a request that can open every secret or the whole encryption network (TC-2927), Monica's
// final copy. It sits beside `copy.ts`, not in it: these are sentences on a card of their own, not permission
// descriptors, and `test/copy-one-line.test.ts` holds every string of `copy.ts` to one phone line. UI components still
// take every word of the card from here. `site` is the browser-verified origin host (for an embedded sign-in, the page
// that embeds it), never a name the app supplies; null where nothing is verified (a link).

import type { AllSecretsReach } from "./secret-keys.js";

/** Said on the all-secrets card when no site is verified. */
export const ALL_SECRETS_UNVERIFIED_CUE = "OpenKey can't confirm which site asked.";

/** Said on every card that names the master key when no site is verified. The read cards without it keep the cue above. */
export const MASTER_KEY_UNVERIFIED_CUE = "OpenKey can't confirm the site.";

export const MASTER_KEY_TITLE = "Use your master key to decrypt?";
const MASTER_KEY_CREATE_LINE = "It can also create encryption keys.";

/**
 * The card for an app that asks to decrypt with the whole default network, that is, with the owner's master key. `site`
 * is the verified site; with none the body says "This app" and `cue` says OpenKey can't confirm the site.
 * `withCreate` adds the key-creation line for a request that also creates keys on the whole network.
 */
function masterKeyDecryptCard(site: string | null, withCreate: boolean): { heading: string; body: string; cue: string | null } {
  const verified = site !== null && site.length > 0;
  const ask = `${verified ? site : "This app"} is asking to use your master key, which can open all your encrypted data. Some apps do this because they don't have app-specific keys.`;
  return {
    heading: MASTER_KEY_TITLE,
    body: withCreate ? `${ask} ${MASTER_KEY_CREATE_LINE}` : ask,
    cue: verified ? null : MASTER_KEY_UNVERIFIED_CUE,
  };
}

/**
 * The all-secrets card: a request that can open every secret, by decrypt on the
 * `secrets/` prefix or on a whole encryption network. `site` is the verified site; with none the card names "this
 * app" and says so in `cue`. A whole-network decrypt alone is the master-key card. Beside a `secrets/` read, the read
 * card names the master key in its title and body: the `secrets/` prefix alone does not open data encrypted to the
 * account key.
 */
export function allSecretsCard(
  reach: AllSecretsReach,
  site: string | null,
): { heading: string; body: string; cue: string | null } {
  if (reach.kind === "whole-account") return masterKeyDecryptCard(site, false);
  const verified = site !== null && site.length > 0;
  const who = verified ? site : "this app";
  const read = reach.kind === "read-and-add" ? "read and add all your secrets" : "read all your secrets";
  const trust = "Allow this only for your own tools on a device you trust.";
  if (reach.alsoWholeAccount) {
    return {
      heading: `Let ${who} ${read} and use your master key?`,
      body: `Your master key can open all your encrypted data. ${trust}`,
      cue: verified ? null : MASTER_KEY_UNVERIFIED_CUE,
    };
  }
  return {
    heading: `Let ${who} ${read}?`,
    body: trust,
    cue: verified ? null : ALL_SECRETS_UNVERIFIED_CUE,
  };
}
