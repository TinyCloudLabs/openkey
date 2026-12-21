// Preset approval links: `/delegate?preset=<id>&did=<did:key>[&host=<origin>][&expiry=<time>]`.
//
// The link names an entry of the `@openkey/capability-review` preset table. The
// page reads the permissions and reason from that entry and the session key from
// `did`, and the API expands the same entry. A preset link carries only the
// parameters below (plus the embed parameters when the page is embedded); a link
// with anything else, an ID that is not a current preset, a `did` that is not an
// Ed25519 `did:key`, or an expiry past the preset's limit is stopped before any
// sign-in, key list or preparation.

import {
  PRESET_LINK_PARAMS,
  ed25519JwkFromDidKey,
  linkExpiryMs,
  permissionPreset,
  presetPermissionEntries,
  type Ed25519PublicJwk,
  type PermissionPreset,
} from '@openkey/capability-review';
import { approvalStop, type StopView } from '@openkey/sdk/approval-copy';
import { EMBED_QUERY_KEYS } from './delegate-embed';

/** Why a preset link can't be used: it names a preset this OpenKey doesn't have, or the link itself is malformed. */
export type PresetLinkProblem = 'unknown' | 'garbled';

export type PresetLink =
  | {
      ok: true;
      id: string;
      preset: PermissionPreset;
      did: string;
      jwk: Ed25519PublicJwk;
      /** The link's `expiry`, or '' when it names none (the preset's `defaultExpiry` applies). */
      expiry: string;
    }
  | { ok: false; problem: PresetLinkProblem };

export const PRESET_STOP_COPY = {
  title: 'This approval link can’t be used',
  unknown: 'This approval link is from a different version of the app that sent it. Ask it for a fresh link.',
  garbled: 'This link looks garbled. Get a fresh link from the app or agent that sent it.',
} as const;

/**
 * The preset link in these query parameters, or `null` when they name no `preset` (an ordinary link). `embedActive`
 * admits the embed parameters of an embedded page next to the preset ones.
 */
export function readPresetLink(params: URLSearchParams, options: { embedActive: boolean }): PresetLink | null {
  if (!params.has('preset')) return null;
  const allowed = new Set<string>(PRESET_LINK_PARAMS);
  if (options.embedActive) for (const key of EMBED_QUERY_KEYS) allowed.add(key);
  const seen = new Set<string>();
  for (const key of params.keys()) {
    // Every parameter at most once, and only from the allowlist.
    if (!allowed.has(key) || seen.has(key)) return { ok: false, problem: 'garbled' };
    seen.add(key);
  }
  const id = params.get('preset') ?? '';
  if (id === '') return { ok: false, problem: 'garbled' };
  const preset = permissionPreset(id);
  if (!preset) return { ok: false, problem: 'unknown' };
  const did = params.get('did') ?? '';
  const jwk = ed25519JwkFromDidKey(did);
  if (!jwk) return { ok: false, problem: 'garbled' };
  if (params.has('host') && !params.get('host')) return { ok: false, problem: 'garbled' };
  let expiry = '';
  if (params.has('expiry')) {
    expiry = params.get('expiry') ?? '';
    const ms = linkExpiryMs(expiry);
    if (ms === null) return { ok: false, problem: 'garbled' };
    const maxMs = linkExpiryMs(preset.maxExpiry);
    if (maxMs === null || ms > maxMs) return { ok: false, problem: 'unknown' };
  }
  return { ok: true, id, preset, did, jwk, expiry };
}

/**
 * Whether this address is a preset link that also carries a prepared-request fragment (`#tv...`). A preset link has
 * no fragment form, so the page stops it as it stands. `app.html` applies the same rule before the page loads.
 */
export function presetLinkHasPreparedFragment(address: { search: string; hash: string }): boolean {
  return address.hash.startsWith('#tv') && new URLSearchParams(address.search).has('preset');
}

/** The S1 stop for a preset link that can't be used, in plain words for its problem. */
export function presetLinkStop(problem: PresetLinkProblem): StopView {
  return { ...approvalStop('S1'), title: PRESET_STOP_COPY.title, body: PRESET_STOP_COPY[problem], extra: undefined };
}

/** What a preset link adds to a `/api/delegate`, `/prepare` or `/complete` body: the API expands the rest. */
export function presetRequestFields(link: Extract<PresetLink, { ok: true }>): { preset: string; did: string } {
  return { preset: link.id, did: link.did };
}

/** The permissions a preset link asks for, as the review shows them before anything is prepared. */
export function presetRequestedPermissions(link: Extract<PresetLink, { ok: true }>) {
  return presetPermissionEntries(link.preset);
}
