// Preset approvals: a `/delegate?preset=<id>&did=<did:key>` link names an entry
// of the `@openkey/capability-review` preset table instead of carrying its
// permissions, reason and session key. `/api/delegate`, `/api/delegate/prepare`
// and `/api/delegate/complete` expand the entry here, from the same table the
// approval page shows, and take the session key from `did`.

import {
  ed25519JwkFromDidKey,
  permissionPreset,
  presetPermissionEntries,
  sameEd25519PublicKey,
  type PermissionPreset,
} from '@openkey/capability-review';
import type { DelegateErrorResponse } from './delegate-validation';

/** Fields a preset approval takes from its preset or its link, never from the request. */
const PRESET_OWNED_FIELDS = [
  'permissions',
  'reason',
  'approvalRequestId',
  'deviceTransactionId',
  'expiryChangeable',
  'linkCallback',
  'requesterOrigin',
] as const;

export const PRESET_UNKNOWN_MESSAGE =
  'This approval link is from a different version of the app that sent it. Ask it for a fresh link.';

export type PresetRequestBody = {
  preset?: unknown;
  did?: unknown;
  jwk?: unknown;
} & { [K in (typeof PRESET_OWNED_FIELDS)[number]]?: unknown };

export type PresetExpansion =
  | { ok: true; preset: PermissionPreset | null }
  | { ok: false; body: DelegateErrorResponse };

function refusal(code: DelegateErrorResponse['code'], message: string): PresetExpansion {
  return { ok: false, body: { error: message, code, message } };
}

/**
 * Expands `body.preset` in place: `permissions` and `reason` become the preset's, and `jwk` the public key `did`
 * names. A body without `preset` is left as it is (`preset: null`). A preset body is refused when the ID is not a
 * current preset, when it sends a field the preset owns, when `did` is not an Ed25519 `did:key`, or when it sends a
 * `jwk` for a different key.
 */
export function expandPermissionPreset(body: PresetRequestBody): PresetExpansion {
  if (body.preset === undefined) return { ok: true, preset: null };
  const preset = permissionPreset(body.preset);
  if (!preset) return refusal('invalid_preset', PRESET_UNKNOWN_MESSAGE);
  for (const field of PRESET_OWNED_FIELDS) {
    if (body[field] !== undefined) {
      return refusal('invalid_preset_request', `A preset approval takes ${field} from its preset or link, so the request can't send it. Nothing was approved.`);
    }
  }
  const jwk = ed25519JwkFromDidKey(body.did);
  if (!jwk) {
    return refusal('invalid_preset_request', 'A preset approval needs did to be an Ed25519 did:key. Nothing was approved.');
  }
  if (body.jwk !== undefined && !sameEd25519PublicKey(body.jwk, jwk)) {
    return refusal('invalid_preset_request', 'jwk is not the key did names. Nothing was approved.');
  }
  body.jwk = { ...jwk };
  body.permissions = presetPermissionEntries(preset);
  body.reason = preset.reason;
  return { ok: true, preset };
}
