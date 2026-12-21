// Named permission presets for `/delegate?preset=<id>` approval links.
//
// A preset link names one entry of this table instead of carrying its
// permissions, reason and expiry in the URL. The approval page and the API both
// expand the entry from here, so the screen shows, and the key signs, exactly
// the entry's permissions in plain words.
//
// Entries never change once shipped. A different permission set gets a new ID
// (for example `courier-manager.2`) and the old ID is removed from the table,
// after which links that name it are refused like any unknown ID. A test pins
// the SHA-256 of each entry's canonical JSON.

export interface PresetPermission {
  readonly service: string;
  readonly space: string;
  readonly path: string;
  readonly actions: readonly string[];
}

export interface PermissionPreset {
  readonly permissions: readonly PresetPermission[];
  /** The reason shown on the approval screen; preset links never carry their own. */
  readonly reason: string;
  /** The lifetime when the link names none, in the same format as the link's `expiry`. */
  readonly defaultExpiry: string;
  /** The longest lifetime a link naming this preset may ask for; a longer one is refused, not shortened. */
  readonly maxExpiry: string;
}

/** The query parameters a preset approval link may carry. Any other parameter makes the link unusable. */
export const PRESET_LINK_PARAMS: readonly string[] = Object.freeze(["preset", "did", "host", "expiry"]);

function deepFreeze<T>(value: T): T {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    for (const key of Reflect.ownKeys(value)) deepFreeze((value as Record<PropertyKey, unknown>)[key]);
    Object.freeze(value);
  }
  return value;
}

// `courier-manager.1`: the Courier room manager grant, exactly `managerPermissions()` and
// `MANAGER_GRANT_REASON` of `@tinycloud/courier` (js-sdk `packages/courier/src/mls/agent-grant.ts`).
const COURIER_MANAGER_1: PermissionPreset = {
  permissions: [
    {
      service: "tinycloud.courier",
      space: "agents",
      path: "rooms/",
      actions: [
        "tinycloud.courier/room.create",
        "tinycloud.courier/room.admit",
        "tinycloud.courier/room.remove",
        "tinycloud.courier/invite.issue",
        "tinycloud.courier/agent.add",
        "tinycloud.courier/room.join",
      ],
    },
    {
      service: "tinycloud.kv",
      space: "agents",
      path: "xyz.tinycloud.courier/",
      actions: ["tinycloud.kv/get", "tinycloud.kv/put", "tinycloud.kv/list", "tinycloud.kv/del", "tinycloud.kv/metadata"],
    },
    {
      service: "tinycloud.hooks",
      space: "agents",
      path: "kv/xyz.tinycloud.courier/",
      actions: ["tinycloud.hooks/subscribe"],
    },
    {
      service: "tinycloud.delegation",
      space: "agents",
      path: "",
      actions: ["tinycloud.delegation/revoke"],
    },
  ],
  reason: "Let this Courier agent create rooms for you, invite people to them, and add or remove members, in your agents space.",
  defaultExpiry: "30d",
  maxExpiry: "30d",
};

/** Every preset an approval link may name, by ID. Deeply frozen. */
export const PERMISSION_PRESETS: Readonly<Record<string, PermissionPreset>> = deepFreeze({
  "courier-manager.1": COURIER_MANAGER_1,
});

/** The preset with this ID, or `null` for anything that is not the ID of a current preset. */
export function permissionPreset(id: unknown): PermissionPreset | null {
  if (typeof id !== "string" || id.length === 0 || !Object.hasOwn(PERMISSION_PRESETS, id)) return null;
  return PERMISSION_PRESETS[id] ?? null;
}

/** A fresh, mutable copy of a preset's permissions, in the shape `/api/delegate` takes. */
export function presetPermissionEntries(preset: PermissionPreset): { service: string; space: string; path: string; actions: string[] }[] {
  return preset.permissions.map((entry) => ({
    service: entry.service,
    space: entry.space,
    path: entry.path,
    actions: [...entry.actions],
  }));
}

/** JSON with object keys sorted at every level and no whitespace. */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).filter((key) => record[key] !== undefined).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

/** The canonical JSON of a preset entry: `{defaultExpiry, maxExpiry, permissions, reason}`. */
export function permissionPresetCanonicalJson(preset: PermissionPreset): string {
  return canonicalJson({
    permissions: preset.permissions,
    reason: preset.reason,
    defaultExpiry: preset.defaultExpiry,
    maxExpiry: preset.maxExpiry,
  });
}

const DURATION_UNIT_MS: Readonly<Record<string, number>> = Object.freeze({
  ms: 1,
  s: 1000,
  m: 60 * 1000,
  h: 60 * 60 * 1000,
  d: 24 * 60 * 60 * 1000,
  w: 7 * 24 * 60 * 60 * 1000,
});

/**
 * A link `expiry` in milliseconds, read the way `/api/delegate` reads it: a
 * number or digit string is milliseconds, otherwise `<number><ms|s|m|h|d|w>`.
 * `null` for anything else, or for a value that is not a positive finite time.
 */
export function linkExpiryMs(input: unknown): number | null {
  let raw: number;
  if (typeof input === "number") {
    raw = input;
  } else if (typeof input === "string") {
    const trimmed = input.trim();
    if (/^\d+$/.test(trimmed)) {
      raw = Number(trimmed);
    } else {
      const match = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d|w)$/i.exec(trimmed);
      const factor = match ? DURATION_UNIT_MS[match[2]!.toLowerCase()] : undefined;
      if (!match || factor === undefined) return null;
      raw = Number(match[1]) * factor;
    }
  } else {
    return null;
  }
  return Number.isFinite(raw) && raw > 0 ? raw : null;
}
